from __future__ import annotations

import argparse
import inspect
import json
import os
import sys
import time
import webbrowser
from collections.abc import Callable, Sequence
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from src import __version__
from src.analyzer import analyze_snapshot
from src.checkpoints import (
    compare_with_checkpoint,
    format_checkpoint_comparison_text,
    format_checkpoints_list_text,
    list_checkpoints,
    load_checkpoint,
    save_checkpoint,
    validate_checkpoint_name,
)
from src.collectors.hardware_smart import collect_hardware_smart
from src.collectors.memory_startup import collect_memory_startup
from src.collectors.os_servicing import collect_os_servicing
from src.collectors.power_stability import collect_power_stability
from src.collectors.powershell_batch import (
    PowerShellBatchContext,
    get_default_batch_queries,
    run_powershell_batch,
)
from src.collectors.security_tasks import collect_security_tasks
from src.collectors.storage_hygiene import collect_storage_hygiene
from src.config import (
    CRITICAL_FREE_GB,
    CRITICAL_FREE_PERCENT,
    DEFAULT_DATA_DIR,
    MAX_HISTORY_RUNS,
    MAX_REPORT_FILES,
    MAX_SCAN_DEPTH,
    MAX_SCAN_FILES,
    MIN_FREE_GB,
    MIN_FREE_PERCENT,
    PS_MAX_OUTPUT_BYTES,
    PS_TIMEOUT_SEC,
    format_user_config,
    get_allowlisted_culprit_targets,
    get_config_path,
    load_user_config,
    reset_user_config,
    set_user_config_value,
)
from src.models import AlertSeverity, CheckResult, ModuleStatus, SCHEMA_VERSION, utc_now_iso
from src.notifier import send_windows_toast
from src.preflight import format_preflight_report, run_preflight
from src.remediation import (
    plan_safe_fixes,
    run_clean_preview_cli,
    run_fix_safe_cli,
    scan_disposable_caches,
)
from src.utils import is_reparse_or_symlink, is_running_as_admin, validate_safe_write_path
from src.reporter import (
    atomic_write_text,
    compute_verdict,
    export_redacted_bundle,
    format_local_short_timestamp,
    redact_payload,
    render_html_report,
    render_markdown_report,
)
from src.storage import (
    list_history_snapshots,
    load_baseline,
    load_state,
    read_json_safe,
    save_baseline,
    save_history_snapshot,
    save_state,
)
from src.verify_fix import compare_snapshots_for_fix, format_fix_verification_text
from src.why_slow import collect_why_slow, format_why_slow_report

# Backwards-compatible alias for earlier tests/importers
render_markdown_summary = render_markdown_report

CollectorFn = Callable[[], CheckResult]
MIN_BATTERY_PERCENT_FOR_SCHEDULED_RUN: float = 20.0

PLANNED_COLLECTORS: tuple[str, ...] = (
    "memory_startup",
    "storage_hygiene",
    "hardware_smart",
    "power_stability",
    "os_servicing",
    "security_tasks",
)


def _default_collectors() -> list[tuple[str, CollectorFn]]:
    return [
        ("memory_startup", collect_memory_startup),
        ("storage_hygiene", collect_storage_hygiene),
        ("hardware_smart", collect_hardware_smart),
        ("power_stability", collect_power_stability),
        ("os_servicing", collect_os_servicing),
        ("security_tasks", collect_security_tasks),
    ]


def _accepts_batch_context(fn: Callable[..., Any]) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "batch_context" in params


def _execute_powershell_batch(
    selected_names: Sequence[str],
) -> PowerShellBatchContext | None:
    try:
        has_battery = psutil.sensors_battery() is not None
    except OSError:
        has_battery = True
    elevated = _is_running_as_admin()
    queries = get_default_batch_queries(
        include_battery=has_battery,
        include_admin_queries=elevated,
        collectors=selected_names,
    )
    if not queries:
        return None
    return run_powershell_batch(queries)


def run_collectors(
    collectors: Sequence[tuple[str, CollectorFn]] | None = None,
    *,
    batch_context: PowerShellBatchContext | None = None,
    use_batch: bool = True,
    timings_out: dict[str, int] | None = None,
    scan_meta_out: dict[str, int] | None = None,
) -> list[CheckResult]:
    """Execute each read-only collector with isolated error handling and shared PS batching."""
    scan_started = time.perf_counter()
    selected = _default_collectors() if collectors is None else list(collectors)
    active_batch = batch_context
    if active_batch is None and use_batch:
        batchable_names = [name for name, fn in selected if _accepts_batch_context(fn)]
        if batchable_names:
            active_batch = _execute_powershell_batch(batchable_names)
    if timings_out is not None and active_batch is not None and active_batch.timings:
        timings_out.update(active_batch.timings)

    results: list[CheckResult] = []
    for name, fn in selected:
        started = time.perf_counter()
        try:
            if active_batch is not None and _accepts_batch_context(fn):
                result = fn(batch_context=active_batch)  # type: ignore[call-arg]
            else:
                result = fn()
            results.append(result)
        except Exception as exc:  # noqa: BLE001 — deliberate collector isolation boundary
            duration_ms = int((time.perf_counter() - started) * 1000)
            results.append(
                CheckResult(
                    module=name,
                    status=ModuleStatus.ERROR,
                    collected_at=utc_now_iso(),
                    duration_ms=duration_ms,
                    requires_admin=False,
                    metrics=[],
                    alerts=[],
                    errors=[f"Unhandled collector error: {type(exc).__name__}: {exc}"],
                )
            )
    if scan_meta_out is not None:
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        batch_ms = (
            int(active_batch.batch_duration_ms)
            if active_batch is not None and int(active_batch.batch_duration_ms or 0) > 0
            else 0
        )
        collector_sum_ms = sum(int(r.duration_ms or 0) for r in results)
        scan_meta_out["scan_duration_ms"] = max(wall_ms, batch_ms + collector_sum_ms)
        if batch_ms > 0:
            scan_meta_out["batch_duration_ms"] = batch_ms
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.main",
        description="win-sentinel: 100% local, read-only Windows diagnostic and drift monitor.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"win-sentinel {__version__}",
    )
    mode = parser.add_mutually_exclusive_group(required=False)
    mode.add_argument(
        "--portable-audit",
        action="store_true",
        help="Run a one-time read-only audit and print Markdown to stdout without modifying baseline or state.",
    )
    mode.add_argument(
        "--init",
        action="store_true",
        help="Run collectors and explicitly create or replace data/baseline.json (backing up prior baseline).",
    )
    mode.add_argument(
        "--run",
        action="store_true",
        help="Run collectors against existing baseline, update rolling history/state, and write MD+HTML reports.",
    )
    mode.add_argument(
        "--verify-fix",
        action="store_true",
        help="Run a fresh scan and compare against the immediately preceding history snapshot to verify fixes.",
    )
    mode.add_argument(
        "--bundle",
        action="store_true",
        help="Export a redacted, allowlisted diagnostic ZIP bundle without modifying baseline or state.",
    )
    mode.add_argument(
        "--why-slow",
        action="store_true",
        help="Run a fast (<5s) read-only live diagnosis of RAM, CPU, 30-minute stalls, and battery drain.",
    )
    mode.add_argument(
        "--fix-safe",
        action="store_true",
        help="Interactively restore ONLY the 3 allowlisted reversible settings (Fast Startup, PCIe ASPM AC, Edge background) to baseline.",
    )
    mode.add_argument(
        "--clean-preview",
        action="store_true",
        help="Preview and optionally reclaim space from 4 strictly allowlisted disposable caches (%%TEMP%%, pip, npm, CrashDumps).",
    )
    mode.add_argument(
        "--preflight",
        action="store_true",
        help="Run a fast read-only Windows Update pre-flight safety check (C: space, EFI, reboot, power, Defender).",
    )
    mode.add_argument(
        "--config",
        nargs="+",
        metavar="ACTION",
        help="View or update user preferences in data/config.json: --config show | --config set <key>=<value> | --config reset.",
    )
    mode.add_argument(
        "--checkpoint",
        metavar="NAME",
        default=None,
        help="Run a read-only scan and save a named checkpoint under data/checkpoints/<NAME>.json.",
    )
    mode.add_argument(
        "--compare-checkpoint",
        metavar="NAME",
        default=None,
        help="Run a fresh scan and compare against a saved named checkpoint.",
    )
    mode.add_argument(
        "--list-checkpoints",
        action="store_true",
        help="List saved named checkpoints under data/checkpoints/.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Standalone: print planned collectors and write boundaries. With --fix-safe/--clean-preview: preview only without prompting or modifying.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Directory for Sentinel-owned persistent data (default: ./data).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output ZIP file path for --bundle (default: data/bundles/win_sentinel_bundle_<timestamp>.zip).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Override the unplugged low-battery (< 20%%) deferral guard during --run.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Output raw JSON snapshot and analysis instead of Markdown summary (ignored in --dry-run).",
    )
    parser.add_argument(
        "--open",
        action="store_true",
        dest="open_report",
        default=False,
        help="Open the generated HTML report in the default browser after --run, --verify-fix, or --compare-checkpoint.",
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        default=False,
        help="Emit a Windows Toast notification after --run ONLY if active issues, drift, or new startup bloat are detected.",
    )
    return parser


def format_dry_run(data_dir: Path) -> str:
    targets = get_allowlisted_culprit_targets()
    lines = [
        f"# win-sentinel — Dry Run Plan (v{__version__})",
        "",
        f"## Planned Collectors ({len(PLANNED_COLLECTORS)})",
        *[f"- `{name}` (read-only)" for name in PLANNED_COLLECTORS],
        "",
        "## Thresholds & Execution Limits",
        f"- Volume warning thresholds: `< {MIN_FREE_GB:.1f} GB` OR `< {MIN_FREE_PERCENT:.1f}%` free",
        f"- Volume critical thresholds: `< {CRITICAL_FREE_GB:.1f} GB` OR `< {CRITICAL_FREE_PERCENT:.1f}%` free",
        f"- PowerShell timeout: `{PS_TIMEOUT_SEC}s` | max output: `{PS_MAX_OUTPUT_BYTES:,}` bytes",
        f"- Rolling retention: `{MAX_HISTORY_RUNS}` history snapshots, `{MAX_REPORT_FILES}` report pairs | alert/drift cooldown: `7` days",
        f"- Battery deferral guard (`--run`): defers if unplugged and `< {MIN_BATTERY_PERCENT_FOR_SCHEDULED_RUN:.0f}%` (override with `--force`)",
        f"- Bounded culprit scan caps: depth `{MAX_SCAN_DEPTH}`, max files `{MAX_SCAN_FILES:,}` (symlinks/junctions skipped)",
        "",
        "## Allowlisted Culprit Targets",
    ]
    for target in targets:
        paths_display = ", ".join(f"`{p}`" for p in target.paths) if target.paths else "(unresolved env)"
        note_suffix = f" — *{target.note}*" if target.note else ""
        lines.append(f"- **{target.label}** (`{target.key}`): {paths_display}{note_suffix}")

    lines.extend(
        [
            "",
            "## Write Boundaries",
            "- Read-only diagnostics (`--dry-run`, `--portable-audit`, `--why-slow`, `--preflight`): **zero system modifications**",
            "- Opt-in reversible utilities (`--fix-safe`, `--clean-preview`): default-No confirmation prompt (use `--dry-run` to preview only)",
            f"- Sentinel-owned write directory: `{data_dir}`",
            "- `--dry-run` writes: **none** (zero queries executed, zero files created)",
            "- `--portable-audit` writes: **none** (`baseline.json` and `state.json` never created or modified)",
            f"- `--init` writes: `{data_dir / 'baseline.json'}` (backs up existing to `baseline.prev.json`)",
            f"- `--run` writes: `{data_dir / 'history'}`, `{data_dir / 'reports'}` (`.md` + `.html`), and `{data_dir / 'state.json'}` (never modifies `baseline.json`)",
            f"- `--verify-fix` writes: `{data_dir / 'history'}`, `{data_dir / 'reports'}` (`.md` + `.html`), and `{data_dir / 'state.json'}` after comparing against the previous history snapshot",
            f"- `--bundle` writes: redacted ZIP archive to `{data_dir / 'bundles'}` (or `--out`) without modifying `baseline.json` or `state.json`",
        ]
    )
    return "\n".join(lines)


def _is_running_as_admin() -> bool:
    return is_running_as_admin()


def _build_snapshot(
    mode: str,
    results: list[CheckResult],
    *,
    batch_timings: dict[str, int] | None = None,
    scan_duration_ms: int | None = None,
    batch_duration_ms: int | None = None,
) -> dict[str, Any]:
    collector_sum_ms = sum(int(res.duration_ms or 0) for res in results)
    effective_batch_ms = int(batch_duration_ms) if batch_duration_ms is not None and batch_duration_ms > 0 else 0
    if scan_duration_ms is not None and scan_duration_ms >= 0:
        effective_scan_ms = max(int(scan_duration_ms), effective_batch_ms + collector_sum_ms)
    else:
        effective_scan_ms = effective_batch_ms + collector_sum_ms
    snapshot: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "collected_at": utc_now_iso(),
        "mode": mode,
        "is_admin": _is_running_as_admin(),
        "scan_duration_ms": effective_scan_ms,
        "collectors": [res.to_dict() for res in results],
    }
    if effective_batch_ms > 0:
        snapshot["batch_duration_ms"] = effective_batch_ms
    if batch_timings:
        snapshot["batch_timings"] = dict(batch_timings)
    return snapshot


def _utc_filename_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _next_report_paths(
    reports_dir: Path,
    now_local: datetime | None = None,
) -> tuple[Path, Path]:
    """Return readable local 12-hour report paths (`sentinel_report_YYYY-MM-DD_hh-mm-AM/PM`).

    If a report already exists in the same minute, appends seconds (`_ss`), falling back
    to `_02`, `_03`, ... if two runs occur within the same second.
    """
    dt = now_local if now_local is not None else datetime.now().astimezone()
    base = f"sentinel_report_{dt.strftime('%Y-%m-%d_%I-%M-%p')}"
    md_path = reports_dir / f"{base}.md"
    html_path = reports_dir / f"{base}.html"
    if not (md_path.exists() or html_path.exists()):
        return md_path, html_path

    sec_base = f"{base}_{dt.strftime('%S')}"
    md_path = reports_dir / f"{sec_base}.md"
    html_path = reports_dir / f"{sec_base}.html"
    counter = 2
    while md_path.exists() or html_path.exists():
        md_path = reports_dir / f"{sec_base}_{counter:02d}.md"
        html_path = reports_dir / f"{sec_base}_{counter:02d}.html"
        counter += 1
    return md_path, html_path


def _format_run_terminal_summary(
    snapshot: dict[str, Any],
    analysis: Any,
    md_path: Path | None,
    html_path: Path | None,
) -> str:
    verdict_label, _cls, _summary = compute_verdict(snapshot, analysis)
    local_time = format_local_short_timestamp(snapshot.get("collected_at"))
    cov = analysis.coverage
    drift_labels = ", ".join(d.label for d in analysis.config_drift[:4])
    drift_detail = f" ({drift_labels})" if drift_labels else ""
    if html_path is not None and md_path is not None:
        report_line = f"HTML Report: {html_path} | Markdown: {md_path.name}"
        tip_line = "Tip: Open the HTML report in your browser (or pass --open) for full interactive details."
    elif html_path is not None:
        report_line = f"HTML Report: {html_path}"
        tip_line = "Tip: Open the HTML report in your browser (or pass --open) for full interactive details."
    elif md_path is not None:
        report_line = f"Markdown Report: {md_path}"
        tip_line = "Tip: Set report_format=both (or html) via --config set to also generate interactive HTML reports."
    else:
        report_line = "Report: none"
        tip_line = ""
    lines = [
        f"win-sentinel | Verdict: {verdict_label} | {local_time}",
        f"Health Assessment: {analysis.health.status} | Stability Assessment: {analysis.stability.status} | Coverage: {cov.collectors_completed}/{cov.collectors_total} collectors, {cov.metrics_available}/{cov.metrics_total} metrics",
        f"Configuration Drift: {len(analysis.config_drift)}{drift_detail} | Active Alerts: {len(analysis.active_alerts)} | New Startup Bloat: {len(analysis.new_startup_items)}",
        report_line,
    ]
    if tip_line:
        lines.append(tip_line)
    return "\n".join(lines)


def _format_init_terminal_summary(
    snapshot: dict[str, Any],
    analysis: Any,
    baseline_path: Path,
    prev_path: Path | None,
    has_critical: bool,
) -> str:
    verdict_label, _cls, _summary = compute_verdict(snapshot, analysis)
    local_time = format_local_short_timestamp(snapshot.get("collected_at"))
    cov = analysis.coverage
    lines = [
        f"win-sentinel --init | Verdict: {verdict_label} | {local_time}",
        f"Health Assessment: {analysis.health.status} | Stability Assessment: {analysis.stability.status} | Coverage: {cov.collectors_completed}/{cov.collectors_total} collectors, {cov.metrics_available}/{cov.metrics_total} metrics",
        f"Baseline saved: {baseline_path}",
    ]
    if prev_path is not None:
        lines.append(f"Previous baseline preserved: {prev_path}")
    if has_critical:
        lines.append(
            "WARNING: Critical alert(s) or health issue(s) detected in this snapshot. "
            "Review them before treating this baseline as a known-good reference."
        )
    return "\n".join(lines)


def _prune_old_reports(reports_dir: Path, max_keep: int = MAX_REPORT_FILES) -> int:
    """Prune oldest generated Markdown/HTML report pairs beyond max_keep; return files deleted."""
    validate_safe_write_path(reports_dir, label="reports directory")
    if not reports_dir.exists():
        return 0
    keep = max(1, int(max_keep))
    groups: dict[str, list[Path]] = {}
    for entry in reports_dir.iterdir():
        if is_reparse_or_symlink(entry):
            continue
        if not entry.is_file():
            continue
        if entry.suffix.lower() not in (".md", ".html"):
            continue
        if not (entry.name.startswith("sentinel_report_") or entry.name.startswith("report_")):
            continue
        groups.setdefault(entry.stem, []).append(entry)

    if len(groups) <= keep:
        return 0

    def _group_sort_key(item: tuple[str, list[Path]]) -> tuple[float, str]:
        stem, files = item
        newest_mtime = 0.0
        for f in files:
            try:
                newest_mtime = max(newest_mtime, os.lstat(f).st_mtime)
            except OSError:
                continue
        return (newest_mtime, stem)

    ordered = sorted(groups.items(), key=_group_sort_key)
    stale_groups = ordered[: len(ordered) - keep]
    removed = 0
    for _stem, files in stale_groups:
        for f in files:
            if is_reparse_or_symlink(f):
                continue
            try:
                f.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def _validate_cli_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Reject unsafe or incompatible CLI flag combinations before executing any mode."""
    if args.dry_run and any(
        (
            args.portable_audit,
            args.init,
            args.run,
            args.verify_fix,
            args.bundle,
            args.why_slow,
            args.preflight,
            bool(args.config),
            bool(args.checkpoint),
            bool(args.compare_checkpoint),
            args.list_checkpoints,
        )
    ):
        parser.error("--dry-run can only be used standalone or with --fix-safe / --clean-preview")

    if args.out is not None and not args.bundle:
        parser.error("--out is only valid with --bundle")

    if (args.force or args.notify) and not args.run:
        parser.error("--force and --notify are only valid with --run")

    if args.open_report and not (args.run or args.verify_fix or args.compare_checkpoint):
        parser.error("--open is only valid with --run, --verify-fix, or --compare-checkpoint")

    if args.output_json and (args.fix_safe or args.clean_preview) and not args.dry_run:
        parser.error("--json with --fix-safe or --clean-preview requires --dry-run (non-interactive preview)")

    if args.config:
        action = args.config[0].strip().lower()
        if action in ("show", "reset") and len(args.config) != 1:
            parser.error(f"--config {action} takes no additional arguments")
        elif action == "set":
            if len(args.config) != 2 or "=" not in args.config[1]:
                parser.error("--config set requires a single <key>=<value> argument")
        elif action not in ("show", "reset"):
            parser.error("--config expects: show | set <key>=<value> | reset")


def _load_history_payloads(
    data_dir: Path,
    *,
    read_only: bool = False,
) -> tuple[list[dict[str, Any]], list[str]]:
    payloads: list[dict[str, Any]] = []
    recoveries: list[str] = []
    for path in list_history_snapshots(data_dir=data_dir):
        data, recovery = read_json_safe(path, default=None, read_only=read_only)
        if recovery:
            recoveries.append(recovery)
        elif isinstance(data, dict):
            payloads.append(data)
    return payloads, recoveries


def _should_defer_for_battery(
    force: bool,
    min_battery_pct: float = MIN_BATTERY_PERCENT_FOR_SCHEDULED_RUN,
) -> tuple[bool, str]:
    if force:
        return False, ""
    try:
        batt = psutil.sensors_battery()
    except OSError:
        return False, ""
    if batt is None:
        return False, ""
    if not batt.power_plugged and float(batt.percent) < min_battery_pct:
        return (
            True,
            f"Deferred scheduled run: system is unplugged on low battery "
            f"(< {min_battery_pct:.0f}%, currently {float(batt.percent):.1f}%). "
            "Re-run with --force to override.",
        )
    return False, ""


def _run_config_cli(config_args: Sequence[str], *, data_dir: Path, output_json: bool) -> int:
    action = config_args[0].strip().lower()
    try:
        if action == "show":
            cfg, warnings = load_user_config(data_dir=data_dir)
            for warn in warnings:
                print(f"Warning: {warn}", file=sys.stderr)
            if output_json:
                print(json.dumps(cfg.to_dict(), indent=2))
            else:
                print(format_user_config(cfg, get_config_path(data_dir)))
            return 0

        if action == "set":
            key, raw_value = config_args[1].split("=", 1)
            cfg, saved_path, clamp_note = set_user_config_value(key, raw_value, data_dir=data_dir)
            if clamp_note:
                print(f"Note: '{key.strip()}' was {clamp_note}.", file=sys.stderr)
            if output_json:
                print(json.dumps(cfg.to_dict(), indent=2))
            else:
                effective = cfg.to_dict()[key.strip()]
                display_val = str(effective).lower() if isinstance(effective, bool) else str(effective)
                print(f"Updated {key.strip()} = {display_val} in {saved_path}")
            return 0

        if action == "reset":
            cfg, saved_path = reset_user_config(data_dir=data_dir)
            if output_json:
                print(json.dumps(cfg.to_dict(), indent=2))
            else:
                print(f"Reset configuration to defaults in {saved_path}")
                print(format_user_config(cfg, saved_path))
            return 0
    except ValueError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    data_dir: Path = args.data_dir

    has_mode = any(
        (
            args.portable_audit,
            args.init,
            args.run,
            args.verify_fix,
            args.bundle,
            args.why_slow,
            args.fix_safe,
            args.clean_preview,
            args.preflight,
            bool(args.config),
            bool(args.checkpoint),
            bool(args.compare_checkpoint),
            args.list_checkpoints,
        )
    )
    _validate_cli_args(parser, args)

    if not has_mode:
        if args.dry_run:
            print(format_dry_run(data_dir))
            return 0
        parser.error(
            "one of the mode arguments (--run, --verify-fix, --init, --portable-audit, --bundle, --why-slow, "
            "--fix-safe, --clean-preview, --preflight, --config, --checkpoint, --compare-checkpoint, "
            "--list-checkpoints, --dry-run) is required"
        )

    if args.list_checkpoints:
        cps = list_checkpoints(data_dir=data_dir)
        if args.output_json:
            print(json.dumps({"checkpoints": cps}, indent=2))
        else:
            print(format_checkpoints_list_text(cps))
        return 0

    if args.checkpoint is not None:
        try:
            cp_name = validate_checkpoint_name(args.checkpoint)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        batch_timings = {}
        scan_meta = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "checkpoint",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )
        try:
            cp_path = save_checkpoint(cp_name, snapshot, data_dir=data_dir)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        analysis = analyze_snapshot(snapshot)
        if args.output_json:
            print(
                json.dumps(
                    {
                        "checkpoint_name": cp_name,
                        "checkpoint_path": str(cp_path),
                        "snapshot": redact_payload(snapshot),
                        "analysis": redact_payload(analysis.to_dict()),
                    },
                    indent=2,
                )
            )
        else:
            print(f"Saved checkpoint '{cp_name}' to {cp_path}")
        return 0

    if args.compare_checkpoint is not None:
        try:
            cp_name = validate_checkpoint_name(args.compare_checkpoint)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        cp_snapshot, cp_err = load_checkpoint(cp_name, data_dir=data_dir)
        if cp_err is not None or cp_snapshot is None:
            print(f"Error: {cp_err or 'Checkpoint not found.'}", file=sys.stderr)
            return 1
        user_cfg, cfg_warnings = load_user_config(data_dir=data_dir)
        notes = list(cfg_warnings)
        batch_timings = {}
        scan_meta = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "compare_checkpoint",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )
        analysis = analyze_snapshot(snapshot, baseline=cp_snapshot)
        comparison = compare_with_checkpoint(
            cp_name,
            cp_snapshot,
            snapshot,
            current_analysis=analysis,
        )
        reports_dir = data_dir / "reports"
        md_target, html_target = _next_report_paths(reports_dir)
        md_path: Path | None = None
        html_path: Path | None = None
        if user_cfg.report_format in ("md", "both"):
            md_report = render_markdown_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                redact=user_cfg.redact_markdown,
                checkpoint_comparison=comparison,
            )
            md_path = atomic_write_text(md_target, md_report + "\n")
        if user_cfg.report_format in ("html", "both"):
            html_report = render_html_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                theme=user_cfg.theme,
                checkpoint_comparison=comparison,
            )
            html_path = atomic_write_text(html_target, html_report)
        _prune_old_reports(reports_dir, max_keep=user_cfg.retention_count)
        if args.output_json:
            print(
                json.dumps(
                    {
                        "checkpoint_comparison": redact_payload(comparison, strict_ipv4=True),
                        "snapshot": redact_payload(snapshot),
                        "analysis": redact_payload(analysis.to_dict()),
                    },
                    indent=2,
                )
            )
        else:
            print(format_checkpoint_comparison_text(comparison))
            if html_path is not None and md_path is not None:
                print(f"HTML Report: {html_path} | Markdown: {md_path.name}")
            elif html_path is not None:
                print(f"HTML Report: {html_path}")
            elif md_path is not None:
                print(f"Markdown Report: {md_path}")
        if args.open_report and html_path is not None:
            try:
                webbrowser.open(html_path.resolve().as_uri())
            except OSError:
                pass
        return 0

    if args.config:
        return _run_config_cli(args.config, data_dir=data_dir, output_json=args.output_json)

    if args.why_slow:
        diag = collect_why_slow()
        if args.output_json:
            print(json.dumps(diag, indent=2))
        else:
            print(format_why_slow_report(diag))
        return 0

    if args.fix_safe:
        if args.output_json:
            baseline, recovery = load_baseline(data_dir=data_dir, read_only=True)
            if baseline is None:
                print(
                    json.dumps(
                        {
                            "dry_run": True,
                            "baseline_found": False,
                            "recovery": recovery,
                            "actions": [],
                        },
                        indent=2,
                    )
                )
                return 0
            actions = plan_safe_fixes(baseline)
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "baseline_found": True,
                        "actions": [asdict(a) for a in actions],
                    },
                    indent=2,
                )
            )
            return 0
        return run_fix_safe_cli(data_dir=data_dir, dry_run=args.dry_run)

    if args.clean_preview:
        if args.output_json:
            scan_results = scan_disposable_caches()
            payload = {
                "dry_run": True,
                "total_bytes": sum(r.reclaimable_bytes for r in scan_results),
                "total_files": sum(len(r.candidates) for r in scan_results),
                "targets": [
                    {
                        "key": r.key,
                        "label": r.label,
                        "roots": [str(p) for p in r.roots],
                        "file_count": len(r.candidates),
                        "reclaimable_bytes": r.reclaimable_bytes,
                        "skipped_recent": r.skipped_recent,
                        "skipped_reparse": r.skipped_reparse,
                        "skipped_forbidden": r.skipped_forbidden,
                        "skipped_access_denied": r.skipped_access_denied,
                        "hit_depth_cap": r.hit_depth_cap,
                        "hit_file_cap": r.hit_file_cap,
                    }
                    for r in scan_results
                ],
            }
            print(json.dumps(payload, indent=2))
            return 0
        return run_clean_preview_cli(dry_run=args.dry_run)

    if args.preflight:
        preflight_report = run_preflight()
        if args.output_json:
            print(
                json.dumps(
                    {
                        "verdict": preflight_report.verdict,
                        "checks": [asdict(c) for c in preflight_report.checks],
                    },
                    indent=2,
                )
            )
        else:
            print(format_preflight_report(preflight_report))
        return 1 if preflight_report.verdict == "FIX THIS FIRST" else 0

    if args.portable_audit:
        batch_timings: dict[str, int] = {}
        scan_meta: dict[str, int] = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "portable_audit",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )
        analysis = analyze_snapshot(snapshot)
        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(
                render_markdown_report(
                    snapshot,
                    notes=("Portable read-only audit; baseline.json and state.json were not touched.",),
                    analysis=analysis,
                )
            )
        return 0

    if args.init:
        batch_timings = {}
        scan_meta = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "init",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )
        analysis = analyze_snapshot(snapshot)
        has_critical = (
            analysis.health.status == "critical"
            or analysis.stability.status == "unstable"
            or any(
                str(a.get("severity") or "").lower() == "critical"
                for a in analysis.active_alerts
            )
            or any(
                alert.severity == AlertSeverity.CRITICAL
                for result in results
                for alert in result.alerts
            )
        )

        baseline_path, prev_path = save_baseline(snapshot, data_dir=data_dir)

        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(
                _format_init_terminal_summary(
                    snapshot,
                    analysis,
                    baseline_path,
                    prev_path,
                    has_critical,
                )
            )
        return 0

    if args.run:
        user_cfg, cfg_warnings = load_user_config(data_dir=data_dir)
        deferred, defer_msg = _should_defer_for_battery(
            force=args.force,
            min_battery_pct=float(user_cfg.battery_deferral_pct),
        )
        if deferred:
            if args.output_json:
                print(
                    json.dumps(
                        {
                            "status": "deferred",
                            "deferred": True,
                            "reason": defer_msg,
                        },
                        indent=2,
                    )
                )
            else:
                print(defer_msg)
            return 0

        batch_timings = {}
        scan_meta = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "run",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )
        notes = list(cfg_warnings)

        baseline, baseline_recovery = load_baseline(data_dir=data_dir)
        if baseline_recovery:
            notes.append(f"Baseline recovery performed: `{baseline_recovery}`.")

        prior_history, hist_recoveries = _load_history_payloads(data_dir=data_dir)
        for rec in hist_recoveries:
            notes.append(f"History recovery performed: `{rec}`.")

        state, state_recovery = load_state(data_dir=data_dir)
        if state_recovery:
            notes.append(f"State recovery performed: `{state_recovery}`.")

        analysis = analyze_snapshot(
            snapshot,
            baseline=baseline,
            history=prior_history,
            state=state,
        )

        history_path = save_history_snapshot(snapshot, data_dir=data_dir)
        notes.append(f"History snapshot saved to `{history_path.name}`.")

        reports_dir = data_dir / "reports"
        md_target, html_target = _next_report_paths(reports_dir)
        md_path: Path | None = None
        html_path: Path | None = None
        if user_cfg.report_format in ("md", "both"):
            md_report = render_markdown_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                redact=user_cfg.redact_markdown,
            )
            md_path = atomic_write_text(md_target, md_report + "\n")
        if user_cfg.report_format in ("html", "both"):
            html_report = render_html_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                theme=user_cfg.theme,
                history_snapshots=[*prior_history, snapshot][-30:],
            )
            html_path = atomic_write_text(html_target, html_report)
        _prune_old_reports(reports_dir, max_keep=user_cfg.retention_count)

        updated_state = dict(analysis.updated_state)
        updated_state["last_run_at"] = snapshot["collected_at"]
        updated_state["baseline_present"] = baseline is not None
        updated_state["last_collectors"] = {r.module: r.status.value for r in results}
        if batch_timings:
            updated_state["last_batch_timings"] = dict(batch_timings)
        save_state(updated_state, data_dir=data_dir)

        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(_format_run_terminal_summary(snapshot, analysis, md_path, html_path))

        if args.notify:
            target_report_path = html_path if html_path is not None else md_path
            report_name = target_report_path.name if target_report_path is not None else ""
            send_windows_toast(analysis, report_name, report_path=target_report_path)

        if args.open_report and html_path is not None:
            webbrowser.open(html_path.resolve().as_uri())
        return 0

    if args.verify_fix:
        user_cfg, cfg_warnings = load_user_config(data_dir=data_dir)
        notes = list(cfg_warnings)

        baseline, baseline_recovery = load_baseline(data_dir=data_dir)
        if baseline_recovery:
            notes.append(f"Baseline recovery performed: `{baseline_recovery}`.")

        # Load prior history BEFORE saving the new snapshot so --verify-fix never self-diffs.
        prior_history, hist_recoveries = _load_history_payloads(data_dir=data_dir)
        for rec in hist_recoveries:
            notes.append(f"History recovery performed: `{rec}`.")

        compatible_prior = [
            h
            for h in prior_history
            if isinstance(h, dict) and h.get("schema_version", SCHEMA_VERSION) == SCHEMA_VERSION
        ]
        previous_snapshot = compatible_prior[-1] if compatible_prior else None

        state, state_recovery = load_state(data_dir=data_dir)
        if state_recovery:
            notes.append(f"State recovery performed: `{state_recovery}`.")

        batch_timings = {}
        scan_meta = {}
        scan_started = time.perf_counter()
        results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
        wall_ms = int((time.perf_counter() - scan_started) * 1000)
        snapshot = _build_snapshot(
            "verify_fix",
            results,
            batch_timings=batch_timings,
            scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
            batch_duration_ms=scan_meta.get("batch_duration_ms"),
        )

        analysis = analyze_snapshot(
            snapshot,
            baseline=baseline,
            history=prior_history,
            state=state,
        )
        fix_verification = compare_snapshots_for_fix(
            previous_snapshot,
            snapshot,
            current_analysis=analysis,
        )

        history_path = save_history_snapshot(snapshot, data_dir=data_dir)
        notes.append(f"History snapshot saved to `{history_path.name}`.")

        reports_dir = data_dir / "reports"
        md_target, html_target = _next_report_paths(reports_dir)
        md_path: Path | None = None
        html_path: Path | None = None
        if user_cfg.report_format in ("md", "both"):
            md_report = render_markdown_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                redact=user_cfg.redact_markdown,
                fix_verification=fix_verification,
            )
            md_path = atomic_write_text(md_target, md_report + "\n")
        if user_cfg.report_format in ("html", "both"):
            html_report = render_html_report(
                snapshot,
                notes=notes,
                analysis=analysis,
                theme=user_cfg.theme,
                fix_verification=fix_verification,
                history_snapshots=[*prior_history, snapshot][-30:],
            )
            html_path = atomic_write_text(html_target, html_report)
        _prune_old_reports(reports_dir, max_keep=user_cfg.retention_count)

        updated_state = dict(analysis.updated_state)
        updated_state["last_run_at"] = snapshot["collected_at"]
        updated_state["baseline_present"] = baseline is not None
        updated_state["last_collectors"] = {r.module: r.status.value for r in results}
        if batch_timings:
            updated_state["last_batch_timings"] = dict(batch_timings)
        save_state(updated_state, data_dir=data_dir)

        if args.output_json:
            print(
                json.dumps(
                    {
                        "fix_verification": redact_payload(fix_verification),
                        "snapshot": redact_payload(snapshot),
                        "analysis": redact_payload(analysis.to_dict()),
                    },
                    indent=2,
                )
            )
        else:
            print(format_fix_verification_text(fix_verification))
            if html_path is not None and md_path is not None:
                print(f"HTML Report: {html_path} | Markdown: {md_path.name}")
            elif html_path is not None:
                print(f"HTML Report: {html_path}")
            elif md_path is not None:
                print(f"Markdown Report: {md_path}")

        if args.open_report and html_path is not None:
            webbrowser.open(html_path.resolve().as_uri())
        return 0

    if args.bundle:
        prior_history, _recoveries = _load_history_payloads(data_dir=data_dir, read_only=True)
        if prior_history:
            snapshot = prior_history[-1]
            history_for_trends = prior_history[:-1]
            source_note = "Exported from latest snapshot in data/history/."
        else:
            batch_timings = {}
            scan_meta = {}
            scan_started = time.perf_counter()
            results = run_collectors(timings_out=batch_timings, scan_meta_out=scan_meta)
            wall_ms = int((time.perf_counter() - scan_started) * 1000)
            snapshot = _build_snapshot(
                "bundle",
                results,
                batch_timings=batch_timings,
                scan_duration_ms=scan_meta.get("scan_duration_ms", wall_ms),
                batch_duration_ms=scan_meta.get("batch_duration_ms"),
            )
            history_for_trends = []
            source_note = "Collected fresh read-only snapshot for bundle export."

        baseline, _baseline_rec = load_baseline(data_dir=data_dir, read_only=True)
        analysis = analyze_snapshot(
            snapshot,
            baseline=baseline,
            history=history_for_trends,
        )
        stamp = _utc_filename_stamp()
        out_path = args.out if args.out is not None else (data_dir / "bundles" / f"win_sentinel_bundle_{stamp}.zip")
        exported = export_redacted_bundle(snapshot, analysis, out_path)
        if args.output_json:
            print(json.dumps({"bundle_path": str(exported), "source": source_note}, indent=2))
        else:
            print(f"Redacted diagnostic bundle written to: {exported}")
            print(source_note)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
