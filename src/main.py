from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from src.collectors.hardware_smart import collect_hardware_smart
from src.collectors.memory_startup import collect_memory_startup
from src.collectors.os_servicing import collect_os_servicing
from src.collectors.power_stability import collect_power_stability
from src.collectors.security_tasks import collect_security_tasks
from src.collectors.storage_hygiene import collect_storage_hygiene
from src.config import (
    CRITICAL_FREE_GB,
    CRITICAL_FREE_PERCENT,
    DEFAULT_DATA_DIR,
    MAX_HISTORY_RUNS,
    MAX_SCAN_DEPTH,
    MAX_SCAN_FILES,
    MIN_FREE_GB,
    MIN_FREE_PERCENT,
    PS_MAX_OUTPUT_BYTES,
    PS_TIMEOUT_SEC,
    get_allowlisted_culprit_targets,
)
from src.models import AlertSeverity, CheckResult, ModuleStatus, SCHEMA_VERSION, utc_now_iso
from src.storage import (
    load_baseline,
    load_state,
    save_baseline,
    save_history_snapshot,
    save_state,
)

CollectorFn = Callable[[], CheckResult]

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


def run_collectors(
    collectors: Sequence[tuple[str, CollectorFn]] | None = None,
) -> list[CheckResult]:
    """Execute each read-only collector with isolated error handling."""
    selected = _default_collectors() if collectors is None else list(collectors)
    results: list[CheckResult] = []
    for name, fn in selected:
        started = time.perf_counter()
        try:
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
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.main",
        description="win-sentinel: 100% local, read-only Windows diagnostic and drift monitor.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned collectors, thresholds, and write boundaries without querying or writing.",
    )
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
        help="Run collectors against existing baseline, update rolling history and state.json.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Directory for Sentinel-owned persistent data (default: ./data).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Output raw JSON snapshot instead of Markdown summary (ignored in --dry-run).",
    )
    return parser


def format_dry_run(data_dir: Path) -> str:
    targets = get_allowlisted_culprit_targets()
    lines = [
        "# win-sentinel — Dry Run Plan (v1.1)",
        "",
        f"## Planned Collectors ({len(PLANNED_COLLECTORS)})",
        *[f"- `{name}` (read-only)" for name in PLANNED_COLLECTORS],
        "",
        "## Thresholds & Execution Limits",
        f"- Volume warning thresholds: `< {MIN_FREE_GB:.1f} GB` OR `< {MIN_FREE_PERCENT:.1f}%` free",
        f"- Volume critical thresholds: `< {CRITICAL_FREE_GB:.1f} GB` OR `< {CRITICAL_FREE_PERCENT:.1f}%` free",
        f"- PowerShell timeout: `{PS_TIMEOUT_SEC}s` | max output: `{PS_MAX_OUTPUT_BYTES:,}` bytes",
        f"- Rolling snapshot history: `{MAX_HISTORY_RUNS}` runs",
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
            "- Inspected Windows state (registry, volumes, partitions, event logs, services, tasks, files): **strictly read-only**",
            f"- Sentinel-owned write directory: `{data_dir}`",
            "- `--dry-run` writes: **none** (zero queries executed, zero files created)",
            "- `--portable-audit` writes: **none** (`baseline.json` and `state.json` never created or modified)",
            f"- `--init` writes: `{data_dir / 'baseline.json'}` (backs up existing to `baseline.prev.json`)",
            f"- `--run` writes: `{data_dir / 'history'}` (4-run rolling) and `{data_dir / 'state.json'}` (never modifies `baseline.json`)",
        ]
    )
    return "\n".join(lines)


def _format_metric_value(value: Any, unit: str) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if unit in ("bool", "style", "status", "mode", "scheme", "summary", "version", ""):
        return str(value)
    return f"{value} {unit}"


def render_markdown_summary(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
) -> str:
    total_metrics = sum(len(c["metrics"]) for c in snapshot["collectors"])
    available_metrics = sum(
        1
        for c in snapshot["collectors"]
        for m in c["metrics"]
        if m["status"] in ("healthy", "warning", "critical")
    )
    completed_collectors = sum(
        1 for c in snapshot["collectors"] if c["status"] in ("ok", "partial")
    )

    lines = [
        f"# win-sentinel Audit Report (`{snapshot['mode']}`)",
        "",
        f"- **Collected (UTC):** `{snapshot['collected_at']}`",
        f"- **Schema Version:** `{snapshot['schema_version']}`",
        f"- **Collection Coverage:** `{completed_collectors}/{len(snapshot['collectors'])}` collectors completed · `{available_metrics}/{total_metrics}` metrics available",
    ]
    for note in notes:
        lines.append(f"- **Note:** {note}")

    for collector in snapshot["collectors"]:
        lines.extend(
            [
                "",
                f"## Collector: `{collector['module']}` (`{collector['status']}` · {collector['duration_ms']} ms)",
                "",
                "| Metric | Value | Status | Source | Notes |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for metric in collector["metrics"]:
            val_str = _format_metric_value(metric["value"], metric["unit"])
            reason = " ".join(str(metric["reason"]).split()).replace("|", "\\|")
            lines.append(
                f"| `{metric['name']}` | {val_str} | `{metric['status']}` | `{metric['source']}` | {reason} |"
            )

        if collector["alerts"]:
            lines.extend(["", "### Alerts"])
            for alert in collector["alerts"]:
                lines.append(
                    f"- **[{alert['severity'].upper()}] `{alert['alert_id']}`** "
                    f"({alert['category']}, blast radius: `{alert['blast_radius']}`): {alert['summary']}"
                )
                lines.append(f"  - Evidence: {alert['evidence']}")
                lines.append(f"  - Manual fix hint: {alert['fix_hint']}")
        else:
            lines.extend(["", "_No alerts triggered._"])

        if collector["errors"]:
            lines.extend(["", "### Collection Errors"])
            for err in collector["errors"]:
                lines.append(f"- {' '.join(str(err).split())}")

    return "\n".join(lines)


def _build_snapshot(mode: str, results: list[CheckResult]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": utc_now_iso(),
        "mode": mode,
        "collectors": [res.to_dict() for res in results],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    data_dir: Path = args.data_dir

    if args.dry_run:
        print(format_dry_run(data_dir))
        return 0

    if args.portable_audit:
        results = run_collectors()
        snapshot = _build_snapshot("portable_audit", results)
        if args.output_json:
            print(json.dumps(snapshot, indent=2))
        else:
            print(
                render_markdown_summary(
                    snapshot,
                    notes=("Portable read-only audit; baseline.json and state.json were not touched.",),
                )
            )
        return 0

    if args.init:
        results = run_collectors()
        snapshot = _build_snapshot("init", results)
        notes: list[str] = []
        has_critical = any(
            alert.severity == AlertSeverity.CRITICAL
            for result in results
            for alert in result.alerts
        )
        if has_critical:
            notes.append("WARNING: Critical alert(s) present in baseline snapshot.")

        baseline_path, prev_path = save_baseline(snapshot, data_dir=data_dir)
        notes.append(f"Baseline saved to `{baseline_path}`.")
        if prev_path is not None:
            notes.append(f"Previous baseline preserved at `{prev_path}`.")

        if args.output_json:
            print(json.dumps(snapshot, indent=2))
        else:
            print(render_markdown_summary(snapshot, notes=notes))
        return 0

    if args.run:
        results = run_collectors()
        snapshot = _build_snapshot("run", results)
        notes = []

        baseline, baseline_recovery = load_baseline(data_dir=data_dir)
        if baseline_recovery:
            notes.append(f"Baseline recovery performed: `{baseline_recovery}`.")
        if baseline is None:
            notes.append("No baseline.json found; run `--init` to establish a baseline.")

        history_path = save_history_snapshot(snapshot, data_dir=data_dir)
        notes.append(f"History snapshot saved to `{history_path.name}`.")

        state, state_recovery = load_state(data_dir=data_dir)
        if state_recovery:
            notes.append(f"State recovery performed: `{state_recovery}`.")
        state["last_run_at"] = snapshot["collected_at"]
        state["baseline_present"] = baseline is not None
        state["last_collectors"] = {r.module: r.status.value for r in results}
        save_state(state, data_dir=data_dir)

        if args.output_json:
            print(json.dumps(snapshot, indent=2))
        else:
            print(render_markdown_summary(snapshot, notes=notes))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
