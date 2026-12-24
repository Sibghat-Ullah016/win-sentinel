from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from src.analyzer import AnalysisReport, analyze_snapshot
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
    list_history_snapshots,
    load_baseline,
    load_state,
    read_json_safe,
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
        help="Output raw JSON snapshot and analysis instead of Markdown summary (ignored in --dry-run).",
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
        f"- Rolling snapshot history: `{MAX_HISTORY_RUNS}` runs | alert cooldown: `7` days",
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


def _render_alert_bullets(alerts: Sequence[dict[str, Any]], *, show_cooldown: bool = False) -> list[str]:
    lines: list[str] = []
    for alert in alerts:
        esc_tag = (
            f" · **ESCALATED from `{alert['escalated_from']}`**"
            if alert.get("escalated_from")
            else ""
        )
        lines.append(
            f"- **[{str(alert['severity']).upper()}] `{alert['alert_id']}`** "
            f"({alert['category']}, blast radius: `{alert['blast_radius']}`{esc_tag}): {alert['summary']}"
        )
        lines.append(f"  - Evidence: {alert['evidence']}")
        if show_cooldown and alert.get("cooldown_reason"):
            lines.append(f"  - Cooldown: {alert['cooldown_reason']}")
        lines.append(f"  - Manual fix hint: {alert['fix_hint']}")
        if alert.get("fix_explanation"):
            lines.append(f"  - Context: {alert['fix_explanation']}")
    return lines


def render_markdown_summary(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | None = None,
) -> str:
    if analysis is not None:
        cov = analysis.coverage
        coverage_line = (
            f"`{cov.collectors_completed}/{cov.collectors_total}` collectors completed · "
            f"`{cov.metrics_available}/{cov.metrics_total}` metrics available"
        )
    else:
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
        coverage_line = (
            f"`{completed_collectors}/{len(snapshot['collectors'])}` collectors completed · "
            f"`{available_metrics}/{total_metrics}` metrics available"
        )

    lines = [
        f"# win-sentinel Audit Report (`{snapshot['mode']}`)",
        "",
        f"- **Collected (UTC):** `{snapshot['collected_at']}`",
        f"- **Schema Version:** `{snapshot['schema_version']}`",
        f"- **Collection Coverage:** {coverage_line}",
    ]
    for note in notes:
        lines.append(f"- **Note:** {note}")

    if analysis is not None:
        lines.extend(
            [
                "",
                "## Diagnostic Assessments",
                f"- **Health Assessment:** `{analysis.health.status}`",
                *[f"  - {r}" for r in analysis.health.reasons],
                f"- **Stability Assessment:** `{analysis.stability.status}`"
                + (
                    f" (capped penalty: `{analysis.stability.penalty_points}`)"
                    if analysis.stability.penalty_points > 0
                    else ""
                ),
                *[f"  - {r}" for r in analysis.stability.reasons],
            ]
        )

        if analysis.coverage.unavailable_domains:
            lines.extend(["", "### Unavailable / Permission-Denied Coverage"])
            for dom in analysis.coverage.unavailable_domains:
                lines.append(f"- {dom}")

        if snapshot["mode"] == "run" or analysis.baseline_status != "no_baseline":
            lines.extend(["", f"## Configuration Drift Observations (`{analysis.baseline_status}`)"])
            lines.append(f"- {analysis.baseline_note}")
            if analysis.config_drift:
                for drift in analysis.config_drift:
                    lines.append(f"- **{drift.label}** (`{drift.metric}`): {drift.summary}")
            elif analysis.baseline_status == "compared":
                lines.append("- _No configuration drift detected against baseline._")

        if analysis.trends:
            lines.extend(["", "## Rolling Short-Term Trend Observations"])
            for trend in analysis.trends:
                lines.append(f"- {trend.summary}")

        lines.extend(["", "## Active Alerts & Manual Fix Guides"])
        if analysis.active_alerts:
            lines.extend(_render_alert_bullets(analysis.active_alerts))
        else:
            lines.append("_No active alerts triggered._")

        if analysis.suppressed_cooldown_alerts:
            lines.extend(["", "## Suppressed Cooldown Alerts (7-Day Window)"])
            lines.extend(_render_alert_bullets(analysis.suppressed_cooldown_alerts, show_cooldown=True))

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

        if analysis is None:
            if collector["alerts"]:
                lines.extend(["", "### Alerts"])
                lines.extend(_render_alert_bullets(collector["alerts"]))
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


def _load_history_payloads(data_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    payloads: list[dict[str, Any]] = []
    recoveries: list[str] = []
    for path in list_history_snapshots(data_dir=data_dir):
        data, recovery = read_json_safe(path, default=None)
        if recovery:
            recoveries.append(recovery)
        elif isinstance(data, dict):
            payloads.append(data)
    return payloads, recoveries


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
        analysis = analyze_snapshot(snapshot)
        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(
                render_markdown_summary(
                    snapshot,
                    notes=("Portable read-only audit; baseline.json and state.json were not touched.",),
                    analysis=analysis,
                )
            )
        return 0

    if args.init:
        results = run_collectors()
        snapshot = _build_snapshot("init", results)
        analysis = analyze_snapshot(snapshot)
        notes: list[str] = []
        has_critical = any(
            alert.severity == AlertSeverity.CRITICAL
            for result in results
            for alert in result.alerts
        )
        if has_critical:
            notes.append(
                "WARNING: Critical alert(s) detected in this snapshot. "
                "Review them before treating this baseline as a known-good reference."
            )

        baseline_path, prev_path = save_baseline(snapshot, data_dir=data_dir)
        notes.append(f"Baseline saved to `{baseline_path}`.")
        if prev_path is not None:
            notes.append(f"Previous baseline preserved at `{prev_path}`.")

        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(render_markdown_summary(snapshot, notes=notes, analysis=analysis))
        return 0

    if args.run:
        results = run_collectors()
        snapshot = _build_snapshot("run", results)
        notes = []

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

        updated_state = dict(analysis.updated_state)
        updated_state["last_run_at"] = snapshot["collected_at"]
        updated_state["baseline_present"] = baseline is not None
        updated_state["last_collectors"] = {r.module: r.status.value for r in results}
        save_state(updated_state, data_dir=data_dir)

        if args.output_json:
            print(json.dumps({"snapshot": snapshot, "analysis": analysis.to_dict()}, indent=2))
        else:
            print(render_markdown_summary(snapshot, notes=notes, analysis=analysis))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
