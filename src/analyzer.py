from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from src.config import MAX_HISTORY_RUNS
from src.fix_guides import (
    build_startup_bloat_guidance,
    build_suspicious_startup_guidance,
    enrich_alert_with_fix_guide,
)
from src.models import SCHEMA_VERSION, utc_now_iso
from src.utils import index_snapshot_metrics, parse_iso_utc

COOLDOWN_DAYS: int = 7
AVAILABLE_METRIC_STATUSES: frozenset[str] = frozenset({"healthy", "warning", "critical"})
UNAVAILABLE_METRIC_STATUSES: frozenset[str] = frozenset(
    {"unavailable", "unsupported", "permission_denied", "error"}
)
SEVERITY_RANK: dict[str, int] = {"info": 0, "warning": 1, "critical": 2}
_ALERT_SIGNATURE_RE = re.compile(r"\bsignature=([0-9a-fA-F]{8,64})\b")


def _extract_alert_signature(alert: dict[str, Any]) -> str | None:
    explicit = alert.get("signature")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().lower()
    evidence = alert.get("evidence")
    if isinstance(evidence, str):
        match = _ALERT_SIGNATURE_RE.search(evidence)
        if match:
            return match.group(1).lower()
    return None

_DRIFT_METRICS: tuple[tuple[str, str], ...] = (
    ("power.fast_startup.enabled", "Fast Startup"),
    ("power.pcie_aspm.ac", "PCIe ASPM (AC)"),
    ("power.pcie_aspm.dc", "PCIe ASPM (DC)"),
    ("power.active_plan", "Active Power Plan"),
    ("startup.edge.background_mode", "Edge Background Mode"),
    ("startup.edge.startup_boost", "Edge Startup Boost"),
    ("startup.onedrive.autostart", "OneDrive Auto-Start"),
    ("startup.hkcu_run.count", "HKCU Run Startup Entries"),
    ("startup.hklm_run.count", "HKLM Run Startup Entries"),
    ("startup.hklm_wow64_run.count", "HKLM WOW64 Run Startup Entries"),
    ("startup.folder_user.count", "User Startup Folder Entries"),
    ("startup.folder_common.count", "Common Startup Folder Entries"),
    ("startup.logon_tasks.count", "Logon Scheduled Tasks"),
    ("startup.uwp_tasks.count", "UWP Startup Tasks"),
    ("startup.suspicious.count", "Suspicious Startup Entries"),
    ("hardware.bios.version", "BIOS Version"),
    ("hardware.driver.gpu.version", "GPU Driver Version"),
    ("hardware.driver.wifi.version", "Wi-Fi Driver Version"),
    ("hardware.driver.audio.version", "Audio Driver Version"),
    ("hardware.tpm.ready", "TPM Ready State"),
    ("hardware.secure_boot.enabled", "Secure Boot State"),
    ("security.defender.realtime_protection", "Defender Real-Time Protection"),
    ("security.defender.tamper_protection", "Defender Tamper Protection"),
    ("storage.storage_sense.enabled", "Storage Sense"),
)

_STARTUP_COUNT_METRICS: tuple[str, ...] = (
    "startup.hkcu_run.count",
    "startup.hklm_run.count",
    "startup.hklm_wow64_run.count",
    "startup.folder_user.count",
    "startup.folder_common.count",
    "startup.logon_tasks.count",
    "startup.uwp_tasks.count",
)


@dataclass
class CoverageSummary:
    collectors_completed: int
    collectors_total: int
    metrics_available: int
    metrics_total: int
    unavailable_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "collectors_completed": self.collectors_completed,
            "collectors_total": self.collectors_total,
            "metrics_available": self.metrics_available,
            "metrics_total": self.metrics_total,
            "unavailable_domains": list(self.unavailable_domains),
        }


@dataclass
class DomainAssessment:
    status: str
    reasons: list[str] = field(default_factory=list)
    penalty_points: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reasons": list(self.reasons),
            "penalty_points": self.penalty_points,
        }


@dataclass
class DriftObservation:
    metric: str
    label: str
    baseline_value: Any
    current_value: Any
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric": self.metric,
            "label": self.label,
            "baseline_value": self.baseline_value,
            "current_value": self.current_value,
            "summary": self.summary,
        }


@dataclass
class TrendObservation:
    metric: str
    direction: str
    delta: float
    unit: str
    snapshots_compared: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric": self.metric,
            "direction": self.direction,
            "delta": self.delta,
            "unit": self.unit,
            "snapshots_compared": self.snapshots_compared,
            "summary": self.summary,
        }


@dataclass
class AnalysisReport:
    schema_version: int
    analyzed_at: str
    coverage: CoverageSummary
    health: DomainAssessment
    stability: DomainAssessment
    config_drift: list[DriftObservation]
    baseline_status: str
    baseline_note: str
    trends: list[TrendObservation]
    active_alerts: list[dict[str, Any]]
    suppressed_cooldown_alerts: list[dict[str, Any]]
    updated_state: dict[str, Any]
    new_startup_items: list[str] = field(default_factory=list)
    resolved_alerts: list[dict[str, Any]] = field(default_factory=list)
    drift_fingerprint: str = ""
    drift_suppressed_cooldown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analyzed_at": self.analyzed_at,
            "coverage": self.coverage.to_dict(),
            "health": self.health.to_dict(),
            "stability": self.stability.to_dict(),
            "config_drift": [d.to_dict() for d in self.config_drift],
            "baseline_status": self.baseline_status,
            "baseline_note": self.baseline_note,
            "trends": [t.to_dict() for t in self.trends],
            "active_alerts": list(self.active_alerts),
            "suppressed_cooldown_alerts": list(self.suppressed_cooldown_alerts),
            "new_startup_items": list(self.new_startup_items),
            "resolved_alerts": list(self.resolved_alerts),
            "drift_fingerprint": self.drift_fingerprint,
            "drift_suppressed_cooldown": self.drift_suppressed_cooldown,
        }


def _index_metrics(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return index_snapshot_metrics(snapshot)


def _is_available(metric: dict[str, Any] | None) -> bool:
    if not isinstance(metric, dict):
        return False
    return (
        str(metric.get("status") or "") in AVAILABLE_METRIC_STATUSES
        and metric.get("value") is not None
    )


def _as_number(metric: dict[str, Any] | None) -> float | None:
    if not isinstance(metric, dict) or not _is_available(metric):
        return None
    val = metric.get("value")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _compute_coverage(snapshot: dict[str, Any]) -> CoverageSummary:
    collectors = snapshot.get("collectors", [])
    collectors_total = len(collectors)
    collectors_completed = sum(
        1 for c in collectors if str(c.get("status") or "") in ("ok", "partial")
    )

    metrics_total = 0
    metrics_available = 0
    unavailable_domains: list[str] = []

    for collector in collectors:
        mod = str(collector.get("module") or "unknown")
        mod_status = str(collector.get("status") or "")
        metrics = collector.get("metrics", [])
        metrics_total += len(metrics)

        unavail_counts: Counter[str] = Counter()
        for metric in metrics:
            m_status = str(metric.get("status") or "")
            if m_status in AVAILABLE_METRIC_STATUSES:
                metrics_available += 1
            elif m_status in UNAVAILABLE_METRIC_STATUSES:
                unavail_counts[m_status] += 1

        if mod_status in ("error", "skipped_admin"):
            unavailable_domains.append(f"{mod}: collector {mod_status}")
        elif unavail_counts:
            breakdown = ", ".join(f"{cnt} {st}" for st, cnt in sorted(unavail_counts.items()))
            unavailable_domains.append(f"{mod}: {breakdown}")

    return CoverageSummary(
        collectors_completed=collectors_completed,
        collectors_total=collectors_total,
        metrics_available=metrics_available,
        metrics_total=metrics_total,
        unavailable_domains=unavailable_domains,
    )


def _assess_health(metrics: dict[str, dict[str, Any]]) -> DomainAssessment:
    critical_reasons: list[str] = []
    warning_reasons: list[str] = []

    core_disk_metrics = [
        m
        for name, m in metrics.items()
        if (name.startswith("hardware.disk.") and name.endswith(".health_status"))
        or name == "hardware.disk.health_status"
    ]
    core_disk_available = any(_is_available(m) for m in core_disk_metrics)

    def _is_health_metric(name: str) -> bool:
        if name.startswith("hardware.disk."):
            return True
        if name in (
            "hardware.battery.health_percent",
            "hardware.thermal.max_celsius",
            "hardware.tpm.ready",
            "hardware.secure_boot.enabled",
            "storage.efi_partition.free_mb",
            "security.defender.realtime_protection",
        ):
            return True
        if name.startswith("storage.volume.") and (
            name.endswith(".free_gb") or name.endswith(".free_percent")
        ):
            return True
        return False

    # Deduplicate volume free_gb + free_percent into one health reason per volume,
    # retaining the worst severity (critical beats warning regardless of key order).
    worst_volume_issues: dict[str, tuple[int, str, str]] = {}
    for name, metric in sorted(metrics.items()):
        if not _is_health_metric(name):
            continue
        status = str(metric.get("status") or "")
        if status not in ("warning", "critical"):
            continue

        reason = str(metric.get("reason") or f"{name} is {status} ({metric.get('value')})")
        formatted = f"{name}: {reason}"

        if name.startswith("storage.volume."):
            parts = name.split(".")
            if len(parts) >= 3:
                vol_key = parts[2]
                rank = SEVERITY_RANK.get(status, 0)
                prev = worst_volume_issues.get(vol_key)
                if prev is None or rank > prev[0]:
                    worst_volume_issues[vol_key] = (rank, status, formatted)
                continue

        if status == "critical":
            critical_reasons.append(formatted)
        else:
            warning_reasons.append(formatted)

    for _vol_key, (_rank, vol_status, vol_formatted) in sorted(worst_volume_issues.items()):
        if vol_status == "critical":
            critical_reasons.append(vol_formatted)
        else:
            warning_reasons.append(vol_formatted)

    if critical_reasons:
        return DomainAssessment(status="critical", reasons=critical_reasons + warning_reasons)
    if warning_reasons:
        return DomainAssessment(status="warning", reasons=warning_reasons)

    if not core_disk_available:
        return DomainAssessment(
            status="insufficient_data",
            reasons=[
                "Core storage reliability metrics are unavailable or permission_denied; "
                "hardware health cannot be certified healthy."
            ],
        )

    return DomainAssessment(
        status="healthy",
        reasons=["Verified storage reliability and hardware diagnostics show no warnings."],
    )


def _assess_stability(metrics: dict[str, dict[str, Any]]) -> DomainAssessment:
    core_specs = (
        ("stability.whea_errors.7d", 10, 30, "WHEA-Logger hardware error report(s) in last 7 days"),
        (
            "stability.unexpected_shutdowns.7d",
            15,
            30,
            "unexpected shutdown(s) (Kernel-Power 41 — evidence only, not proof of overheating)",
        ),
        ("stability.gpu_driver_resets.7d", 5, 20, "display/GPU driver reset(s) in last 7 days"),
        ("stability.audio_failures.7d", 5, 15, "audio subsystem failure(s) in last 7 days"),
    )
    servicing_specs = (
        ("servicing.windows_update_failures.7d", 3, 10, "Windows Update failure(s) in last 7 days"),
        ("servicing.cbs_errors.7d", 3, 10, "CBS/servicing error(s) in last 7 days"),
    )

    core_available = 0
    penalty_points = 0
    reasons: list[str] = []

    for metric_name, per_event, cap, label in core_specs:
        val = _as_number(metrics.get(metric_name))
        if val is None:
            continue
        core_available += 1
        count = int(val)
        if count > 0:
            pts = min(count * per_event, cap)
            penalty_points += pts
            reasons.append(f"{count} {label} (+{pts} capped/{cap})")

    if core_available == 0:
        return DomainAssessment(
            status="insufficient_data",
            reasons=[
                "7-day System Event Log stability metrics are unavailable or permission_denied."
            ],
            penalty_points=0,
        )

    for metric_name, per_event, cap, label in servicing_specs:
        metric_obj = metrics.get(metric_name)
        m_status = str(metric_obj.get("status") or "") if isinstance(metric_obj, dict) else ""
        # Skip resolved Windows Update failures (marked healthy by later Event ID 19)
        if m_status == "healthy":
            continue
        val = _as_number(metric_obj)
        if val is None:
            continue
        count = int(val)
        if count > 0:
            reason_low = str(metric_obj.get("reason") or "").lower() if isinstance(metric_obj, dict) else ""
            is_recovered_wu = (
                metric_name == "servicing.windows_update_failures.7d"
                and m_status == "warning"
                and ("last_success=" in reason_low or "newer update" in reason_low or count >= 5)
            )
            if is_recovered_wu:
                eff_per_event, eff_cap = 1, 3
                pts = min(count * eff_per_event, eff_cap)
                penalty_points += pts
                reasons.append(f"{count} {label} — newer update(s) succeeded (+{pts} capped/{eff_cap})")
            else:
                pts = min(count * per_event, cap)
                penalty_points += pts
                reasons.append(f"{count} {label} (+{pts} capped/{cap})")

    # Optional supplementary v1.6.0 stability signals (do not degrade legacy snapshots)
    bsod_val = _as_number(metrics.get("stability.bsod_bugchecks.7d"))
    if bsod_val is not None and int(bsod_val) > 0:
        bsod_count = int(bsod_val)
        pts = min(bsod_count * 15, 30)
        penalty_points += pts
        reasons.append(f"{bsod_count} BSOD/bugcheck event(s) in last 7 days (+{pts} capped/30)")

    wifi_obj = metrics.get("stability.wifi_disconnects.7d")
    wifi_status = str(wifi_obj.get("status") or "") if isinstance(wifi_obj, dict) else ""
    wifi_val = _as_number(wifi_obj)
    if wifi_val is not None and int(wifi_val) > 0 and wifi_status in ("warning", "critical"):
        wifi_count = int(wifi_val)
        pts = 10 if wifi_status == "critical" else 5
        penalty_points += pts
        reasons.append(
            f"{wifi_count} actionable Wi-Fi failure/disconnect event(s) in last 7 days (+{pts} capped/10)"
        )

    if penalty_points >= 30:
        return DomainAssessment(status="unstable", reasons=reasons, penalty_points=penalty_points)
    if penalty_points > 0:
        return DomainAssessment(status="watch", reasons=reasons, penalty_points=penalty_points)

    if core_available < len(core_specs):
        return DomainAssessment(
            status="insufficient_data",
            reasons=[
                f"Only {core_available}/{len(core_specs)} core 7-day stability event categories were accessible."
            ],
            penalty_points=0,
        )

    return DomainAssessment(
        status="stable",
        reasons=["No unexpected shutdowns, WHEA errors, or driver resets observed in last 7 days."],
        penalty_points=0,
    )


def _compare_baseline(
    snapshot: dict[str, Any],
    baseline: dict[str, Any] | None,
) -> tuple[list[DriftObservation], str, str]:
    if baseline is None:
        return [], "no_baseline", "No baseline.json present; run `--init` to establish a baseline."

    current_ver = snapshot.get("schema_version", SCHEMA_VERSION)
    base_ver = baseline.get("schema_version")
    if base_ver != current_ver:
        return (
            [],
            "schema_mismatch",
            f"Baseline schema_version ({base_ver}) does not match current ({current_ver}); "
            "skipping drift comparison. Re-run `--init` to refresh baseline.",
        )

    base_metrics = _index_metrics(baseline)
    curr_metrics = _index_metrics(snapshot)
    drifts: list[DriftObservation] = []

    for metric_name, label in _DRIFT_METRICS:
        base_m = base_metrics.get(metric_name)
        curr_m = curr_metrics.get(metric_name)
        # Never treat missing/unavailable/permission_denied metrics as 0 or drift
        if not (
            isinstance(base_m, dict)
            and isinstance(curr_m, dict)
            and _is_available(base_m)
            and _is_available(curr_m)
        ):
            continue
        b_val = base_m["value"]
        c_val = curr_m["value"]
        if b_val != c_val:
            drifts.append(
                DriftObservation(
                    metric=metric_name,
                    label=label,
                    baseline_value=b_val,
                    current_value=c_val,
                    summary=f"{label} changed from {b_val!r} to {c_val!r}",
                )
            )

    baseline_ts = baseline.get("collected_at", "unknown time")
    note = f"Compared against baseline from {baseline_ts}."
    return drifts, "compared", note


def _compute_trends(
    snapshot: dict[str, Any],
    history: Sequence[dict[str, Any]],
) -> list[TrendObservation]:
    current_ver = snapshot.get("schema_version", SCHEMA_VERSION)
    compatible_history = [
        h for h in history if isinstance(h, dict) and h.get("schema_version") == current_ver
    ]
    prior_limit = max(0, MAX_HISTORY_RUNS - 1)
    window = (compatible_history[-prior_limit:] if prior_limit > 0 else []) + [snapshot]
    if len(window) < 2:
        return []

    indexed_window = [_index_metrics(snap) for snap in window]
    trends: list[TrendObservation] = []

    def _earliest_and_latest(metric_name: str) -> tuple[float, float, int] | None:
        if _as_number(indexed_window[-1].get(metric_name)) is None:
            return None
        points = [
            val
            for snap_metrics in indexed_window
            if (val := _as_number(snap_metrics.get(metric_name))) is not None
        ]
        if len(points) < 2:
            return None
        return points[0], points[-1], len(points)

    # 1. Fixed volume free GB shifts (>= 1.0 GB delta)
    all_volume_names = sorted(
        {
            name
            for snap_metrics in indexed_window
            for name in snap_metrics
            if name.startswith("storage.volume.") and name.endswith(".free_gb")
        }
    )
    for name in all_volume_names:
        span = _earliest_and_latest(name)
        if span is None:
            continue
        start_val, end_val, n_snaps = span
        delta = round(end_val - start_val, 2)
        if abs(delta) >= 1.0:
            drive = name.split(".")[2].upper()
            direction = "increased" if delta > 0 else "decreased"
            trends.append(
                TrendObservation(
                    metric=name,
                    direction=direction,
                    delta=delta,
                    unit="GB",
                    snapshots_compared=n_snaps,
                    summary=(
                        f"{drive}: free space {direction} by {abs(delta):.2f} GB "
                        f"({start_val:.2f} -> {end_val:.2f} GB; observed change across last {n_snaps} snapshots)"
                    ),
                )
            )

    # 2. Physical RAM utilization shifts (>= 5.0% delta)
    ram_span = _earliest_and_latest("memory.ram.used_percent")
    if ram_span is not None:
        ram_start, ram_end, n_snaps = ram_span
        ram_delta = round(ram_end - ram_start, 1)
        if abs(ram_delta) >= 5.0:
            direction = "increased" if ram_delta > 0 else "decreased"
            trends.append(
                TrendObservation(
                    metric="memory.ram.used_percent",
                    direction=direction,
                    delta=ram_delta,
                    unit="%",
                    snapshots_compared=n_snaps,
                    summary=(
                        f"RAM utilization {direction} by {abs(ram_delta):.1f}% "
                        f"({ram_start:.1f}% -> {ram_end:.1f}%; observed change across last {n_snaps} snapshots)"
                    ),
                )
            )

    # 3. Battery health % shifts (>= 1.0% delta)
    batt_span = _earliest_and_latest("hardware.battery.health_percent")
    if batt_span is not None:
        batt_start, batt_end, n_snaps = batt_span
        batt_delta = round(batt_end - batt_start, 1)
        if abs(batt_delta) >= 1.0:
            direction = "increased" if batt_delta > 0 else "decreased"
            trends.append(
                TrendObservation(
                    metric="hardware.battery.health_percent",
                    direction=direction,
                    delta=batt_delta,
                    unit="%",
                    snapshots_compared=n_snaps,
                    summary=(
                        f"Battery health {direction} by {abs(batt_delta):.1f}% "
                        f"({batt_start:.1f}% -> {batt_end:.1f}%; observed change across last {n_snaps} snapshots)"
                    ),
                )
            )

    # 4. Aggregate startup entries across shared available sources (earliest to latest available pair)
    latest_metrics = indexed_window[-1]
    earliest_startup_idx: int | None = None
    for idx, candidate_metrics in enumerate(indexed_window[:-1]):
        if any(
            _as_number(candidate_metrics.get(name)) is not None
            and _as_number(latest_metrics.get(name)) is not None
            for name in _STARTUP_COUNT_METRICS
        ):
            earliest_startup_idx = idx
            break

    if earliest_startup_idx is not None:
        earliest_metrics = indexed_window[earliest_startup_idx]
        shared_startup_start = 0
        shared_startup_end = 0
        shared_source_names: list[str] = []
        for name in _STARTUP_COUNT_METRICS:
            s_val = _as_number(earliest_metrics.get(name))
            e_val = _as_number(latest_metrics.get(name))
            if s_val is not None and e_val is not None:
                shared_startup_start += int(s_val)
                shared_startup_end += int(e_val)
                shared_source_names.append(name)

        if shared_source_names:
            startup_delta = float(shared_startup_end - shared_startup_start)
            n_snaps = sum(
                1
                for snap_metrics in indexed_window[earliest_startup_idx:]
                if all(_as_number(snap_metrics.get(name)) is not None for name in shared_source_names)
            )
            if abs(startup_delta) >= 1.0:
                direction = "increased" if startup_delta > 0 else "decreased"
                trends.append(
                    TrendObservation(
                        metric="startup.total_count",
                        direction=direction,
                        delta=startup_delta,
                        unit="count",
                        snapshots_compared=n_snaps,
                        summary=(
                            f"Startup entries {direction} by {int(abs(startup_delta))} "
                            f"({shared_startup_start} -> {shared_startup_end}; "
                            f"observed change across last {n_snaps} snapshots)"
                        ),
                    )
                )

    return trends


def _parse_iso_utc(raw: str | None) -> datetime | None:
    return parse_iso_utc(raw)


def _parse_startup_item_list(metric: dict[str, Any] | None) -> set[str]:
    if not isinstance(metric, dict) or not _is_available(metric):
        return set()
    raw = str(metric.get("value") or "").strip()
    if not raw:
        return set()
    return {part.strip() for part in raw.split(";") if part.strip()}


def _detect_new_startup_bloat(
    snapshot: dict[str, Any],
    *,
    baseline: dict[str, Any] | None,
    history: Sequence[dict[str, Any]],
) -> tuple[list[str], DriftObservation | None, dict[str, Any] | None]:
    """Detect newly added user-installed startup entries vs previous snapshot or baseline."""
    if str(snapshot.get("mode") or "") == "init":
        return [], None, None

    current_ver = snapshot.get("schema_version", SCHEMA_VERSION)
    reference: dict[str, Any] | None = None
    compatible_history = [
        h for h in history if isinstance(h, dict) and h.get("schema_version") == current_ver
    ]
    if compatible_history:
        reference = compatible_history[-1]
    elif isinstance(baseline, dict) and baseline.get("schema_version") == current_ver:
        reference = baseline

    if reference is None:
        return [], None, None

    curr_metrics = _index_metrics(snapshot)
    ref_metrics = _index_metrics(reference)
    curr_metric = curr_metrics.get("startup.user_installed.items")
    ref_metric = ref_metrics.get("startup.user_installed.items")
    if not (_is_available(curr_metric) and _is_available(ref_metric)):
        return [], None, None

    curr_items = _parse_startup_item_list(curr_metric)
    ref_items = _parse_startup_item_list(ref_metric)
    ref_lower = {item.lower() for item in ref_items}
    raw_added = sorted((item for item in curr_items if item.lower() not in ref_lower), key=str.lower)
    if not raw_added:
        return [], None, None

    # Local import avoids circular module import with reporter.py
    from src.reporter import redact_text

    redacted_added = [redact_text(item) for item in raw_added]
    joined = ", ".join(redacted_added)
    drift = DriftObservation(
        metric="startup.user_installed.items",
        label="New Startup Bloat",
        baseline_value=len(ref_items),
        current_value=len(curr_items),
        summary=f"New third-party startup item(s) added: {joined}",
    )
    bloat_digest = hashlib.sha256(
        "\n".join(sorted(item.lower() for item in redacted_added)).encode("utf-8")
    ).hexdigest()[:8]
    bloat_fix_hint, bloat_playbook = build_startup_bloat_guidance(redacted_added)
    alert = enrich_alert_with_fix_guide(
        {
            "alert_id": "startup.new_bloat_added",
            "category": "config",
            "severity": "info",
            "summary": f"New third-party startup item(s) detected: {joined}",
            "evidence": f"New user_installed startup entries compared to prior snapshot: {joined}",
            "confidence": "high",
            "fix_hint": bloat_fix_hint,
            "fix_playbook": bloat_playbook.to_dict(),
            "blast_radius": "safe",
            "dedup_key": f"startup.new_bloat_added:{bloat_digest}",
        }
    )
    return redacted_added, drift, alert


def compute_drift_fingerprint(drifts: Sequence[DriftObservation]) -> str:
    """Return a deterministic short SHA-256 fingerprint for current config drift (or '' when empty)."""
    if not drifts:
        return ""
    canonical = sorted(
        (
            d.metric,
            json.dumps(d.baseline_value, sort_keys=True, default=str),
            json.dumps(d.current_value, sort_keys=True, default=str),
            d.summary,
        )
        for d in drifts
    )
    payload = json.dumps(canonical, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _apply_drift_cooldown(
    config_drift: Sequence[DriftObservation],
    state: dict[str, Any] | None,
    updated_state: dict[str, Any],
    now_utc: datetime,
) -> tuple[str, bool]:
    """Track drift_fingerprint across runs to let notifier suppress unchanged repeat drift toasts."""
    fingerprint = compute_drift_fingerprint(config_drift)
    if not fingerprint:
        updated_state.pop("drift_fingerprint", None)
        updated_state.pop("drift_last_surfaced_at", None)
        return "", False

    now_iso = now_utc.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    safe_state = state if isinstance(state, dict) else {}
    state_schema_ok = safe_state.get("schema_version") in (None, SCHEMA_VERSION)
    prior_fp = str(safe_state.get("drift_fingerprint") or "") if state_schema_ok else ""
    prior_surfaced_raw = safe_state.get("drift_last_surfaced_at") if state_schema_ok else None
    prior_surfaced_dt = _parse_iso_utc(prior_surfaced_raw) if isinstance(prior_surfaced_raw, str) else None

    cooldown_window = timedelta(days=COOLDOWN_DAYS)
    within_cooldown = (
        prior_surfaced_dt is not None
        and timedelta(0) <= (now_utc - prior_surfaced_dt) < cooldown_window
    )
    if prior_fp == fingerprint and within_cooldown:
        updated_state["drift_fingerprint"] = fingerprint
        updated_state["drift_last_surfaced_at"] = prior_surfaced_raw
        return fingerprint, True

    updated_state["drift_fingerprint"] = fingerprint
    updated_state["drift_last_surfaced_at"] = now_iso
    return fingerprint, False


def _apply_alert_cooldown(
    snapshot: dict[str, Any],
    state: dict[str, Any] | None,
    now_utc: datetime,
    extra_alerts: Sequence[dict[str, Any]] = (),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    # Deduplicate current snapshot alerts by dedup_key (retain highest severity)
    deduped: dict[str, dict[str, Any]] = {}
    resolved_alerts: list[dict[str, Any]] = []
    seen_resolved: set[str] = set()

    all_raw_alerts: list[dict[str, Any]] = [
        raw_alert
        for collector in snapshot.get("collectors", [])
        for raw_alert in collector.get("alerts", [])
    ]
    all_raw_alerts.extend(extra_alerts)

    for raw_alert in all_raw_alerts:
        key = str(raw_alert.get("dedup_key") or raw_alert.get("alert_id") or "")
        if not key:
            continue
        enriched = enrich_alert_with_fix_guide(raw_alert)
        if (
            str(enriched.get("alert_id") or "") == "startup.suspicious_entries"
            and not enriched.get("fix_playbook")
        ):
            snap_metrics = _index_metrics(snapshot)
            items_metric = snap_metrics.get("startup.suspicious.items")
            raw_items_str = (
                str(items_metric.get("value") or "")
                if _is_available(items_metric)
                else str(enriched.get("evidence") or "")
            )
            parsed_labels = [part.strip() for part in raw_items_str.split(";") if part.strip()]
            s_hint, s_playbook = build_suspicious_startup_guidance(parsed_labels)
            if not str(raw_alert.get("fix_hint") or "").strip():
                enriched["fix_hint"] = s_hint
            enriched["fix_playbook"] = s_playbook.to_dict()
        if (
            str(enriched.get("alert_id") or "") == "servicing.windows_update_resolved"
            or bool(enriched.get("resolved"))
        ):
            if key not in seen_resolved:
                seen_resolved.add(key)
                resolved_alerts.append(enriched)
            continue

        existing = deduped.get(key)
        if existing is None or SEVERITY_RANK.get(
            str(enriched.get("severity", "info")), 0
        ) > SEVERITY_RANK.get(str(existing.get("severity", "info")), 0):
            deduped[key] = enriched

    now_iso = now_utc.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    safe_state = state if isinstance(state, dict) else {}
    state_schema_ok = safe_state.get("schema_version") in (None, SCHEMA_VERSION)
    raw_prior_alerts = safe_state.get("alerts") if state_schema_ok else {}
    prior_alerts: dict[str, dict[str, Any]] = (
        {k: dict(v) for k, v in raw_prior_alerts.items() if isinstance(v, dict)}
        if isinstance(raw_prior_alerts, dict)
        else {}
    )
    # Only retain currently active/observed alerts (resolved alerts are pruned)
    updated_alerts: dict[str, Any] = {}

    active_alerts: list[dict[str, Any]] = []
    suppressed_alerts: list[dict[str, Any]] = []
    cooldown_window = timedelta(days=COOLDOWN_DAYS)

    for key, alert in deduped.items():
        curr_sev = str(alert.get("severity") or "info").lower()
        curr_rank = SEVERITY_RANK.get(curr_sev, 0)
        curr_sig = _extract_alert_signature(alert)
        prev_record = prior_alerts.get(key)

        if isinstance(prev_record, dict):
            last_surfaced_dt = _parse_iso_utc(prev_record.get("last_surfaced_at"))
            last_sev = str(prev_record.get("last_severity") or "info").lower()
            last_rank = SEVERITY_RANK.get(last_sev, 0)
            prev_sig = prev_record.get("last_signature")
            prev_sig_str = str(prev_sig).strip().lower() if isinstance(prev_sig, str) and prev_sig.strip() else None

            within_cooldown = (
                last_surfaced_dt is not None
                and timedelta(0) <= (now_utc - last_surfaced_dt) < cooldown_window
            )
            escalated = curr_rank > last_rank
            signature_changed = bool(curr_sig and prev_sig_str and curr_sig != prev_sig_str)

            if within_cooldown and not escalated and not signature_changed:
                suppressed = dict(alert)
                suppressed["suppressed_cooldown"] = True
                suppressed["cooldown_reason"] = (
                    f"Unchanged repeat alert within {COOLDOWN_DAYS}-day cooldown "
                    f"(last surfaced {prev_record.get('last_surfaced_at')})"
                )
                suppressed_alerts.append(suppressed)
                updated_entry: dict[str, Any] = {
                    "last_seen_at": now_iso,
                    "last_surfaced_at": prev_record.get("last_surfaced_at"),
                    # Update last_severity on de-escalation so future re-escalation surfaces
                    "last_severity": curr_sev,
                }
                if curr_sig is not None:
                    updated_entry["last_signature"] = curr_sig
                updated_alerts[key] = updated_entry
                continue

            if within_cooldown and escalated:
                alert = dict(alert)
                alert["escalated_from"] = last_sev

        active_alerts.append(alert)
        active_entry: dict[str, Any] = {
            "last_seen_at": now_iso,
            "last_surfaced_at": now_iso,
            "last_severity": curr_sev,
        }
        if curr_sig is not None:
            active_entry["last_signature"] = curr_sig
        updated_alerts[key] = active_entry

    new_state = dict(safe_state) if state_schema_ok else {}
    new_state["schema_version"] = SCHEMA_VERSION
    new_state["alerts"] = updated_alerts
    return active_alerts, suppressed_alerts, resolved_alerts, new_state


def analyze_snapshot(
    snapshot: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
    history: Sequence[dict[str, Any]] = (),
    state: dict[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> AnalysisReport:
    """Analyze a collected snapshot into separated Health, Stability, Drift, Trends, and Cooldown Alerts."""
    effective_now = (
        now_utc
        or _parse_iso_utc(snapshot.get("collected_at"))
        or datetime.now(timezone.utc)
    )
    metrics = _index_metrics(snapshot)
    coverage = _compute_coverage(snapshot)
    health = _assess_health(metrics)
    stability = _assess_stability(metrics)
    config_drift, baseline_status, baseline_note = _compare_baseline(snapshot, baseline)
    trends = _compute_trends(snapshot, history)

    new_startup_items, bloat_drift, bloat_alert = _detect_new_startup_bloat(
        snapshot,
        baseline=baseline,
        history=history,
    )
    if bloat_drift is not None:
        config_drift.append(bloat_drift)
    extra_alerts = [bloat_alert] if bloat_alert is not None else []

    active_alerts, suppressed_alerts, resolved_alerts, updated_state = _apply_alert_cooldown(
        snapshot, state, effective_now, extra_alerts=extra_alerts
    )
    drift_fingerprint, drift_suppressed_cooldown = _apply_drift_cooldown(
        config_drift, state, updated_state, effective_now
    )

    return AnalysisReport(
        schema_version=SCHEMA_VERSION,
        analyzed_at=utc_now_iso(),
        coverage=coverage,
        health=health,
        stability=stability,
        config_drift=config_drift,
        baseline_status=baseline_status,
        baseline_note=baseline_note,
        trends=trends,
        active_alerts=active_alerts,
        suppressed_cooldown_alerts=suppressed_alerts,
        updated_state=updated_state,
        new_startup_items=new_startup_items,
        resolved_alerts=resolved_alerts,
        drift_fingerprint=drift_fingerprint,
        drift_suppressed_cooldown=drift_suppressed_cooldown,
    )
