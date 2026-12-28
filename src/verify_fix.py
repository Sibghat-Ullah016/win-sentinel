from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from src.analyzer import AnalysisReport, analyze_snapshot
from src.models import SCHEMA_VERSION
from src.reporter import compute_verdict, format_local_short_timestamp
from src.utils import index_snapshot_metrics

_ALERTING_SEVERITIES: frozenset[str] = frozenset({"warning", "critical"})
_SEVERITY_RANK: dict[str, int] = {
    "healthy": 0,
    "info": 0,
    "warning": 1,
    "critical": 2,
}
_SORT_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "warning": 1,
    "error": 2,
    "permission_denied": 2,
    "unavailable": 2,
    "unsupported": 2,
    "missing": 2,
    "unknown": 2,
    "healthy": 3,
    "info": 3,
}
_NON_HEALTHY_KNOWN_STATUSES: frozenset[str] = frozenset(
    {"unavailable", "unsupported", "permission_denied", "error", "unknown"}
)

_ALERT_ID_TO_METRIC: dict[str, str] = {
    "storage.efi_low_space": "storage.efi_partition.free_mb",
    "storage.windows_old_present": "storage.windows_old.present",
    "memory.ram_pressure": "memory.ram.used_percent",
    "memory.pagefile_pressure": "memory.pagefile.used_percent",
    "hardware.battery_degraded": "hardware.battery.health_percent",
    "hardware.thermal_high": "hardware.thermal.max_celsius",
    "hardware.tpm_not_ready": "hardware.tpm.ready",
    "hardware.secure_boot_disabled": "hardware.secure_boot.enabled",
    "servicing.windows_update_failures_7d": "servicing.windows_update_failures.7d",
    "servicing.cbs_errors_7d": "servicing.cbs_errors.7d",
    "stability.whea_errors_7d": "stability.whea_errors.7d",
    "stability.unexpected_shutdowns_7d": "stability.unexpected_shutdowns.7d",
    "stability.gpu_driver_resets_7d": "stability.gpu_driver_resets.7d",
    "stability.audio_failures_7d": "stability.audio_failures.7d",
    "stability.storage_warnings_7d": "stability.storage_warnings.7d",
    "stability.bsod_crash_correlation": "stability.bsod_bugchecks.7d",
    "stability.wifi_instability_7d": "stability.wifi_disconnects.7d",
    "storage.hidden_space_hogs": "storage.hidden_hogs.reclaimable_gb",
    "startup.suspicious_entries": "startup.suspicious.count",
    "security.defender_rtp_disabled": "security.defender.realtime_protection",
    "security.defender_tamper_disabled": "security.defender.tamper_protection",
    "security.task_executable_missing": "security.tasks.executable_missing",
}

_DYNAMIC_ALERT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^storage\.([a-z0-9_]+)_low_space$"), "storage.volume.{slug}.free_gb"),
    (re.compile(r"^hardware\.disk_([a-z0-9_]+)_health_degraded$"), "hardware.disk.{slug}.health_status"),
    (re.compile(r"^hardware\.disk_([a-z0-9_]+)_wear_high$"), "hardware.disk.{slug}.wear_percent"),
    (re.compile(r"^hardware\.disk_([a-z0-9_]+)_temp_high$"), "hardware.disk.{slug}.temperature_c"),
    (re.compile(r"^hardware\.disk_([a-z0-9_]+)_uncorrected_errors$"), "hardware.disk.{slug}.uncorrected_errors"),
)

_METRIC_LABELS: dict[str, str] = {
    "storage.efi_partition.free_mb": "EFI System Partition Free Space",
    "storage.windows_old.present": "Windows.old Folder",
    "storage.windows_old.size_gb": "Windows.old Folder Size",
    "memory.ram.used_percent": "Physical RAM Utilization",
    "memory.pagefile.used_percent": "Pagefile Utilization",
    "hardware.battery.health_percent": "Battery Health",
    "hardware.thermal.max_celsius": "ACPI Thermal Zone Temperature",
    "hardware.tpm.ready": "TPM Security Processor",
    "hardware.secure_boot.enabled": "UEFI Secure Boot",
    "servicing.windows_update_failures.7d": "Windows Update Failures (7d)",
    "servicing.cbs_errors.7d": "CBS Servicing Errors (7d)",
    "stability.whea_errors.7d": "WHEA Hardware Errors (7d)",
    "stability.unexpected_shutdowns.7d": "Unexpected Shutdowns (7d)",
    "stability.gpu_driver_resets_7d": "GPU Driver Resets (7d)",
    "stability.audio_failures.7d": "Audio Subsystem Failures (7d)",
    "stability.storage_warnings_7d": "Storage Subsystem Warnings (7d)",
    "stability.bsod_bugchecks.7d": "BSOD / Bugcheck Events (7d)",
    "stability.wifi_disconnects.7d": "Actionable Wi-Fi Disconnects/Failures (7d)",
    "storage.hidden_hogs.reclaimable_gb": "Reclaimable Hidden Space Hogs (GB)",
    "startup.suspicious.count": "Suspicious Startup Entries",
    "security.defender.realtime_protection": "Defender Real-Time Protection",
    "security.defender.tamper_protection": "Defender Tamper Protection",
    "security.tasks.executable_missing": "Scheduled Tasks Missing Executable",
}

_VOLUME_FREE_GB_RE = re.compile(r"^storage\.volume\.([a-z0-9_]+)\.free_gb$")
_VOLUME_FREE_PCT_RE = re.compile(r"^storage\.volume\.([a-z0-9_]+)\.free_percent$")
_DISK_METRIC_RE = re.compile(r"^hardware\.disk\.([a-z0-9_]+)\.([a-z0-9_]+)$")

_STATUS_TITLES: dict[str, str] = {
    "no_previous_snapshot": "No Previous Snapshot",
    "verified_fixed": "Verified Fixed",
    "partially_fixed": "Partially Fixed",
    "inconclusive": "Inconclusive",
    "unchanged_issues": "Issues Persist",
    "regressed": "New or Regressed Issues",
    "no_issues": "All Clear",
}


def _severity_sort_rank(severity: str | None) -> int:
    if not severity:
        return 4
    return _SORT_SEVERITY_ORDER.get(severity.strip().lower(), 3)


def _resolve_alert_metric_key(alert: Mapping[str, Any]) -> str:
    explicit_metric = alert.get("metric")
    if isinstance(explicit_metric, str) and explicit_metric.strip():
        return explicit_metric.strip()

    alert_id = str(alert.get("alert_id") or "").strip()
    if not alert_id:
        return str(alert.get("dedup_key") or "").strip()

    if alert_id in _ALERT_ID_TO_METRIC:
        return _ALERT_ID_TO_METRIC[alert_id]

    for pattern, template in _DYNAMIC_ALERT_PATTERNS:
        match = pattern.match(alert_id)
        if match:
            return template.format(slug=match.group(1))

    return alert_id


def _metric_label(metric_key: str) -> str:
    if metric_key in _METRIC_LABELS:
        return _METRIC_LABELS[metric_key]

    vol_gb = _VOLUME_FREE_GB_RE.match(metric_key)
    if vol_gb:
        return f"Volume {vol_gb.group(1).upper()}: Free Space"

    vol_pct = _VOLUME_FREE_PCT_RE.match(metric_key)
    if vol_pct:
        return f"Volume {vol_pct.group(1).upper()}: Free Space %"

    disk_m = _DISK_METRIC_RE.match(metric_key)
    if disk_m:
        slug, field_name = disk_m.group(1), disk_m.group(2)
        field_labels = {
            "health_status": "Health Status",
            "wear_percent": "Wear Level",
            "temperature_c": "Temperature",
            "uncorrected_errors": "Uncorrected Errors",
        }
        suffix = field_labels.get(field_name, field_name.replace("_", " ").title())
        return f"Disk {slug} {suffix}"

    cleaned = metric_key.replace(".", " ").replace("_", " ").strip()
    return cleaned.title() if cleaned else metric_key


def _format_single_value(metric: Mapping[str, Any] | None) -> str | None:
    if not isinstance(metric, Mapping):
        return None
    val = metric.get("value")
    if val is None:
        return None
    if isinstance(val, bool):
        return "Yes" if val else "No"
    unit = str(metric.get("unit") or "").strip()
    if unit == "%":
        return f"{val}%"
    if unit in ("", "bool", "status", "mode", "scheme", "version", "list", "summary", "count"):
        return str(val)
    return f"{val} {unit}"


def _format_canonical_value(
    metric_key: str,
    metrics: Mapping[str, Mapping[str, Any]],
) -> str | None:
    primary = metrics.get(metric_key)
    base_val = _format_single_value(primary)

    vol_match = _VOLUME_FREE_GB_RE.match(metric_key)
    if vol_match:
        pct_metric = metrics.get(f"storage.volume.{vol_match.group(1)}.free_percent")
        pct_val = _format_single_value(pct_metric)
        if base_val is not None and pct_val is not None:
            return f"{base_val} ({pct_val})"
        return base_val if base_val is not None else pct_val

    if metric_key == "storage.windows_old.present":
        size_val = _format_single_value(metrics.get("storage.windows_old.size_gb"))
        if base_val is not None and size_val is not None:
            return f"{base_val} ({size_val})"
        return base_val

    return base_val


def _companion_metric_keys(
    metric_key: str,
    metrics: Mapping[str, Mapping[str, Any]],
) -> tuple[str, ...]:
    vol_match = _VOLUME_FREE_GB_RE.match(metric_key)
    if vol_match:
        pct_key = f"storage.volume.{vol_match.group(1)}.free_percent"
        if pct_key in metrics:
            return (metric_key, pct_key)
    if metric_key == "storage.windows_old.present" and "storage.windows_old.size_gb" in metrics:
        return (metric_key, "storage.windows_old.size_gb")
    return (metric_key,)


def _is_metric_actively_healthy(metric: Mapping[str, Any] | None) -> bool:
    if not isinstance(metric, Mapping):
        return False
    status = str(metric.get("status") or "").strip().lower()
    if status != "healthy":
        return False
    value = metric.get("value")
    if value is None:
        return False
    if isinstance(value, str) and value.strip().lower() == "unknown":
        return False
    return True


def _inspect_current_non_alerting_state(
    metric_key: str,
    curr_metrics: Mapping[str, Mapping[str, Any]],
) -> tuple[bool, str, str]:
    """Return `(is_verified_healthy, current_severity, detail)` for a non-alerting metric."""
    primary = curr_metrics.get(metric_key)
    if not isinstance(primary, Mapping):
        return (
            False,
            "missing",
            f"Could not verify fix: metric '{metric_key}' is missing from the current snapshot.",
        )

    for key in _companion_metric_keys(metric_key, curr_metrics):
        candidate = curr_metrics.get(key)
        if not isinstance(candidate, Mapping):
            continue
        raw_status = str(candidate.get("status") or "").strip().lower()
        if not _is_metric_actively_healthy(candidate):
            reported_status = raw_status if raw_status in _NON_HEALTHY_KNOWN_STATUSES else "unknown"
            reason = str(candidate.get("reason") or "").strip()
            suffix = f" ({reason})" if reason else ""
            return (
                False,
                reported_status,
                f"Could not verify fix: metric '{key}' is {reported_status} in the current snapshot{suffix}.",
            )

    return True, "healthy", "Confirmed healthy in current snapshot."


def _canonicalize_metric_key(
    metric_name: str,
    metrics: Mapping[str, Mapping[str, Any]],
) -> str:
    vol_pct = _VOLUME_FREE_PCT_RE.match(metric_name)
    if vol_pct:
        gb_key = f"storage.volume.{vol_pct.group(1)}.free_gb"
        if gb_key in metrics:
            return gb_key
    if metric_name == "storage.windows_old.size_gb" and "storage.windows_old.present" in metrics:
        return "storage.windows_old.present"
    return metric_name


def _extract_alerting_findings(
    snapshot: Mapping[str, Any],
    metrics: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Extract canonical warning/critical findings keyed by metric_key without double-counting."""
    findings: dict[str, dict[str, Any]] = {}

    def _upsert(metric_key: str, severity: str, detail: str, *, prefer_detail: bool = False) -> None:
        norm_sev = severity.strip().lower()
        if norm_sev not in _ALERTING_SEVERITIES:
            return
        existing = findings.get(metric_key)
        if existing is None:
            findings[metric_key] = {
                "metric_key": metric_key,
                "label": _metric_label(metric_key),
                "severity": norm_sev,
                "detail": detail.strip(),
            }
            return
        if _SEVERITY_RANK.get(norm_sev, 0) > _SEVERITY_RANK.get(existing["severity"], 0):
            existing["severity"] = norm_sev
            if detail.strip():
                existing["detail"] = detail.strip()
        elif prefer_detail and detail.strip():
            existing["detail"] = detail.strip()
        elif not existing["detail"] and detail.strip():
            existing["detail"] = detail.strip()

    # 1. Inspect alerting metrics first
    for metric_name, metric in sorted(metrics.items()):
        status = str(metric.get("status") or "").strip().lower()
        if status not in _ALERTING_SEVERITIES:
            continue
        canonical_key = _canonicalize_metric_key(metric_name, metrics)
        reason = str(metric.get("reason") or "").strip()
        _upsert(canonical_key, status, reason)

    # 2. Merge collector alerts (skipping info-only and already-resolved alerts)
    for collector in snapshot.get("collectors", []):
        if not isinstance(collector, Mapping):
            continue
        for raw_alert in collector.get("alerts", []):
            if not isinstance(raw_alert, Mapping):
                continue
            if bool(raw_alert.get("resolved")) or str(raw_alert.get("alert_id") or "") == "servicing.windows_update_resolved":
                continue
            severity = str(raw_alert.get("severity") or "").strip().lower()
            if severity not in _ALERTING_SEVERITIES:
                continue
            metric_key = _canonicalize_metric_key(_resolve_alert_metric_key(raw_alert), metrics)
            summary = str(raw_alert.get("summary") or "").strip()
            _upsert(metric_key, severity, summary, prefer_detail=True)

    return findings


def _normalize_analysis_dict(
    snapshot: Mapping[str, Any],
    analysis: AnalysisReport | Mapping[str, Any] | None,
) -> dict[str, Any]:
    if isinstance(analysis, AnalysisReport):
        return analysis.to_dict()
    if isinstance(analysis, Mapping):
        return dict(analysis)
    return analyze_snapshot(dict(snapshot)).to_dict()


def _build_diff_item(
    *,
    metric_key: str,
    label: str,
    previous_severity: str | None,
    current_severity: str | None,
    previous_value: Any,
    current_value: Any,
    detail: str,
) -> dict[str, Any]:
    return {
        "metric_key": metric_key,
        "label": label,
        "previous_severity": previous_severity,
        "current_severity": current_severity,
        "previous_value": previous_value,
        "current_value": current_value,
        "detail": detail,
    }


def _previous_non_alerting_severity(
    metric_key: str,
    prev_metrics: Mapping[str, Mapping[str, Any]],
) -> str | None:
    metric = prev_metrics.get(metric_key)
    if not isinstance(metric, Mapping):
        return None
    status = str(metric.get("status") or "").strip().lower()
    if _is_metric_actively_healthy(metric):
        return "healthy"
    if status in _NON_HEALTHY_KNOWN_STATUSES:
        return status
    return "unknown" if status else None


def compare_snapshots_for_fix(
    previous_snapshot: Mapping[str, Any] | None,
    current_snapshot: Mapping[str, Any],
    *,
    previous_analysis: AnalysisReport | Mapping[str, Any] | None = None,
    current_analysis: AnalysisReport | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically compare a previous snapshot against a fresh scan for fix verification.

    Pure function with zero side effects and zero input mutation.
    """
    curr_analysis_dict = _normalize_analysis_dict(current_snapshot, current_analysis)
    curr_verdict, _curr_cls, _curr_summary = compute_verdict(dict(current_snapshot), curr_analysis_dict)
    curr_timestamp = current_snapshot.get("collected_at")
    curr_health_status = str(curr_analysis_dict.get("health", {}).get("status") or "insufficient_data")
    curr_stability_status = str(curr_analysis_dict.get("stability", {}).get("status") or "insufficient_data")
    curr_stability_penalty = int(curr_analysis_dict.get("stability", {}).get("penalty_points") or 0)

    if previous_snapshot is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "status": "no_previous_snapshot",
            "headline": "Baseline snapshot recorded — no previous snapshot to compare yet",
            "message": (
                "No previous snapshot was found in history. This scan has been saved as your reference "
                "snapshot; apply your fix and run `--verify-fix` again to confirm the result."
            ),
            "previous_timestamp": None,
            "current_timestamp": curr_timestamp,
            "previous_verdict": None,
            "current_verdict": curr_verdict,
            "previous_health_status": None,
            "current_health_status": curr_health_status,
            "previous_stability_status": None,
            "current_stability_status": curr_stability_status,
            "previous_stability_penalty": None,
            "current_stability_penalty": curr_stability_penalty,
            "counts": {
                "resolved": 0,
                "improved": 0,
                "persistent": 0,
                "new_or_regressed": 0,
                "inconclusive": 0,
            },
            "resolved": [],
            "improved": [],
            "persistent": [],
            "new_or_regressed": [],
            "inconclusive": [],
        }

    prev_analysis_dict = _normalize_analysis_dict(previous_snapshot, previous_analysis)
    prev_verdict, _prev_cls, _prev_summary = compute_verdict(dict(previous_snapshot), prev_analysis_dict)
    prev_timestamp = previous_snapshot.get("collected_at")
    prev_health_status = str(prev_analysis_dict.get("health", {}).get("status") or "insufficient_data")
    prev_stability_status = str(prev_analysis_dict.get("stability", {}).get("status") or "insufficient_data")
    prev_stability_penalty = int(prev_analysis_dict.get("stability", {}).get("penalty_points") or 0)

    prev_metrics = index_snapshot_metrics(previous_snapshot)
    curr_metrics = index_snapshot_metrics(current_snapshot)

    prev_findings = _extract_alerting_findings(previous_snapshot, prev_metrics)
    curr_findings = _extract_alerting_findings(current_snapshot, curr_metrics)

    resolved: list[dict[str, Any]] = []
    improved: list[dict[str, Any]] = []
    persistent: list[dict[str, Any]] = []
    new_or_regressed: list[dict[str, Any]] = []
    inconclusive: list[dict[str, Any]] = []

    all_keys = sorted(set(prev_findings.keys()) | set(curr_findings.keys()))

    for metric_key in all_keys:
        prev_item = prev_findings.get(metric_key)
        curr_item = curr_findings.get(metric_key)
        label = (
            (curr_item["label"] if curr_item else None)
            or (prev_item["label"] if prev_item else None)
            or _metric_label(metric_key)
        )
        prev_val = _format_canonical_value(metric_key, prev_metrics)
        curr_val = _format_canonical_value(metric_key, curr_metrics)

        if prev_item is not None and curr_item is None:
            is_verified_healthy, curr_sev, verify_detail = _inspect_current_non_alerting_state(
                metric_key, curr_metrics
            )
            if is_verified_healthy:
                detail = f"Resolved: {prev_item['severity']} -> healthy."
                if prev_val is not None and curr_val is not None:
                    detail = f"Resolved ({prev_val} -> {curr_val})."
                resolved.append(
                    _build_diff_item(
                        metric_key=metric_key,
                        label=label,
                        previous_severity=prev_item["severity"],
                        current_severity="healthy",
                        previous_value=prev_val,
                        current_value=curr_val,
                        detail=detail,
                    )
                )
            else:
                inconclusive.append(
                    _build_diff_item(
                        metric_key=metric_key,
                        label=label,
                        previous_severity=prev_item["severity"],
                        current_severity=curr_sev,
                        previous_value=prev_val,
                        current_value=curr_val,
                        detail=verify_detail,
                    )
                )
        elif prev_item is not None and curr_item is not None:
            prev_sev = prev_item["severity"]
            curr_sev = curr_item["severity"]
            prev_rank = _SEVERITY_RANK.get(prev_sev, 0)
            curr_rank = _SEVERITY_RANK.get(curr_sev, 0)
            curr_detail = curr_item["detail"] or prev_item["detail"] or f"Status: {curr_sev}"

            if curr_rank < prev_rank:
                improved.append(
                    _build_diff_item(
                        metric_key=metric_key,
                        label=label,
                        previous_severity=prev_sev,
                        current_severity=curr_sev,
                        previous_value=prev_val,
                        current_value=curr_val,
                        detail=f"Improved from {prev_sev} to {curr_sev}: {curr_detail}",
                    )
                )
            elif curr_rank > prev_rank:
                new_or_regressed.append(
                    _build_diff_item(
                        metric_key=metric_key,
                        label=label,
                        previous_severity=prev_sev,
                        current_severity=curr_sev,
                        previous_value=prev_val,
                        current_value=curr_val,
                        detail=f"Escalated from {prev_sev} to {curr_sev}: {curr_detail}",
                    )
                )
            else:
                persistent.append(
                    _build_diff_item(
                        metric_key=metric_key,
                        label=label,
                        previous_severity=prev_sev,
                        current_severity=curr_sev,
                        previous_value=prev_val,
                        current_value=curr_val,
                        detail=f"Still {curr_sev}: {curr_detail}",
                    )
                )
        elif curr_item is not None:
            prev_sev = _previous_non_alerting_severity(metric_key, prev_metrics)
            curr_sev = curr_item["severity"]
            curr_detail = curr_item["detail"] or f"New {curr_sev} alert detected."
            new_or_regressed.append(
                _build_diff_item(
                    metric_key=metric_key,
                    label=label,
                    previous_severity=prev_sev,
                    current_severity=curr_sev,
                    previous_value=prev_val,
                    current_value=curr_val,
                    detail=f"New {curr_sev} issue: {curr_detail}",
                )
            )

    # Stable deterministic ordering: highest severity first, then metric_key ascending
    resolved.sort(
        key=lambda item: (
            _severity_sort_rank(item["previous_severity"]),
            _severity_sort_rank(item["current_severity"]),
            item["metric_key"],
        )
    )
    improved.sort(
        key=lambda item: (
            _severity_sort_rank(item["previous_severity"]),
            _severity_sort_rank(item["current_severity"]),
            item["metric_key"],
        )
    )
    persistent.sort(
        key=lambda item: (
            _severity_sort_rank(item["current_severity"]),
            _severity_sort_rank(item["previous_severity"]),
            item["metric_key"],
        )
    )
    new_or_regressed.sort(
        key=lambda item: (
            _severity_sort_rank(item["current_severity"]),
            _severity_sort_rank(item["previous_severity"]),
            item["metric_key"],
        )
    )
    inconclusive.sort(
        key=lambda item: (
            _severity_sort_rank(item["previous_severity"]),
            _severity_sort_rank(item["current_severity"]),
            item["metric_key"],
        )
    )

    counts = {
        "resolved": len(resolved),
        "improved": len(improved),
        "persistent": len(persistent),
        "new_or_regressed": len(new_or_regressed),
        "inconclusive": len(inconclusive),
    }

    if new_or_regressed:
        status = "regressed"
        headline = f"{len(new_or_regressed)} new or regressed issue(s) detected"
        message = (
            "New or escalated warning/critical issue(s) appeared compared to the previous snapshot. "
            "Review the regressed items before considering the fix complete."
        )
    elif resolved and not persistent and not improved and not inconclusive:
        status = "verified_fixed"
        headline = f"Fix verified — {len(resolved)} issue(s) confirmed resolved"
        message = "Every previously alerting issue is now actively measured as healthy."
    elif resolved or improved:
        status = "partially_fixed"
        headline = (
            f"Partial improvement — {len(resolved)} resolved, {len(improved)} improved, "
            f"{len(persistent)} persistent, {len(inconclusive)} inconclusive"
        )
        message = "Some previously alerting issues improved or resolved, while others still need attention or verification."
    elif inconclusive:
        status = "inconclusive"
        headline = f"Verification inconclusive — {len(inconclusive)} previously alerting metric(s) could not be measured"
        message = (
            "One or more previously alerting metrics were missing, unavailable, or restricted in the current scan "
            "and were NOT marked resolved. Re-run with matching privileges (e.g. Administrator) to confirm."
        )
    elif persistent:
        status = "unchanged_issues"
        headline = f"{len(persistent)} issue(s) still persist at the same severity"
        message = "No previously alerting issues changed severity compared to the previous snapshot."
    else:
        status = "no_issues"
        headline = "No warning or critical issues in either snapshot"
        message = "Both the previous and current snapshots are free of warning or critical alerts."

    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "headline": headline,
        "message": message,
        "previous_timestamp": prev_timestamp,
        "current_timestamp": curr_timestamp,
        "previous_verdict": prev_verdict,
        "current_verdict": curr_verdict,
        "previous_health_status": prev_health_status,
        "current_health_status": curr_health_status,
        "previous_stability_status": prev_stability_status,
        "current_stability_status": curr_stability_status,
        "previous_stability_penalty": prev_stability_penalty,
        "current_stability_penalty": curr_stability_penalty,
        "counts": counts,
        "resolved": resolved,
        "improved": improved,
        "persistent": persistent,
        "new_or_regressed": new_or_regressed,
        "inconclusive": inconclusive,
    }


def _format_item_transition(item: Mapping[str, Any]) -> str:
    prev_sev = str(item.get("previous_severity") or "none")
    curr_sev = str(item.get("current_severity") or "unknown")
    prev_val = item.get("previous_value")
    curr_val = item.get("current_value")
    val_part = ""
    if prev_val is not None or curr_val is not None:
        left = "—" if prev_val is None else str(prev_val)
        right = "—" if curr_val is None else str(curr_val)
        val_part = f" | {left} -> {right}"
    detail = str(item.get("detail") or "").strip()
    detail_part = f" — {detail}" if detail else ""
    return (
        f"  - {item.get('label')} ({item.get('metric_key')}): "
        f"{prev_sev} -> {curr_sev}{val_part}{detail_part}"
    )


def format_fix_verification_text(verification: Mapping[str, Any]) -> str:
    """Format a structured fix_verification dict as a concise, scannable CLI summary."""
    status = str(verification.get("status") or "unknown")
    status_label = _STATUS_TITLES.get(status, status)
    curr_ts = format_local_short_timestamp(verification.get("current_timestamp"))
    curr_verdict = str(verification.get("current_verdict") or "Unknown")

    if status == "no_previous_snapshot":
        lines = [
            f"win-sentinel --verify-fix | Status: {status_label} | Verdict: {curr_verdict} | {curr_ts}",
            str(verification.get("message") or ""),
        ]
        return "\n".join(line for line in lines if line)

    prev_ts = format_local_short_timestamp(verification.get("previous_timestamp"))
    prev_verdict = str(verification.get("previous_verdict") or "Unknown")
    verdict_display = (
        f"{prev_verdict} -> {curr_verdict}" if prev_verdict != curr_verdict else curr_verdict
    )
    counts = verification.get("counts") or {}
    lines = [
        f"win-sentinel --verify-fix | Status: {status_label} | Verdict: {verdict_display}",
        f"Compared: {prev_ts} -> {curr_ts}",
        (
            f"Resolved: {counts.get('resolved', 0)} | "
            f"Improved: {counts.get('improved', 0)} | "
            f"Persistent: {counts.get('persistent', 0)} | "
            f"New/Regressed: {counts.get('new_or_regressed', 0)} | "
            f"Inconclusive: {counts.get('inconclusive', 0)}"
        ),
    ]

    sections = (
        ("Resolved", verification.get("resolved") or ()),
        ("Improved", verification.get("improved") or ()),
        ("New / Regressed", verification.get("new_or_regressed") or ()),
        ("Persistent", verification.get("persistent") or ()),
        ("Inconclusive (Not Marked Resolved)", verification.get("inconclusive") or ()),
    )
    has_any = False
    for heading, items in sections:
        if not items:
            continue
        has_any = True
        lines.append(f"{heading} ({len(items)}):")
        for item in items:
            lines.append(_format_item_transition(item))

    if not has_any:
        lines.append(str(verification.get("message") or "No warning or critical issues detected."))

    return "\n".join(lines)
