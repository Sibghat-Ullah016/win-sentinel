from __future__ import annotations

import re
import time
import winreg
from datetime import datetime, timezone
from typing import Any

from src.collector_runner import is_access_denied_error, run_powershell_json
from src.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    BlastRadius,
    CheckResult,
    Metric,
    MetricStatus,
    ModuleStatus,
    utc_now_iso,
)

_CBS_REBOOT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
_WU_REBOOT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
_SESSION_MANAGER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager"
_KB_RE = re.compile(r"\b(KB\d{6,8})\b", re.IGNORECASE)
_DEFENDER_DEF_MARKERS = (
    "security intelligence update",
    "definition update for microsoft defender",
    "definition update for windows defender",
    "kb2267602",
)


def _is_defender_definition_update(title: str) -> bool:
    lowered = title.strip().lower()
    if not lowered:
        return False
    return any(marker in lowered for marker in _DEFENDER_DEF_MARKERS)


def _extract_update_key(title: str) -> str:
    cleaned = " ".join(title.strip().split())
    if not cleaned:
        return ""
    kb_match = _KB_RE.search(cleaned)
    if kb_match:
        return kb_match.group(1).upper()
    return cleaned.lower()


def _check_reg_key_exists(subkey: str) -> tuple[bool | None, MetricStatus, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ):
            return True, MetricStatus.HEALTHY, ""
    except FileNotFoundError:
        return False, MetricStatus.HEALTHY, ""
    except PermissionError:
        return None, MetricStatus.PERMISSION_DENIED, f"Access denied reading HKLM\\{subkey}"
    except OSError as exc:
        return None, MetricStatus.UNAVAILABLE, f"Unable to inspect HKLM\\{subkey}: {exc}"


def _check_pending_file_rename() -> tuple[bool | None, MetricStatus, str]:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _SESSION_MANAGER_KEY,
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "PendingFileRenameOperations")
            if isinstance(val, list):
                non_empty = [item for item in val if str(item).strip()]
                return (
                    bool(non_empty),
                    MetricStatus.HEALTHY,
                    f"{len(non_empty)} queued rename entry/entries" if non_empty else "",
                )
            return bool(val), MetricStatus.HEALTHY, ""
    except FileNotFoundError:
        return False, MetricStatus.HEALTHY, ""
    except PermissionError:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading PendingFileRenameOperations"
    except OSError as exc:
        return None, MetricStatus.UNAVAILABLE, f"Unable to read PendingFileRenameOperations: {exc}"


def _parse_event_utc(raw: Any) -> tuple[datetime | None, str]:
    if not isinstance(raw, str) or not raw.strip():
        return None, ""
    text = raw.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt, text
    except ValueError:
        return None, text


def _query_windows_update_events() -> tuple[list[dict[str, Any]] | None, str | None]:
    """Query both Event ID 19 (Succeeded) and IDs 20,25 (Failed) from WindowsUpdateClient logs."""
    cmd = (
        "$start = (Get-Date).AddDays(-7); "
        "$all = @(); "
        "$logs = @('Microsoft-Windows-WindowsUpdateClient/Operational', 'System'); "
        "foreach ($log in $logs) { "
        "$filter = @{ LogName=$log; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=@(19,20,25); StartTime=$start }; "
        "try { "
        "$all += @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) "
        "} catch { "
        "$fqid = $_.FullyQualifiedErrorId; "
        "if ($fqid -like 'NoMatchingEventsFound,*') { continue } "
        "if ($log -eq 'Microsoft-Windows-WindowsUpdateClient/Operational' -and "
        "($fqid -like 'EventLogNotFoundException,*' -or $_.Exception.Message -like '*No events were found*')) { continue } "
        "throw } }; "
        "if ($all.Count -eq 0) { '[]' } else { "
        "$all | Sort-Object TimeCreated -Descending | Select-Object -First 200 | ForEach-Object { "
        "$title = ''; "
        "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { "
        "$title = [string]$_.Properties[0].Value }; "
        "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); Title=$title } "
        "} | ConvertTo-Json -Compress }"
    )
    return run_powershell_json(cmd, expect_list=True)


def _query_structured_events(log_name: str, provider: str, extra_filter: str) -> tuple[list[dict] | None, str | None]:
    cmd = (
        "$start = (Get-Date).AddDays(-7); "
        f"$filter = @{{ LogName='{log_name}'; ProviderName='{provider}'; {extra_filter} StartTime=$start }}; "
        "try { "
        "@(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) "
        "| Sort-Object TimeCreated -Descending | Select-Object -First 200 | ForEach-Object { "
        "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o') } "
        "} | ConvertTo-Json -Compress "
        "} catch { "
        "if ($_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') { '[]' } "
        "else { throw } }"
    )
    return run_powershell_json(cmd, expect_list=True)


def collect_os_servicing() -> CheckResult:
    """Run the read-only os_servicing collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    # 1. Pending reboot indicators (advisory signals, never absolute proof)
    cbs_val, cbs_status, cbs_reason = _check_reg_key_exists(_CBS_REBOOT_KEY)
    wu_val, wu_status, wu_reason = _check_reg_key_exists(_WU_REBOOT_KEY)
    pfr_val, pfr_status, pfr_reason = _check_pending_file_rename()

    metrics.extend(
        [
            Metric("servicing.pending_reboot.cbs", cbs_val, "bool", cbs_status, "winreg:CBS", cbs_reason),
            Metric(
                "servicing.pending_reboot.windows_update",
                wu_val,
                "bool",
                wu_status,
                "winreg:WindowsUpdate",
                wu_reason,
            ),
            Metric(
                "servicing.pending_reboot.file_rename",
                pfr_val,
                "bool",
                pfr_status,
                "winreg:SessionManager",
                pfr_reason,
            ),
        ]
    )

    known_flags = [v for v in (cbs_val, wu_val, pfr_val) if isinstance(v, bool)]
    if known_flags:
        indicator_count = sum(1 for v in known_flags if v)
        os_servicing_pending = (cbs_val is True) or (wu_val is True)
        if os_servicing_pending:
            ind_status = MetricStatus.WARNING
            ind_reason = (
                f"{indicator_count} of {len(known_flags)} checked pending-reboot indicators active "
                "(advisory signal only, not absolute proof)"
            )
        elif pfr_val is True:
            ind_status = MetricStatus.HEALTHY
            ind_reason = (
                "Only PendingFileRenameOperations active (routine app cleanup; no CBS/Windows Update reboot required "
                "— advisory signal only, not absolute proof)"
            )
        else:
            ind_status = MetricStatus.HEALTHY
            ind_reason = (
                f"0 of {len(known_flags)} checked pending-reboot indicators active "
                "(advisory signal only, not absolute proof)"
            )
        metrics.append(
            Metric(
                "servicing.pending_reboot.indicator_count",
                indicator_count,
                "count",
                ind_status,
                "winreg",
                ind_reason,
            )
        )
        if os_servicing_pending:
            alerts.append(
                Alert(
                    alert_id="servicing.pending_reboot_indicators",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.WARNING,
                    summary=f"{indicator_count} pending-reboot indicator(s) present",
                    evidence=f"winreg: cbs={cbs_val}, windows_update={wu_val}, file_rename={pfr_val} (advisory indicators, not absolute proof)",
                    confidence="medium",
                    fix_hint="Restart Windows manually when convenient and check Windows Update (ms-settings:windowsupdate).",
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="servicing.pending_reboot_indicators",
                )
            )
    else:
        ind_status = (
            MetricStatus.PERMISSION_DENIED
            if any(s == MetricStatus.PERMISSION_DENIED for s in (cbs_status, wu_status, pfr_status))
            else MetricStatus.UNAVAILABLE
        )
        metrics.append(
            Metric(
                "servicing.pending_reboot.indicator_count",
                None,
                "count",
                ind_status,
                "winreg",
                "Unable to inspect any pending-reboot registry indicators",
            )
        )

    # 2. Resolution-aware 7-day Windows Update events (ID 19 Succeeded vs IDs 20,25 Failed)
    wu_events, wu_err = _query_windows_update_events()
    if wu_err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(wu_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Windows Update Event Log query failed: {wu_err}")
        metrics.append(
            Metric(
                "servicing.windows_update_failures.7d",
                None,
                "events",
                status,
                "eventlog:WindowsUpdateClient",
                f"Unable to read Windows Update events: {wu_err}",
            )
        )
    else:
        all_wu = wu_events or []
        wu_failures = [e for e in all_wu if isinstance(e, dict) and e.get("Id") in (20, 25)]
        wu_successes = [e for e in all_wu if isinstance(e, dict) and e.get("Id") == 19]

        fail_records: list[tuple[datetime, str, str, str]] = []
        for e in wu_failures:
            dt, raw = _parse_event_utc(e.get("TimeUtc"))
            if dt is not None:
                title = str(e.get("Title") or "").strip()
                fail_records.append((dt, raw, title, _extract_update_key(title)))

        succ_records: list[tuple[datetime, str, str, str]] = []
        for e in wu_successes:
            dt, raw = _parse_event_utc(e.get("TimeUtc"))
            if dt is not None:
                title = str(e.get("Title") or "").strip()
                succ_records.append((dt, raw, title, _extract_update_key(title)))

        latest_fail = max(fail_records, key=lambda rec: rec[0]) if fail_records else None
        latest_succ = max(succ_records, key=lambda rec: rec[0]) if succ_records else None

        wu_count = len(wu_failures)

        def _failure_is_resolved(fail_rec: tuple[datetime, str, str, str]) -> bool:
            f_dt, _f_raw, f_title, f_key = fail_rec
            f_is_def = _is_defender_definition_update(f_title)
            for s_dt, _s_raw, s_title, s_key in succ_records:
                if s_dt <= f_dt:
                    continue
                s_is_def = _is_defender_definition_update(s_title)
                # Routine Defender Security Intelligence definition updates never resolve non-Defender OS failures
                if s_is_def and not f_is_def:
                    continue
                if f_key and s_key:
                    if f_key == s_key:
                        return True
                    continue
                # Fallback when titles are absent (single failure followed by non-Defender success)
                if not f_key and not s_is_def and wu_count == 1:
                    return True
            return False

        is_resolved = (
            wu_count > 0
            and bool(fail_records)
            and latest_fail is not None
            and latest_succ is not None
            and all(_failure_is_resolved(rec) for rec in fail_records)
        )

        if is_resolved and latest_fail is not None and latest_succ is not None:
            metrics.append(
                Metric(
                    "servicing.windows_update_failures.7d",
                    wu_count,
                    "events",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"Resolved: {wu_count} failure(s) followed by successful update (Event ID 19) at {latest_succ[1]}",
                )
            )
            metrics.append(
                Metric(
                    "servicing.windows_update.resolved_at",
                    latest_succ[1],
                    "timestamp",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"Latest successful update after failure at {latest_fail[1]}",
                )
            )
            alerts.append(
                Alert(
                    alert_id="servicing.windows_update_resolved",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.INFO,
                    summary=f"{wu_count} earlier Windows Update failure(s) resolved by a later successful install",
                    evidence=(
                        f"eventlog:WindowsUpdateClient latest Event ID 19 ({latest_succ[1]}) "
                        f"> latest failure ({latest_fail[1]})"
                    ),
                    confidence="high",
                    fix_hint="No action required; Windows Update succeeded after the earlier failure.",
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="servicing.windows_update_resolved",
                )
            )
        else:
            has_newer_success = (
                wu_count > 0
                and latest_fail is not None
                and latest_succ is not None
                and latest_succ[0] > latest_fail[0]
            )
            if has_newer_success and latest_fail is not None and latest_succ is not None:
                wu_ev_status = MetricStatus.WARNING
                wu_reason = (
                    f"{wu_count} Windows Update failure event(s) in last 7 days — "
                    f"newer update(s) succeeded after last failure "
                    f"(last_failure={latest_fail[1]}, last_success={latest_succ[1]}); "
                    "verify Update History in case a specific KB is retrying"
                )
                metrics.append(
                    Metric(
                        "servicing.windows_update_failures.7d",
                        wu_count,
                        "events",
                        wu_ev_status,
                        "eventlog:WindowsUpdateClient",
                        wu_reason,
                    )
                )
                alerts.append(
                    Alert(
                        alert_id="servicing.windows_update_failures_7d",
                        category=AlertCategory.STABILITY,
                        severity=AlertSeverity.WARNING,
                        summary=(
                            f"{wu_count} Windows Update installation failure(s) in last 7 days "
                            "(newer update(s) succeeded after last failure)"
                        ),
                        evidence=(
                            f"eventlog:WindowsUpdateClient IDs=20,25 count={wu_count} "
                            f"last_failure={latest_fail[1]} last_success={latest_succ[1]} "
                            "(verify Update History in case a specific KB is retrying)"
                        ),
                        confidence="high",
                        fix_hint="Review Windows Update history (ms-settings:windowsupdate-history) manually.",
                        blast_radius=BlastRadius.SAFE,
                        dedup_key="servicing.windows_update_failures_7d",
                    )
                )
            else:
                wu_ev_status = (
                    MetricStatus.CRITICAL
                    if wu_count >= 5
                    else (MetricStatus.WARNING if wu_count > 0 else MetricStatus.HEALTHY)
                )
                fail_suffix = f" (last failure at {latest_fail[1]})" if latest_fail is not None else ""
                metrics.append(
                    Metric(
                        "servicing.windows_update_failures.7d",
                        wu_count,
                        "events",
                        wu_ev_status,
                        "eventlog:WindowsUpdateClient",
                        f"{wu_count} Windows Update failure event(s) in last 7 days{fail_suffix}" if wu_count else "",
                    )
                )
                if wu_count > 0:
                    alerts.append(
                        Alert(
                            alert_id="servicing.windows_update_failures_7d",
                            category=AlertCategory.STABILITY,
                            severity=AlertSeverity.CRITICAL if wu_count >= 5 else AlertSeverity.WARNING,
                            summary=f"{wu_count} Windows Update installation failure(s) in last 7 days",
                            evidence=(
                                f"eventlog:WindowsUpdateClient IDs=20,25 count={wu_count}"
                                + (f" last_failure={latest_fail[1]}" if latest_fail is not None else "")
                            ),
                            confidence="high",
                            fix_hint="Review Windows Update history (ms-settings:windowsupdate-history) manually.",
                            blast_radius=BlastRadius.SAFE,
                            dedup_key="servicing.windows_update_failures_7d",
                        )
                    )

    # 3. Structured 7-day CBS / Servicing error events
    cbs_events, cbs_err = _query_structured_events(
        log_name="Setup",
        provider="Microsoft-Windows-Servicing",
        extra_filter="Level=@(1,2);",
    )
    if cbs_err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(cbs_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"CBS/Servicing Event Log query failed: {cbs_err}")
        metrics.append(
            Metric(
                "servicing.cbs_errors.7d",
                None,
                "events",
                status,
                "eventlog:Setup",
                f"Unable to read CBS/Servicing events: {cbs_err}",
            )
        )
    else:
        cbs_count = len(cbs_events or [])
        cbs_ev_status = (
            MetricStatus.CRITICAL
            if cbs_count >= 5
            else (MetricStatus.WARNING if cbs_count > 0 else MetricStatus.HEALTHY)
        )
        metrics.append(
            Metric(
                "servicing.cbs_errors.7d",
                cbs_count,
                "events",
                cbs_ev_status,
                "eventlog:Setup",
                f"{cbs_count} CBS/Servicing error event(s) in last 7 days" if cbs_count else "",
            )
        )
        if cbs_count > 0:
            alerts.append(
                Alert(
                    alert_id="servicing.cbs_errors_7d",
                    category=AlertCategory.STABILITY,
                    severity=AlertSeverity.CRITICAL if cbs_count >= 5 else AlertSeverity.WARNING,
                    summary=f"{cbs_count} CBS/Servicing error event(s) in last 7 days",
                    evidence=f"eventlog:Setup Microsoft-Windows-Servicing Level=1,2 count={cbs_count}",
                    confidence="high",
                    fix_hint="Inspect CBS servicing logs and consider running `DISM /Online /Cleanup-Image /ScanHealth` manually (read-only scan).",
                    blast_radius=BlastRadius.NEEDS_ADMIN,
                    dedup_key="servicing.cbs_errors_7d",
                )
            )

    duration_ms = int((time.perf_counter() - started) * 1000)
    if errors and not metrics:
        module_status = ModuleStatus.ERROR
    elif errors or any(
        m.status in (MetricStatus.ERROR, MetricStatus.PERMISSION_DENIED) for m in metrics
    ):
        module_status = ModuleStatus.PARTIAL
    else:
        module_status = ModuleStatus.OK

    return CheckResult(
        module="os_servicing",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
