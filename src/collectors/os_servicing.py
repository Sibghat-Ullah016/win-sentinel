from __future__ import annotations

import time
import winreg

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


def _query_structured_events(log_name: str, provider: str, extra_filter: str) -> tuple[list[dict] | None, str | None]:
    cmd = (
        "$start = (Get-Date).AddDays(-7); "
        f"$filter = @{{ LogName='{log_name}'; ProviderName='{provider}'; {extra_filter} StartTime=$start }}; "
        "try { "
        "@(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) | ForEach-Object { "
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
        ind_status = MetricStatus.WARNING if indicator_count > 0 else MetricStatus.HEALTHY
        ind_reason = (
            f"{indicator_count} of {len(known_flags)} checked pending-reboot indicators active "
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
        if indicator_count > 0:
            alerts.append(
                Alert(
                    alert_id="servicing.pending_reboot_indicators",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.INFO,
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

    # 2. Structured 7-day Windows Update failure events (IDs 20, 25)
    wu_events, wu_err = _query_structured_events(
        log_name="System",
        provider="Microsoft-Windows-WindowsUpdateClient",
        extra_filter="Id=@(20,25);",
    )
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
                "eventlog:System",
                f"Unable to read Windows Update events: {wu_err}",
            )
        )
    else:
        wu_count = len(wu_events or [])
        wu_ev_status = (
            MetricStatus.CRITICAL
            if wu_count >= 5
            else (MetricStatus.WARNING if wu_count > 0 else MetricStatus.HEALTHY)
        )
        metrics.append(
            Metric(
                "servicing.windows_update_failures.7d",
                wu_count,
                "events",
                wu_ev_status,
                "eventlog:System",
                f"{wu_count} Windows Update failure event(s) in last 7 days" if wu_count else "",
            )
        )
        if wu_count > 0:
            alerts.append(
                Alert(
                    alert_id="servicing.windows_update_failures_7d",
                    category=AlertCategory.STABILITY,
                    severity=AlertSeverity.CRITICAL if wu_count >= 5 else AlertSeverity.WARNING,
                    summary=f"{wu_count} Windows Update installation failure(s) in last 7 days",
                    evidence=f"eventlog:System Microsoft-Windows-WindowsUpdateClient IDs=20,25 count={wu_count}",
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
