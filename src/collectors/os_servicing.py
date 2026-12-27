from __future__ import annotations

import hashlib
import re
import time
import winreg
from datetime import datetime, timedelta, timezone
from typing import Any

from src.collector_runner import is_access_denied_error, run_powershell_json
from src.collectors.powershell_batch import PowerShellBatchContext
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
from src.win_nav import format_settings_guidance

_CBS_REBOOT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
_WU_REBOOT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
_SESSION_MANAGER_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager"
_WINDOWS_CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_KB_RE = re.compile(r"\b(KB\d{6,8})\b", re.IGNORECASE)
_HEX_ERR_RE = re.compile(r"\b0x([0-9a-fA-F]{8})\b")
_SIGNED_INT_RE = re.compile(r"^-?\d+$")
_WIN10_LABEL_RE = re.compile(r"\bWindows\s+10\b", re.IGNORECASE)

WU_LOOKBACK_DAYS: int = 7
BENIGN_TRANSIENT_WU_CODES: dict[str, str] = {
    "0x80240016": "concurrent installation in progress (WU_E_INSTALL_NOT_ALLOWED)",
    "0x80073D02": "Microsoft Store app currently in use (ERROR_PACKAGES_IN_USE)",
}
BENIGN_OFFLINE_WU_CHECK_CODES: dict[str, str] = {
    "0x8024402C": "offline/DNS lookup failed during update check retry (WU_E_PT_WINHTTP_NAME_NOT_RESOLVED)",
    "0x80240438": "offline/network connectivity timeout during update check retry",
    "0x8024402F": "transient WinHTTP transfer interruption during update check retry (WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS)",
    "0x80072EE7": "offline/DNS host not resolved during update check retry (ERROR_INTERNET_NAME_NOT_RESOLVED)",
    "0x80072EFD": "offline/cannot connect to update server during update check retry (ERROR_INTERNET_CANNOT_CONNECT)",
    "0x80072EFE": "network connection aborted during update check retry (ERROR_INTERNET_CONNECTION_ABORTED)",
}
_DEFENDER_DEF_MARKERS = (
    "security intelligence update",
    "definition update for microsoft defender",
    "definition update for windows defender",
    "kb2267602",
)


def format_windows_os_label(
    product_name: str,
    current_build_number: str | int | None,
    display_version: str = "",
    ubr: int | str | None = None,
) -> str:
    """Format a human-readable Windows OS version label, correcting lagging Windows 10 ProductName on Win11 builds."""
    cleaned_product = " ".join(str(product_name or "").strip().split())
    build_str = str(current_build_number or "").strip()
    build_num: int | None = None
    if build_str and build_str.isdigit():
        build_num = int(build_str)

    if build_num is not None and build_num >= 22000:
        if cleaned_product:
            cleaned_product = _WIN10_LABEL_RE.sub("Windows 11", cleaned_product)
        else:
            cleaned_product = "Windows 11"
    elif not cleaned_product:
        cleaned_product = "Windows 10" if (build_num is not None and build_num >= 10240) else "Windows"

    parts: list[str] = [cleaned_product]
    disp = str(display_version or "").strip()
    if disp and disp.lower() not in cleaned_product.lower():
        parts.append(disp)

    ubr_str = str(ubr).strip() if ubr is not None else ""
    if build_str:
        full_build = f"{build_str}.{ubr_str}" if ubr_str.isdigit() else build_str
        parts.append(f"(Build {full_build})")
    return " ".join(parts)


def _read_os_version_info() -> tuple[str | None, MetricStatus, str]:
    """Read OS ProductName/Build/DisplayVersion/UBR from HKLM CurrentVersion and normalize Windows 11 labels."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _WINDOWS_CURRENT_VERSION_KEY,
            0,
            winreg.KEY_READ,
        ) as key:
            def _q(val_name: str) -> Any:
                try:
                    val, _ = winreg.QueryValueEx(key, val_name)
                    return val
                except FileNotFoundError:
                    return None

            product_name = str(_q("ProductName") or "")
            build_num = _q("CurrentBuildNumber") or _q("CurrentBuild")
            display_ver = str(_q("DisplayVersion") or _q("ReleaseId") or "")
            ubr = _q("UBR")
            label = format_windows_os_label(product_name, build_num, display_ver, ubr)
            return label, MetricStatus.HEALTHY, ""
    except PermissionError:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading Windows CurrentVersion registry key"
    except OSError as exc:
        return None, MetricStatus.UNAVAILABLE, f"Unable to read Windows CurrentVersion registry key: {exc}"


def _normalize_error_code(raw: Any) -> str:
    """Normalize hex or signed/unsigned 32-bit decimal HRESULT into uppercase 0xXXXXXXXX form."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        if raw == 0:
            return ""
        return f"0x{raw & 0xFFFFFFFF:08X}"
    text = str(raw).strip()
    if not text:
        return ""
    hex_match = _HEX_ERR_RE.search(text)
    if hex_match:
        return f"0x{hex_match.group(1).upper()}"
    if _SIGNED_INT_RE.match(text):
        val = int(text)
        if val == 0:
            return ""
        return f"0x{val & 0xFFFFFFFF:08X}"
    return ""


def _is_benign_transient_wu_failure(ev_id: int, error_code: str) -> bool:
    if not error_code:
        return False
    if error_code in BENIGN_TRANSIENT_WU_CODES:
        return True
    return ev_id == 25 and error_code in BENIGN_OFFLINE_WU_CHECK_CODES


def _describe_transient_wu_code(error_code: str) -> str:
    if error_code in BENIGN_TRANSIENT_WU_CODES:
        return BENIGN_TRANSIENT_WU_CODES[error_code]
    return BENIGN_OFFLINE_WU_CHECK_CODES.get(error_code, "benign transient retry")


def _describe_wu_failure_kind(
    actionable_failures: list[tuple[datetime, str, str, str, str, int]],
) -> tuple[str, str]:
    """Return `(human_label, ids_csv)` distinguishing Event ID 20 installs from Event ID 25 checks."""
    install_cnt = sum(1 for rec in actionable_failures if rec[5] == 20)
    check_cnt = sum(1 for rec in actionable_failures if rec[5] == 25)
    ids_csv = ",".join(str(ev_id) for ev_id in sorted({rec[5] for rec in actionable_failures}))
    if install_cnt > 0 and check_cnt == 0:
        return "Windows Update installation failure(s)", ids_csv
    if check_cnt > 0 and install_cnt == 0:
        return "Windows Update check failure(s)", ids_csv
    return f"Windows Update failure(s) ({install_cnt} install, {check_cnt} check)", ids_csv


def _compute_wu_failure_signature(
    failures: list[tuple[datetime, str, str, str, str, int]],
) -> str:
    """Return a deterministic short SHA-256 signature for active actionable Windows Update failures."""
    canonical = sorted(
        (update_key or title.lower(), error_code, raw_ts)
        for _dt, raw_ts, title, update_key, error_code, _ev_id in failures
    )
    payload = f"{len(failures)}|" + "|".join(f"{k}:{code}:{ts}" for k, code, ts in canonical)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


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
        f"$start = (Get-Date).AddDays(-{WU_LOOKBACK_DAYS}); "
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
        "$p0 = ''; $p1 = ''; "
        "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { $p0 = [string]$_.Properties[0].Value }; "
        "if ($_.Properties -and $_.Properties.Count -gt 1 -and $null -ne $_.Properties[1].Value) { $p1 = [string]$_.Properties[1].Value }; "
        "$title = ''; $errCode = ''; "
        "if ($_.Id -eq 19) { $title = $p0 } "
        "elseif ($p0 -match '^(?:-?\\d+|0x[0-9a-fA-F]{1,8})$') { $errCode = $p0; $title = $p1 } "
        "elseif ($p1 -match '^(?:-?\\d+|0x[0-9a-fA-F]{1,8})$') { $title = $p0; $errCode = $p1 } "
        "else { $title = $p0 }; "
        "[PSCustomObject]@{ Provider=$_.ProviderName; LogName=$_.LogName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); Title=$title; ErrorCode=$errCode } "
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


def collect_os_servicing(
    now_utc: datetime | None = None,
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
    """Run the read-only os_servicing collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    effective_now = (
        now_utc.astimezone(timezone.utc)
        if now_utc is not None
        else datetime.now(timezone.utc)
    )
    lookback_cutoff = effective_now - timedelta(days=WU_LOOKBACK_DAYS)
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    # 0. OS version / build labeling (prevents Windows 11 Build >= 22000 mislabeling as Windows 10)
    os_ver, os_status, os_reason = _read_os_version_info()
    metrics.append(
        Metric(
            "servicing.os.version",
            os_ver,
            "version",
            os_status,
            "winreg:CurrentVersion",
            os_reason,
        )
    )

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
                    fix_hint=f"Restart Windows manually when convenient and check {format_settings_guidance('ms-settings:windowsupdate')}.",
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
    if batch_context is not None and batch_context.has("os_windows_update_events"):
        if batch_context.is_ok("os_windows_update_events"):
            wu_events = batch_context.get("os_windows_update_events", expect_list=True)
            wu_err = None
        else:
            wu_events = None
            wu_err = batch_context.error("os_windows_update_events")
    else:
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
        fail_records: list[tuple[datetime, str, str, str, str, int]] = []
        succ_records: list[tuple[datetime, str, str, str]] = []
        seen_event_keys: set[tuple[int, int, str, str]] = set()

        for e in all_wu:
            if not isinstance(e, dict):
                continue
            ev_id = e.get("Id")
            if ev_id not in (19, 20, 25):
                continue
            dt, raw = _parse_event_utc(e.get("TimeUtc"))
            if dt is None or dt < lookback_cutoff:
                continue

            raw_title = str(e.get("Title") or "").strip()
            norm_err = _normalize_error_code(e.get("ErrorCode"))
            if ev_id in (20, 25) and not norm_err and raw_title:
                # Legacy payload fallback: Properties[0] HRESULT captured as Title
                inferred_err = _normalize_error_code(raw_title)
                if inferred_err and (_SIGNED_INT_RE.match(raw_title) or _HEX_ERR_RE.fullmatch(raw_title)):
                    norm_err = inferred_err
                    raw_title = ""

            update_key = _extract_update_key(raw_title)
            dedup_sig = (int(ev_id), int(dt.timestamp()), norm_err, update_key)
            if dedup_sig in seen_event_keys:
                continue
            seen_event_keys.add(dedup_sig)

            if ev_id == 19:
                succ_records.append((dt, raw, raw_title, update_key))
            else:
                fail_records.append((dt, raw, raw_title, update_key, norm_err, int(ev_id)))

        transient_failures: list[tuple[datetime, str, str, str, str, int]] = []
        non_transient_failures: list[tuple[datetime, str, str, str, str, int]] = []
        for rec in fail_records:
            if _is_benign_transient_wu_failure(rec[5], rec[4]):
                transient_failures.append(rec)
            else:
                non_transient_failures.append(rec)

        total_fail_count = len(non_transient_failures)
        latest_succ = max(succ_records, key=lambda rec: rec[0]) if succ_records else None

        def _failure_is_superseded(fail_rec: tuple[datetime, str, str, str, str, int]) -> bool:
            f_dt, _f_raw, f_title, f_key, _f_err, _f_id = fail_rec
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
                if not f_key and not s_is_def and total_fail_count == 1:
                    return True
            return False

        superseded_failures: list[tuple[datetime, str, str, str, str, int]] = []
        actionable_failures: list[tuple[datetime, str, str, str, str, int]] = []
        for rec in non_transient_failures:
            if _failure_is_superseded(rec):
                superseded_failures.append(rec)
            else:
                actionable_failures.append(rec)

        if transient_failures:
            transient_codes = sorted({rec[4] for rec in transient_failures})
            code_details = "; ".join(
                f"{code}: {_describe_transient_wu_code(code)}" for code in transient_codes
            )
            metrics.append(
                Metric(
                    "servicing.windows_update_transient.7d",
                    len(transient_failures),
                    "events",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"{len(transient_failures)} benign transient Windows Update event(s) in last {WU_LOOKBACK_DAYS} days "
                    f"excluded from actionable alarms ({code_details})",
                )
            )

        actionable_count = len(actionable_failures)
        latest_actionable_fail = (
            max(actionable_failures, key=lambda rec: rec[0]) if actionable_failures else None
        )
        latest_superseded_fail = (
            max(superseded_failures, key=lambda rec: rec[0]) if superseded_failures else None
        )

        excluded_notes: list[str] = []
        if superseded_failures:
            excluded_notes.append(f"{len(superseded_failures)} superseded failure(s) excluded")
        if transient_failures:
            t_codes_csv = ", ".join(sorted({rec[4] for rec in transient_failures}))
            excluded_notes.append(
                f"{len(transient_failures)} benign transient event(s) excluded ({t_codes_csv})"
            )
        excluded_suffix = f" ({'; '.join(excluded_notes)})" if excluded_notes else ""

        if actionable_count == 0 and superseded_failures and latest_superseded_fail is not None and latest_succ is not None:
            metrics.append(
                Metric(
                    "servicing.windows_update_failures.7d",
                    0,
                    "events",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"Resolved: {len(superseded_failures)} failure(s) superseded by successful update (Event ID 19) at {latest_succ[1]}{excluded_suffix}",
                )
            )
            metrics.append(
                Metric(
                    "servicing.windows_update.resolved_at",
                    latest_succ[1],
                    "timestamp",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"Latest successful update after failure at {latest_superseded_fail[1]}",
                )
            )
            alerts.append(
                Alert(
                    alert_id="servicing.windows_update_resolved",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.INFO,
                    summary=f"{len(superseded_failures)} earlier Windows Update failure(s) resolved by a later successful install",
                    evidence=(
                        f"eventlog:WindowsUpdateClient latest Event ID 19 ({latest_succ[1]}) "
                        f"> latest failure ({latest_superseded_fail[1]})"
                    ),
                    confidence="high",
                    fix_hint="No action required; Windows Update succeeded after the earlier failure.",
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="servicing.windows_update_resolved",
                )
            )
        elif actionable_count == 0:
            metrics.append(
                Metric(
                    "servicing.windows_update_failures.7d",
                    0,
                    "events",
                    MetricStatus.HEALTHY,
                    "eventlog:WindowsUpdateClient",
                    f"0 actionable OS update failures in last {WU_LOOKBACK_DAYS} days{excluded_suffix}"
                    if excluded_notes
                    else "",
                )
            )
        else:
            wu_signature = _compute_wu_failure_signature(actionable_failures)
            failure_kind_label, failure_ids_csv = _describe_wu_failure_kind(actionable_failures)
            has_newer_success = (
                latest_actionable_fail is not None
                and latest_succ is not None
                and latest_succ[0] > latest_actionable_fail[0]
            )
            if has_newer_success and latest_actionable_fail is not None and latest_succ is not None:
                wu_ev_status = MetricStatus.WARNING
                wu_reason = (
                    f"{actionable_count} {failure_kind_label} in last {WU_LOOKBACK_DAYS} days — "
                    f"newer update(s) succeeded after last failure "
                    f"(last_failure={latest_actionable_fail[1]}, last_success={latest_succ[1]}); "
                    f"verify Update History in case a specific KB is retrying{excluded_suffix}"
                )
                metrics.append(
                    Metric(
                        "servicing.windows_update_failures.7d",
                        actionable_count,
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
                            f"{actionable_count} {failure_kind_label} in last {WU_LOOKBACK_DAYS} days "
                            "(newer update(s) succeeded after last failure)"
                        ),
                        evidence=(
                            f"eventlog:WindowsUpdateClient IDs={failure_ids_csv} count={actionable_count} "
                            f"last_failure={latest_actionable_fail[1]} last_success={latest_succ[1]} "
                            f"signature={wu_signature} "
                            "(verify Update History in case a specific KB is retrying)"
                        ),
                        confidence="high",
                        fix_hint=f"Review {format_settings_guidance('ms-settings:windowsupdate-history')} manually.",
                        blast_radius=BlastRadius.SAFE,
                        dedup_key="servicing.windows_update_failures_7d",
                    )
                )
            else:
                wu_ev_status = (
                    MetricStatus.CRITICAL
                    if actionable_count >= 5
                    else MetricStatus.WARNING
                )
                fail_suffix = (
                    f" (last failure at {latest_actionable_fail[1]})"
                    if latest_actionable_fail is not None
                    else ""
                )
                metrics.append(
                    Metric(
                        "servicing.windows_update_failures.7d",
                        actionable_count,
                        "events",
                        wu_ev_status,
                        "eventlog:WindowsUpdateClient",
                        f"{actionable_count} {failure_kind_label} in last {WU_LOOKBACK_DAYS} days{fail_suffix}{excluded_suffix}",
                    )
                )
                alerts.append(
                    Alert(
                        alert_id="servicing.windows_update_failures_7d",
                        category=AlertCategory.STABILITY,
                        severity=AlertSeverity.CRITICAL if actionable_count >= 5 else AlertSeverity.WARNING,
                        summary=f"{actionable_count} {failure_kind_label} in last {WU_LOOKBACK_DAYS} days",
                        evidence=(
                            f"eventlog:WindowsUpdateClient IDs={failure_ids_csv} count={actionable_count}"
                            + (
                                f" last_failure={latest_actionable_fail[1]}"
                                if latest_actionable_fail is not None
                                else ""
                            )
                            + f" signature={wu_signature}"
                        ),
                        confidence="high",
                        fix_hint=f"Review {format_settings_guidance('ms-settings:windowsupdate-history')} manually.",
                        blast_radius=BlastRadius.SAFE,
                        dedup_key="servicing.windows_update_failures_7d",
                    )
                )

    # 3. Structured 7-day CBS / Servicing error events
    if batch_context is not None and batch_context.has("os_cbs_events"):
        if batch_context.is_ok("os_cbs_events"):
            cbs_events = batch_context.get("os_cbs_events", expect_list=True)
            cbs_err = None
        else:
            cbs_events = None
            cbs_err = batch_context.error("os_cbs_events")
    else:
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
