from __future__ import annotations

from datetime import timedelta
import re
import time
import winreg
from pathlib import PureWindowsPath
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_powershell_json, run_command_text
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
from src.utils import get_powercfg_exe, parse_iso_utc
from src.win_nav import format_settings_guidance, format_tool_guidance

_FAST_STARTUP_SUBKEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
_GUID_RE = re.compile(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})")
_HEX_INDEX_RE = re.compile(r"0x([0-9a-fA-F]{8})")

_ASPM_LABELS: dict[int, str] = {
    0: "off",
    1: "moderate",
    2: "maximum",
}

_GPU_PROVIDERS = frozenset({"display", "amdwddmg", "nvlddmkm", "igfx", "igfxn", "amdkmdag"})
_AUDIO_PROVIDERS = frozenset(
    {"audiosrv", "audioendpointbuilder", "hdaudbus", "intcazaudaddservice", "rtkvhd64"}
)
_STORAGE_PROVIDERS = frozenset({"disk", "storahci", "stornvme"})
_BOOT_TYPE_LABELS: dict[int, str] = {
    0: "full_restart",
    1: "hybrid_fast_startup",
    2: "resume",
}
_WIFI_HARD_FAILURE_IDS: frozenset[int] = frozenset({8002, 11002})
_WIFI_WARNING_TOTAL: int = 40
_WIFI_WARNING_HARD: int = 15
_WIFI_BENIGN_8003_MARKERS: tuple[str, ...] = (
    "user initiated",
    "disconnected by the user",
    "disconnected by user",
    "wants to establish a new connection",
    "temporary-disconnect request",
)
_WIFI_BENIGN_8002_MARKERS: tuple[str, ...] = (
    "no connectable access point was visible",
)
_BUGCHECK_HEX_RE = re.compile(r"0x[0-9a-fA-F]{1,8}")
_BSOD_UNCERTAINTY_NOTE = (
    "Possible correlation only (not 100% certain; binary .dmp crash dumps are not parsed)."
)


def _read_fast_startup() -> tuple[bool | None, MetricStatus, str]:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _FAST_STARTUP_SUBKEY,
            0,
            winreg.KEY_READ,
        ) as key:
            val, _ = winreg.QueryValueEx(key, "HiberbootEnabled")
            return bool(val), MetricStatus.HEALTHY, "Configuration observation (not a hardware fault)"
    except FileNotFoundError:
        return None, MetricStatus.UNAVAILABLE, "HiberbootEnabled registry value not found"
    except PermissionError:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading HiberbootEnabled"
    except OSError as exc:
        return None, MetricStatus.UNAVAILABLE, f"Unable to read HiberbootEnabled: {exc}"


def _collect_power_config() -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    # Active power plan (parse invariant GUID, never rely on localized label text alone)
    scheme_out, scheme_err = run_command_text([get_powercfg_exe(), "/getactivescheme"])
    if scheme_err is not None or scheme_out is None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(scheme_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"powercfg /getactivescheme failed: {scheme_err}")
        metrics.append(
            Metric(
                "power.active_plan",
                None,
                "guid",
                status,
                "powercfg",
                f"Unable to read active power plan: {scheme_err}",
            )
        )
    else:
        guid_match = _GUID_RE.search(scheme_out)
        paren_match = re.search(r"\(([^)]+)\)", scheme_out)
        guid = guid_match.group(1).lower() if guid_match else ""
        friendly = paren_match.group(1).strip() if paren_match else ""
        display = f"{friendly} ({guid})" if (friendly and guid) else (guid or scheme_out.strip())
        metrics.append(
            Metric(
                "power.active_plan",
                display or None,
                "scheme",
                MetricStatus.HEALTHY if display else MetricStatus.UNAVAILABLE,
                "powercfg",
                "Configuration observation",
            )
        )

    # Fast Startup (HiberbootEnabled)
    fs_val, fs_status, fs_reason = _read_fast_startup()
    metrics.append(
        Metric(
            "power.fast_startup.enabled",
            fs_val,
            "bool",
            fs_status,
            "winreg:HiberbootEnabled",
            fs_reason,
        )
    )

    # PCIe ASPM (AC and DC) via hex setting indices (locale-independent)
    aspm_out, aspm_err = run_command_text(
        [get_powercfg_exe(), "/q", "SCHEME_CURRENT", "SUB_PCIEXPRESS", "ASPM"]
    )
    if aspm_err is not None or aspm_out is None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(aspm_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"powercfg ASPM query failed: {aspm_err}")
        metrics.extend(
            [
                Metric("power.pcie_aspm.ac", None, "mode", status, "powercfg", f"ASPM unavailable: {aspm_err}"),
                Metric("power.pcie_aspm.dc", None, "mode", status, "powercfg", f"ASPM unavailable: {aspm_err}"),
            ]
        )
    else:
        hex_values = [int(m.group(1), 16) for m in _HEX_INDEX_RE.finditer(aspm_out)]
        # powercfg /q lists Current AC Index then Current DC Index as the final two 0xXXXXXXXX values
        if len(hex_values) >= 2:
            ac_idx, dc_idx = hex_values[-2], hex_values[-1]
            ac_label = _ASPM_LABELS.get(ac_idx, f"index_{ac_idx}")
            dc_label = _ASPM_LABELS.get(dc_idx, f"index_{dc_idx}")
            metrics.extend(
                [
                    Metric("power.pcie_aspm.ac", ac_label, "mode", MetricStatus.HEALTHY, "powercfg", "Configuration observation"),
                    Metric("power.pcie_aspm.dc", dc_label, "mode", MetricStatus.HEALTHY, "powercfg", "Configuration observation"),
                ]
            )
        else:
            metrics.extend(
                [
                    Metric("power.pcie_aspm.ac", None, "mode", MetricStatus.UNAVAILABLE, "powercfg", "ASPM AC index not exposed"),
                    Metric("power.pcie_aspm.dc", None, "mode", MetricStatus.UNAVAILABLE, "powercfg", "ASPM DC index not exposed"),
                ]
            )

    # Uptime observation (NEVER penalize > 7 days as hardware failure)
    try:
        uptime_days = round(max(0.0, (time.time() - psutil.boot_time()) / 86400.0), 2)
        metrics.append(
            Metric(
                "power.uptime.days",
                uptime_days,
                "days",
                MetricStatus.HEALTHY,
                "psutil",
                "Uptime since last kernel boot (configuration observation only; >7 days is not a hardware fault)",
            )
        )
        if uptime_days > 7.0:
            alerts.append(
                Alert(
                    alert_id="power.uptime_over_7_days",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.INFO,
                    summary=f"System uptime is {uptime_days:.1f} days since last full restart",
                    evidence=f"psutil.boot_time(): uptime_days={uptime_days:.2f} (configuration observation only; not a hardware failure)",
                    confidence="high",
                    fix_hint="Perform a manual Restart (not Shutdown with Fast Startup) when convenient to apply pending kernel updates.",
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="power.uptime_over_7_days",
                )
            )
    except OSError as exc:
        errors.append(f"psutil.boot_time failed: {exc}")
        metrics.append(
            Metric("power.uptime.days", None, "days", MetricStatus.ERROR, "psutil", str(exc))
        )

    return metrics, alerts, errors


def _build_power_stability_event_cmd() -> str:
    target_providers = (
        "'Microsoft-Windows-WHEA-Logger',"
        "'Display','amdwddmg','nvlddmkm','igfx','igfxn','amdkmdag',"
        "'Audiosrv','AudioEndpointBuilder','HDAudBus','IntcAzAudAddService','RTKVHD64',"
        "'disk','storahci','stornvme'"
    )
    # Never pass unverified vendor provider names in FilterHashtable (Windows throws if a provider
    # such as nvlddmkm is absent on an AMD/Intel machine). Filter by System + Level 1..3 first,
    # group by provider with per-provider -First 50 cap (preventing noisy audio/storage events from
    # starving Kernel-Power 41 or WHEA), and also capture Kernel-Boot Event ID 27 boot type plus
    # bounded BSOD/update/service correlation and WLAN-AutoConfig disconnect metadata.
    return (
        "$since = (Get-Date).AddDays(-7); "
        "$corrSince = (Get-Date).AddDays(-9); "
        f"$targets = @({target_providers}); "
        "$filter = @{ LogName='System'; Level=@(1,2,3); StartTime=$since }; "
        "$eventsOut = @(); "
        "try { "
        "$matched = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Where-Object { "
        "($_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41) "
        "-or ($targets -contains $_.ProviderName) "
        "}); "
        "if ($matched.Count -gt 0) { "
        "$eventsOut = @($matched | Group-Object ProviderName | ForEach-Object { "
        "$_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 50 "
        "} | Sort-Object TimeCreated -Descending | ForEach-Object { "
        "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; Level=$_.Level; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o') } "
        "}) } "
        "} catch { "
        "if ($_.FullyQualifiedErrorId -ne 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') { throw } }; "
        "$bootType = $null; "
        "try { "
        "$bootEv = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=27 } -MaxEvents 20 -ErrorAction Stop "
        "| Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-Boot' } | Select-Object -First 1; "
        "if ($bootEv -and $bootEv.Properties -and $bootEv.Properties.Count -gt 0 -and $null -ne $bootEv.Properties[0].Value) { "
        "$bootType = $bootEv.Properties[0].Value } "
        "} catch {}; "
        "$crashEvents = @(); "
        "try { "
        "$crashRaw = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(1001,41,6008); StartTime=$since } -MaxEvents 120 -ErrorAction Stop "
        "| Where-Object { "
        "($_.Id -eq 1001 -and ($_.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting' -or $_.ProviderName -eq 'BugCheck')) "
        "-or ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') "
        "-or ($_.Id -eq 6008 -and $_.ProviderName -eq 'EventLog') "
        "} | Sort-Object TimeCreated -Descending | Select-Object -First 50); "
        "$crashEvents = @($crashRaw | ForEach-Object { "
        "$bc = ''; $detail = ''; "
        "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { "
        "$bcStr = [string]$_.Properties[0].Value; "
        "$bc = if ($bcStr.Length -gt 200) { $bcStr.Substring(0, 200) } else { $bcStr } }; "
        "if ($_.Id -in @(1001,6008) -and $_.Message) { "
        "$firstLine = ([string]$_.Message -split '[\\r\\n]+')[0].Trim(); "
        "$detail = if ($firstLine.Length -gt 200) { $firstLine.Substring(0, 200) } else { $firstLine } }; "
        "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); BugcheckCode=$bc; Detail=$detail } "
        "}) "
        "} catch { "
        "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { } }; "
        "$recentUpdates = @(); "
        "$updLogs = @('Microsoft-Windows-WindowsUpdateClient/Operational', 'System'); "
        "$updRaw = @(); "
        "foreach ($uLog in $updLogs) { "
        "try { "
        "$updRaw += @(Get-WinEvent -FilterHashtable @{ LogName=$uLog; Id=19; StartTime=$corrSince } -MaxEvents 40 -ErrorAction Stop "
        "| Where-Object { $_.ProviderName -eq 'Microsoft-Windows-WindowsUpdateClient' }) "
        "} catch { "
        "$uFqid = $_.FullyQualifiedErrorId; "
        "if ($uFqid -like 'NoMatchingEventsFound,*' -or $uFqid -like 'EventLogNotFoundException,*') { continue } } }; "
        "if ($updRaw.Count -gt 0) { "
        "$recentUpdates = @($updRaw | Sort-Object TimeCreated -Descending | Select-Object -First 40 | ForEach-Object { "
        "$uTitle = ''; "
        "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { "
        "$tStr = [string]$_.Properties[0].Value; "
        "$uTitle = if ($tStr.Length -gt 180) { $tStr.Substring(0, 180) } else { $tStr } }; "
        "[PSCustomObject]@{ TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); Title=$uTitle } "
        "}) }; "
        "$recentServices = @(); "
        "try { "
        "$svcRaw = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$corrSince } -MaxEvents 60 -ErrorAction Stop "
        "| Where-Object { $_.ProviderName -eq 'Service Control Manager' } "
        "| Sort-Object TimeCreated -Descending | Select-Object -First 40); "
        "$recentServices = @($svcRaw | ForEach-Object { "
        "$sn = ''; $ip = ''; $st = ''; "
        "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { $sn = [string]$_.Properties[0].Value }; "
        "if ($_.Properties -and $_.Properties.Count -gt 1 -and $null -ne $_.Properties[1].Value) { $ip = [string]$_.Properties[1].Value }; "
        "if ($_.Properties -and $_.Properties.Count -gt 2 -and $null -ne $_.Properties[2].Value) { $st = [string]$_.Properties[2].Value }; "
        "[PSCustomObject]@{ TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); ServiceName=$sn; ImagePath=$ip; ServiceType=$st } "
        "}) "
        "} catch { "
        "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { } }; "
        "$wifiEvents = @(); $wifiErr = $null; "
        "try { "
        "$wRaw = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=@(8002,8003,11002); StartTime=$since } -MaxEvents 100 -ErrorAction Stop "
        "| Sort-Object TimeCreated -Descending); "
        "$wifiEvents = @($wRaw | ForEach-Object { "
        "$rc = ''; $rt = ''; "
        "try { "
        "$xml = [xml]$_.ToXml(); "
        "foreach ($nd in $xml.Event.EventData.Data) { "
        "if ($nd.Name -eq 'ReasonCode' -and $nd.'#text') { $rc = [string]$nd.'#text' } "
        "elseif (($nd.Name -eq 'FailureReason' -or $nd.Name -eq 'Reason') -and $nd.'#text' -and -not $rt) { "
        "$rStr = [string]$nd.'#text'; "
        "$rt = if ($rStr.Length -gt 160) { $rStr.Substring(0, 160) } else { $rStr } } } "
        "} catch {}; "
        "[PSCustomObject]@{ Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); ReasonCode=$rc; ReasonText=$rt } "
        "}) "
        "} catch { "
        "$wFqid = [string]$_.FullyQualifiedErrorId; "
        "$wMsg = [string]$_.Exception.Message; "
        "if ($wFqid -like 'NoMatchingEventsFound,*') { $wifiEvents = @() } "
        "elseif ($wFqid -match 'UnauthorizedAccess|PermissionDenied' -or $wMsg -match 'unauthorized|access is denied') { $wifiErr = 'permission_denied' } "
        "else { $wifiErr = 'log_unavailable' } }; "
        "[PSCustomObject]@{ Events=$eventsOut; LastBootType=$bootType; CrashEvents=$crashEvents; RecentUpdates=$recentUpdates; RecentServices=$recentServices; WifiEvents=$wifiEvents; WifiError=$wifiErr } "
        "| ConvertTo-Json -Depth 4 -Compress"
    )


def _fetch_power_stability_payload(
    batch_context: PowerShellBatchContext | None = None,
) -> tuple[Any, str | None]:
    if batch_context is not None and batch_context.has("power_stability_events"):
        if batch_context.is_ok("power_stability_events"):
            return batch_context.get("power_stability_events", expect_list=False), None
        return None, batch_context.error("power_stability_events")
    return run_powershell_json(_build_power_stability_event_cmd(), expect_list=False)


def _as_dict_list(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _format_bugcheck_code(raw_code: Any) -> str:
    if raw_code is None or isinstance(raw_code, bool):
        return ""
    if isinstance(raw_code, int):
        if raw_code == 0:
            return ""
        return f"0x{raw_code & 0xFFFFFFFF:08x}"
    text = str(raw_code).strip()
    if not text:
        return ""
    m = _BUGCHECK_HEX_RE.search(text)
    if m:
        return m.group(0).lower()
    if text.isdigit():
        val = int(text)
        if val == 0:
            return ""
        return f"0x{val & 0xFFFFFFFF:08x}"
    return text[:80]


def _safe_basename(raw_path: str) -> str:
    cleaned = str(raw_path or "").strip().strip('"')
    if not cleaned:
        return ""
    # Strip trailing arguments only when an exe/sys extension appears
    lowered = cleaned.lower()
    for ext in (".sys", ".exe", ".dll"):
        idx = lowered.find(ext)
        if idx != -1:
            cleaned = cleaned[: idx + len(ext)]
            break
    return PureWindowsPath(cleaned).name


def correlate_bsod_events(
    crash_events: list[dict[str, Any]],
    recent_updates: list[dict[str, Any]],
    recent_services: list[dict[str, Any]],
    *,
    window_hours: int = 48,
) -> dict[str, Any]:
    """Correlate BSOD/unexpected-shutdown events with prior updates or driver/service installs.

    Never parses binary .dmp files and never claims 100% certainty.
    """
    from src.reporter import redact_text

    window = timedelta(hours=max(1, window_hours))
    bugchecks: list[str] = []
    crash_timestamps = []
    unexpected_6008_count = 0

    for ev in crash_events:
        if not isinstance(ev, dict):
            continue
        ev_id = ev.get("Id")
        prov = str(ev.get("Provider") or "").strip().lower()
        ev_dt = parse_iso_utc(ev.get("TimeUtc"))
        if ev_dt is not None and (ev_id in (1001, 41, 6008)):
            crash_timestamps.append(ev_dt)

        if ev_id == 1001 and ("wer-systemerrorreporting" in prov or prov == "bugcheck"):
            code = _format_bugcheck_code(ev.get("BugcheckCode"))
            detail = redact_text(str(ev.get("Detail") or "").strip()[:180])
            label_parts = [p for p in (code, detail) if p and (not code or p == code or code not in p.lower())]
            label = " ".join(label_parts).strip() or "Bugcheck Event 1001"
            ts_label = ev.get("TimeUtc") or "unknown"
            bugchecks.append(redact_text(f"{label} at {ts_label}"))
        elif ev_id == 6008:
            unexpected_6008_count += 1

    correlated_updates: list[str] = []
    seen_updates: set[str] = set()
    for upd in recent_updates:
        if not isinstance(upd, dict):
            continue
        upd_dt = parse_iso_utc(upd.get("TimeUtc"))
        if upd_dt is None or not crash_timestamps:
            continue
        min_delta: timedelta | None = None
        for c_dt in crash_timestamps:
            delta = c_dt - upd_dt
            if timedelta(0) <= delta <= window:
                if min_delta is None or delta < min_delta:
                    min_delta = delta
        if min_delta is not None:
            title = redact_text(str(upd.get("Title") or "Windows Update").strip()[:120])
            dedup = title.lower()
            if dedup not in seen_updates:
                seen_updates.add(dedup)
                hrs = max(0.1, round(min_delta.total_seconds() / 3600.0, 1))
                correlated_updates.append(f"Update '{title}' installed ~{hrs}h before crash")

    correlated_services: list[str] = []
    seen_services: set[str] = set()
    for svc in recent_services:
        if not isinstance(svc, dict):
            continue
        svc_dt = parse_iso_utc(svc.get("TimeUtc"))
        if svc_dt is None or not crash_timestamps:
            continue
        min_delta = None
        for c_dt in crash_timestamps:
            delta = c_dt - svc_dt
            if timedelta(0) <= delta <= window:
                if min_delta is None or delta < min_delta:
                    min_delta = delta
        if min_delta is not None:
            svc_name = redact_text(str(svc.get("ServiceName") or "Unnamed service").strip()[:80])
            img_base = redact_text(_safe_basename(str(svc.get("ImagePath") or "")))
            svc_type = str(svc.get("ServiceType") or "").strip().lower()
            kind = "driver" if "driver" in svc_type else "service"
            dedup = svc_name.lower()
            if dedup not in seen_services:
                seen_services.add(dedup)
                hrs = max(0.1, round(min_delta.total_seconds() / 3600.0, 1))
                detail_img = f" ({img_base})" if img_base else ""
                correlated_services.append(f"New {kind} '{svc_name}'{detail_img} installed ~{hrs}h before crash")

    hints = correlated_updates + correlated_services
    return {
        "bsod_count": len(bugchecks),
        "unexpected_6008_count": unexpected_6008_count,
        "correlated_changes_count": len(hints),
        "bugchecks": bugchecks[:5],
        "hints": hints[:6],
        "uncertainty_note": _BSOD_UNCERTAINTY_NOTE,
    }


def _collect_bsod_correlation(
    raw_payload: Any,
    err: str | None = None,
) -> tuple[list[Metric], list[Alert]]:
    if err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(err)
            else MetricStatus.UNAVAILABLE
        )
        return (
            [
                Metric("stability.bsod_bugchecks.7d", None, "events", status, "eventlog:System", f"Unable to read crash events: {err}"),
                Metric("stability.unexpected_shutdown_6008.7d", None, "events", status, "eventlog:System", f"Unable to read Event 6008: {err}"),
                Metric("stability.crash_correlated_changes.7d", None, "events", status, "eventlog:System", f"Unable to correlate changes: {err}"),
            ],
            [],
        )

    if isinstance(raw_payload, dict):
        crash_events = _as_dict_list(raw_payload.get("CrashEvents"))
        recent_updates = _as_dict_list(raw_payload.get("RecentUpdates"))
        recent_services = _as_dict_list(raw_payload.get("RecentServices"))
    else:
        crash_events = []
        recent_updates = []
        recent_services = []

    corr = correlate_bsod_events(crash_events, recent_updates, recent_services, window_hours=48)
    bsod_count = corr["bsod_count"]
    ev6008_count = corr["unexpected_6008_count"]
    corr_count = corr["correlated_changes_count"]

    bsod_status = (
        MetricStatus.CRITICAL
        if bsod_count >= 3
        else (MetricStatus.WARNING if bsod_count > 0 else MetricStatus.HEALTHY)
    )
    ev6008_status = MetricStatus.WARNING if ev6008_count > 0 else MetricStatus.HEALTHY
    corr_status = MetricStatus.WARNING if corr_count > 0 else MetricStatus.HEALTHY

    metrics = [
        Metric(
            "stability.bsod_bugchecks.7d",
            bsod_count,
            "events",
            bsod_status,
            "eventlog:System",
            f"{bsod_count} bugcheck event(s) (WER 1001) in last 7 days; {_BSOD_UNCERTAINTY_NOTE}"
            if bsod_count
            else "",
        ),
        Metric(
            "stability.unexpected_shutdown_6008.7d",
            ev6008_count,
            "events",
            ev6008_status,
            "eventlog:System",
            f"{ev6008_count} unexpected shutdown record(s) (EventLog 6008) in last 7 days"
            if ev6008_count
            else "",
        ),
        Metric(
            "stability.crash_correlated_changes.7d",
            corr_count,
            "events",
            corr_status,
            "eventlog:System",
            f"{corr_count} update/driver install(s) within 48h prior to crash"
            if corr_count
            else "",
        ),
    ]

    alerts: list[Alert] = []
    if bsod_count > 0 or corr_count > 0:
        from src.reporter import redact_text

        severity = AlertSeverity.CRITICAL if bsod_count >= 3 else AlertSeverity.WARNING
        ev_parts: list[str] = []
        if corr["bugchecks"]:
            ev_parts.append("Bugchecks: " + "; ".join(corr["bugchecks"][:3]))
        if corr["hints"]:
            ev_parts.append("48h prior changes: " + "; ".join(corr["hints"][:4]))
        ev_parts.append(_BSOD_UNCERTAINTY_NOTE)
        evidence_text = redact_text(" | ".join(ev_parts))
        summary = (
            f"{bsod_count} BSOD/bugcheck event(s) in last 7 days"
            + (f" ({corr_count} correlated change(s) within 48h prior)" if corr_count else "")
        )
        alerts.append(
            Alert(
                alert_id="stability.bsod_crash_correlation",
                category=AlertCategory.STABILITY,
                severity=severity,
                summary=redact_text(summary),
                evidence=evidence_text,
                confidence="medium",
                fix_hint=(
                    f"Inspect Event IDs 1001, 41, 6008, 19, and 7045 in "
                    f"{format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                    "to review timestamps before rolling back any update or driver."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key="stability.bsod_crash_correlation",
            )
        )
    return metrics, alerts


def _collect_wifi_instability(
    raw_payload: Any,
    err: str | None = None,
) -> tuple[list[Metric], list[Alert]]:
    if err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(err)
            else MetricStatus.UNAVAILABLE
        )
        return (
            [
                Metric(
                    "stability.wifi_disconnects.7d",
                    None,
                    "events",
                    status,
                    "eventlog:WLAN-AutoConfig",
                    f"Unable to read WLAN-AutoConfig events: {err}",
                )
            ],
            [],
        )

    if not isinstance(raw_payload, dict):
        return (
            [
                Metric(
                    "stability.wifi_disconnects.7d",
                    0,
                    "events",
                    MetricStatus.HEALTHY,
                    "eventlog:WLAN-AutoConfig",
                    "",
                )
            ],
            [],
        )

    wifi_err = str(raw_payload.get("WifiError") or "").strip().lower()
    if wifi_err == "permission_denied":
        return (
            [
                Metric(
                    "stability.wifi_disconnects.7d",
                    None,
                    "events",
                    MetricStatus.PERMISSION_DENIED,
                    "eventlog:WLAN-AutoConfig",
                    "Access denied reading WLAN-AutoConfig/Operational event log",
                )
            ],
            [],
        )
    if wifi_err == "log_unavailable":
        return (
            [
                Metric(
                    "stability.wifi_disconnects.7d",
                    None,
                    "events",
                    MetricStatus.UNAVAILABLE,
                    "eventlog:WLAN-AutoConfig",
                    "WLAN-AutoConfig/Operational log unavailable on this system",
                )
            ],
            [],
        )

    raw_wifi = _as_dict_list(raw_payload.get("WifiEvents"))
    actionable: list[dict[str, Any]] = []
    hard_failure_count = 0
    reason_counts: dict[str, int] = {}

    for ev in raw_wifi:
        ev_id = ev.get("Id")
        if ev_id not in (8002, 8003, 11002):
            continue
        reason_code = str(ev.get("ReasonCode") or "").strip()
        reason_text = str(ev.get("ReasonText") or "").strip()
        rt_low = reason_text.lower()
        # Filter benign disconnects and visibility misses to prevent false positives
        if ev_id == 8003 and (
            any(marker in rt_low for marker in _WIFI_BENIGN_8003_MARKERS)
            or reason_code in ("0", "0x0", "0x00000000")
        ):
            continue
        if ev_id == 8002 and any(marker in rt_low for marker in _WIFI_BENIGN_8002_MARKERS):
            continue
        actionable.append(ev)
        if ev_id in _WIFI_HARD_FAILURE_IDS:
            hard_failure_count += 1
        code_key = reason_code or f"event_{ev_id}"
        reason_counts[code_key] = reason_counts.get(code_key, 0) + 1

    total_actionable = len(actionable)
    # Cap Wi-Fi instability severity strictly at WARNING (never CRITICAL)
    if total_actionable >= _WIFI_WARNING_TOTAL or hard_failure_count >= _WIFI_WARNING_HARD:
        status = MetricStatus.WARNING
        severity: AlertSeverity | None = AlertSeverity.WARNING
    else:
        status = MetricStatus.HEALTHY
        severity = None

    reason_note = (
        f"{total_actionable} actionable Wi-Fi failure/disconnect event(s) ({hard_failure_count} hard failure(s)) in last 7 days"
        if total_actionable
        else ""
    )
    metrics = [
        Metric(
            "stability.wifi_disconnects.7d",
            total_actionable,
            "events",
            status,
            "eventlog:WLAN-AutoConfig",
            reason_note,
        )
    ]

    alerts: list[Alert] = []
    if severity is not None:
        from src.reporter import redact_text

        top_reasons = ", ".join(
            f"{code} (x{cnt})"
            for code, cnt in sorted(reason_counts.items(), key=lambda item: (-item[1], item[0]))[:4]
        )
        alerts.append(
            Alert(
                alert_id="stability.wifi_instability_7d",
                category=AlertCategory.STABILITY,
                severity=severity,
                summary=f"Repeated Wi-Fi instability detected ({total_actionable} drop/failure event(s) in 7 days)",
                evidence=redact_text(
                    f"eventlog:WLAN-AutoConfig/Operational count={total_actionable} "
                    f"hard_failures={hard_failure_count} top_reasons={top_reasons}"
                ),
                confidence="medium",
                fix_hint=(
                    f"Check connection settings in {format_settings_guidance('ms-settings:network-wifi')} "
                    f"and review your wireless adapter driver/power management in "
                    f"{format_tool_guidance('devmgmt.msc', sub_path='Network adapters')}."
                ),
                blast_radius=BlastRadius.SAFE,
                dedup_key="stability.wifi_instability_7d",
            )
        )
    return metrics, alerts


def _collect_stability_events(
    batch_context: PowerShellBatchContext | None = None,
    preloaded: tuple[Any, str | None] | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    if preloaded is not None:
        raw_payload, err = preloaded
    else:
        raw_payload, err = _fetch_power_stability_payload(batch_context=batch_context)
    if err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Stability Event Log query failed: {err}")
        for name in (
            "stability.whea_errors.7d",
            "stability.unexpected_shutdowns.7d",
            "stability.gpu_driver_resets.7d",
            "stability.audio_failures.7d",
            "stability.storage_warnings.7d",
        ):
            metrics.append(
                Metric(
                    name,
                    None,
                    "events",
                    status,
                    "eventlog:System",
                    f"Unable to read System Event Log: {err}",
                )
            )
        return metrics, alerts, errors

    last_boot_raw: Any = None
    if isinstance(raw_payload, dict):
        raw_events = raw_payload.get("Events")
        if isinstance(raw_events, dict):
            events = [raw_events]
        elif isinstance(raw_events, list):
            events = [e for e in raw_events if isinstance(e, dict)]
        else:
            events = []
        last_boot_raw = raw_payload.get("LastBootType")
    elif isinstance(raw_payload, list):
        events = [e for e in raw_payload if isinstance(e, dict)]
    else:
        events = []

    if isinstance(last_boot_raw, (int, float)) and not isinstance(last_boot_raw, bool):
        boot_label = _BOOT_TYPE_LABELS.get(int(last_boot_raw), f"code_{int(last_boot_raw)}")
        metrics.append(
            Metric(
                "power.last_boot.type",
                boot_label,
                "mode",
                MetricStatus.HEALTHY,
                "eventlog:Kernel-Boot",
                f"Kernel-Boot Event ID 27 boot type ({boot_label})",
            )
        )

    whea_events: list[dict[str, Any]] = []
    kp41_events: list[dict[str, Any]] = []
    gpu_events: list[dict[str, Any]] = []
    audio_events: list[dict[str, Any]] = []
    storage_events: list[dict[str, Any]] = []

    for ev in events or []:
        prov = str(ev.get("Provider") or "").strip().lower()
        ev_id = ev.get("Id")
        ev_level = ev.get("Level")
        if (
            isinstance(ev_level, int)
            and not isinstance(ev_level, bool)
            and ev_level > 3
            and not (prov == "microsoft-windows-kernel-power" and ev_id == 41)
        ):
            continue
        if prov == "microsoft-windows-whea-logger":
            whea_events.append(ev)
        elif prov == "microsoft-windows-kernel-power" and ev_id == 41:
            kp41_events.append(ev)
        elif prov in _GPU_PROVIDERS:
            gpu_events.append(ev)
        elif prov in _AUDIO_PROVIDERS:
            audio_events.append(ev)
        elif prov in _STORAGE_PROVIDERS:
            storage_events.append(ev)

    # 1. WHEA-Logger hardware error reports
    whea_count = len(whea_events)
    whea_status = (
        MetricStatus.CRITICAL
        if whea_count >= 5
        else (MetricStatus.WARNING if whea_count > 0 else MetricStatus.HEALTHY)
    )
    metrics.append(
        Metric(
            "stability.whea_errors.7d",
            whea_count,
            "events",
            whea_status,
            "eventlog:System",
            f"{whea_count} WHEA-Logger event(s) in last 7 days" if whea_count else "",
        )
    )
    if whea_count > 0:
        alerts.append(
            Alert(
                alert_id="stability.whea_errors_7d",
                category=AlertCategory.STABILITY,
                severity=AlertSeverity.CRITICAL if whea_count >= 5 else AlertSeverity.WARNING,
                summary=f"{whea_count} WHEA-Logger hardware error report(s) in last 7 days",
                evidence=f"eventlog:System Provider=Microsoft-Windows-WHEA-Logger count={whea_count} latest={whea_events[0].get('TimeUtc')}",
                confidence="high",
                fix_hint=(
                    f"Inspect WHEA Event IDs in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                    "and verify BIOS/chipset drivers."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key="stability.whea_errors_7d",
            )
        )

    # 2. Unexpected shutdowns (Kernel-Power Event 41 — evidence only, not proof of overheating)
    kp41_count = len(kp41_events)
    kp41_status = (
        MetricStatus.CRITICAL
        if kp41_count >= 3
        else (MetricStatus.WARNING if kp41_count > 0 else MetricStatus.HEALTHY)
    )
    metrics.append(
        Metric(
            "stability.unexpected_shutdowns.7d",
            kp41_count,
            "events",
            kp41_status,
            "eventlog:System",
            "Unexpected shutdown evidence only (not proof of overheating)" if kp41_count else "",
        )
    )
    if kp41_count > 0:
        alerts.append(
            Alert(
                alert_id="stability.unexpected_shutdowns_7d",
                category=AlertCategory.STABILITY,
                severity=AlertSeverity.CRITICAL if kp41_count >= 3 else AlertSeverity.WARNING,
                summary=f"{kp41_count} unexpected shutdown(s) (Kernel-Power 41) in last 7 days",
                evidence=f"eventlog:System Kernel-Power ID=41 count={kp41_count} latest={kp41_events[0].get('TimeUtc')} (unexpected shutdown evidence only; not proof of overheating)",
                confidence="high",
                fix_hint=(
                    "Check power/battery delivery, sleep/resume stability, and recent driver changes in "
                    f"{format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')}."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key="stability.unexpected_shutdowns_7d",
            )
        )

    # 3. GPU/Display driver resets
    gpu_count = len(gpu_events)
    gpu_status = (
        MetricStatus.CRITICAL
        if gpu_count >= 5
        else (MetricStatus.WARNING if gpu_count > 0 else MetricStatus.HEALTHY)
    )
    metrics.append(
        Metric(
            "stability.gpu_driver_resets.7d",
            gpu_count,
            "events",
            gpu_status,
            "eventlog:System",
            f"{gpu_count} display/GPU driver reset event(s) in last 7 days" if gpu_count else "",
        )
    )
    if gpu_count > 0:
        alerts.append(
            Alert(
                alert_id="stability.gpu_driver_resets_7d",
                category=AlertCategory.STABILITY,
                severity=AlertSeverity.CRITICAL if gpu_count >= 5 else AlertSeverity.WARNING,
                summary=f"{gpu_count} display/GPU driver reset event(s) in last 7 days",
                evidence=f"eventlog:System Display/GPU providers count={gpu_count} latest={gpu_events[0].get('TimeUtc')}",
                confidence="high",
                fix_hint=(
                    f"Inspect Event ID 4101 timestamps in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                    f"and check {format_settings_guidance('ms-settings:windowsupdate')} or OEM GPU driver release notes manually."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key="stability.gpu_driver_resets_7d",
            )
        )

    # 4. Audio subsystem failures
    audio_count = len(audio_events)
    audio_status = (
        MetricStatus.CRITICAL
        if audio_count >= 5
        else (MetricStatus.WARNING if audio_count > 0 else MetricStatus.HEALTHY)
    )
    metrics.append(
        Metric(
            "stability.audio_failures.7d",
            audio_count,
            "events",
            audio_status,
            "eventlog:System",
            f"{audio_count} audio subsystem event(s) in last 7 days" if audio_count else "",
        )
    )
    if audio_count > 0:
        alerts.append(
            Alert(
                alert_id="stability.audio_failures_7d",
                category=AlertCategory.STABILITY,
                severity=AlertSeverity.CRITICAL if audio_count >= 5 else AlertSeverity.WARNING,
                summary=f"{audio_count} audio subsystem failure event(s) in last 7 days",
                evidence=f"eventlog:System Audio providers count={audio_count} latest={audio_events[0].get('TimeUtc')}",
                confidence="medium",
                fix_hint=(
                    f"Review Windows Audio service/driver events in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                    f"and check {format_settings_guidance('ms-settings:sound')} or OEM audio driver version."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key="stability.audio_failures_7d",
            )
        )

    # 5. Storage subsystem warning/error events (always emitted for consistent metric coverage)
    st_count = len(storage_events)
    metrics.append(
        Metric(
            "stability.storage_warnings.7d",
            st_count,
            "events",
            MetricStatus.WARNING if st_count > 0 else MetricStatus.HEALTHY,
            "eventlog:System",
            f"{st_count} storage driver warning/error event(s) in last 7 days (not by itself proof of SSD failure)"
            if st_count
            else "",
        )
    )
    if st_count > 0:
        alerts.append(
            Alert(
                alert_id="stability.storage_warnings_7d",
                category=AlertCategory.STABILITY,
                severity=AlertSeverity.WARNING,
                summary=f"{st_count} storage subsystem warning/error event(s) in last 7 days",
                evidence=(
                    f"eventlog:System Storage providers count={st_count} latest={storage_events[0].get('TimeUtc')} "
                    "(Event 129/153 alone is not proof of physical SSD failure)"
                ),
                confidence="medium",
                fix_hint=(
                    f"Correlate storage Event IDs in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                    "with SSD reliability counters and ensure backups are current."
                ),
                blast_radius=BlastRadius.BACKUP_FIRST,
                dedup_key="stability.storage_warnings_7d",
            )
        )

    return metrics, alerts, errors


def collect_power_stability(
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
    """Run the read-only power_stability collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    cfg_metrics, cfg_alerts, cfg_errors = _collect_power_config()
    metrics.extend(cfg_metrics)
    alerts.extend(cfg_alerts)
    errors.extend(cfg_errors)

    preloaded = _fetch_power_stability_payload(batch_context=batch_context)
    ev_metrics, ev_alerts, ev_errors = _collect_stability_events(
        batch_context=batch_context,
        preloaded=preloaded,
    )
    metrics.extend(ev_metrics)
    alerts.extend(ev_alerts)
    errors.extend(ev_errors)

    bsod_metrics, bsod_alerts = _collect_bsod_correlation(preloaded[0], err=preloaded[1])
    metrics.extend(bsod_metrics)
    alerts.extend(bsod_alerts)

    wifi_metrics, wifi_alerts = _collect_wifi_instability(preloaded[0], err=preloaded[1])
    metrics.extend(wifi_metrics)
    alerts.extend(wifi_alerts)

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
        module="power_stability",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
