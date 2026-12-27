from __future__ import annotations

import re
import time
import winreg
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_command_text, run_powershell_json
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
from src.utils import get_powercfg_exe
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


def _collect_stability_events(
    batch_context: PowerShellBatchContext | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    target_providers = (
        "'Microsoft-Windows-WHEA-Logger',"
        "'Display','amdwddmg','nvlddmkm','igfx','igfxn','amdkmdag',"
        "'Audiosrv','AudioEndpointBuilder','HDAudBus','IntcAzAudAddService','RTKVHD64',"
        "'disk','storahci','stornvme'"
    )
    # Never pass unverified vendor provider names in FilterHashtable (Windows throws if a provider
    # such as nvlddmkm is absent on an AMD/Intel machine). Filter by System + Level 1..3 first,
    # group by provider with per-provider -First 50 cap (preventing noisy audio/storage events from
    # starving Kernel-Power 41 or WHEA), and also capture Kernel-Boot Event ID 27 boot type.
    event_cmd = (
        "$since = (Get-Date).AddDays(-7); "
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
        "[PSCustomObject]@{ Events=$eventsOut; LastBootType=$bootType } | ConvertTo-Json -Depth 4 -Compress"
    )
    if batch_context is not None and batch_context.has("power_stability_events"):
        if batch_context.is_ok("power_stability_events"):
            raw_payload = batch_context.get("power_stability_events", expect_list=False)
            err = None
        else:
            raw_payload = None
            err = batch_context.error("power_stability_events")
    else:
        raw_payload, err = run_powershell_json(event_cmd, expect_list=False)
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

    ev_metrics, ev_alerts, ev_errors = _collect_stability_events(batch_context=batch_context)
    metrics.extend(ev_metrics)
    alerts.extend(ev_alerts)
    errors.extend(ev_errors)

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
