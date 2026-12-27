from __future__ import annotations

import re
import shutil
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_command_text, run_powershell_json
from src.collectors.powershell_batch import PowerShellBatchContext
from src.collectors.storage_hygiene import _get_volume_free_bytes, collect_efi_free_mb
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
from src.utils import get_powercfg_exe, is_running_as_admin
from src.win_nav import format_settings_guidance


def is_admin() -> bool:
    """Return True when the current Windows process is running elevated."""
    return is_running_as_admin()


def _disk_slug(device_id: Any, fallback_idx: int) -> str:
    raw = str(device_id).strip() if device_id is not None else str(fallback_idx)
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", raw).strip("_").lower()
    return slug or str(fallback_idx)


def _error_status(err: str) -> MetricStatus:
    if is_access_denied_error(err):
        return MetricStatus.PERMISSION_DENIED
    lowered = err.lower()
    if "administrator privilege" in lowered or "administrator privileges" in lowered:
        return MetricStatus.PERMISSION_DENIED
    if (
        "not supported" in lowered
        or "notsupported" in lowered
        or "invalid class" in lowered
        or "invalidclass" in lowered
    ):
        return MetricStatus.UNSUPPORTED
    return MetricStatus.UNAVAILABLE


def _as_dict_list(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _fetch_hardware_cim_batch(
    *,
    include_battery: bool = True,
    include_admin_queries: bool = True,
) -> tuple[dict[str, Any] | None, str | None]:
    """Fetch all hardware_smart CIM/WMI telemetry in ONE PowerShell call with per-section try/catch isolation."""
    batt_block = (
        "try { "
        "$out.BatteryStatic = @(Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction Stop "
        "| Select-Object InstanceName, DesignedCapacity) "
        "} catch { $out.BatteryStaticError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        "try { "
        "$out.BatteryFull = @(Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop "
        "| Select-Object InstanceName, FullChargedCapacity) "
        "} catch { $out.BatteryFullError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        if include_battery
        else ""
    )
    rel_block = (
        "$relList = @(); "
        "foreach ($d in $pDisks) { "
        "try { "
        "$c = $d | Get-StorageReliabilityCounter -ErrorAction Stop; "
        "if ($c) { $relList += [PSCustomObject]@{ "
        "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
        "Wear=$c.Wear; Temperature=$c.Temperature; "
        "ReadErrorsTotal=$c.ReadErrorsTotal; ReadErrorsUncorrected=$c.ReadErrorsUncorrected; "
        "WriteErrorsTotal=$c.WriteErrorsTotal; WriteErrorsUncorrected=$c.WriteErrorsUncorrected; "
        "Error=$null; Category=$null } } "
        "} catch { "
        "$relList += [PSCustomObject]@{ "
        "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
        "Error=$_.Exception.Message; Category=$_.CategoryInfo.Category.ToString() } } }; "
        "$out.ReliabilityCounters = $relList "
        if include_admin_queries
        else ""
    )
    tpm_sb_block = (
        "try { "
        "$t = Get-Tpm -ErrorAction Stop 2>&1; "
        "if ($t -is [string] -or $t -is [System.Management.Automation.ErrorRecord]) { "
        "$out.Tpm = [PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=[string]$t } "
        "} elseif ($null -ne $t -and $t.PSObject.Properties['TpmReady']) { "
        "$out.Tpm = [PSCustomObject]@{ TpmPresent=$t.TpmPresent; TpmReady=$t.TpmReady; TpmEnabled=$t.TpmEnabled; RawError=$null } "
        "} else { "
        "$out.Tpm = [PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=([string]$t) } "
        "} "
        "} catch { $out.TpmError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        "try { "
        "$v = Confirm-SecureBootUEFI; "
        "$out.SecureBoot = [PSCustomObject]@{ Supported=$true; Enabled=[bool]$v; Error=$null; ExceptionType=$null } "
        "} catch [System.PlatformNotSupportedException] { "
        "$out.SecureBoot = [PSCustomObject]@{ Supported=$false; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } "
        "} catch { "
        "$out.SecureBoot = [PSCustomObject]@{ Supported=$null; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } "
        "}; "
        if include_admin_queries
        else ""
    )
    batch_cmd = (
        "$out = [ordered]@{ "
        "PhysicalDisks=@(); DiskError=$null; "
        "ReliabilityCounters=@(); ReliabilityError=$null; "
        "BatteryStatic=@(); BatteryStaticError=$null; "
        "BatteryFull=@(); BatteryFullError=$null; "
        "Thermal=@(); ThermalError=$null; "
        "CpuPerf=$null; CpuPerfError=$null; "
        "Bios=$null; BiosError=$null; "
        "Drivers=@(); DriversError=$null; "
        "Tpm=$null; TpmError=$null; "
        "SecureBoot=$null; SecureBootError=$null "
        "}; "
        "try { "
        "$pDisks = @(Get-PhysicalDisk -ErrorAction Stop); "
        "$out.PhysicalDisks = @($pDisks | Select-Object DeviceId, FriendlyName, MediaType, HealthStatus, OperationalStatus); "
        f"{rel_block}"
        "} catch { $out.DiskError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        f"{batt_block}"
        "try { "
        "$out.Thermal = @(Get-CimInstance -Namespace root\\wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop "
        "| Select-Object InstanceName, CurrentTemperature) "
        "} catch { $out.ThermalError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        "try { "
        "$out.CpuPerf = Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation "
        "-Filter \"Name='_Total'\" -ErrorAction Stop "
        "| Select-Object Name, PercentProcessorPerformance, PercentofMaximumFrequency, PercentProcessorTime "
        "} catch { $out.CpuPerfError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        "try { "
        "$out.Bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop "
        "| Select-Object SMBIOSBIOSVersion, Manufacturer "
        "} catch { $out.BiosError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        "try { "
        "$out.Drivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver "
        "-Filter \"DeviceClass='Display' OR DeviceClass='Net' OR DeviceClass='MEDIA'\" -ErrorAction Stop "
        "| Where-Object { $_.DriverVersion } "
        "| Select-Object DeviceClass, DeviceName, DriverVersion "
        "| Sort-Object DeviceClass, DeviceName, DriverVersion) "
        "} catch { $out.DriversError = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" }; "
        f"{tpm_sb_block}"
        "$out | ConvertTo-Json -Depth 5 -Compress"
    )
    data, err = run_powershell_json(batch_cmd, expect_list=False, timeout=25)
    if err is not None:
        return None, err
    if not isinstance(data, dict):
        return None, "invalid_batch_payload"
    return data, None


def _collect_storage_reliability(
    prefetched_disks: tuple[list[dict[str, Any]] | None, str | None] | None = None,
    prefetched_counters: tuple[list[dict[str, Any]] | None, str | None] | None = None,
    *,
    include_admin_queries: bool = True,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    if prefetched_disks is not None:
        disks, disk_err = prefetched_disks
    else:
        disk_cmd = (
            "Get-PhysicalDisk | Select-Object DeviceId, FriendlyName, MediaType, "
            "HealthStatus, OperationalStatus | ConvertTo-Json -Compress"
        )
        disks, disk_err = run_powershell_json(disk_cmd, expect_list=True)

    if disk_err is not None:
        status = _error_status(disk_err)
        errors.append(f"Get-PhysicalDisk failed: {disk_err}")
        metrics.append(
            Metric(
                "hardware.disk.health_status",
                None,
                "status",
                status,
                "cim:Get-PhysicalDisk",
                f"Unable to query physical disks: {disk_err}",
            )
        )
        return metrics, alerts, errors

    if not disks:
        metrics.append(
            Metric(
                "hardware.disk.health_status",
                None,
                "status",
                MetricStatus.UNAVAILABLE,
                "cim:Get-PhysicalDisk",
                "No physical disks returned",
            )
        )
        return metrics, alerts, errors

    if not include_admin_queries:
        counters, rel_err = None, None
    elif prefetched_counters is not None:
        counters, rel_err = prefetched_counters
    else:
        rel_cmd = (
            "Get-PhysicalDisk | ForEach-Object { "
            "$d = $_; "
            "try { "
            "$c = $_ | Get-StorageReliabilityCounter -ErrorAction Stop; "
            "if ($c) { [PSCustomObject]@{ "
            "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
            "Wear=$c.Wear; Temperature=$c.Temperature; "
            "ReadErrorsTotal=$c.ReadErrorsTotal; ReadErrorsUncorrected=$c.ReadErrorsUncorrected; "
            "WriteErrorsTotal=$c.WriteErrorsTotal; WriteErrorsUncorrected=$c.WriteErrorsUncorrected; "
            "Error=$null; Category=$null "
            "} } "
            "} catch { "
            "[PSCustomObject]@{ "
            "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
            "Error=$_.Exception.Message; Category=$_.CategoryInfo.Category.ToString() "
            "} } } | ConvertTo-Json -Compress"
        )
        counters, rel_err = run_powershell_json(rel_cmd, expect_list=True)
    counter_map: dict[str, dict[str, Any]] = {}
    if rel_err is not None:
        errors.append(f"Get-StorageReliabilityCounter failed: {rel_err}")
    elif counters:
        for item in counters:
            key = str(item.get("DeviceId", "")).strip()
            if key:
                counter_map[key] = item

    for idx, disk in enumerate(disks):
        slug = _disk_slug(disk.get("DeviceId"), idx)
        friendly = str(disk.get("FriendlyName") or f"Disk {slug}")
        health_val = str(disk.get("HealthStatus") or "Unknown")

        if health_val.lower() == "healthy":
            health_status = MetricStatus.HEALTHY
            health_reason = ""
        elif health_val.lower() in ("warning", "unhealthy"):
            health_status = MetricStatus.CRITICAL if health_val.lower() == "unhealthy" else MetricStatus.WARNING
            health_reason = f"Physical disk {friendly} reports HealthStatus={health_val}"
            alerts.append(
                Alert(
                    alert_id=f"hardware.disk_{slug}_health_degraded",
                    category=AlertCategory.HEALTH,
                    severity=AlertSeverity.CRITICAL if health_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                    summary=f"Physical disk {friendly} health is {health_val}",
                    evidence=f"cim:Get-PhysicalDisk DeviceId={slug}: HealthStatus={health_val}",
                    confidence="high",
                    fix_hint="Back up important data immediately and run vendor SSD diagnostics manually.",
                    blast_radius=BlastRadius.BACKUP_FIRST,
                    dedup_key=f"hardware.disk_{slug}_health_degraded",
                )
            )
        else:
            health_status = MetricStatus.UNAVAILABLE
            health_reason = f"Unrecognized HealthStatus={health_val!r}"

        metrics.append(
            Metric(
                f"hardware.disk.{slug}.health_status",
                health_val,
                "status",
                health_status,
                "cim:Get-PhysicalDisk",
                health_reason,
            )
        )

        if not include_admin_queries:
            admin_reason = "Administrator privileges required to query storage reliability counters"
            metrics.extend(
                [
                    Metric(
                        f"hardware.disk.{slug}.wear_percent",
                        None,
                        "%",
                        MetricStatus.PERMISSION_DENIED,
                        "cim:Get-StorageReliabilityCounter",
                        admin_reason,
                    ),
                    Metric(
                        f"hardware.disk.{slug}.temperature_c",
                        None,
                        "C",
                        MetricStatus.PERMISSION_DENIED,
                        "cim:Get-StorageReliabilityCounter",
                        admin_reason,
                    ),
                    Metric(
                        f"hardware.disk.{slug}.uncorrected_errors",
                        None,
                        "count",
                        MetricStatus.PERMISSION_DENIED,
                        "cim:Get-StorageReliabilityCounter",
                        admin_reason,
                    ),
                ]
            )
            continue

        counter = counter_map.get(str(disk.get("DeviceId", "")).strip())
        disk_rel_err: str | None = None
        if isinstance(counter, dict) and (counter.get("Error") or counter.get("Category")):
            parts = [str(counter.get("Category") or "").strip(), str(counter.get("Error") or "").strip()]
            disk_rel_err = ": ".join(p for p in parts if p)
            errors.append(f"Get-StorageReliabilityCounter (disk {slug}) failed: {disk_rel_err}")
            counter = None

        if counter is None:
            effective_err = disk_rel_err or rel_err
            counter_status = _error_status(effective_err) if effective_err else MetricStatus.UNAVAILABLE
            counter_reason = (
                f"Storage reliability counters unavailable: {effective_err}"
                if effective_err
                else "Storage reliability counters not exposed by drive/controller (not evidence of failure)"
            )
            metrics.extend(
                [
                    Metric(
                        f"hardware.disk.{slug}.wear_percent",
                        None,
                        "%",
                        counter_status,
                        "cim:Get-StorageReliabilityCounter",
                        counter_reason,
                    ),
                    Metric(
                        f"hardware.disk.{slug}.temperature_c",
                        None,
                        "C",
                        counter_status,
                        "cim:Get-StorageReliabilityCounter",
                        counter_reason,
                    ),
                    Metric(
                        f"hardware.disk.{slug}.uncorrected_errors",
                        None,
                        "count",
                        counter_status,
                        "cim:Get-StorageReliabilityCounter",
                        counter_reason,
                    ),
                ]
            )
            continue

        # Wear %
        wear = counter.get("Wear")
        if isinstance(wear, (int, float)) and not isinstance(wear, bool) and 0 <= wear <= 100:
            if wear >= 90:
                wear_status = MetricStatus.CRITICAL
                wear_reason = f"SSD wear level critical ({wear}%)"
            elif wear >= 75:
                wear_status = MetricStatus.WARNING
                wear_reason = f"SSD wear level elevated ({wear}%)"
            else:
                wear_status = MetricStatus.HEALTHY
                wear_reason = ""
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.wear_percent",
                    int(wear),
                    "%",
                    wear_status,
                    "cim:Get-StorageReliabilityCounter",
                    wear_reason,
                )
            )
            if wear_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
                alerts.append(
                    Alert(
                        alert_id=f"hardware.disk_{slug}_wear_high",
                        category=AlertCategory.HEALTH,
                        severity=AlertSeverity.CRITICAL if wear_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                        summary=f"Disk {friendly} reports {int(wear)}% wear",
                        evidence=f"cim:Get-StorageReliabilityCounter DeviceId={slug}: Wear={wear}%",
                        confidence="high",
                        fix_hint="Maintain current backups and plan proactive drive replacement if wear approaches 100%.",
                        blast_radius=BlastRadius.BACKUP_FIRST,
                        dedup_key=f"hardware.disk_{slug}_wear_high",
                    )
                )
        else:
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.wear_percent",
                    None,
                    "%",
                    MetricStatus.UNAVAILABLE,
                    "cim:Get-StorageReliabilityCounter",
                    "Wear counter not reported by drive (not evidence of disk failure)",
                )
            )

        # Disk temperature (only accept positive plausible temperatures)
        disk_temp = counter.get("Temperature")
        if isinstance(disk_temp, (int, float)) and not isinstance(disk_temp, bool) and 0 < disk_temp < 120:
            if disk_temp >= 70:
                t_status = MetricStatus.CRITICAL
                t_reason = f"Disk temperature critical ({disk_temp} C)"
            elif disk_temp >= 60:
                t_status = MetricStatus.WARNING
                t_reason = f"Disk temperature elevated ({disk_temp} C)"
            else:
                t_status = MetricStatus.HEALTHY
                t_reason = ""
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.temperature_c",
                    int(disk_temp),
                    "C",
                    t_status,
                    "cim:Get-StorageReliabilityCounter",
                    t_reason,
                )
            )
            if t_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
                alerts.append(
                    Alert(
                        alert_id=f"hardware.disk_{slug}_temp_high",
                        category=AlertCategory.HEALTH,
                        severity=AlertSeverity.CRITICAL if t_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                        summary=f"Disk {friendly} temperature is {int(disk_temp)} C",
                        evidence=f"cim:Get-StorageReliabilityCounter DeviceId={slug}: Temperature={int(disk_temp)} C",
                        confidence="high",
                        fix_hint="Verify laptop airflow/cooling vents and monitor SSD temperature under load.",
                        blast_radius=BlastRadius.BACKUP_FIRST,
                        dedup_key=f"hardware.disk_{slug}_temp_high",
                    )
                )
        else:
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.temperature_c",
                    None,
                    "C",
                    MetricStatus.UNAVAILABLE,
                    "cim:Get-StorageReliabilityCounter",
                    "Disk temperature sensor unavailable or reported 0 C",
                )
            )

        # Uncorrected read/write errors
        read_unc = counter.get("ReadErrorsUncorrected")
        write_unc = counter.get("WriteErrorsUncorrected")
        has_read_unc = isinstance(read_unc, (int, float)) and not isinstance(read_unc, bool)
        has_write_unc = isinstance(write_unc, (int, float)) and not isinstance(write_unc, bool)
        if has_read_unc or has_write_unc:
            r_val = int(read_unc) if has_read_unc else 0
            w_val = int(write_unc) if has_write_unc else 0
            total_unc = r_val + w_val
            if total_unc > 0:
                err_status = MetricStatus.WARNING
                err_reason = (
                    f"Uncorrected disk errors observed (read={r_val}, write={w_val})"
                )
                alerts.append(
                    Alert(
                        alert_id=f"hardware.disk_{slug}_uncorrected_errors",
                        category=AlertCategory.HEALTH,
                        severity=AlertSeverity.WARNING,
                        summary=f"Disk {friendly} reports {total_unc} uncorrected read/write errors",
                        evidence=f"cim:Get-StorageReliabilityCounter DeviceId={slug}: {err_reason}",
                        confidence="high",
                        fix_hint="Back up critical files and monitor error count across upcoming snapshots.",
                        blast_radius=BlastRadius.BACKUP_FIRST,
                        dedup_key=f"hardware.disk_{slug}_uncorrected_errors",
                    )
                )
            else:
                err_status = MetricStatus.HEALTHY
                err_reason = ""
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.uncorrected_errors",
                    total_unc,
                    "count",
                    err_status,
                    "cim:Get-StorageReliabilityCounter",
                    err_reason,
                )
            )
        else:
            metrics.append(
                Metric(
                    f"hardware.disk.{slug}.uncorrected_errors",
                    None,
                    "count",
                    MetricStatus.UNAVAILABLE,
                    "cim:Get-StorageReliabilityCounter",
                    "Read/write error counters not exposed by drive",
                )
            )

    return metrics, alerts, errors


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _collect_battery_via_powercfg() -> tuple[float | None, float | None, int | None, str | None]:
    """Fallback battery health parser via `powercfg /batteryreport /xml` with guaranteed temp cleanup.

    Never reads, stores, or logs battery serial numbers or computer names from the XML.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="ws_batt_"))
    xml_path = tmp_dir / "battery_report.xml"
    try:
        _out, err = run_command_text(
            [get_powercfg_exe(), "/batteryreport", "/xml", "/output", str(xml_path)]
        )
        if err is not None:
            return None, None, None, f"powercfg /batteryreport failed: {err}"
        if not xml_path.exists():
            return None, None, None, "powercfg /batteryreport produced no XML output"

        try:
            xml_text = xml_path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml_text, re.IGNORECASE):
                return None, None, None, "Rejected batteryreport XML containing DOCTYPE/ENTITY declaration"
            root = ET.fromstring(xml_text)  # noqa: S314 — local powercfg XML with DOCTYPE/ENTITY rejected above
        except (ET.ParseError, OSError) as exc:
            return None, None, None, f"Failed to parse batteryreport XML: {exc}"

        total_design = 0.0
        total_full = 0.0
        cycle_values: list[int] = []

        for elem in root.iter():
            if _strip_xml_ns(elem.tag) != "Battery":
                continue
            b_design: float | None = None
            b_full: float | None = None
            for child in elem:
                child_name = _strip_xml_ns(child.tag)
                text = (child.text or "").strip()
                if not text:
                    continue
                if child_name == "DesignCapacity":
                    try:
                        val = float(text)
                        if val > 0:
                            b_design = val
                    except ValueError:
                        pass
                elif child_name == "FullChargeCapacity":
                    try:
                        val = float(text)
                        if val > 0:
                            b_full = val
                    except ValueError:
                        pass
                elif child_name == "CycleCount":
                    try:
                        cyc = int(text)
                        # CycleCount == 0 on Windows ACPI/EC usually means firmware does not report cycle count
                        if cyc > 0:
                            cycle_values.append(cyc)
                    except ValueError:
                        pass
            if b_design is not None and b_full is not None:
                total_design += b_design
                total_full += b_full

        if total_design <= 0 or total_full <= 0:
            return None, None, None, "Battery capacities missing or non-positive in batteryreport XML"

        cycle_count = max(cycle_values) if cycle_values else None
        return total_design, total_full, cycle_count, None
    finally:
        try:
            if xml_path.exists():
                xml_path.unlink()
        except OSError:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _collect_battery(
    prefetched_static: tuple[list[dict[str, Any]] | None, str | None] | None = None,
    prefetched_full: tuple[list[dict[str, Any]] | None, str | None] | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    try:
        batt = psutil.sensors_battery()
    except OSError as exc:
        errors.append(f"psutil.sensors_battery failed: {exc}")
        metrics.extend(
            [
                Metric(
                    "hardware.battery.current_charge_percent",
                    None,
                    "%",
                    MetricStatus.ERROR,
                    "psutil",
                    f"Battery sensor query failed: {exc}",
                ),
                Metric(
                    "hardware.battery.health_percent",
                    None,
                    "%",
                    MetricStatus.ERROR,
                    "psutil",
                    f"Battery sensor query failed: {exc}",
                ),
            ]
        )
        return metrics, alerts, errors

    if batt is None:
        metrics.extend(
            [
                Metric(
                    "hardware.battery.current_charge_percent",
                    None,
                    "%",
                    MetricStatus.UNSUPPORTED,
                    "psutil",
                    "not_applicable: No battery detected on this system",
                ),
                Metric(
                    "hardware.battery.health_percent",
                    None,
                    "%",
                    MetricStatus.UNSUPPORTED,
                    "wmi:root\\wmi",
                    "not_applicable: No battery detected on this system",
                ),
            ]
        )
        return metrics, alerts, errors

    metrics.append(
        Metric(
            "hardware.battery.current_charge_percent",
            round(float(batt.percent), 1),
            "%",
            MetricStatus.HEALTHY,
            "psutil",
            "Current charge level (tracked separately from battery health %)",
        )
    )

    if prefetched_static is not None:
        static_data, static_err = prefetched_static
    else:
        static_cmd = (
            "Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction Stop "
            "| Select-Object InstanceName, DesignedCapacity | ConvertTo-Json -Compress"
        )
        static_data, static_err = run_powershell_json(static_cmd, expect_list=True)

    if prefetched_full is not None:
        full_data, full_err = prefetched_full
    else:
        full_cmd = (
            "Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop "
            "| Select-Object InstanceName, FullChargedCapacity | ConvertTo-Json -Compress"
        )
        full_data, full_err = run_powershell_json(full_cmd, expect_list=True)

    def _is_pos_num(val: Any) -> bool:
        return isinstance(val, (int, float)) and not isinstance(val, bool) and val > 0

    design_cap: float | None = None
    full_cap: float | None = None
    cycle_count: int | None = None
    source_label = "wmi:root\\wmi"
    wmi_err: str | None = static_err or full_err

    if not wmi_err:
        static_rows = [r for r in (static_data or []) if isinstance(r, dict)]
        full_rows = [r for r in (full_data or []) if isinstance(r, dict)]

        static_by_inst = {
            str(r.get("InstanceName")).strip().lower(): r.get("DesignedCapacity")
            for r in static_rows
            if r.get("InstanceName")
        }
        full_by_inst = {
            str(r.get("InstanceName")).strip().lower(): r.get("FullChargedCapacity")
            for r in full_rows
            if r.get("InstanceName")
        }
        shared_instances = [k for k in static_by_inst if k in full_by_inst]
        if shared_instances:
            matched_pairs = [
                (float(static_by_inst[k]), float(full_by_inst[k]))
                for k in shared_instances
                if _is_pos_num(static_by_inst[k]) and _is_pos_num(full_by_inst[k])
            ]
            if matched_pairs:
                design_cap = sum(d for d, _ in matched_pairs)
                full_cap = sum(f for _, f in matched_pairs)
        elif static_rows and full_rows:
            raw_d = static_rows[0].get("DesignedCapacity")
            raw_f = full_rows[0].get("FullChargedCapacity")
            if _is_pos_num(raw_d) and _is_pos_num(raw_f):
                design_cap = float(raw_d)
                full_cap = float(raw_f)

    # Fallback to powercfg /batteryreport /xml when root\wmi fails or exposes no valid capacity
    if design_cap is None or full_cap is None:
        fb_design, fb_full, fb_cycles, fb_err = _collect_battery_via_powercfg()
        if fb_err is None and fb_design is not None and fb_full is not None:
            design_cap = fb_design
            full_cap = fb_full
            cycle_count = fb_cycles
            source_label = "powercfg:batteryreport_xml"
        else:
            combined_err = wmi_err or fb_err or "Battery health unavailable"
            if wmi_err:
                errors.append(f"Battery WMI health query failed: {wmi_err}")
            if fb_err:
                errors.append(f"Battery XML fallback failed: {fb_err}")
            metrics.append(
                Metric(
                    "hardware.battery.health_percent",
                    None,
                    "%",
                    _error_status(combined_err),
                    source_label,
                    f"Unable to read battery design/full capacity: {combined_err}",
                )
            )
            return metrics, alerts, errors

    health_pct = round((float(full_cap) / float(design_cap)) * 100.0, 1)
    if health_pct > 115.0 or health_pct <= 0.0:
        metrics.append(
            Metric(
                "hardware.battery.health_percent",
                None,
                "%",
                MetricStatus.UNAVAILABLE,
                source_label,
                f"Battery capacity values appear unit-incompatible (full={full_cap}, design={design_cap})",
            )
        )
        return metrics, alerts, errors

    if health_pct < 60.0:
        b_status = MetricStatus.CRITICAL
        b_reason = f"Significant battery wear ({health_pct:.1f}% of design capacity)"
    elif health_pct < 80.0:
        b_status = MetricStatus.WARNING
        b_reason = f"Moderate battery wear ({health_pct:.1f}% of design capacity)"
    else:
        b_status = MetricStatus.HEALTHY
        b_reason = f"Full={int(full_cap)} / Design={int(design_cap)}"

    metrics.append(
        Metric(
            "hardware.battery.health_percent",
            health_pct,
            "%",
            b_status,
            source_label,
            b_reason,
        )
    )
    if cycle_count is not None:
        metrics.append(
            Metric(
                "hardware.battery.cycle_count",
                cycle_count,
                "cycles",
                MetricStatus.HEALTHY,
                source_label,
                f"{cycle_count} reported charge cycles",
            )
        )
    if b_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
        alerts.append(
            Alert(
                alert_id="hardware.battery_degraded",
                category=AlertCategory.HEALTH,
                severity=AlertSeverity.CRITICAL if b_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                summary=f"Battery capacity degraded to {health_pct:.1f}% of design capacity",
                evidence=f"{source_label}: FullChargedCapacity={full_cap}, DesignedCapacity={design_cap}",
                confidence="high",
                fix_hint="Run `powercfg /batteryreport` manually to inspect full cycle history and consider battery calibration or replacement.",
                blast_radius=BlastRadius.SAFE,
                dedup_key="hardware.battery_degraded",
            )
        )

    return metrics, alerts, errors


def _collect_efi_free_mb() -> tuple[Metric, str | None]:
    """Backwards-compatible alias delegating to canonical storage_hygiene.collect_efi_free_mb()."""
    metric, _alert, err = collect_efi_free_mb()
    return metric, err


# Keep symbol re-exported for legacy callers/tests
__all_efi_helpers__ = (_get_volume_free_bytes,)


def _collect_cpu_throttling(
    prefetched: tuple[Any, str | None] | None = None,
) -> tuple[Metric, str | None]:
    """Zero-driver CPU performance/frequency throttling check paired with CPU load."""
    if prefetched is not None:
        data, err = prefetched
    else:
        cmd = (
            "Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation "
            "-Filter \"Name='_Total'\" -ErrorAction Stop "
            "| Select-Object Name, PercentProcessorPerformance, PercentofMaximumFrequency, PercentProcessorTime "
            "| ConvertTo-Json -Compress"
        )
        data, err = run_powershell_json(cmd, expect_list=False)
    if err is not None:
        return (
            Metric(
                "hardware.cpu.performance_percent",
                None,
                "%",
                _error_status(err),
                "cim:ProcessorInformation",
                f"CPU performance counter unavailable: {err}",
            ),
            None,
        )

    if not isinstance(data, dict):
        return (
            Metric(
                "hardware.cpu.performance_percent",
                None,
                "%",
                MetricStatus.UNAVAILABLE,
                "cim:ProcessorInformation",
                "CPU performance counter returned no data",
            ),
            None,
        )

    perf = data.get("PercentProcessorPerformance")
    max_freq = data.get("PercentofMaximumFrequency")
    if max_freq is None:
        max_freq = data.get("PercentOfMaximumFrequency")
    cpu_load = data.get("PercentProcessorTime")

    if not (isinstance(perf, (int, float)) and not isinstance(perf, bool) and perf >= 0):
        return (
            Metric(
                "hardware.cpu.performance_percent",
                None,
                "%",
                MetricStatus.UNAVAILABLE,
                "cim:ProcessorInformation",
                "PercentProcessorPerformance not exposed by platform",
            ),
            None,
        )

    perf_int = int(round(float(perf)))
    freq_note = (
        f", max_freq={int(round(float(max_freq)))}%"
        if isinstance(max_freq, (int, float)) and not isinstance(max_freq, bool)
        else ""
    )
    has_load = isinstance(cpu_load, (int, float)) and not isinstance(cpu_load, bool)
    load_val = float(cpu_load) if has_load else None
    load_note = f", load={int(round(load_val))}%" if load_val is not None else ""

    if perf_int < 60:
        if load_val is not None and load_val < 50.0:
            status = MetricStatus.HEALTHY
            reason = f"Normal idle/low-load frequency scaling ({perf_int}%{freq_note}{load_note})"
        else:
            status = MetricStatus.WARNING
            reason = f"Possible CPU frequency/power throttling under load ({perf_int}%{freq_note}{load_note})"
    else:
        status = MetricStatus.HEALTHY
        reason = f"Zero-driver CPU performance counter ({perf_int}%{freq_note}{load_note})"
    return (
        Metric(
            "hardware.cpu.performance_percent",
            perf_int,
            "%",
            status,
            "cim:ProcessorInformation",
            reason,
        ),
        None,
    )


def _collect_thermal(
    prefetched: tuple[list[dict[str, Any]] | None, str | None] | None = None,
) -> tuple[Metric, str | None]:
    if prefetched is not None:
        data, err = prefetched
    else:
        cmd = (
            "Get-CimInstance -Namespace root\\wmi -ClassName MSAcpi_ThermalZoneTemperature "
            "-ErrorAction Stop | Select-Object InstanceName, CurrentTemperature | ConvertTo-Json -Compress"
        )
        data, err = run_powershell_json(cmd, expect_list=True)
    if err is not None:
        return (
            Metric(
                "hardware.thermal.max_celsius",
                None,
                "C",
                _error_status(err),
                "wmi:MSAcpi_ThermalZoneTemperature",
                f"Thermal sensor unavailable: {err}",
            ),
            f"Thermal query failed: {err}",
        )

    readings_c: list[float] = []
    for row in data or []:
        raw_dk = row.get("CurrentTemperature")
        if isinstance(raw_dk, (int, float)) and not isinstance(raw_dk, bool):
            celsius = round((float(raw_dk) / 10.0) - 273.15, 1)
            if 0.0 < celsius < 125.0:
                readings_c.append(celsius)

    if not readings_c:
        return (
            Metric(
                "hardware.thermal.max_celsius",
                None,
                "C",
                MetricStatus.UNAVAILABLE,
                "wmi:MSAcpi_ThermalZoneTemperature",
                "No valid ACPI thermal zone readings exposed (never inferred as safe)",
            ),
            None,
        )

    max_c = max(readings_c)
    if max_c >= 95.0:
        t_status = MetricStatus.CRITICAL
        t_reason = f"High ACPI thermal reading ({max_c:.1f} C)"
    elif max_c >= 85.0:
        t_status = MetricStatus.WARNING
        t_reason = f"Elevated ACPI thermal reading ({max_c:.1f} C)"
    else:
        t_status = MetricStatus.HEALTHY
        t_reason = ""

    return (
        Metric(
            "hardware.thermal.max_celsius",
            max_c,
            "C",
            t_status,
            "wmi:MSAcpi_ThermalZoneTemperature",
            t_reason,
        ),
        None,
    )


def _collect_bios_and_drivers(
    prefetched_bios: tuple[Any, str | None] | None = None,
    prefetched_drivers: tuple[list[dict[str, Any]] | None, str | None] | None = None,
) -> tuple[list[Metric], list[str]]:
    metrics: list[Metric] = []
    errors: list[str] = []

    if prefetched_bios is not None:
        bios_data, bios_err = prefetched_bios
    else:
        bios_cmd = (
            "Get-CimInstance -ClassName Win32_BIOS | Select-Object SMBIOSBIOSVersion, Manufacturer "
            "| ConvertTo-Json -Compress"
        )
        bios_data, bios_err = run_powershell_json(bios_cmd, expect_list=False)
    if bios_err is not None:
        errors.append(f"Win32_BIOS query failed: {bios_err}")
        metrics.append(
            Metric(
                "hardware.bios.version",
                None,
                "version",
                _error_status(bios_err),
                "cim:Win32_BIOS",
                f"Unable to read BIOS version: {bios_err}",
            )
        )
    else:
        bios_ver = str(bios_data.get("SMBIOSBIOSVersion") or "").strip() if isinstance(bios_data, dict) else ""
        bios_mfg = str(bios_data.get("Manufacturer") or "").strip() if isinstance(bios_data, dict) else ""
        metrics.append(
            Metric(
                "hardware.bios.version",
                bios_ver or None,
                "version",
                MetricStatus.HEALTHY if bios_ver else MetricStatus.UNAVAILABLE,
                "cim:Win32_BIOS",
                f"Manufacturer: {bios_mfg} (baseline comparison only)" if bios_ver else "BIOS version missing",
            )
        )

    if prefetched_drivers is not None:
        drv_data, drv_err = prefetched_drivers
    else:
        drv_cmd = (
            "Get-CimInstance -ClassName Win32_PnPSignedDriver "
            "-Filter \"DeviceClass='Display' OR DeviceClass='Net' OR DeviceClass='MEDIA'\" "
            "| Where-Object { $_.DriverVersion } "
            "| Select-Object DeviceClass, DeviceName, DriverVersion "
            "| Sort-Object DeviceClass, DeviceName, DriverVersion "
            "| ConvertTo-Json -Compress"
        )
        drv_data, drv_err = run_powershell_json(drv_cmd, expect_list=True)
    if drv_err is not None:
        errors.append(f"Win32_PnPSignedDriver query failed: {drv_err}")
        status = _error_status(drv_err)
        for key in ("gpu", "wifi", "audio"):
            metrics.append(
                Metric(
                    f"hardware.driver.{key}.version",
                    None,
                    "version",
                    status,
                    "cim:Win32_PnPSignedDriver",
                    f"Unable to read driver metadata: {drv_err}",
                )
            )
        return metrics, errors

    rows = sorted(
        (r for r in (drv_data or []) if isinstance(r, dict)),
        key=lambda r: (
            str(r.get("DeviceClass") or "").lower(),
            str(r.get("DeviceName") or "").lower(),
            str(r.get("DriverVersion") or "").lower(),
        ),
    )
    virtual_net_tokens = (
        "wi-fi direct",
        "wifi direct",
        "wan miniport",
        "virtual",
        "kernel debug",
        "bluetooth",
        "loopback",
        "hyper-v",
        "tap-windows",
        "wintun",
        "wireguard",
        "zerotier",
        "tailscale",
        "npcap",
        "vmware",
        "virtualbox",
    )
    wireless_tokens = (
        "wi-fi",
        "wifi",
        "wireless",
        "wlan",
        "ax2",
        "be2",
        "802.11",
        "mediatek",
        "rz6",
        "mt79",
        "rtl88",
        "qca",
    )

    virtual_display_tokens = (
        "microsoft basic",
        "indirect display",
        "iddcx",
        "citrix",
        "parsec",
        "virtual",
        "mirror",
        "spacedesk",
        "luminon",
    )
    proxy_virtual_audio_tokens = (
        "microsoft streaming service proxy",
        "microsoft streaming clock proxy",
        "microsoft streaming quality manager proxy",
        "microsoft streaming tee",
        "sink-to-sink converter",
        "microsoft streaming",
        "microsoft trusted audio",
        "streaming service proxy",
        "virtual",
        "remote audio",
        "vb-audio",
        "voicemeeter",
        "steam streaming",
        "oculus",
        "nvidia virtual",
        "amd streaming",
        "bluetooth",
        "hands-free",
    )
    secondary_audio_tokens = (
        "high definition audio device",
        "display audio",
        "hdmi",
    )
    hw_audio_vendor_tokens = (
        "realtek",
        "senary",
        "conexant",
        "cirrus",
        "qualcomm",
        "creative",
        "synaptics",
        "amd",
        "intel",
        "nvidia",
        "ess",
        "via ",
        "c-media",
        "nahimic",
        "dolby",
        "sound blaster",
    )

    display_rows = [r for r in rows if str(r.get("DeviceClass", "")).lower() == "display"]
    gpu = next(
        (
            r
            for r in display_rows
            if not any(vtok in str(r.get("DeviceName", "")).lower() for vtok in virtual_display_tokens)
        ),
        display_rows[0] if display_rows else None,
    )
    physical_net = [
        r
        for r in rows
        if str(r.get("DeviceClass", "")).lower() == "net"
        and not any(
            vtok in str(r.get("DeviceName", "")).lower()
            for vtok in virtual_net_tokens
        )
    ]
    wifi = next(
        (
            r
            for r in physical_net
            if any(tok in str(r.get("DeviceName", "")).lower() for tok in wireless_tokens)
        ),
        None,
    )
    media_rows = [r for r in rows if str(r.get("DeviceClass", "")).lower() == "media"]
    non_proxy_audio = [
        r
        for r in media_rows
        if not any(ptok in str(r.get("DeviceName", "")).lower() for ptok in proxy_virtual_audio_tokens)
    ]
    primary_hw_audio = [
        r
        for r in non_proxy_audio
        if not str(r.get("DeviceName", "")).strip().lower().startswith("microsoft ")
        and not any(stok in str(r.get("DeviceName", "")).lower() for stok in secondary_audio_tokens)
    ]
    audio = (
        next(
            (
                r
                for r in primary_hw_audio
                if any(vtok in str(r.get("DeviceName", "")).lower() for vtok in hw_audio_vendor_tokens)
            ),
            None,
        )
        or (primary_hw_audio[0] if primary_hw_audio else None)
        or next(
            (
                r
                for r in non_proxy_audio
                if not str(r.get("DeviceName", "")).strip().lower().startswith("microsoft ")
                and str(r.get("DeviceName", "")).strip().lower() != "high definition audio device"
            ),
            None,
        )
        or (non_proxy_audio[0] if non_proxy_audio else None)
    )

    for key, row in (("gpu", gpu), ("wifi", wifi), ("audio", audio)):
        if row and row.get("DriverVersion"):
            metrics.append(
                Metric(
                    f"hardware.driver.{key}.version",
                    str(row["DriverVersion"]),
                    "version",
                    MetricStatus.HEALTHY,
                    "cim:Win32_PnPSignedDriver",
                    f"{row.get('DeviceName', key)} (compared against local baseline only)",
                )
            )
        elif key == "wifi":
            metrics.append(
                Metric(
                    "hardware.driver.wifi.version",
                    None,
                    "version",
                    MetricStatus.UNSUPPORTED,
                    "cim:Win32_PnPSignedDriver",
                    "not_applicable: No physical Wi-Fi adapter detected",
                )
            )
        else:
            metrics.append(
                Metric(
                    f"hardware.driver.{key}.version",
                    None,
                    "version",
                    MetricStatus.UNAVAILABLE,
                    "cim:Win32_PnPSignedDriver",
                    f"No matching signed {key} driver metadata returned",
                )
            )

    return metrics, errors


def _collect_tpm_and_secure_boot(
    prefetched_tpm: tuple[Any, str | None] | None = None,
    prefetched_sb: tuple[Any, str | None] | None = None,
    *,
    include_admin_queries: bool = True,
) -> tuple[list[Metric], list[str]]:
    if not include_admin_queries:
        return (
            [
                Metric(
                    "hardware.tpm.ready",
                    None,
                    "bool",
                    MetricStatus.PERMISSION_DENIED,
                    "cim:Get-Tpm",
                    "Administrator privileges required to query TPM status",
                ),
                Metric(
                    "hardware.secure_boot.enabled",
                    None,
                    "bool",
                    MetricStatus.PERMISSION_DENIED,
                    "powershell:Confirm-SecureBootUEFI",
                    "Administrator privileges required to query Secure Boot status",
                ),
            ],
            [],
        )

    metrics: list[Metric] = []
    errors: list[str] = []

    if prefetched_tpm is not None:
        tpm_data, tpm_err = prefetched_tpm
    else:
        tpm_cmd = (
            "$res = $null; "
            "try { "
            "$t = Get-Tpm -ErrorAction Stop 2>&1; "
            "if ($t -is [string] -or $t -is [System.Management.Automation.ErrorRecord]) { "
            "$res = [PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=[string]$t } "
            "} elseif ($null -ne $t -and $t.PSObject.Properties['TpmReady']) { "
            "$res = [PSCustomObject]@{ TpmPresent=$t.TpmPresent; TpmReady=$t.TpmReady; TpmEnabled=$t.TpmEnabled; RawError=$null } "
            "} else { "
            "$res = [PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=([string]$t) } "
            "} "
            "} catch { "
            "$res = [PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=\"$($_.CategoryInfo.Category): $($_.Exception.Message)\" } "
            "}; $res | ConvertTo-Json -Compress"
        )
        tpm_data, tpm_err = run_powershell_json(tpm_cmd, expect_list=False)

    if tpm_err is not None:
        errors.append(f"Get-Tpm failed: {tpm_err}")
        metrics.append(
            Metric(
                "hardware.tpm.ready",
                None,
                "bool",
                _error_status(tpm_err),
                "cim:Get-Tpm",
                f"Unable to query TPM state: {tpm_err}",
            )
        )
    elif isinstance(tpm_data, str) and tpm_data.strip():
        raw_msg = tpm_data.strip()
        metrics.append(
            Metric(
                "hardware.tpm.ready",
                None,
                "bool",
                _error_status(raw_msg),
                "cim:Get-Tpm",
                f"Unable to query TPM state: {raw_msg}",
            )
        )
    elif isinstance(tpm_data, dict):
        raw_err = str(tpm_data.get("RawError") or "").strip()
        tpm_ready = tpm_data.get("TpmReady")
        if raw_err:
            metrics.append(
                Metric(
                    "hardware.tpm.ready",
                    None,
                    "bool",
                    _error_status(raw_err),
                    "cim:Get-Tpm",
                    f"Unable to query TPM state: {raw_err}",
                )
            )
        elif isinstance(tpm_ready, bool):
            metrics.append(
                Metric(
                    "hardware.tpm.ready",
                    tpm_ready,
                    "bool",
                    MetricStatus.HEALTHY if tpm_ready else MetricStatus.WARNING,
                    "cim:Get-Tpm",
                    "" if tpm_ready else "TPM is not ready",
                )
            )
        else:
            metrics.append(
                Metric(
                    "hardware.tpm.ready",
                    None,
                    "bool",
                    MetricStatus.UNAVAILABLE,
                    "cim:Get-Tpm",
                    "TpmReady boolean not present in Get-Tpm response",
                )
            )

    if prefetched_sb is not None:
        sb_data, sb_err = prefetched_sb
    else:
        sb_cmd = (
            "$res = $null; "
            "try { $v = Confirm-SecureBootUEFI; "
            "$res = [PSCustomObject]@{ Supported=$true; Enabled=[bool]$v; Error=$null; ExceptionType=$null } } "
            "catch [System.PlatformNotSupportedException] { "
            "$res = [PSCustomObject]@{ Supported=$false; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } } "
            "catch { "
            "$res = [PSCustomObject]@{ Supported=$null; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } }; "
            "$res | ConvertTo-Json -Compress"
        )
        sb_data, sb_err = run_powershell_json(sb_cmd, expect_list=False)
    if sb_err is not None:
        errors.append(f"Confirm-SecureBootUEFI failed: {sb_err}")
        metrics.append(
            Metric(
                "hardware.secure_boot.enabled",
                None,
                "bool",
                _error_status(sb_err),
                "powershell:Confirm-SecureBootUEFI",
                f"Unable to query Secure Boot: {sb_err}",
            )
        )
    elif isinstance(sb_data, dict):
        supported = sb_data.get("Supported")
        enabled = sb_data.get("Enabled")
        inner_err = str(sb_data.get("Error") or "")
        exc_type = str(sb_data.get("ExceptionType") or "")
        combined_sb_err = f"{exc_type}: {inner_err}".strip(": ")

        if supported is False:
            metrics.append(
                Metric(
                    "hardware.secure_boot.enabled",
                    None,
                    "bool",
                    MetricStatus.UNSUPPORTED,
                    "powershell:Confirm-SecureBootUEFI",
                    inner_err or "Secure Boot not supported on this firmware",
                )
            )
        elif isinstance(enabled, bool):
            metrics.append(
                Metric(
                    "hardware.secure_boot.enabled",
                    enabled,
                    "bool",
                    MetricStatus.HEALTHY if enabled else MetricStatus.WARNING,
                    "powershell:Confirm-SecureBootUEFI",
                    "" if enabled else "Secure Boot is disabled",
                )
            )
        else:
            metrics.append(
                Metric(
                    "hardware.secure_boot.enabled",
                    None,
                    "bool",
                    _error_status(combined_sb_err) if combined_sb_err else MetricStatus.UNAVAILABLE,
                    "powershell:Confirm-SecureBootUEFI",
                    inner_err or exc_type or "Secure Boot state unavailable",
                )
            )

    return metrics, errors


def _derive_hardware_metric_alerts(metrics: list[Metric]) -> list[Alert]:
    """Emit structured alerts for warning/critical thermal, TPM, and Secure Boot states."""
    alerts: list[Alert] = []
    for m in metrics:
        if m.name == "hardware.thermal.max_celsius" and m.status in (
            MetricStatus.WARNING,
            MetricStatus.CRITICAL,
        ):
            sev = AlertSeverity.CRITICAL if m.status == MetricStatus.CRITICAL else AlertSeverity.WARNING
            alerts.append(
                Alert(
                    alert_id="hardware.thermal_high",
                    category=AlertCategory.HEALTH,
                    severity=sev,
                    summary=f"ACPI thermal zone reading elevated ({m.value} C)",
                    evidence=f"{m.source}: {m.reason or f'max_celsius={m.value}'}",
                    confidence="high",
                    fix_hint="Check laptop ventilation, fan acoustics, and background CPU load via `--why-slow`.",
                    blast_radius=BlastRadius.MANUAL_REVIEW,
                    dedup_key="hardware.thermal_high",
                )
            )
        elif m.name == "hardware.tpm.ready" and m.value is False:
            alerts.append(
                Alert(
                    alert_id="hardware.tpm_not_ready",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.WARNING,
                    summary="TPM security processor is reported as not ready",
                    evidence=f"{m.source}: TpmReady=False",
                    confidence="high",
                    fix_hint=(
                        f"Review {format_settings_guidance('ms-settings:windowsdefender', sub_path='Open Windows Security -> Device security -> Security processor details')}."
                    ),
                    blast_radius=BlastRadius.MANUAL_REVIEW,
                    dedup_key="hardware.tpm_not_ready",
                )
            )
        elif m.name == "hardware.secure_boot.enabled" and m.value is False:
            alerts.append(
                Alert(
                    alert_id="hardware.secure_boot_disabled",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.WARNING,
                    summary="UEFI Secure Boot is disabled",
                    evidence=f"{m.source}: Confirm-SecureBootUEFI=False",
                    confidence="high",
                    fix_hint="Review UEFI firmware Secure Boot settings if disabled unintentionally.",
                    blast_radius=BlastRadius.MANUAL_REVIEW,
                    dedup_key="hardware.secure_boot_disabled",
                )
            )
    return alerts


_HARDWARE_BATCH_KEYS: tuple[str, ...] = (
    "hardware_physical_disks",
    "hardware_reliability_counters",
    "hardware_battery_static",
    "hardware_battery_full",
    "hardware_thermal",
    "hardware_cpu_perf",
    "hardware_bios",
    "hardware_drivers",
    "hardware_tpm",
    "hardware_secure_boot",
)


def _batch_prefetch(
    batch_context: PowerShellBatchContext | None,
    key: str,
    *,
    expect_list: bool = False,
) -> tuple[Any, str | None] | None:
    if batch_context is None or not batch_context.has(key):
        return None
    if batch_context.is_ok(key):
        raw = batch_context.get(key, expect_list=expect_list)
        if expect_list:
            return _as_dict_list(raw), None
        return raw, None
    return None, batch_context.error(key)


def collect_hardware_smart(
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
    """Run the read-only hardware_smart collector using shared or isolated batched CIM queries."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    try:
        has_battery = psutil.sensors_battery() is not None
    except OSError:
        has_battery = True

    elevated = is_admin()
    has_shared_batch = batch_context is not None and any(
        batch_context.has(k) for k in _HARDWARE_BATCH_KEYS
    )

    if has_shared_batch:
        disk_metrics, disk_alerts, disk_errors = _collect_storage_reliability(
            prefetched_disks=_batch_prefetch(batch_context, "hardware_physical_disks", expect_list=True),
            prefetched_counters=_batch_prefetch(
                batch_context, "hardware_reliability_counters", expect_list=True
            ),
            include_admin_queries=elevated,
        )
        batt_metrics, batt_alerts, batt_errors = _collect_battery(
            prefetched_static=_batch_prefetch(batch_context, "hardware_battery_static", expect_list=True),
            prefetched_full=_batch_prefetch(batch_context, "hardware_battery_full", expect_list=True),
        )
        thermal_metric, thermal_err = _collect_thermal(
            prefetched=_batch_prefetch(batch_context, "hardware_thermal", expect_list=True),
        )
        cpu_throttle_metric, cpu_throttle_err = _collect_cpu_throttling(
            prefetched=_batch_prefetch(batch_context, "hardware_cpu_perf", expect_list=False),
        )
        bios_drv_metrics, bios_drv_errors = _collect_bios_and_drivers(
            prefetched_bios=_batch_prefetch(batch_context, "hardware_bios", expect_list=False),
            prefetched_drivers=_batch_prefetch(batch_context, "hardware_drivers", expect_list=True),
        )
        sec_metrics, sec_errors = _collect_tpm_and_secure_boot(
            prefetched_tpm=_batch_prefetch(batch_context, "hardware_tpm", expect_list=False),
            prefetched_sb=_batch_prefetch(batch_context, "hardware_secure_boot", expect_list=False),
            include_admin_queries=elevated,
        )
    else:
        batch, batch_err = _fetch_hardware_cim_batch(
            include_battery=has_battery,
            include_admin_queries=elevated,
        )
        if isinstance(batch, dict):
            disk_err = str(batch.get("DiskError") or "").strip() or None
            rel_err = str(batch.get("ReliabilityError") or "").strip() or None
            batt_static_err = str(batch.get("BatteryStaticError") or "").strip() or None
            batt_full_err = str(batch.get("BatteryFullError") or "").strip() or None
            thermal_err_in = str(batch.get("ThermalError") or "").strip() or None
            cpu_err_in = str(batch.get("CpuPerfError") or "").strip() or None
            bios_err_in = str(batch.get("BiosError") or "").strip() or None
            drv_err_in = str(batch.get("DriversError") or "").strip() or None
            tpm_err_in = str(batch.get("TpmError") or "").strip() or None
            sb_err_in = str(batch.get("SecureBootError") or "").strip() or None

            disk_metrics, disk_alerts, disk_errors = _collect_storage_reliability(
                prefetched_disks=(_as_dict_list(batch.get("PhysicalDisks")), disk_err),
                prefetched_counters=(_as_dict_list(batch.get("ReliabilityCounters")), rel_err),
                include_admin_queries=elevated,
            )
            batt_metrics, batt_alerts, batt_errors = _collect_battery(
                prefetched_static=(_as_dict_list(batch.get("BatteryStatic")), batt_static_err),
                prefetched_full=(_as_dict_list(batch.get("BatteryFull")), batt_full_err),
            )
            thermal_metric, thermal_err = _collect_thermal(
                prefetched=(_as_dict_list(batch.get("Thermal")), thermal_err_in),
            )
            cpu_throttle_metric, cpu_throttle_err = _collect_cpu_throttling(
                prefetched=(batch.get("CpuPerf"), cpu_err_in),
            )
            bios_drv_metrics, bios_drv_errors = _collect_bios_and_drivers(
                prefetched_bios=(batch.get("Bios"), bios_err_in),
                prefetched_drivers=(_as_dict_list(batch.get("Drivers")), drv_err_in),
            )
            sec_metrics, sec_errors = _collect_tpm_and_secure_boot(
                prefetched_tpm=(batch.get("Tpm"), tpm_err_in),
                prefetched_sb=(batch.get("SecureBoot"), sb_err_in),
                include_admin_queries=elevated,
            )
        else:
            if batch_err:
                errors.append(f"Batched hardware CIM query failed (falling back): {batch_err}")
            disk_metrics, disk_alerts, disk_errors = _collect_storage_reliability(
                include_admin_queries=elevated,
            )
            batt_metrics, batt_alerts, batt_errors = _collect_battery()
            thermal_metric, thermal_err = _collect_thermal()
            cpu_throttle_metric, cpu_throttle_err = _collect_cpu_throttling()
            bios_drv_metrics, bios_drv_errors = _collect_bios_and_drivers()
            sec_metrics, sec_errors = _collect_tpm_and_secure_boot(
                include_admin_queries=elevated,
            )

    metrics.extend(disk_metrics)
    alerts.extend(disk_alerts)
    errors.extend(disk_errors)

    metrics.extend(batt_metrics)
    alerts.extend(batt_alerts)
    errors.extend(batt_errors)

    metrics.append(thermal_metric)
    if thermal_err:
        errors.append(thermal_err)

    metrics.append(cpu_throttle_metric)
    if cpu_throttle_err:
        errors.append(cpu_throttle_err)

    metrics.extend(bios_drv_metrics)
    errors.extend(bios_drv_errors)

    metrics.extend(sec_metrics)
    errors.extend(sec_errors)

    alerts.extend(_derive_hardware_metric_alerts(metrics))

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
        module="hardware_smart",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
