from __future__ import annotations

import ctypes
import re
import shutil
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_command_text, run_powershell_json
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

_EFI_GPT_GUID = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
_BYTES_PER_MB = float(1024**2)


def _disk_slug(device_id: Any, fallback_idx: int) -> str:
    raw = str(device_id).strip() if device_id is not None else str(fallback_idx)
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", raw).strip("_").lower()
    return slug or str(fallback_idx)


def _error_status(err: str) -> MetricStatus:
    if is_access_denied_error(err):
        return MetricStatus.PERMISSION_DENIED
    lowered = err.lower()
    if (
        "not supported" in lowered
        or "notsupported" in lowered
        or "invalid class" in lowered
        or "invalidclass" in lowered
    ):
        return MetricStatus.UNSUPPORTED
    return MetricStatus.UNAVAILABLE


def _collect_storage_reliability() -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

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
            ["powercfg", "/batteryreport", "/xml", "/output", str(xml_path)]
        )
        if err is not None:
            return None, None, None, f"powercfg /batteryreport failed: {err}"
        if not xml_path.exists():
            return None, None, None, "powercfg /batteryreport produced no XML output"

        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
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
                        if cyc >= 0:
                            cycle_values.append(cyc)
                    except ValueError:
                        pass
            if b_design is not None and b_full is not None:
                total_design += b_design
                total_full += b_full

        if total_design <= 0 or total_full <= 0:
            return None, None, None, "Battery capacities missing or non-positive in batteryreport XML"

        cycle_count = sum(cycle_values) if cycle_values else None
        return total_design, total_full, cycle_count, None
    finally:
        try:
            if xml_path.exists():
                xml_path.unlink()
        except OSError:
            pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _collect_battery() -> tuple[list[Metric], list[Alert], list[str]]:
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

    static_cmd = (
        "Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData -ErrorAction Stop "
        "| Select-Object InstanceName, DesignedCapacity | ConvertTo-Json -Compress"
    )
    full_cmd = (
        "Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop "
        "| Select-Object InstanceName, FullChargedCapacity | ConvertTo-Json -Compress"
    )
    static_data, static_err = run_powershell_json(static_cmd, expect_list=True)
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


def _get_volume_free_bytes(volume_path: str) -> tuple[int | None, int]:
    """Query free bytes on a Windows volume GUID path via Win32 GetDiskFreeSpaceExW (no mounting)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        free_avail = ctypes.c_ulonglong(0)
        total_bytes = ctypes.c_ulonglong(0)
        total_free = ctypes.c_ulonglong(0)
        ok = kernel32.GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(volume_path),
            ctypes.byref(free_avail),
            ctypes.byref(total_bytes),
            ctypes.byref(total_free),
        )
        if not ok:
            return None, int(ctypes.get_last_error())
        return int(free_avail.value), 0
    except (AttributeError, OSError):
        return None, -1


def _collect_efi_free_mb() -> tuple[Metric, str | None]:
    """Read EFI System Partition free MB directly via \\\\?\\Volume{...}\\ without mounting."""
    disk_cmd = (
        "Get-Disk | Select-Object Number, PartitionStyle, IsBoot, IsSystem "
        "| ConvertTo-Json -Compress"
    )
    disks, disk_err = run_powershell_json(disk_cmd, expect_list=True)
    if disk_err is not None:
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                _error_status(disk_err),
                "cim:Get-Disk",
                f"Unable to query system disk for EFI check: {disk_err}",
            ),
            f"EFI disk query failed: {disk_err}",
        )

    sys_disk = next((d for d in (disks or []) if d.get("IsSystem") or d.get("IsBoot")), None)
    if sys_disk is None and disks:
        sys_disk = disks[0]
    if sys_disk is None:
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                MetricStatus.UNAVAILABLE,
                "cim:Get-Disk",
                "No system disk returned for EFI inspection",
            ),
            None,
        )

    style = str(sys_disk.get("PartitionStyle") or "").strip().upper()
    if style == "MBR":
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                MetricStatus.UNSUPPORTED,
                "cim:Get-Disk",
                "not_applicable: System disk uses MBR partition style (no EFI System Partition)",
            ),
            None,
        )

    efi_cmd = (
        f"Get-Partition | Where-Object {{ $_.GptType -eq '{_EFI_GPT_GUID}' }} "
        "| Select-Object DiskNumber, PartitionNumber, Size, AccessPaths "
        "| ConvertTo-Json -Compress"
    )
    efi_parts, efi_err = run_powershell_json(efi_cmd, expect_list=True)
    if efi_err is not None:
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                _error_status(efi_err),
                "cim:Get-Partition",
                f"Unable to query EFI partition metadata: {efi_err}",
            ),
            f"EFI partition query failed: {efi_err}",
        )

    if not efi_parts:
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                MetricStatus.UNSUPPORTED,
                "cim:Get-Partition",
                "not_applicable: No GPT EFI System Partition present",
            ),
            None,
        )

    disk_num = sys_disk.get("Number")
    efi_part = next((p for p in efi_parts if p.get("DiskNumber") == disk_num), efi_parts[0])
    raw_paths = efi_part.get("AccessPaths") or []
    if isinstance(raw_paths, str):
        raw_paths = [raw_paths]
    vol_path = next(
        (str(p) for p in raw_paths if isinstance(p, str) and p.lower().startswith("\\\\?\\volume{")),
        None,
    )
    if not vol_path:
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                MetricStatus.UNAVAILABLE,
                "cim:Get-Partition",
                "EFI Volume GUID path unavailable (never mounted per read-only policy)",
            ),
            None,
        )

    free_bytes, win_err = _get_volume_free_bytes(vol_path)
    if free_bytes is None:
        if win_err == 5:
            return (
                Metric(
                    "hardware.efi_partition.free_mb",
                    None,
                    "MB",
                    MetricStatus.PERMISSION_DENIED,
                    "win32:GetDiskFreeSpaceExW",
                    "Access denied reading EFI volume free space without elevation (Win32 error 5)",
                ),
                None,
            )
        return (
            Metric(
                "hardware.efi_partition.free_mb",
                None,
                "MB",
                MetricStatus.UNAVAILABLE,
                "win32:GetDiskFreeSpaceExW",
                f"Unable to query EFI volume free space (Win32 error {win_err})",
            ),
            None,
        )

    free_mb = round(free_bytes / _BYTES_PER_MB, 1)
    if free_mb < 15.0:
        efi_status = MetricStatus.CRITICAL
        efi_reason = f"EFI System Partition critically low ({free_mb:.1f} MB free)"
    elif free_mb < 35.0:
        efi_status = MetricStatus.WARNING
        efi_reason = f"EFI System Partition low ({free_mb:.1f} MB free)"
    else:
        efi_status = MetricStatus.HEALTHY
        efi_reason = "Queried directly via volume GUID path (unmounted)"
    return (
        Metric(
            "hardware.efi_partition.free_mb",
            free_mb,
            "MB",
            efi_status,
            "win32:GetDiskFreeSpaceExW",
            efi_reason,
        ),
        None,
    )


def _collect_cpu_throttling() -> tuple[Metric, str | None]:
    """Zero-driver CPU performance/frequency throttling check via Windows perf counters."""
    cmd = (
        "Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation "
        "-Filter \"Name='_Total'\" -ErrorAction Stop "
        "| Select-Object Name, PercentProcessorPerformance, PercentofMaximumFrequency "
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
    if perf_int < 60:
        status = MetricStatus.WARNING
        reason = f"Possible CPU frequency/power throttling observed ({perf_int}%{freq_note})"
    else:
        status = MetricStatus.HEALTHY
        reason = f"Zero-driver CPU performance counter ({perf_int}%{freq_note})"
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


def _collect_thermal() -> tuple[Metric, str | None]:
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


def _collect_bios_and_drivers() -> tuple[list[Metric], list[str]]:
    metrics: list[Metric] = []
    errors: list[str] = []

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

    gpu = next((r for r in rows if str(r.get("DeviceClass", "")).lower() == "display"), None)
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
    audio = next((r for r in rows if str(r.get("DeviceClass", "")).lower() == "media"), None)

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


def _collect_tpm_and_secure_boot() -> tuple[list[Metric], list[str]]:
    metrics: list[Metric] = []
    errors: list[str] = []

    tpm_cmd = "Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled | ConvertTo-Json -Compress"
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
    elif isinstance(tpm_data, dict):
        tpm_ready = tpm_data.get("TpmReady")
        if isinstance(tpm_ready, bool):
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


def collect_hardware_smart() -> CheckResult:
    """Run the read-only hardware_smart collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    disk_metrics, disk_alerts, disk_errors = _collect_storage_reliability()
    metrics.extend(disk_metrics)
    alerts.extend(disk_alerts)
    errors.extend(disk_errors)

    batt_metrics, batt_alerts, batt_errors = _collect_battery()
    metrics.extend(batt_metrics)
    alerts.extend(batt_alerts)
    errors.extend(batt_errors)

    thermal_metric, thermal_err = _collect_thermal()
    metrics.append(thermal_metric)
    if thermal_err:
        errors.append(thermal_err)

    cpu_throttle_metric, cpu_throttle_err = _collect_cpu_throttling()
    metrics.append(cpu_throttle_metric)
    if cpu_throttle_err:
        errors.append(cpu_throttle_err)

    efi_metric, efi_err = _collect_efi_free_mb()
    metrics.append(efi_metric)
    if efi_err:
        errors.append(efi_err)

    bios_drv_metrics, bios_drv_errors = _collect_bios_and_drivers()
    metrics.extend(bios_drv_metrics)
    errors.extend(bios_drv_errors)

    sec_metrics, sec_errors = _collect_tpm_and_secure_boot()
    metrics.extend(sec_metrics)
    errors.extend(sec_errors)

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
