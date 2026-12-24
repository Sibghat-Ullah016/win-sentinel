from __future__ import annotations

import os
import re
import stat
import time
import winreg
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_powershell_json
from src.config import (
    CRITICAL_FREE_GB,
    CRITICAL_FREE_PERCENT,
    MAX_SCAN_DEPTH,
    MAX_SCAN_FILES,
    MIN_FREE_GB,
    MIN_FREE_PERCENT,
    CulpritTarget,
    get_allowlisted_culprit_targets,
    get_system_drive,
)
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

_BYTES_PER_GB = float(1024**3)
_BYTES_PER_MB = float(1024**2)
_STORAGE_SENSE_SUBKEY = (
    r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy"
)
_EFI_GPT_GUID = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"


@dataclass
class ScanStats:
    exists: bool = False
    total_bytes: int = 0
    file_count: int = 0
    skipped_reparse: int = 0
    skipped_access_denied: int = 0
    hit_depth_cap: bool = False
    hit_file_cap: bool = False


def _drive_slug(mountpoint: str) -> str:
    cleaned = mountpoint.strip().rstrip("\\/:")
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", cleaned).strip("_").lower()
    return slug or "root"


def _is_reparse_stat(st: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _is_symlink_or_junction_stat(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if not _is_reparse_stat(st):
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    symlink_tag = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)
    mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    if tag:
        return tag in (symlink_tag, mount_tag)
    return True


def _has_reparse_ancestor(root: Path) -> bool:
    for parent in root.parents:
        if parent.parent == parent:
            continue
        try:
            st = os.lstat(parent)
            if _is_symlink_or_junction_stat(st):
                return True
        except OSError:
            continue
    return False


def scan_directory_bounded(
    root: Path,
    max_depth: int = MAX_SCAN_DEPTH,
    max_files: int = MAX_SCAN_FILES,
    match_extensions: tuple[str, ...] = (),
) -> ScanStats:
    """Safely measure a directory tree without following symlinks, junctions, or reparse points."""
    stats = ScanStats()
    if _has_reparse_ancestor(root):
        stats.skipped_reparse += 1
        return stats

    try:
        root_st = os.lstat(root)
    except FileNotFoundError:
        return stats
    except (PermissionError, OSError):
        stats.exists = True
        stats.skipped_access_denied += 1
        return stats

    stats.exists = True
    if stat.S_ISLNK(root_st.st_mode) or _is_reparse_stat(root_st) or (
        hasattr(root, "is_junction") and root.is_junction()
    ):
        stats.skipped_reparse += 1
        return stats
    if not stat.S_ISDIR(root_st.st_mode):
        return stats

    normalized_exts = tuple(ext.lower() for ext in match_extensions)
    queue: deque[tuple[Path, int]] = deque([(root, 0)])

    while queue:
        current_dir, depth = queue.popleft()
        try:
            with os.scandir(current_dir) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            stats.skipped_reparse += 1
                            continue

                        st = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(st.st_mode) or _is_reparse_stat(st):
                            stats.skipped_reparse += 1
                            continue

                        if entry.is_dir(follow_symlinks=False):
                            if depth < max_depth:
                                queue.append((Path(entry.path), depth + 1))
                            else:
                                stats.hit_depth_cap = True
                            continue

                        if entry.is_file(follow_symlinks=False):
                            if stats.file_count >= max_files:
                                stats.hit_file_cap = True
                                return stats
                            stats.file_count += 1
                            if not normalized_exts or entry.name.lower().endswith(normalized_exts):
                                stats.total_bytes += st.st_size
                    except PermissionError:
                        stats.skipped_access_denied += 1
                    except OSError:
                        stats.skipped_access_denied += 1
        except PermissionError:
            stats.skipped_access_denied += 1
        except OSError:
            stats.skipped_access_denied += 1

    return stats


def _evaluate_volume_thresholds(
    free_gb: float,
    free_pct: float,
    min_free_gb: float = MIN_FREE_GB,
    min_free_percent: float = MIN_FREE_PERCENT,
    total_gb: float | None = None,
) -> tuple[MetricStatus, str]:
    is_tiny_partition = total_gb is not None and total_gb < CRITICAL_FREE_GB
    triggered_rules: list[str] = []
    if not is_tiny_partition and free_gb < min_free_gb:
        triggered_rules.append(f"absolute threshold (< {min_free_gb:.1f} GB)")
    if free_pct < min_free_percent:
        triggered_rules.append(f"percentage threshold (< {min_free_percent:.1f}%)")

    if not triggered_rules:
        return MetricStatus.HEALTHY, ""

    is_critical = (not is_tiny_partition and free_gb < CRITICAL_FREE_GB) or free_pct < CRITICAL_FREE_PERCENT
    status = MetricStatus.CRITICAL if is_critical else MetricStatus.WARNING
    rule_summary = " and ".join(triggered_rules)
    reason = (
        f"Low free space triggered {rule_summary} "
        f"({free_gb:.2f} GB / {free_pct:.1f}% free). "
        "Capacity warning only; not evidence of disk hardware failure."
    )
    return status, reason


def _collect_volumes() -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    try:
        partitions = psutil.disk_partitions(all=False)
    except OSError as exc:
        errors.append(f"psutil.disk_partitions failed: {exc}")
        return metrics, alerts, errors

    fixed_partitions = [
        p
        for p in partitions
        if p.fstype and "cdrom" not in p.opts.lower() and "fixed" in p.opts.lower()
    ]

    for part in fixed_partitions:
        slug = _drive_slug(part.mountpoint)
        drive_label = part.mountpoint.rstrip("\\")
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except PermissionError:
            metrics.append(
                Metric(
                    name=f"storage.volume.{slug}.free_gb",
                    value=None,
                    unit="GB",
                    status=MetricStatus.PERMISSION_DENIED,
                    source="psutil",
                    reason=f"Access denied reading volume {drive_label}",
                )
            )
            continue
        except OSError as exc:
            metrics.append(
                Metric(
                    name=f"storage.volume.{slug}.free_gb",
                    value=None,
                    unit="GB",
                    status=MetricStatus.UNAVAILABLE,
                    source="psutil",
                    reason=f"Unable to query volume {drive_label}: {exc}",
                )
            )
            continue

        total_gb = round(usage.total / _BYTES_PER_GB, 2)
        free_gb = round(usage.free / _BYTES_PER_GB, 2)
        free_pct = round((usage.free / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
        vol_status, reason = _evaluate_volume_thresholds(
            free_gb=free_gb,
            free_pct=free_pct,
            total_gb=total_gb,
        )

        metrics.extend(
            [
                Metric(
                    name=f"storage.volume.{slug}.capacity_gb",
                    value=total_gb,
                    unit="GB",
                    status=MetricStatus.HEALTHY,
                    source="psutil",
                ),
                Metric(
                    name=f"storage.volume.{slug}.free_gb",
                    value=free_gb,
                    unit="GB",
                    status=vol_status,
                    source="psutil",
                    reason=reason,
                ),
                Metric(
                    name=f"storage.volume.{slug}.free_percent",
                    value=free_pct,
                    unit="%",
                    status=vol_status,
                    source="psutil",
                    reason=reason,
                ),
            ]
        )

        if vol_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
            severity = (
                AlertSeverity.CRITICAL
                if vol_status == MetricStatus.CRITICAL
                else AlertSeverity.WARNING
            )
            alerts.append(
                Alert(
                    alert_id=f"storage.{slug}_low_space",
                    category=AlertCategory.HEALTH,
                    severity=severity,
                    summary=f"Low free space on volume {drive_label} ({free_gb:.2f} GB / {free_pct:.1f}% free)",
                    evidence=f"psutil.disk_usage({part.mountpoint}): {reason}",
                    confidence="high",
                    fix_hint=(
                        "Inspect Storage Settings (ms-settings:storagesense) and manually clean "
                        "large Downloads, temporary files, or package caches."
                    ),
                    blast_radius=BlastRadius.SAFE,
                    dedup_key=f"storage.{slug}_low_space",
                )
            )

    return metrics, alerts, errors


def _format_scan_notes(stats: ScanStats, base_note: str = "") -> str:
    notes: list[str] = []
    if base_note:
        notes.append(base_note)
    if stats.hit_depth_cap:
        notes.append(f"depth capped at {MAX_SCAN_DEPTH}")
    if stats.hit_file_cap:
        notes.append(f"file count capped at {MAX_SCAN_FILES}")
    if stats.skipped_reparse:
        notes.append(f"skipped {stats.skipped_reparse} symlink/reparse entries")
    if stats.skipped_access_denied:
        notes.append(f"skipped {stats.skipped_access_denied} inaccessible entries")
    return "; ".join(notes)


def _collect_windows_old(system_drive: str | None = None) -> tuple[list[Metric], list[Alert]]:
    drive = system_drive or get_system_drive()
    win_old_path = Path(f"{drive}\\Windows.old")

    if not win_old_path.exists():
        return (
            [
                Metric(
                    name="storage.windows_old.present",
                    value=False,
                    unit="bool",
                    status=MetricStatus.HEALTHY,
                    source="filesystem",
                ),
                Metric(
                    name="storage.windows_old.size_gb",
                    value=0.0,
                    unit="GB",
                    status=MetricStatus.HEALTHY,
                    source="filesystem",
                ),
            ],
            [],
        )

    stats = scan_directory_bounded(win_old_path)
    size_gb = round(stats.total_bytes / _BYTES_PER_GB, 2)
    scan_note = _format_scan_notes(stats, base_note="Previous Windows installation folder present")

    metrics = [
        Metric(
            name="storage.windows_old.present",
            value=True,
            unit="bool",
            status=MetricStatus.WARNING,
            source="filesystem",
            reason="Previous Windows installation folder exists",
        ),
        Metric(
            name="storage.windows_old.size_gb",
            value=size_gb,
            unit="GB",
            status=MetricStatus.WARNING,
            source="filesystem",
            reason=scan_note,
        ),
    ]
    alerts = [
        Alert(
            alert_id="storage.windows_old_present",
            category=AlertCategory.CONFIG,
            severity=AlertSeverity.INFO,
            summary=f"Windows.old folder detected (~{size_gb:.2f} GB bounded estimate)",
            evidence=f"filesystem:{win_old_path}: {scan_note}",
            confidence="medium" if (stats.hit_depth_cap or stats.hit_file_cap) else "high",
            fix_hint=(
                "If your current Windows build is stable, remove it via Storage Settings "
                "(ms-settings:storagesense) -> Cleanup recommendations -> Previous Windows installation(s)."
            ),
            blast_radius=BlastRadius.BACKUP_FIRST,
            dedup_key="storage.windows_old_present",
        )
    ]
    return metrics, alerts


def _collect_storage_sense() -> Metric:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _STORAGE_SENSE_SUBKEY,
            0,
            winreg.KEY_READ,
        ) as key:
            value, _reg_type = winreg.QueryValueEx(key, "01")
    except FileNotFoundError:
        return Metric(
            name="storage.storage_sense.enabled",
            value=None,
            unit="bool",
            status=MetricStatus.UNAVAILABLE,
            source="winreg",
            reason="Storage Sense registry policy value not found",
        )
    except PermissionError:
        return Metric(
            name="storage.storage_sense.enabled",
            value=None,
            unit="bool",
            status=MetricStatus.PERMISSION_DENIED,
            source="winreg",
            reason="Access denied reading Storage Sense registry key",
        )
    except OSError as exc:
        return Metric(
            name="storage.storage_sense.enabled",
            value=None,
            unit="bool",
            status=MetricStatus.ERROR,
            source="winreg",
            reason=f"Error reading Storage Sense registry key: {exc}",
        )

    enabled = bool(value)
    return Metric(
        name="storage.storage_sense.enabled",
        value=enabled,
        unit="bool",
        status=MetricStatus.HEALTHY,
        source="winreg",
        reason="" if enabled else "Storage Sense is disabled (configuration observation)",
    )


def _select_system_disk(disks: list[dict[str, Any]]) -> dict[str, Any] | None:
    for disk in disks:
        if disk.get("IsSystem") or disk.get("IsBoot"):
            return disk
    return disks[0] if disks else None


def _collect_partition_and_efi() -> tuple[list[Metric], list[str]]:
    metrics: list[Metric] = []
    errors: list[str] = []

    disk_cmd = (
        "Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, IsBoot, IsSystem "
        "| ConvertTo-Json -Compress"
    )
    disks, disk_err = run_powershell_json(disk_cmd, expect_list=True)
    if disk_err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(disk_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Get-Disk failed: {disk_err}")
        metrics.extend(
            [
                Metric(
                    name="storage.system_disk.partition_style",
                    value=None,
                    unit="style",
                    status=status,
                    source="cim:Get-Disk",
                    reason=f"Unable to query disk partition style: {disk_err}",
                ),
                Metric(
                    name="storage.efi_partition.free_mb",
                    value=None,
                    unit="MB",
                    status=status,
                    source="cim:Get-Partition",
                    reason="Skipped EFI check because system disk query failed",
                ),
            ]
        )
        return metrics, errors

    system_disk = _select_system_disk(disks or [])
    if system_disk is None:
        metrics.extend(
            [
                Metric(
                    name="storage.system_disk.partition_style",
                    value=None,
                    unit="style",
                    status=MetricStatus.UNAVAILABLE,
                    source="cim:Get-Disk",
                    reason="No disks returned by Get-Disk",
                ),
                Metric(
                    name="storage.efi_partition.free_mb",
                    value=None,
                    unit="MB",
                    status=MetricStatus.UNAVAILABLE,
                    source="cim:Get-Partition",
                    reason="No system disk identified for EFI inspection",
                ),
            ]
        )
        return metrics, errors

    raw_style = str(system_disk.get("PartitionStyle") or "").strip().upper()
    if raw_style not in ("GPT", "MBR"):
        metrics.append(
            Metric(
                name="storage.system_disk.partition_style",
                value=raw_style or None,
                unit="style",
                status=MetricStatus.UNAVAILABLE,
                source="cim:Get-Disk",
                reason=f"Unexpected partition style value: {raw_style!r}",
            )
        )
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.UNAVAILABLE,
                source="cim:Get-Partition",
                reason="Cannot evaluate EFI without confirmed GPT/MBR partition style",
            )
        )
        return metrics, errors

    metrics.append(
        Metric(
            name="storage.system_disk.partition_style",
            value=raw_style,
            unit="style",
            status=MetricStatus.HEALTHY,
            source="cim:Get-Disk",
        )
    )

    if raw_style == "MBR":
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.UNSUPPORTED,
                source="cim:Get-Disk",
                reason="System disk uses MBR partition style; EFI System Partition not applicable",
            )
        )
        return metrics, errors

    # Strictly read-only metadata query: NEVER mount or assign a drive letter to EFI.
    efi_cmd = (
        f"Get-Partition | Where-Object {{ $_.GptType -eq '{_EFI_GPT_GUID}' }} "
        "| Select-Object DiskNumber, PartitionNumber, Size, DriveLetter "
        "| ConvertTo-Json -Compress"
    )
    efi_parts, efi_err = run_powershell_json(efi_cmd, expect_list=True)
    if efi_err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(efi_err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Get-Partition (EFI) failed: {efi_err}")
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=status,
                source="cim:Get-Partition",
                reason=f"Unable to read EFI partition metadata: {efi_err}",
            )
        )
        return metrics, errors

    if not efi_parts:
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.UNAVAILABLE,
                source="cim:Get-Partition",
                reason="No EFI System Partition metadata exposed by Get-Partition",
            )
        )
        return metrics, errors

    disk_number = system_disk.get("Number")
    efi_part = next(
        (p for p in efi_parts if p.get("DiskNumber") == disk_number),
        efi_parts[0],
    )

    raw_size = efi_part.get("Size")
    if isinstance(raw_size, (int, float)) and raw_size > 0:
        metrics.append(
            Metric(
                name="storage.efi_partition.size_mb",
                value=round(raw_size / _BYTES_PER_MB, 1),
                unit="MB",
                status=MetricStatus.HEALTHY,
                source="cim:Get-Partition",
            )
        )

    raw_letter = efi_part.get("DriveLetter")
    letter = ""
    if isinstance(raw_letter, str):
        letter = raw_letter.replace("\x00", "").strip().rstrip(":")
    elif isinstance(raw_letter, int) and raw_letter > 0:
        letter = chr(raw_letter).strip()

    if not letter:
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.UNAVAILABLE,
                source="cim:Get-Partition",
                reason="EFI System Partition is unmounted; left unmounted per read-only policy",
            )
        )
        return metrics, errors

    try:
        efi_usage = psutil.disk_usage(f"{letter}:\\")
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=round(efi_usage.free / _BYTES_PER_MB, 1),
                unit="MB",
                status=MetricStatus.HEALTHY,
                source="psutil",
            )
        )
    except PermissionError:
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.PERMISSION_DENIED,
                source="psutil",
                reason=f"Access denied reading mounted EFI volume {letter}:",
            )
        )
    except OSError as exc:
        metrics.append(
            Metric(
                name="storage.efi_partition.free_mb",
                value=None,
                unit="MB",
                status=MetricStatus.UNAVAILABLE,
                source="psutil",
                reason=f"Unable to read mounted EFI volume {letter}: ({exc})",
            )
        )

    return metrics, errors


def _collect_culprit_targets(targets: Sequence[CulpritTarget]) -> list[Metric]:
    metrics: list[Metric] = []
    for target in targets:
        combined = ScanStats()
        for path in target.paths:
            partial = scan_directory_bounded(
                path,
                max_depth=MAX_SCAN_DEPTH,
                max_files=MAX_SCAN_FILES,
                match_extensions=target.match_extensions,
            )
            if partial.exists:
                combined.exists = True
                combined.total_bytes += partial.total_bytes
                combined.file_count += partial.file_count
                combined.skipped_reparse += partial.skipped_reparse
                combined.skipped_access_denied += partial.skipped_access_denied
                combined.hit_depth_cap = combined.hit_depth_cap or partial.hit_depth_cap
                combined.hit_file_cap = combined.hit_file_cap or partial.hit_file_cap

        if not combined.exists:
            reason = _format_scan_notes(combined, base_note=target.note or "Target path not present")
            metrics.append(
                Metric(
                    name=f"storage.culprit.{target.key}.size_gb",
                    value=None,
                    unit="GB",
                    status=MetricStatus.UNAVAILABLE,
                    source="filesystem",
                    reason=reason,
                )
            )
            continue

        size_gb = round(combined.total_bytes / _BYTES_PER_GB, 3)
        reason = _format_scan_notes(combined, base_note=target.note)
        metrics.append(
            Metric(
                name=f"storage.culprit.{target.key}.size_gb",
                value=size_gb,
                unit="GB",
                status=MetricStatus.HEALTHY,
                source="filesystem",
                reason=reason,
            )
        )

    return metrics


def collect_storage_hygiene() -> CheckResult:
    """Run the strictly read-only storage_hygiene collector and return a CheckResult."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    vol_metrics, vol_alerts, vol_errors = _collect_volumes()
    metrics.extend(vol_metrics)
    alerts.extend(vol_alerts)
    errors.extend(vol_errors)

    win_old_metrics, win_old_alerts = _collect_windows_old()
    metrics.extend(win_old_metrics)
    alerts.extend(win_old_alerts)

    metrics.append(_collect_storage_sense())

    part_metrics, part_errors = _collect_partition_and_efi()
    metrics.extend(part_metrics)
    errors.extend(part_errors)

    culprit_targets = [
        target for target in get_allowlisted_culprit_targets() if target.key != "windows_old"
    ]
    metrics.extend(_collect_culprit_targets(culprit_targets))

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
        module="storage_hygiene",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
