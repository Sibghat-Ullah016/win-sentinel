from __future__ import annotations

import ctypes
import os
import re
import stat
import time
import winreg
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_powershell_json
from src.collectors.powershell_batch import PowerShellBatchContext
from src.fix_guides import get_fix_guide
from src.win_nav import format_settings_guidance
from src.config import (
    CRITICAL_FREE_GB,
    CRITICAL_FREE_PERCENT,
    MAX_SCAN_DEPTH,
    MAX_SCAN_FILES,
    MIN_FREE_GB,
    MIN_FREE_PERCENT,
    CulpritTarget,
    _safe_local_dir,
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

HIDDEN_HOG_MAX_DEPTH: int = 4
HIDDEN_HOG_MAX_FILES: int = 5_000
HIDDEN_HOG_TIME_BUDGET_SEC: float = 0.6
HIDDEN_HOG_VENDOR_DIRS: tuple[str, ...] = ("AMD", "NVIDIA", "Intel", "Dell", "HP", "SWSetup")
_HIDDEN_HOG_RECLAIMABLE_WARN_BYTES: int = 2 * (1024**3)
_HIDDEN_HOG_RECLAIMABLE_INFO_BYTES: int = 1 * (1024**3)
_HIDDEN_HOG_HIBERFIL_INFO_BYTES: int = 4 * (1024**3)


@dataclass
class ScanStats:
    exists: bool = False
    total_bytes: int = 0
    file_count: int = 0
    skipped_reparse: int = 0
    skipped_access_denied: int = 0
    hit_depth_cap: bool = False
    hit_file_cap: bool = False
    hit_time_cap: bool = False
    root_access_denied: bool = False
    root_is_reparse: bool = False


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
    deadline: float | None = None,
) -> ScanStats:
    """Safely measure a directory tree without following symlinks, junctions, or reparse points."""
    stats = ScanStats()
    if deadline is not None and time.monotonic() >= deadline:
        stats.hit_time_cap = True
        return stats
    if _has_reparse_ancestor(root):
        stats.root_is_reparse = True
        stats.skipped_reparse += 1
        return stats

    try:
        root_st = os.lstat(root)
    except FileNotFoundError:
        return stats
    except PermissionError:
        stats.exists = True
        stats.root_access_denied = True
        stats.skipped_access_denied += 1
        return stats
    except OSError:
        stats.exists = True
        stats.skipped_access_denied += 1
        return stats

    stats.exists = True
    if stat.S_ISLNK(root_st.st_mode) or _is_reparse_stat(root_st) or (
        hasattr(root, "is_junction") and root.is_junction()
    ):
        stats.root_is_reparse = True
        stats.skipped_reparse += 1
        return stats
    if not stat.S_ISDIR(root_st.st_mode):
        return stats

    normalized_exts = tuple(ext.lower() for ext in match_extensions)
    # Optimization: for LocalAppData\Packages WSL .vhdx lookups, only inspect <pkg>\LocalState
    # rather than walking tens of thousands of unrelated UWP cache files.
    if root.name.lower() == "packages" and normalized_exts == (".vhdx",):
        queue: deque[tuple[Path, int]] = deque()
        try:
            with os.scandir(root) as pkg_entries:
                for pkg in pkg_entries:
                    try:
                        if pkg.is_symlink():
                            stats.skipped_reparse += 1
                            continue
                        pkg_st = pkg.stat(follow_symlinks=False)
                        if stat.S_ISLNK(pkg_st.st_mode) or _is_reparse_stat(pkg_st):
                            stats.skipped_reparse += 1
                            continue
                        if not pkg.is_dir(follow_symlinks=False):
                            continue
                        local_state = Path(pkg.path) / "LocalState"
                        try:
                            ls_st = os.lstat(local_state)
                        except FileNotFoundError:
                            continue
                        except (PermissionError, OSError):
                            stats.skipped_access_denied += 1
                            continue
                        if stat.S_ISLNK(ls_st.st_mode) or _is_reparse_stat(ls_st) or (
                            hasattr(local_state, "is_junction") and local_state.is_junction()
                        ):
                            stats.skipped_reparse += 1
                            continue
                        if stat.S_ISDIR(ls_st.st_mode):
                            queue.append((local_state, 2))
                    except (PermissionError, OSError):
                        stats.skipped_access_denied += 1
        except PermissionError:
            stats.root_access_denied = True
            stats.skipped_access_denied += 1
            return stats
        except OSError:
            stats.skipped_access_denied += 1
            return stats
    else:
        queue = deque([(root, 0)])

    while queue:
        if deadline is not None and time.monotonic() >= deadline:
            stats.hit_time_cap = True
            return stats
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
                            if (
                                deadline is not None
                                and (stats.file_count & 127) == 0
                                and time.monotonic() >= deadline
                            ):
                                stats.hit_time_cap = True
                                return stats
                            if not normalized_exts or entry.name.lower().endswith(normalized_exts):
                                stats.total_bytes += st.st_size
                    except PermissionError:
                        stats.skipped_access_denied += 1
                    except OSError:
                        stats.skipped_access_denied += 1
        except PermissionError:
            if depth == 0:
                stats.root_access_denied = True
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
                        f"Inspect {format_settings_guidance('ms-settings:storagesense')} and manually clean "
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
    if stats.hit_time_cap:
        notes.append("time budget capped")
    if stats.skipped_reparse:
        notes.append(f"skipped {stats.skipped_reparse} symlink/reparse entries")
    if stats.skipped_access_denied:
        notes.append(f"skipped {stats.skipped_access_denied} inaccessible entries")
    return "; ".join(notes)


def _collect_windows_old(system_drive: str | None = None) -> tuple[list[Metric], list[Alert]]:
    drive = system_drive or get_system_drive()
    win_old_path = Path(f"{drive}\\Windows.old")

    if _has_reparse_ancestor(win_old_path):
        reason = f"Skipped symlink/reparse ancestor for {win_old_path}"
        return (
            [
                Metric("storage.windows_old.present", None, "bool", MetricStatus.UNAVAILABLE, "filesystem", reason),
                Metric("storage.windows_old.size_gb", None, "GB", MetricStatus.UNAVAILABLE, "filesystem", reason),
            ],
            [],
        )

    try:
        win_old_st = os.lstat(win_old_path)
    except FileNotFoundError:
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
    except PermissionError:
        reason = f"Access denied inspecting {win_old_path}"
        return (
            [
                Metric("storage.windows_old.present", None, "bool", MetricStatus.PERMISSION_DENIED, "filesystem", reason),
                Metric("storage.windows_old.size_gb", None, "GB", MetricStatus.PERMISSION_DENIED, "filesystem", reason),
            ],
            [],
        )
    except OSError as exc:
        reason = f"Unable to inspect {win_old_path}: {exc}"
        return (
            [
                Metric("storage.windows_old.present", None, "bool", MetricStatus.UNAVAILABLE, "filesystem", reason),
                Metric("storage.windows_old.size_gb", None, "GB", MetricStatus.UNAVAILABLE, "filesystem", reason),
            ],
            [],
        )

    if stat.S_ISLNK(win_old_st.st_mode) or _is_reparse_stat(win_old_st) or (
        hasattr(win_old_path, "is_junction") and win_old_path.is_junction()
    ):
        reason = f"Skipped symlink/reparse point at {win_old_path}"
        return (
            [
                Metric("storage.windows_old.present", None, "bool", MetricStatus.UNAVAILABLE, "filesystem", reason),
                Metric("storage.windows_old.size_gb", None, "GB", MetricStatus.UNAVAILABLE, "filesystem", reason),
            ],
            [],
        )

    stats = scan_directory_bounded(win_old_path)
    if stats.root_access_denied:
        reason = f"Access denied reading contents of {win_old_path}"
        return (
            [
                Metric("storage.windows_old.present", True, "bool", MetricStatus.WARNING, "filesystem", "Previous Windows installation folder exists"),
                Metric("storage.windows_old.size_gb", None, "GB", MetricStatus.PERMISSION_DENIED, "filesystem", reason),
            ],
            [],
        )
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
            severity=AlertSeverity.WARNING,
            summary=f"Windows.old folder detected (~{size_gb:.2f} GB bounded estimate)",
            evidence=f"filesystem:{win_old_path}: {scan_note}",
            confidence="medium" if (stats.hit_depth_cap or stats.hit_file_cap) else "high",
            fix_hint=get_fix_guide("storage.windows_old_present", category=AlertCategory.CONFIG).fix_hint,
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


def _evaluate_efi_free_mb(free_mb: float, source: str, healthy_note: str) -> tuple[Metric, Alert | None]:
    if free_mb < 15.0:
        efi_status = MetricStatus.CRITICAL
        efi_reason = f"EFI System Partition critically low ({free_mb:.1f} MB free)"
    elif free_mb < 35.0:
        efi_status = MetricStatus.WARNING
        efi_reason = f"EFI System Partition low ({free_mb:.1f} MB free)"
    else:
        efi_status = MetricStatus.HEALTHY
        efi_reason = healthy_note

    metric = Metric(
        name="storage.efi_partition.free_mb",
        value=free_mb,
        unit="MB",
        status=efi_status,
        source=source,
        reason=efi_reason,
    )
    alert: Alert | None = None
    if efi_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
        severity = AlertSeverity.CRITICAL if efi_status == MetricStatus.CRITICAL else AlertSeverity.WARNING
        alert = Alert(
            alert_id="storage.efi_low_space",
            category=AlertCategory.HEALTH,
            severity=severity,
            summary=f"EFI System Partition free space is low ({free_mb:.1f} MB free)",
            evidence=f"{source}: {efi_reason} (Windows updates typically require >= 20 MB free on EFI)",
            confidence="high",
            fix_hint=get_fix_guide("storage.efi_low_space", category=AlertCategory.HEALTH).fix_hint,
            blast_radius=BlastRadius.MANUAL_REVIEW,
            dedup_key="storage.efi_low_space",
        )
    return metric, alert


def _collect_partition_and_efi(
    batch_context: PowerShellBatchContext | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    # Single read-only PowerShell call combining Get-Disk + conditional GPT EFI Get-Partition
    # (never mounts or assigns a drive letter to the EFI System Partition).
    combined_cmd = (
        "$disks = @(Get-Disk | Select-Object Number, FriendlyName, PartitionStyle, IsBoot, IsSystem); "
        "$sys = $disks | Where-Object { $_.IsSystem -or $_.IsBoot } | Select-Object -First 1; "
        "if (-not $sys -and $disks.Count -gt 0) { $sys = $disks[0] }; "
        "$efi = @(); $efiErr = $null; "
        "if ($sys -and ([string]$sys.PartitionStyle).Trim().ToUpperInvariant() -eq 'GPT') { "
        "try { "
        f"$efi = @(Get-Partition | Where-Object {{ $_.GptType -eq '{_EFI_GPT_GUID}' }} "
        "| Select-Object DiskNumber, PartitionNumber, Size, DriveLetter, AccessPaths) "
        "} catch { "
        "$efiErr = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" "
        "} }; "
        "[PSCustomObject]@{ Disks=$disks; EfiPartitions=$efi; EfiError=$efiErr } "
        "| ConvertTo-Json -Depth 4 -Compress"
    )
    if batch_context is not None and batch_context.has("storage_partition_efi"):
        if batch_context.is_ok("storage_partition_efi"):
            payload = batch_context.get("storage_partition_efi", expect_list=False)
            disk_err = None
        else:
            payload = None
            disk_err = batch_context.error("storage_partition_efi")
    else:
        payload, disk_err = run_powershell_json(combined_cmd, expect_list=False)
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
        return metrics, alerts, errors

    raw_disks = payload.get("Disks") if isinstance(payload, dict) else []
    if isinstance(raw_disks, dict):
        disks = [raw_disks]
    elif isinstance(raw_disks, list):
        disks = [d for d in raw_disks if isinstance(d, dict)]
    else:
        disks = []

    system_disk = _select_system_disk(disks)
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
        return metrics, alerts, errors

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
        return metrics, alerts, errors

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
                reason="not_applicable: System disk uses MBR partition style; EFI System Partition not applicable",
            )
        )
        return metrics, alerts, errors

    efi_err = payload.get("EfiError") if isinstance(payload, dict) else None
    if isinstance(efi_err, str) and efi_err.strip():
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
        return metrics, alerts, errors

    raw_efi = payload.get("EfiPartitions") if isinstance(payload, dict) else []
    if isinstance(raw_efi, dict):
        efi_parts = [raw_efi]
    elif isinstance(raw_efi, list):
        efi_parts = [p for p in raw_efi if isinstance(p, dict)]
    else:
        efi_parts = []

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
        return metrics, alerts, errors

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

    if letter:
        try:
            efi_usage = psutil.disk_usage(f"{letter}:\\")
            free_mb = round(efi_usage.free / _BYTES_PER_MB, 1)
            efi_metric, efi_alert = _evaluate_efi_free_mb(free_mb, "psutil", f"Mounted EFI volume {letter}:")
            metrics.append(efi_metric)
            if efi_alert is not None:
                alerts.append(efi_alert)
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
        return metrics, alerts, errors

    # Non-mounting Volume GUID query via Win32 GetDiskFreeSpaceExW (never mounts EFI)
    raw_paths = efi_part.get("AccessPaths") or []
    if isinstance(raw_paths, str):
        raw_paths = [raw_paths]
    vol_path = next(
        (str(p) for p in raw_paths if isinstance(p, str) and p.lower().startswith("\\\\?\\volume{")),
        None,
    )
    if not vol_path:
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
        return metrics, alerts, errors

    free_bytes, win_err = _get_volume_free_bytes(vol_path)
    if free_bytes is None:
        if win_err == 5:
            metrics.append(
                Metric(
                    name="storage.efi_partition.free_mb",
                    value=None,
                    unit="MB",
                    status=MetricStatus.PERMISSION_DENIED,
                    source="win32:GetDiskFreeSpaceExW",
                    reason="Access denied reading EFI volume free space without elevation (Win32 error 5)",
                )
            )
        else:
            metrics.append(
                Metric(
                    name="storage.efi_partition.free_mb",
                    value=None,
                    unit="MB",
                    status=MetricStatus.UNAVAILABLE,
                    source="win32:GetDiskFreeSpaceExW",
                    reason=f"Unable to query EFI volume free space (Win32 error {win_err})",
                )
            )
        return metrics, alerts, errors

    free_mb = round(free_bytes / _BYTES_PER_MB, 1)
    efi_metric, efi_alert = _evaluate_efi_free_mb(
        free_mb,
        "win32:GetDiskFreeSpaceExW",
        "Queried directly via volume GUID path (unmounted)",
    )
    metrics.append(efi_metric)
    if efi_alert is not None:
        alerts.append(efi_alert)
    return metrics, alerts, errors


def collect_efi_free_mb() -> tuple[Metric, Alert | None, str | None]:
    """Canonical non-mounting EFI free-space helper shared by storage_hygiene and preflight."""
    metrics, alerts, errors = _collect_partition_and_efi()
    efi_metric = next(
        (m for m in metrics if m.name == "storage.efi_partition.free_mb"),
        Metric(
            name="storage.efi_partition.free_mb",
            value=None,
            unit="MB",
            status=MetricStatus.UNAVAILABLE,
            source="cim:Get-Partition",
            reason="EFI free space metric unavailable",
        ),
    )
    efi_alert = next((a for a in alerts if a.alert_id == "storage.efi_low_space"), None)
    return efi_metric, efi_alert, (errors[0] if errors else None)


def _collect_culprit_targets(targets: Sequence[CulpritTarget]) -> list[Metric]:
    metrics: list[Metric] = []
    for target in targets:
        combined = ScanStats()
        any_scanned_ok = False
        any_root_denied = False
        any_root_reparse = False
        for path in target.paths:
            partial = scan_directory_bounded(
                path,
                max_depth=MAX_SCAN_DEPTH,
                max_files=MAX_SCAN_FILES,
                match_extensions=target.match_extensions,
            )
            if partial.root_access_denied:
                any_root_denied = True
                combined.skipped_access_denied += partial.skipped_access_denied
                continue
            if partial.root_is_reparse:
                any_root_reparse = True
                combined.skipped_reparse += partial.skipped_reparse
                continue
            if partial.exists:
                any_scanned_ok = True
                combined.exists = True
                combined.total_bytes += partial.total_bytes
                combined.file_count += partial.file_count
                combined.skipped_reparse += partial.skipped_reparse
                combined.skipped_access_denied += partial.skipped_access_denied
                combined.hit_depth_cap = combined.hit_depth_cap or partial.hit_depth_cap
                combined.hit_file_cap = combined.hit_file_cap or partial.hit_file_cap

        if not any_scanned_ok:
            if any_root_denied:
                reason = _format_scan_notes(combined, base_note="Access denied inspecting culprit target")
                metrics.append(
                    Metric(
                        name=f"storage.culprit.{target.key}.size_gb",
                        value=None,
                        unit="GB",
                        status=MetricStatus.PERMISSION_DENIED,
                        source="filesystem",
                        reason=reason,
                    )
                )
            elif any_root_reparse:
                reason = _format_scan_notes(combined, base_note="Skipped symlink/reparse culprit root")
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
            else:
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


def _format_size_human(num_bytes: int) -> str:
    if num_bytes >= 1024**3:
        return f"{num_bytes / _BYTES_PER_GB:.2f} GB"
    return f"{num_bytes / _BYTES_PER_MB:.1f} MB"


def _stat_single_file_safe(path: Path) -> tuple[int | None, str]:
    """Safely lstat a single regular file without following symlinks or reparse points."""
    if _has_reparse_ancestor(path):
        return None, "reparse"
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, "absent"
    except PermissionError:
        return None, "permission_denied"
    except OSError:
        return None, "error"
    if (
        stat.S_ISLNK(st.st_mode)
        or _is_reparse_stat(st)
        or (hasattr(path, "is_junction") and path.is_junction())
    ):
        return None, "reparse"
    if not stat.S_ISREG(st.st_mode):
        return None, "not_file"
    return int(st.st_size), ""


def _resolve_user_temp_dir(env: Mapping[str, str] | None = None) -> Path | None:
    source_env = os.environ if env is None else env
    for key in ("TEMP", "TMP"):
        candidate = _safe_local_dir(source_env.get(key))
        if candidate is not None:
            return candidate
    local_app_data = _safe_local_dir(source_env.get("LOCALAPPDATA"))
    if local_app_data is not None:
        return local_app_data / "Temp"
    return None


def _dir_present_non_reparse(path: Path) -> bool:
    if _has_reparse_ancestor(path):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if (
        stat.S_ISLNK(st.st_mode)
        or _is_reparse_stat(st)
        or (hasattr(path, "is_junction") and path.is_junction())
    ):
        return False
    return stat.S_ISDIR(st.st_mode)


def _collect_hidden_space_hogs(
    *,
    system_drive: str | None = None,
    env: Mapping[str, str] | None = None,
    windows_old_bytes: int | None = None,
    temp_bytes: int | None = None,
    time_budget_sec: float = HIDDEN_HOG_TIME_BUDGET_SEC,
    max_depth: int = HIDDEN_HOG_MAX_DEPTH,
    max_files: int = HIDDEN_HOG_MAX_FILES,
) -> tuple[list[Metric], list[Alert]]:
    """Inspect a strict fixed allowlist of known hidden space hogs under bounded time/depth/file caps."""
    drive = (system_drive or get_system_drive(env)).rstrip("\\/")
    root = Path(f"{drive}\\")
    deadline = time.monotonic() + max(0.05, float(time_budget_sec))

    items: list[tuple[str, int]] = []
    notes: list[str] = []
    hit_any_cap = False
    hiberfil_bytes = 0

    def _scan_dir_item(label: str, path: Path) -> None:
        nonlocal hit_any_cap
        if not _dir_present_non_reparse(path):
            return
        if time.monotonic() >= deadline:
            hit_any_cap = True
            return
        stats = scan_directory_bounded(
            path,
            max_depth=max_depth,
            max_files=max_files,
            deadline=deadline,
        )
        if stats.hit_depth_cap or stats.hit_file_cap or stats.hit_time_cap:
            hit_any_cap = True
        if stats.exists and not stats.root_access_denied and not stats.root_is_reparse and stats.total_bytes > 0:
            items.append((label, stats.total_bytes))

    # 1. Windows Update download cache
    _scan_dir_item("Windows Update Cache", root / "Windows" / "SoftwareDistribution" / "Download")

    # 2. Minidump crash dumps
    _scan_dir_item("Minidump Crash Dumps", root / "Windows" / "Minidump")

    # 3. hiberfil.sys (single lstat ONLY; never walked)
    hf_size, hf_note = _stat_single_file_safe(root / "hiberfil.sys")
    if hf_size is not None and hf_size > 0:
        hiberfil_bytes = hf_size
        items.append(("hiberfil.sys (Hibernation/Fast Startup)", hf_size))
    elif hf_note in ("permission_denied", "reparse"):
        notes.append(f"hiberfil.sys skipped ({hf_note})")

    # 4. Windows.old (only if present; reuse already-measured bytes when supplied)
    if windows_old_bytes is not None:
        if windows_old_bytes > 0:
            items.append(("Windows.old", windows_old_bytes))
    else:
        _scan_dir_item("Windows.old", root / "Windows.old")

    # 5. Vendor installer caches (strictly fixed allowlist; only if present)
    for vendor in HIDDEN_HOG_VENDOR_DIRS:
        _scan_dir_item(f"Vendor Cache ({vendor})", root / vendor)

    # 6. Current user %TEMP% (reuse already-measured bytes when supplied; never embed raw username)
    if temp_bytes is not None:
        if temp_bytes > 0:
            items.append(("User %TEMP%", temp_bytes))
    else:
        temp_dir = _resolve_user_temp_dir(env)
        if temp_dir is not None:
            _scan_dir_item("User %TEMP%", temp_dir)

    total_bytes = sum(sz for _lbl, sz in items)
    reclaimable_bytes = max(0, total_bytes - hiberfil_bytes)
    total_gb = round(total_bytes / _BYTES_PER_GB, 2)
    reclaimable_gb = round(reclaimable_bytes / _BYTES_PER_GB, 2)

    sorted_items = sorted(items, key=lambda pair: (-pair[1], pair[0]))
    breakdown = (
        "; ".join(f"{lbl}: {_format_size_human(sz)}" for lbl, sz in sorted_items)
        if sorted_items
        else "None detected"
    )

    if hit_any_cap:
        notes.append("bounded estimate (depth/file/time cap reached)")
    reason_note = "; ".join(notes)

    warn_reclaimable = reclaimable_bytes >= _HIDDEN_HOG_RECLAIMABLE_WARN_BYTES
    info_reclaimable = reclaimable_bytes >= _HIDDEN_HOG_RECLAIMABLE_INFO_BYTES
    info_hiberfil = hiberfil_bytes >= _HIDDEN_HOG_HIBERFIL_INFO_BYTES
    metric_status = MetricStatus.WARNING if warn_reclaimable else MetricStatus.HEALTHY

    metrics = [
        Metric(
            name="storage.hidden_hogs.total_gb",
            value=total_gb,
            unit="GB",
            status=metric_status,
            source="filesystem:allowlist",
            reason=reason_note or f"Fixed-path allowlist total ({_format_size_human(total_bytes)})",
        ),
        Metric(
            name="storage.hidden_hogs.reclaimable_gb",
            value=reclaimable_gb,
            unit="GB",
            status=metric_status,
            source="filesystem:allowlist",
            reason=reason_note or f"Excludes hiberfil.sys ({_format_size_human(reclaimable_bytes)})",
        ),
        Metric(
            name="storage.hidden_hogs.breakdown",
            value=breakdown,
            unit="summary",
            status=metric_status,
            source="filesystem:allowlist",
            reason=reason_note,
        ),
    ]

    alerts: list[Alert] = []
    if warn_reclaimable or info_reclaimable or info_hiberfil:
        severity = AlertSeverity.WARNING if warn_reclaimable else AlertSeverity.INFO
        if warn_reclaimable or info_reclaimable:
            summary = f"Hidden space hogs total {total_gb:.2f} GB (~{reclaimable_gb:.2f} GB potentially reclaimable)"
        else:
            summary = f"Large hiberfil.sys detected ({_format_size_human(hiberfil_bytes)})"
        alerts.append(
            Alert(
                alert_id="storage.hidden_space_hogs",
                category=AlertCategory.CONFIG,
                severity=severity,
                summary=summary,
                evidence=f"filesystem:allowlist breakdown: {breakdown}",
                confidence="medium" if hit_any_cap else "high",
                fix_hint=get_fix_guide("storage.hidden_space_hogs", category=AlertCategory.CONFIG).fix_hint,
                blast_radius=BlastRadius.SAFE,
                dedup_key="storage.hidden_space_hogs",
            )
        )
    return metrics, alerts


def collect_storage_hygiene(
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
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

    part_metrics, part_alerts, part_errors = _collect_partition_and_efi(
        batch_context=batch_context
    )
    metrics.extend(part_metrics)
    alerts.extend(part_alerts)
    errors.extend(part_errors)

    culprit_targets = [
        target for target in get_allowlisted_culprit_targets() if target.key != "windows_old"
    ]
    culprit_metrics = _collect_culprit_targets(culprit_targets)
    metrics.extend(culprit_metrics)

    # Reuse already-measured Windows.old and %TEMP% bytes to avoid double directory walks
    win_old_gb = next(
        (m.value for m in win_old_metrics if m.name == "storage.windows_old.size_gb"),
        None,
    )
    temp_gb = next(
        (m.value for m in culprit_metrics if m.name == "storage.culprit.temp.size_gb"),
        None,
    )
    win_old_bytes = int(win_old_gb * _BYTES_PER_GB) if isinstance(win_old_gb, (int, float)) else None
    temp_bytes = int(temp_gb * _BYTES_PER_GB) if isinstance(temp_gb, (int, float)) else None
    hog_metrics, hog_alerts = _collect_hidden_space_hogs(
        windows_old_bytes=win_old_bytes,
        temp_bytes=temp_bytes,
    )
    metrics.extend(hog_metrics)
    alerts.extend(hog_alerts)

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
