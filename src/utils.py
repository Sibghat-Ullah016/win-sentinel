from __future__ import annotations

import ctypes
import os
import stat
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def is_running_as_admin() -> bool:
    """Return True when the current Windows process is running elevated."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def index_snapshot_metrics(snapshot: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Build a flat `{metric_name: metric_dict}` index across all collectors in a snapshot."""
    indexed: dict[str, dict[str, Any]] = {}
    for collector in snapshot.get("collectors", []):
        if not isinstance(collector, Mapping):
            continue
        for metric in collector.get("metrics", []):
            if not isinstance(metric, Mapping):
                continue
            name = metric.get("name")
            if isinstance(name, str):
                indexed[name] = dict(metric)
    return indexed


def parse_iso_utc(raw: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def get_windows_system32_dir() -> Path:
    """Resolve the canonical Windows System32 directory via Win32 GetSystemDirectoryW."""
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        buf_len = 260
        buf = ctypes.create_unicode_buffer(buf_len)
        written = int(kernel32.GetSystemDirectoryW(buf, buf_len))
        if written > buf_len:
            buf = ctypes.create_unicode_buffer(written + 1)
            written = int(kernel32.GetSystemDirectoryW(buf, written + 1))
        if written > 0:
            candidate = Path(buf.value)
            if candidate.is_absolute():
                return candidate
    except (AttributeError, OSError, ValueError):
        pass

    # Validated fallback only when GetSystemDirectoryW is unavailable (e.g., non-Windows test host)
    raw_root = (os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or "").strip()
    if raw_root and not raw_root.startswith("\\\\") and ".." not in Path(raw_root).parts:
        root_path = Path(raw_root)
        if root_path.is_absolute() and root_path.drive:
            return root_path / "System32"
    return Path(r"C:\Windows\System32")


def get_powershell_exe() -> str:
    """Return canonical full path to Windows PowerShell 5.1 inside System32."""
    return str(get_windows_system32_dir() / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def get_powercfg_exe() -> str:
    """Return canonical full path to powercfg.exe inside System32."""
    return str(get_windows_system32_dir() / "powercfg.exe")


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, Windows junction, or NTFS reparse point."""
    try:
        if path.is_symlink() or os.path.islink(path):
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_flag)
    except OSError:
        return False


def validate_safe_write_path(target_path: Path, *, label: str = "output") -> Path:
    """Reject path traversal, symlinks, and NTFS junctions on a target path and all ancestors."""
    if ".." in target_path.parts:
        raise ValueError(f"Path traversal ('..') is not allowed in {label} path")
    anchored = target_path if target_path.is_absolute() else (Path.cwd() / target_path)
    if is_reparse_or_symlink(anchored):
        raise ValueError(f"Symlink or reparse point rejected as {label} target: {anchored}")
    for parent in anchored.parents:
        if is_reparse_or_symlink(parent):
            raise ValueError(f"Symlink or reparse point rejected in {label} parent: {parent}")
    return anchored
