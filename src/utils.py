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


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, Windows junction, or NTFS reparse point."""
    try:
        if os.path.islink(path):
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_flag)
    except OSError:
        return False
