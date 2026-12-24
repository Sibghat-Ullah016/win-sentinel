from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

# Storage capacity thresholds
MIN_FREE_GB: float = 25.0
MIN_FREE_PERCENT: float = 15.0
CRITICAL_FREE_GB: float = 10.0
CRITICAL_FREE_PERCENT: float = 5.0

# Hardened PowerShell/CIM runner limits
PS_TIMEOUT_SEC: int = 15
PS_MAX_OUTPUT_BYTES: int = 2_000_000

# Rolling history & report retention
MAX_HISTORY_RUNS: int = 4
MAX_REPORT_FILES: int = 12

# Bounded targeted filesystem scan caps (never full-disk)
MAX_SCAN_DEPTH: int = 6
MAX_SCAN_FILES: int = 25_000

# Sentinel-owned data directory (only allowed write target)
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR: Path = PROJECT_ROOT / "data"


@dataclass(frozen=True)
class CulpritTarget:
    key: str
    label: str
    paths: tuple[Path, ...]
    note: str = ""
    match_extensions: tuple[str, ...] = ()


def get_system_drive(env: Mapping[str, str] | None = None) -> str:
    """Return the normalized Windows system drive (e.g. 'C:') from environment."""
    source_env = os.environ if env is None else env
    raw = source_env.get("SystemDrive") or source_env.get("SYSTEMDRIVE") or "C:"
    cleaned = raw.strip().rstrip("\\/")
    if not cleaned.endswith(":"):
        cleaned = f"{cleaned}:"
    return cleaned.upper()


def _safe_local_dir(raw: str | None) -> Path | None:
    """Validate that an env-provided path is a non-root, non-UNC absolute local directory."""
    if not raw or not raw.strip():
        return None
    cleaned = raw.strip()
    if cleaned.startswith(("\\\\", "//")):
        return None
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        return None
    if candidate.drive.startswith("\\\\"):
        return None
    # Reject bare drive roots like C:\ or D:\
    if candidate.parent == candidate:
        return None
    return candidate


def _dedupe_paths(candidates: list[Path]) -> tuple[Path, ...]:
    seen: set[str] = set()
    unique: list[Path] = []
    for path in candidates:
        key = os.path.normcase(str(path))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return tuple(unique)


def get_allowlisted_culprit_targets(
    env: Mapping[str, str] | None = None,
) -> list[CulpritTarget]:
    """Build explicitly allowlisted storage culprit paths from environment variables."""
    source_env = os.environ if env is None else env
    system_drive = get_system_drive(source_env)
    user_profile = _safe_local_dir(source_env.get("USERPROFILE"))
    local_app_data = _safe_local_dir(source_env.get("LOCALAPPDATA"))
    app_data = _safe_local_dir(source_env.get("APPDATA"))

    downloads_paths: list[Path] = []
    if user_profile is not None:
        downloads_paths.append(user_profile / "Downloads")

    temp_paths: list[Path] = []
    for temp_var in ("TEMP", "TMP"):
        temp_path = _safe_local_dir(source_env.get(temp_var))
        if temp_path is not None:
            temp_paths.append(temp_path)
    if not temp_paths and local_app_data is not None:
        temp_paths.append(local_app_data / "Temp")

    pip_paths: list[Path] = []
    pip_override = _safe_local_dir(source_env.get("PIP_CACHE_DIR"))
    if pip_override is not None:
        pip_paths.append(pip_override)
    elif local_app_data is not None:
        pip_paths.append(local_app_data / "pip" / "Cache")

    npm_paths: list[Path] = []
    npm_override = _safe_local_dir(source_env.get("npm_config_cache"))
    if npm_override is not None:
        npm_paths.append(npm_override)
    else:
        if local_app_data is not None:
            npm_paths.append(local_app_data / "npm-cache")
        if app_data is not None:
            npm_paths.append(app_data / "npm-cache")

    windows_old_paths: list[Path] = [Path(f"{system_drive}\\Windows.old")]

    wsl_paths: list[Path] = []
    if local_app_data is not None:
        wsl_paths.extend(
            [
                local_app_data / "wsl",
                local_app_data / "Docker" / "wsl",
                local_app_data / "Packages",
            ]
        )

    return [
        CulpritTarget(
            key="downloads",
            label="User Downloads",
            paths=_dedupe_paths(downloads_paths),
        ),
        CulpritTarget(
            key="temp",
            label="User Temp (%TEMP%)",
            paths=_dedupe_paths(temp_paths),
        ),
        CulpritTarget(
            key="pip_cache",
            label="pip Cache",
            paths=_dedupe_paths(pip_paths),
        ),
        CulpritTarget(
            key="npm_cache",
            label="npm Cache",
            paths=_dedupe_paths(npm_paths),
        ),
        CulpritTarget(
            key="windows_old",
            label="Windows.old",
            paths=_dedupe_paths(windows_old_paths),
        ),
        CulpritTarget(
            key="wsl_vhdx",
            label="WSL Virtual Disks (.vhdx)",
            paths=_dedupe_paths(wsl_paths),
            note="Host .vhdx file size does not equal live virtual filesystem usage.",
            match_extensions=(".vhdx",),
        ),
    ]
