from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from src.utils import validate_safe_write_path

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


# Hardened user preferences (<data_dir>/config.json)
CONFIG_FILENAME: str = "config.json"
VALID_REPORT_FORMATS: tuple[str, ...] = ("html", "md", "both")
VALID_THEMES: tuple[str, ...] = ("auto", "dark", "light")
BATTERY_DEFERRAL_MIN: int = 5
BATTERY_DEFERRAL_MAX: int = 80
RETENTION_COUNT_MIN: int = 5
RETENTION_COUNT_MAX: int = 365
CONFIG_KEYS: tuple[str, ...] = (
    "report_format",
    "auto_open",
    "theme",
    "battery_deferral_pct",
    "retention_count",
    "redact_markdown",
)

_TRUE_STRINGS: frozenset[str] = frozenset({"true", "1", "yes", "on"})
_FALSE_STRINGS: frozenset[str] = frozenset({"false", "0", "no", "off"})


@dataclass(frozen=True)
class UserConfig:
    report_format: str = "both"
    auto_open: bool = True
    theme: str = "auto"
    battery_deferral_pct: int = 20
    retention_count: int = 30
    redact_markdown: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DEFAULT_USER_CONFIG: UserConfig = UserConfig()


def get_config_path(data_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Return the path to <data_dir>/config.json."""
    return data_dir / CONFIG_FILENAME


def _clamp_int(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def _parse_bool_cli(key: str, raw_value: Any) -> bool:
    if isinstance(raw_value, bool):
        return raw_value
    if isinstance(raw_value, str):
        cleaned = raw_value.strip().lower()
        if cleaned in _TRUE_STRINGS:
            return True
        if cleaned in _FALSE_STRINGS:
            return False
    raise ValueError(f"Invalid value for '{key}': expected boolean (true/false), got {raw_value!r}")


def _parse_int_cli(key: str, raw_value: Any, low: int, high: int) -> tuple[int, str | None]:
    if isinstance(raw_value, bool):
        raise ValueError(f"Invalid value for '{key}': expected integer ({low}..{high}), got boolean")
    parsed: int
    if isinstance(raw_value, int):
        parsed = raw_value
    elif isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned or (cleaned[0] in "+-" and not cleaned[1:].isdigit()) or (
            cleaned[0] not in "+-" and not cleaned.isdigit()
        ):
            raise ValueError(
                f"Invalid value for '{key}': expected integer ({low}..{high}), got {raw_value!r}"
            )
        parsed = int(cleaned)
    else:
        raise ValueError(f"Invalid value for '{key}': expected integer ({low}..{high}), got {raw_value!r}")
    clamped = _clamp_int(parsed, low, high)
    note = f"clamped from {parsed} to {clamped}" if clamped != parsed else None
    return clamped, note


def _parse_choice_cli(key: str, raw_value: Any, allowed: tuple[str, ...]) -> str:
    if not isinstance(raw_value, str):
        raise ValueError(
            f"Invalid value for '{key}': expected one of {', '.join(allowed)}, got {raw_value!r}"
        )
    cleaned = raw_value.strip().lower()
    if cleaned not in allowed:
        raise ValueError(
            f"Invalid value for '{key}': expected one of {', '.join(allowed)}, got {raw_value!r}"
        )
    return cleaned


def _validate_user_config_object(config: UserConfig) -> UserConfig:
    report_format = _parse_choice_cli("report_format", config.report_format, VALID_REPORT_FORMATS)
    theme = _parse_choice_cli("theme", config.theme, VALID_THEMES)
    if not isinstance(config.auto_open, bool):
        raise ValueError("Invalid value for 'auto_open': expected boolean")
    if not isinstance(config.redact_markdown, bool):
        raise ValueError("Invalid value for 'redact_markdown': expected boolean")
    battery_pct, _ = _parse_int_cli(
        "battery_deferral_pct", config.battery_deferral_pct, BATTERY_DEFERRAL_MIN, BATTERY_DEFERRAL_MAX
    )
    retention, _ = _parse_int_cli(
        "retention_count", config.retention_count, RETENTION_COUNT_MIN, RETENTION_COUNT_MAX
    )
    return UserConfig(
        report_format=report_format,
        auto_open=config.auto_open,
        theme=theme,
        battery_deferral_pct=battery_pct,
        retention_count=retention,
        redact_markdown=config.redact_markdown,
    )


def _atomic_write_config_json(path: Path, payload: Mapping[str, Any]) -> Path:
    """Atomically write UTF-8 (no BOM) config JSON via a same-directory temp file and os.replace."""
    validate_safe_write_path(path, label="config")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            json.dump(dict(payload), handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
        return path
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def load_user_config(data_dir: Path = DEFAULT_DATA_DIR) -> tuple[UserConfig, list[str]]:
    """Load and validate <data_dir>/config.json, rejecting symlinks and falling back cleanly on corruption."""
    config_path = get_config_path(data_dir)
    validate_safe_write_path(config_path, label="config")

    if not config_path.exists():
        return DEFAULT_USER_CONFIG, []

    if config_path.is_dir():
        return (
            DEFAULT_USER_CONFIG,
            [f"Invalid {CONFIG_FILENAME} (expected file, found directory); using defaults."],
        )

    try:
        raw_text = config_path.read_text(encoding="utf-8")
        raw_data = json.loads(raw_text)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        return (
            DEFAULT_USER_CONFIG,
            [f"Could not parse {CONFIG_FILENAME} ({type(exc).__name__}); falling back to defaults."],
        )

    if not isinstance(raw_data, dict):
        return (
            DEFAULT_USER_CONFIG,
            [f"Invalid {CONFIG_FILENAME} root (expected JSON object); falling back to defaults."],
        )

    warnings: list[str] = []
    for key in sorted(raw_data.keys()):
        if key not in CONFIG_KEYS:
            warnings.append(f"Ignored unknown config key '{key}' in {CONFIG_FILENAME}.")

    # Validate each known field strictly (never coerce wrong JSON types silently)
    report_format = DEFAULT_USER_CONFIG.report_format
    if "report_format" in raw_data:
        raw_val = raw_data["report_format"]
        if isinstance(raw_val, str) and raw_val.strip().lower() in VALID_REPORT_FORMATS:
            report_format = raw_val.strip().lower()
        else:
            warnings.append(
                f"Invalid 'report_format' ({raw_val!r}) in {CONFIG_FILENAME}; using default '{report_format}'."
            )

    auto_open = DEFAULT_USER_CONFIG.auto_open
    if "auto_open" in raw_data:
        raw_val = raw_data["auto_open"]
        if isinstance(raw_val, bool):
            auto_open = raw_val
        else:
            warnings.append(
                f"Invalid 'auto_open' ({raw_val!r}) in {CONFIG_FILENAME}; using default {auto_open}."
            )

    theme = DEFAULT_USER_CONFIG.theme
    if "theme" in raw_data:
        raw_val = raw_data["theme"]
        if isinstance(raw_val, str) and raw_val.strip().lower() in VALID_THEMES:
            theme = raw_val.strip().lower()
        else:
            warnings.append(
                f"Invalid 'theme' ({raw_val!r}) in {CONFIG_FILENAME}; using default '{theme}'."
            )

    battery_deferral_pct = DEFAULT_USER_CONFIG.battery_deferral_pct
    if "battery_deferral_pct" in raw_data:
        raw_val = raw_data["battery_deferral_pct"]
        if isinstance(raw_val, int) and not isinstance(raw_val, bool):
            battery_deferral_pct = _clamp_int(raw_val, BATTERY_DEFERRAL_MIN, BATTERY_DEFERRAL_MAX)
        else:
            warnings.append(
                f"Invalid 'battery_deferral_pct' ({raw_val!r}) in {CONFIG_FILENAME}; "
                f"using default {battery_deferral_pct}."
            )

    retention_count = DEFAULT_USER_CONFIG.retention_count
    if "retention_count" in raw_data:
        raw_val = raw_data["retention_count"]
        if isinstance(raw_val, int) and not isinstance(raw_val, bool):
            retention_count = _clamp_int(raw_val, RETENTION_COUNT_MIN, RETENTION_COUNT_MAX)
        else:
            warnings.append(
                f"Invalid 'retention_count' ({raw_val!r}) in {CONFIG_FILENAME}; "
                f"using default {retention_count}."
            )

    redact_markdown = DEFAULT_USER_CONFIG.redact_markdown
    if "redact_markdown" in raw_data:
        raw_val = raw_data["redact_markdown"]
        if isinstance(raw_val, bool):
            redact_markdown = raw_val
        else:
            warnings.append(
                f"Invalid 'redact_markdown' ({raw_val!r}) in {CONFIG_FILENAME}; "
                f"using default {redact_markdown}."
            )

    return (
        UserConfig(
            report_format=report_format,
            auto_open=auto_open,
            theme=theme,
            battery_deferral_pct=battery_deferral_pct,
            retention_count=retention_count,
            redact_markdown=redact_markdown,
        ),
        warnings,
    )


def save_user_config(config: UserConfig, data_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Validate and atomically persist UserConfig to <data_dir>/config.json."""
    validated = _validate_user_config_object(config)
    return _atomic_write_config_json(get_config_path(data_dir), validated.to_dict())


def set_user_config_value(
    key: str,
    raw_value: Any,
    data_dir: Path = DEFAULT_DATA_DIR,
) -> tuple[UserConfig, Path, str | None]:
    """Validate and update a single user preference, persisting atomically to config.json."""
    cleaned_key = key.strip()
    if cleaned_key not in CONFIG_KEYS:
        raise ValueError(
            f"Unknown config key {cleaned_key!r}. Allowed keys: {', '.join(CONFIG_KEYS)}"
        )

    clamp_note: str | None = None
    parsed_value: Any
    if cleaned_key == "report_format":
        parsed_value = _parse_choice_cli(cleaned_key, raw_value, VALID_REPORT_FORMATS)
    elif cleaned_key == "theme":
        parsed_value = _parse_choice_cli(cleaned_key, raw_value, VALID_THEMES)
    elif cleaned_key in ("auto_open", "redact_markdown"):
        parsed_value = _parse_bool_cli(cleaned_key, raw_value)
    elif cleaned_key == "battery_deferral_pct":
        parsed_value, clamp_note = _parse_int_cli(
            cleaned_key, raw_value, BATTERY_DEFERRAL_MIN, BATTERY_DEFERRAL_MAX
        )
    else:  # retention_count
        parsed_value, clamp_note = _parse_int_cli(
            cleaned_key, raw_value, RETENTION_COUNT_MIN, RETENTION_COUNT_MAX
        )

    current, _warnings = load_user_config(data_dir=data_dir)
    updated = replace(current, **{cleaned_key: parsed_value})
    saved_path = save_user_config(updated, data_dir=data_dir)
    return updated, saved_path, clamp_note


def reset_user_config(data_dir: Path = DEFAULT_DATA_DIR) -> tuple[UserConfig, Path]:
    """Atomically reset <data_dir>/config.json to validated defaults."""
    saved_path = save_user_config(DEFAULT_USER_CONFIG, data_dir=data_dir)
    return DEFAULT_USER_CONFIG, saved_path


def format_user_config(config: UserConfig, config_path: Path) -> str:
    """Format UserConfig cleanly for terminal display."""
    lines = [
        f"win-sentinel configuration ({config_path}):",
        f"  report_format        = {config.report_format:<8} ({' | '.join(VALID_REPORT_FORMATS)})",
        f"  auto_open            = {str(config.auto_open).lower():<8} (true | false)",
        f"  theme                = {config.theme:<8} ({' | '.join(VALID_THEMES)})",
        f"  battery_deferral_pct = {str(config.battery_deferral_pct):<8} ({BATTERY_DEFERRAL_MIN}..{BATTERY_DEFERRAL_MAX})",
        f"  retention_count      = {str(config.retention_count):<8} ({RETENTION_COUNT_MIN}..{RETENTION_COUNT_MAX})",
        f"  redact_markdown      = {str(config.redact_markdown).lower():<8} (true | false)",
    ]
    return "\n".join(lines)
