from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import DEFAULT_DATA_DIR, MAX_HISTORY_RUNS
from src.models import SCHEMA_VERSION
from src.utils import is_reparse_or_symlink, validate_safe_write_path


def atomic_write_json(path: Path, payload: Any) -> Path:
    """Atomically write UTF-8 (no BOM) JSON via a same-directory temp file and os.replace."""
    validate_safe_write_path(path, label="storage")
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
            json.dump(payload, handle, indent=2, ensure_ascii=False)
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


def _quarantine_corrupt_file(path: Path) -> tuple[Path | None, str | None]:
    if is_reparse_or_symlink(path):
        return None, "Symlink or reparse point rejected for quarantine"
    backup_path = path.with_name(f"{path.name}.corrupt.bak")
    try:
        os.replace(path, backup_path)
        return backup_path, None
    except OSError as exc:
        return None, str(exc)


def read_json_safe(
    path: Path,
    default: Any = None,
    *,
    read_only: bool = False,
) -> tuple[Any, str | None]:
    """Read a JSON file, moving corrupt JSON to *.corrupt.bak unless read_only=True.

    Transient OSErrors (such as file locks or permission errors) never quarantine the file.
    """
    if not path.exists():
        return default, None

    try:
        raw_text = path.read_text(encoding="utf-8")
        return json.loads(raw_text), None
    except (json.JSONDecodeError, UnicodeDecodeError):
        if read_only:
            return default, f"corrupt_json_skipped_readonly:{path.name}"
        backup_path, move_err = _quarantine_corrupt_file(path)
        if backup_path is None:
            return default, f"corrupt_json_quarantine_failed:{path.name}:{move_err}"
        return default, f"corrupt_json_recovered:{backup_path.name}"
    except OSError as exc:
        return default, f"read_error:{path.name}:{exc}"


def load_baseline(
    data_dir: Path = DEFAULT_DATA_DIR,
    *,
    read_only: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    """Load data/baseline.json if present; recover safely if corrupt."""
    baseline_path = data_dir / "baseline.json"
    data, recovery = read_json_safe(baseline_path, default=None, read_only=read_only)
    if recovery is not None or data is None:
        return None, recovery
    if not isinstance(data, dict):
        if read_only:
            return None, f"corrupt_json_skipped_readonly:{baseline_path.name}"
        backup_path, move_err = _quarantine_corrupt_file(baseline_path)
        if backup_path is None:
            return None, f"corrupt_json_quarantine_failed:{baseline_path.name}:{move_err}"
        return None, f"corrupt_json_recovered:{backup_path.name}"
    return data, None


def save_baseline(
    snapshot: dict[str, Any],
    data_dir: Path = DEFAULT_DATA_DIR,
) -> tuple[Path, Path | None]:
    """Explicitly save baseline.json, backing up any existing baseline to baseline.prev.json."""
    validate_safe_write_path(data_dir, label="data directory")
    data_dir.mkdir(parents=True, exist_ok=True)
    baseline_path = data_dir / "baseline.json"
    prev_path: Path | None = None

    if baseline_path.exists():
        existing, recovery = read_json_safe(baseline_path, default=None)
        if recovery is None and isinstance(existing, dict):
            prev_path = atomic_write_json(data_dir / "baseline.prev.json", existing)

    payload = dict(snapshot)
    payload.setdefault("schema_version", SCHEMA_VERSION)
    atomic_write_json(baseline_path, payload)
    return baseline_path, prev_path


def load_state(
    data_dir: Path = DEFAULT_DATA_DIR,
    *,
    read_only: bool = False,
) -> tuple[dict[str, Any], str | None]:
    """Load data/state.json with automatic corrupt-file recovery."""
    default_state: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "alerts": {}}
    state_path = data_dir / "state.json"
    data, recovery = read_json_safe(state_path, default=default_state, read_only=read_only)
    if recovery is not None:
        return default_state, recovery
    if not isinstance(data, dict) or (
        "alerts" in data and not isinstance(data.get("alerts"), dict)
    ):
        if read_only:
            return default_state, f"corrupt_json_skipped_readonly:{state_path.name}"
        backup_path, move_err = _quarantine_corrupt_file(state_path)
        if backup_path is None:
            return default_state, f"corrupt_json_quarantine_failed:{state_path.name}:{move_err}"
        return default_state, f"corrupt_json_recovered:{backup_path.name}"
    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("alerts", {})
    return data, None


def save_state(state: dict[str, Any], data_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Atomically persist data/state.json."""
    payload = dict(state)
    payload.setdefault("schema_version", SCHEMA_VERSION)
    return atomic_write_json(data_dir / "state.json", payload)


def list_history_snapshots(data_dir: Path = DEFAULT_DATA_DIR) -> list[Path]:
    """Return sorted snapshot paths inside data/history/ (oldest to newest)."""
    history_dir = data_dir / "history"
    if is_reparse_or_symlink(data_dir) or is_reparse_or_symlink(history_dir) or not history_dir.exists():
        return []
    return sorted(
        p
        for p in history_dir.glob("snapshot_*.json")
        if not is_reparse_or_symlink(p) and p.is_file()
    )


def save_history_snapshot(
    snapshot: dict[str, Any],
    data_dir: Path = DEFAULT_DATA_DIR,
    max_runs: int = MAX_HISTORY_RUNS,
) -> Path:
    """Save a snapshot into data/history/ and prune oldest snapshots beyond max_runs."""
    history_dir = data_dir / "history"
    validate_safe_write_path(history_dir, label="history directory")
    history_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    candidate = history_dir / f"snapshot_{stamp}_00.json"
    counter = 1
    while candidate.exists():
        candidate = history_dir / f"snapshot_{stamp}_{counter:02d}.json"
        counter += 1

    payload = dict(snapshot)
    payload.setdefault("schema_version", SCHEMA_VERSION)
    atomic_write_json(candidate, payload)

    snapshots = list_history_snapshots(data_dir=data_dir)
    excess = len(snapshots) - max(1, max_runs)
    for stale in snapshots[: max(0, excess)]:
        if is_reparse_or_symlink(stale):
            continue
        try:
            stale.unlink()
        except OSError:
            pass

    return candidate
