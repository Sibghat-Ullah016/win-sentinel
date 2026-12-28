from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from src.analyzer import AnalysisReport, _compare_baseline
from src.config import DEFAULT_DATA_DIR
from src.models import SCHEMA_VERSION, utc_now_iso
from src.reporter import redact_payload, redact_text
from src.storage import atomic_write_json, read_json_safe
from src.utils import is_reparse_or_symlink, validate_safe_write_path
from src.verify_fix import compare_snapshots_for_fix

CHECKPOINTS_DIRNAME: str = "checkpoints"
CHECKPOINT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$")


def validate_checkpoint_name(name: str) -> str:
    """Strictly validate a named checkpoint identifier (no traversal, separators, or spaces)."""
    if not isinstance(name, str) or not CHECKPOINT_NAME_RE.fullmatch(name):
        raise ValueError(
            f"Invalid checkpoint name {name!r}. "
            "Must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$ (1-48 chars; letters, digits, '_', '-')."
        )
    return name


def get_checkpoints_dir(data_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Return the path to <data_dir>/checkpoints."""
    return data_dir / CHECKPOINTS_DIRNAME


def get_checkpoint_path(name: str, data_dir: Path = DEFAULT_DATA_DIR) -> Path:
    """Return a validated, symlink-free path inside <data_dir>/checkpoints/<name>.json."""
    safe_name = validate_checkpoint_name(name)
    cp_dir = get_checkpoints_dir(data_dir)
    target = cp_dir / f"{safe_name}.json"
    validate_safe_write_path(target, label="checkpoint")
    if target.resolve().parent != cp_dir.resolve():
        raise ValueError(f"Checkpoint path escaped checkpoints directory: {target}")
    return target


def save_checkpoint(
    name: str,
    snapshot: Mapping[str, Any],
    data_dir: Path = DEFAULT_DATA_DIR,
) -> Path:
    """Atomically save a named checkpoint snapshot under <data_dir>/checkpoints/<name>.json."""
    target = get_checkpoint_path(name, data_dir=data_dir)
    payload = dict(snapshot)
    payload["checkpoint_name"] = name
    payload["checkpoint_saved_at"] = utc_now_iso()
    atomic_write_json(target, payload)
    return target


def load_checkpoint(
    name: str,
    data_dir: Path = DEFAULT_DATA_DIR,
) -> tuple[dict[str, Any] | None, str | None]:
    """Load a saved named checkpoint read-only, rejecting invalid names and symlinks."""
    try:
        target = get_checkpoint_path(name, data_dir=data_dir)
    except ValueError as exc:
        return None, str(exc)
    if not target.exists():
        return None, f"Checkpoint '{name}' not found."
    data, recovery = read_json_safe(target, default=None, read_only=True)
    if recovery:
        return None, f"Checkpoint '{name}' could not be read: {recovery}"
    if not isinstance(data, dict):
        return None, f"Checkpoint '{name}' does not contain a valid JSON object."
    return data, None


def list_checkpoints(data_dir: Path = DEFAULT_DATA_DIR) -> list[dict[str, Any]]:
    """List saved named checkpoints newest-first without modifying or following symlinks."""
    cp_dir = get_checkpoints_dir(data_dir)
    if not cp_dir.exists() or is_reparse_or_symlink(cp_dir):
        return []
    entries: list[dict[str, Any]] = []
    try:
        with os.scandir(cp_dir) as scan:
            for item in scan:
                if not item.name.endswith(".json"):
                    continue
                stem = item.name[:-5]
                if not CHECKPOINT_NAME_RE.fullmatch(stem):
                    continue
                path = Path(item.path)
                if is_reparse_or_symlink(path) or not item.is_file(follow_symlinks=False):
                    continue
                try:
                    size_bytes = item.stat(follow_symlinks=False).st_size
                except OSError:
                    size_bytes = 0
                data, recovery = read_json_safe(path, default=None, read_only=True)
                valid = recovery is None and isinstance(data, dict)
                entries.append(
                    {
                        "name": stem,
                        "collected_at": data.get("collected_at") if valid else None,
                        "saved_at": data.get("checkpoint_saved_at") if valid else None,
                        "schema_version": data.get("schema_version") if valid else None,
                        "size_bytes": int(size_bytes),
                        "valid": valid,
                    }
                )
    except OSError:
        return []
    entries.sort(key=lambda e: str(e.get("saved_at") or e.get("collected_at") or ""), reverse=True)
    return entries


def compare_with_checkpoint(
    checkpoint_name: str,
    checkpoint_snapshot: Mapping[str, Any],
    current_snapshot: Mapping[str, Any],
    *,
    current_analysis: AnalysisReport | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare a fresh snapshot against a named checkpoint reusing verify_fix and drift logic."""
    safe_name = validate_checkpoint_name(checkpoint_name)
    fix_diff = compare_snapshots_for_fix(
        checkpoint_snapshot,
        current_snapshot,
        current_analysis=current_analysis,
    )
    drifts, baseline_status, _note = _compare_baseline(
        dict(current_snapshot),
        dict(checkpoint_snapshot),
    )
    config_changes = [d.to_dict() for d in drifts]

    resolved = list(fix_diff.get("resolved") or [])
    improved = list(fix_diff.get("improved") or [])
    improvements = resolved + improved
    regressions = list(fix_diff.get("new_or_regressed") or [])
    unchanged = list(fix_diff.get("persistent") or [])
    inconclusive = list(fix_diff.get("inconclusive") or [])

    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint_name": safe_name,
        "status": str(fix_diff.get("status") or "no_issues"),
        "headline": f"Compared against checkpoint '{safe_name}': {fix_diff.get('headline', '')}".strip(),
        "message": str(fix_diff.get("message") or ""),
        "baseline_status": baseline_status,
        "checkpoint_timestamp": fix_diff.get("previous_timestamp"),
        "current_timestamp": fix_diff.get("current_timestamp"),
        "previous_verdict": fix_diff.get("previous_verdict"),
        "current_verdict": fix_diff.get("current_verdict"),
        "counts": {
            "regressions": len(regressions),
            "improvements": len(improvements),
            "unchanged": len(unchanged),
            "inconclusive": len(inconclusive),
            "config_changes": len(config_changes),
            "resolved": len(resolved),
            "improved": len(improved),
            "persistent": len(unchanged),
            "new_or_regressed": len(regressions),
        },
        "regressions": regressions,
        "improvements": improvements,
        "unchanged": unchanged,
        "inconclusive": inconclusive,
        "config_changes": config_changes,
    }


def format_checkpoints_list_text(checkpoints: Sequence[Mapping[str, Any]]) -> str:
    """Format saved checkpoints cleanly for terminal display."""
    if not checkpoints:
        return "No saved checkpoints found."
    lines = [f"Saved Checkpoints ({len(checkpoints)}):"]
    for cp in checkpoints:
        name = str(cp.get("name") or "")
        ts = str(cp.get("saved_at") or cp.get("collected_at") or "unknown")
        status_note = "" if cp.get("valid", True) else " [corrupt]"
        lines.append(f"  - {name:<24} {ts}{status_note}")
    return "\n".join(lines)


def format_checkpoint_comparison_text(comparison: Mapping[str, Any]) -> str:
    """Format a redacted plain-text summary of a checkpoint comparison."""
    safe = redact_payload(dict(comparison), strict_ipv4=True)
    counts = safe.get("counts") or {}
    lines = [
        f"Checkpoint Comparison: {safe.get('checkpoint_name', '')}",
        f"Status: {safe.get('status', 'unknown')}",
        redact_text(str(safe.get("headline") or ""), redact_ipv4=True),
        (
            f"Summary: {counts.get('improvements', 0)} improved, "
            f"{counts.get('regressions', 0)} regressed, "
            f"{counts.get('unchanged', 0)} unchanged, "
            f"{counts.get('inconclusive', 0)} inconclusive, "
            f"{counts.get('config_changes', 0)} config change(s)"
        ),
    ]
    for title, key in (
        ("Regressions", "regressions"),
        ("Improvements", "improvements"),
        ("Config Changes", "config_changes"),
    ):
        items = safe.get(key) or []
        if not items:
            continue
        lines.append(f"{title}:")
        for item in items[:8]:
            if key == "config_changes":
                lines.append(f"  - {item.get('summary') or item.get('metric')}")
            else:
                lines.append(f"  - {item.get('label') or item.get('metric_key')}: {item.get('detail', '')}")
    return "\n".join(lines)
