from __future__ import annotations

import ctypes
import os
import re
import stat
import time
import winreg
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.collector_runner import run_command_text
from src.collectors.memory_startup import _collect_edge_settings
from src.collectors.power_stability import _ASPM_LABELS, _HEX_INDEX_RE, _read_fast_startup
from src.config import MAX_SCAN_DEPTH, MAX_SCAN_FILES, _safe_local_dir
from src.storage import load_baseline

SAFE_FIX_ALLOWLIST: frozenset[str] = frozenset(
    {
        "power.fast_startup.enabled",
        "power.pcie_aspm.ac",
        "startup.edge.background_mode",
    }
)

_SAFE_FIX_LABELS: dict[str, tuple[str, bool]] = {
    "power.fast_startup.enabled": ("Fast Startup (HiberbootEnabled)", True),
    "power.pcie_aspm.ac": ("PCIe Link State Power Management (AC)", False),
    "startup.edge.background_mode": ("Microsoft Edge Background Mode", False),
}

_ASPM_NAME_TO_INDEX: dict[str, int] = {
    "off": 0,
    "moderate": 1,
    "maximum": 2,
}
_FAST_STARTUP_SUBKEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
_EDGE_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge"

_FORBIDDEN_PERSONAL_DIR_NAMES: frozenset[str] = frozenset(
    {"downloads", "documents", "desktop", "pictures", "projects", "music", "videos"}
)


@dataclass(frozen=True)
class SafeFixAction:
    metric: str
    label: str
    current_value: Any
    target_value: Any
    requires_admin: bool


@dataclass(frozen=True)
class SafeFixOutcome:
    metric: str
    label: str
    status: str  # Restored | Failed | Skipped (requires Administrator)
    detail: str = ""


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def _index_baseline_metrics(baseline: dict[str, Any]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for collector in baseline.get("collectors", []):
        for metric in collector.get("metrics", []):
            name = metric.get("name")
            if isinstance(name, str):
                indexed[name] = metric
    return indexed


def _read_current_pcie_aspm_ac() -> str | None:
    aspm_out, aspm_err = run_command_text(
        ["powercfg", "/q", "SCHEME_CURRENT", "SUB_PCIEXPRESS", "ASPM"]
    )
    if aspm_err is not None or aspm_out is None:
        return None
    hex_values = [int(m.group(1), 16) for m in _HEX_INDEX_RE.finditer(aspm_out)]
    if len(hex_values) >= 2:
        return _ASPM_LABELS.get(hex_values[-2], f"index_{hex_values[-2]}")
    return None


def read_current_safe_settings() -> dict[str, Any]:
    """Read live values for ONLY the 3 allowlisted reversible safe settings."""
    current: dict[str, Any] = {}

    fs_val, _fs_st, _fs_r = _read_fast_startup()
    if isinstance(fs_val, bool):
        current["power.fast_startup.enabled"] = fs_val

    aspm_ac = _read_current_pcie_aspm_ac()
    if aspm_ac is not None:
        current["power.pcie_aspm.ac"] = aspm_ac

    for m in _collect_edge_settings():
        if m.name == "startup.edge.background_mode" and isinstance(m.value, bool):
            current["startup.edge.background_mode"] = m.value
            break

    return current


def _edge_policy_in_hklm() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _EDGE_POLICY_SUBKEY, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, "BackgroundModeEnabled")
            return True
    except OSError:
        return False


def plan_safe_fixes(
    baseline: dict[str, Any],
    current_values: Mapping[str, Any] | None = None,
) -> list[SafeFixAction]:
    """Plan reversible restorations for drifted settings strictly within SAFE_FIX_ALLOWLIST."""
    base_metrics = _index_baseline_metrics(baseline)
    live = dict(read_current_safe_settings() if current_values is None else current_values)
    actions: list[SafeFixAction] = []

    for metric_name in (
        "power.fast_startup.enabled",
        "power.pcie_aspm.ac",
        "startup.edge.background_mode",
    ):
        assert metric_name in SAFE_FIX_ALLOWLIST
        base_m = base_metrics.get(metric_name)
        if not isinstance(base_m, dict):
            continue
        if str(base_m.get("status") or "") not in ("healthy", "warning", "critical"):
            continue
        target_val = base_m.get("value")
        if target_val is None or metric_name not in live:
            continue
        curr_val = live[metric_name]
        if curr_val is None or curr_val == target_val:
            continue

        label, req_admin = _SAFE_FIX_LABELS[metric_name]
        if metric_name == "startup.edge.background_mode" and _edge_policy_in_hklm():
            req_admin = True
        actions.append(
            SafeFixAction(
                metric=metric_name,
                label=label,
                current_value=curr_val,
                target_value=target_val,
                requires_admin=req_admin,
            )
        )

    return actions


def _set_fast_startup(enabled: bool) -> tuple[bool, str]:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _FAST_STARTUP_SUBKEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "HiberbootEnabled", 0, winreg.REG_DWORD, 1 if enabled else 0)
        return True, ""
    except OSError as exc:
        return False, str(exc)


def _set_pcie_aspm_ac(mode: str) -> tuple[bool, str]:
    idx = _ASPM_NAME_TO_INDEX.get(str(mode).lower())
    if idx is None:
        m = re.fullmatch(r"index_(\d+)", str(mode).lower())
        if m:
            idx = int(m.group(1))
        else:
            return False, f"Unsupported ASPM mode: {mode!r}"

    _out1, err1 = run_command_text(
        ["powercfg", "/SETACVALUEINDEX", "SCHEME_CURRENT", "SUB_PCIEXPRESS", "ASPM", str(idx)]
    )
    if err1 is not None:
        return False, err1
    _out2, err2 = run_command_text(["powercfg", "/SETACTIVE", "SCHEME_CURRENT"])
    if err2 is not None:
        return False, err2
    return True, ""


def _set_edge_background_mode(enabled: bool) -> tuple[bool, str]:
    hive = winreg.HKEY_LOCAL_MACHINE if _edge_policy_in_hklm() else winreg.HKEY_CURRENT_USER
    try:
        with winreg.CreateKeyEx(hive, _EDGE_POLICY_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "BackgroundModeEnabled", 0, winreg.REG_DWORD, 1 if enabled else 0)
        return True, ""
    except OSError as exc:
        return False, str(exc)


def apply_safe_fixes(
    actions: Sequence[SafeFixAction],
    *,
    is_admin: bool | None = None,
) -> list[SafeFixOutcome]:
    """Apply allowlisted safe fixes with elevation guard and post-write verification."""
    elevated = _is_admin() if is_admin is None else is_admin
    attempted: list[tuple[SafeFixAction, bool, str]] = []
    outcomes: list[SafeFixOutcome] = []

    for action in actions:
        if action.metric not in SAFE_FIX_ALLOWLIST:
            outcomes.append(
                SafeFixOutcome(action.metric, action.label, "Failed", "Blocked: metric not in safe allowlist")
            )
            continue
        if action.requires_admin and not elevated:
            outcomes.append(
                SafeFixOutcome(
                    action.metric,
                    action.label,
                    "Skipped (requires Administrator)",
                    "Re-run in an elevated terminal (Run as Administrator) to restore this HKLM setting.",
                )
            )
            continue

        if action.metric == "power.fast_startup.enabled":
            ok, err = _set_fast_startup(bool(action.target_value))
        elif action.metric == "power.pcie_aspm.ac":
            ok, err = _set_pcie_aspm_ac(str(action.target_value))
        elif action.metric == "startup.edge.background_mode":
            ok, err = _set_edge_background_mode(bool(action.target_value))
        else:
            ok, err = False, "Unsupported allowlisted metric"
        attempted.append((action, ok, err))

    if attempted:
        verified = read_current_safe_settings()
        for action, ok, err in attempted:
            if not ok:
                outcomes.append(SafeFixOutcome(action.metric, action.label, "Failed", err))
            elif verified.get(action.metric) == action.target_value:
                outcomes.append(
                    SafeFixOutcome(action.metric, action.label, "Restored", f"Verified={action.target_value!r}")
                )
            else:
                outcomes.append(
                    SafeFixOutcome(
                        action.metric,
                        action.label,
                        "Failed",
                        f"Post-check read {verified.get(action.metric)!r}, expected {action.target_value!r}",
                    )
                )

    return outcomes


def _prompt_confirm(prompt: str, input_fn: Callable[[str], str] = input) -> bool:
    try:
        answer = input_fn(prompt)
    except (EOFError, KeyboardInterrupt):
        return False
    return str(answer or "").strip().lower() in ("y", "yes")


def run_fix_safe_cli(
    data_dir: Path,
    *,
    dry_run: bool = False,
    input_fn: Callable[[str], str] = input,
) -> int:
    baseline, recovery = load_baseline(data_dir=data_dir, read_only=True)
    if baseline is None:
        detail = f" ({recovery})" if recovery else ""
        print(
            f"No valid baseline.json found in {data_dir}{detail}. "
            "Run `python -m src.main --init` first to establish your baseline."
        )
        return 0

    actions = plan_safe_fixes(baseline)
    if not actions:
        print("All safe settings already match your baseline. Nothing to fix.")
        return 0

    print("Planned Safe Setting Restorations (100% Reversible):")
    for idx, act in enumerate(actions, start=1):
        admin_tag = " [Requires Admin]" if act.requires_admin else ""
        print(f"  {idx}. {act.label}{admin_tag}: {act.current_value!r} -> {act.target_value!r}")

    if dry_run:
        print("Dry-run mode: no settings were modified.")
        return 0

    if not _prompt_confirm("Apply these safe fixes? [y/N]: ", input_fn=input_fn):
        print("Cancelled. No settings were modified.")
        return 0

    outcomes = apply_safe_fixes(actions)
    for outcome in outcomes:
        suffix = f" ({outcome.detail})" if outcome.detail else ""
        print(f"  [{outcome.status}] {outcome.label}{suffix}")
    return 0


# ---------------------------------------------------------------------------
# Disposable Cache Reclaimer (--clean-preview)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CacheTarget:
    key: str
    label: str
    paths: tuple[Path, ...]
    min_age_seconds: int = 0


@dataclass
class CacheScanResult:
    key: str
    label: str
    roots: tuple[Path, ...]
    candidates: list[Path] = field(default_factory=list)
    reclaimable_bytes: int = 0
    skipped_recent: int = 0
    skipped_reparse: int = 0
    skipped_access_denied: int = 0


@dataclass
class CleanSummary:
    deleted_files: int = 0
    reclaimed_bytes: int = 0
    skipped_locked: int = 0
    skipped_reparse: int = 0


def _is_forbidden_personal_path(path: Path) -> bool:
    lowered_parts = {p.lower() for p in path.parts}
    return bool(lowered_parts & _FORBIDDEN_PERSONAL_DIR_NAMES)


def _dedupe_safe_cache_paths(candidates: list[Path]) -> tuple[Path, ...]:
    seen: set[str] = set()
    unique: list[Path] = []
    for p in candidates:
        if _is_forbidden_personal_path(p):
            continue
        key = os.path.normcase(str(p))
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return tuple(unique)


def get_disposable_cache_targets(
    env: Mapping[str, str] | None = None,
) -> list[CacheTarget]:
    """Return ONLY the 4 strictly allowlisted disposable caches (never personal folders)."""
    source_env = os.environ if env is None else env
    local_app_data = _safe_local_dir(source_env.get("LOCALAPPDATA"))
    app_data = _safe_local_dir(source_env.get("APPDATA"))

    temp_paths: list[Path] = []
    for var in ("TEMP", "TMP"):
        p = _safe_local_dir(source_env.get(var))
        if p is not None:
            temp_paths.append(p)
    if not temp_paths and local_app_data is not None:
        temp_paths.append(local_app_data / "Temp")

    pip_paths: list[Path] = []
    if local_app_data is not None:
        pip_paths.append(local_app_data / "pip" / "cache")

    npm_paths: list[Path] = []
    if local_app_data is not None:
        npm_paths.append(local_app_data / "npm-cache")
    if app_data is not None:
        npm_paths.append(app_data / "npm-cache")

    crash_paths: list[Path] = []
    if local_app_data is not None:
        crash_paths.append(local_app_data / "CrashDumps")

    return [
        CacheTarget(
            key="temp",
            label="User Temp (%TEMP%, >10 min old)",
            paths=_dedupe_safe_cache_paths(temp_paths),
            min_age_seconds=600,
        ),
        CacheTarget(
            key="pip_cache",
            label="pip Cache",
            paths=_dedupe_safe_cache_paths(pip_paths),
        ),
        CacheTarget(
            key="npm_cache",
            label="npm Cache",
            paths=_dedupe_safe_cache_paths(npm_paths),
        ),
        CacheTarget(
            key="crash_dumps",
            label="Windows Crash Dumps",
            paths=_dedupe_safe_cache_paths(crash_paths),
        ),
    ]


def _is_reparse_stat(st: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _is_symlink_or_reparse_path(path: Path) -> bool:
    try:
        if os.path.islink(path):
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        return stat.S_ISLNK(st.st_mode) or _is_reparse_stat(st)
    except OSError:
        return True


def scan_disposable_caches(
    targets: Sequence[CacheTarget] | None = None,
    *,
    now_ts: float | None = None,
) -> list[CacheScanResult]:
    """Scan strictly allowlisted disposable caches without following symlinks or junctions."""
    active_targets = get_disposable_cache_targets() if targets is None else list(targets)
    effective_now = time.time() if now_ts is None else now_ts
    results: list[CacheScanResult] = []

    for target in active_targets:
        res = CacheScanResult(key=target.key, label=target.label, roots=target.paths)
        for root in target.paths:
            if _is_forbidden_personal_path(root):
                continue
            try:
                root_st = os.lstat(root)
            except FileNotFoundError:
                continue
            except OSError:
                res.skipped_access_denied += 1
                continue

            if os.path.islink(root) or stat.S_ISLNK(root_st.st_mode) or _is_reparse_stat(root_st) or (
                hasattr(root, "is_junction") and root.is_junction()
            ):
                res.skipped_reparse += 1
                continue
            if not stat.S_ISDIR(root_st.st_mode):
                continue

            root_resolved = root.resolve(strict=False)
            queue: deque[tuple[Path, int]] = deque([(root, 0)])
            files_seen = 0

            while queue:
                curr_dir, depth = queue.popleft()
                try:
                    with os.scandir(curr_dir) as entries:
                        for entry in entries:
                            try:
                                if entry.is_symlink() or os.path.islink(entry.path):
                                    res.skipped_reparse += 1
                                    continue
                                st = entry.stat(follow_symlinks=False)
                                if stat.S_ISLNK(st.st_mode) or _is_reparse_stat(st):
                                    res.skipped_reparse += 1
                                    continue

                                entry_path = Path(entry.path)
                                if hasattr(entry_path, "is_junction") and entry_path.is_junction():
                                    res.skipped_reparse += 1
                                    continue

                                if entry.is_dir(follow_symlinks=False):
                                    if depth < MAX_SCAN_DEPTH:
                                        queue.append((entry_path, depth + 1))
                                    continue

                                if entry.is_file(follow_symlinks=False):
                                    if files_seen >= MAX_SCAN_FILES:
                                        break
                                    files_seen += 1

                                    resolved = entry_path.resolve(strict=False)
                                    if not resolved.is_relative_to(root_resolved):
                                        res.skipped_reparse += 1
                                        continue

                                    if target.min_age_seconds > 0 and (effective_now - st.st_mtime) < target.min_age_seconds:
                                        res.skipped_recent += 1
                                        continue

                                    res.candidates.append(entry_path)
                                    res.reclaimable_bytes += int(st.st_size)
                            except (PermissionError, OSError):
                                res.skipped_access_denied += 1
                except (PermissionError, OSError):
                    res.skipped_access_denied += 1

        results.append(res)

    return results


def delete_disposable_caches(scan_results: Sequence[CacheScanResult]) -> CleanSummary:
    """Safely delete scanned cache files, re-verifying symlink/containment invariants before every unlink."""
    summary = CleanSummary()
    for res in scan_results:
        resolved_roots = [r.resolve(strict=False) for r in res.roots]
        for candidate in res.candidates:
            if _is_forbidden_personal_path(candidate) or _is_symlink_or_reparse_path(candidate):
                summary.skipped_reparse += 1
                continue
            resolved = candidate.resolve(strict=False)
            if not any(resolved.is_relative_to(root_res) for root_res in resolved_roots):
                summary.skipped_reparse += 1
                continue
            try:
                size = candidate.stat().st_size
                candidate.unlink()
                summary.deleted_files += 1
                summary.reclaimed_bytes += int(size)
            except (PermissionError, OSError):
                summary.skipped_locked += 1
    return summary


def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024**3:
        return f"{num_bytes / (1024**3):.2f} GB"
    return f"{num_bytes / (1024**2):.1f} MB"


def run_clean_preview_cli(
    *,
    dry_run: bool = False,
    input_fn: Callable[[str], str] = input,
) -> int:
    results = scan_disposable_caches()
    total_bytes = sum(r.reclaimable_bytes for r in results)
    total_files = sum(len(r.candidates) for r in results)

    print("Disposable Cache Cleanup Preview (Strict Allowlist — Never Touches Personal Folders):")
    for r in results:
        notes: list[str] = []
        if r.skipped_recent:
            notes.append(f"{r.skipped_recent} recent (<10m) kept")
        if r.skipped_reparse:
            notes.append(f"{r.skipped_reparse} symlink/junction skipped")
        if r.skipped_access_denied:
            notes.append(f"{r.skipped_access_denied} locked/denied skipped")
        note_str = f" ({'; '.join(notes)})" if notes else ""
        print(f"  - {r.label}: {_format_size(r.reclaimable_bytes)} ({len(r.candidates)} files){note_str}")
    print(f"Total Reclaimable: {_format_size(total_bytes)} across {total_files} file(s)")

    if total_files == 0:
        print("Nothing to reclaim right now.")
        return 0

    if dry_run:
        print("Dry-run mode: no files were deleted.")
        return 0

    if not _prompt_confirm("Delete these disposable cache files? [y/N]: ", input_fn=input_fn):
        print("Cancelled. No files were deleted.")
        return 0

    summary = delete_disposable_caches(results)
    print(
        f"Deleted {summary.deleted_files} file(s), reclaimed {_format_size(summary.reclaimed_bytes)} "
        f"(safely skipped {summary.skipped_locked} locked, {summary.skipped_reparse} symlink/reparse)."
    )
    return 0
