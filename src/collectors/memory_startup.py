from __future__ import annotations

import json
import os
import re
import time
import winreg
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import psutil

from src.collector_runner import is_access_denied_error, run_powershell_json
from src.collectors.powershell_batch import PowerShellBatchContext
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
from src.win_nav import format_settings_guidance

_BYTES_PER_GB = float(1024**3)
_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_WOW64_RUN_SUBKEY = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
_STARTUP_APPROVED_RUN = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
_STARTUP_APPROVED_RUN32 = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
_STARTUP_APPROVED_FOLDER = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
)
_UWP_STARTUP_SUBKEY = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
)
_EDGE_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge"

_MICROSOFT_EXACT_RE = re.compile(
    r"(?:\\windows\\|\\system32\\|\\syswow64\\|\bmicrosoft\b|\bonedrive\b|\bmsedge\b|\bsecurityhealth|\bcopilot\b|\bms\s+teams\b|\bmicrosoft\s+teams\b|\bwindows\s+(?:defender|security|terminal)\b)",
    re.IGNORECASE,
)
_OEM_EXACT_RE = re.compile(
    r"(?:\bintel\b|\bamd\b|\bradeon\b|\bnvidia\b|\brealtek\b|\brtkaud|\bdell\b|\bhp\b|\blenovo\b|\basus\b|\bacer\b|\bsynaptics\b|\belan\b|\blogitech\b|\bdolby\b|\brazer\b|\bkiller\b|\bqualcomm\b|\bmediatek\b|\bigfx\b)",
    re.IGNORECASE,
)
_STARTUP_FOLDER_PATH_MARKER = "\\microsoft\\windows\\start menu\\programs\\startup"
_LNK_UTF16_PATH_RE = re.compile(r"([A-Za-z]:\\[^\x00\"*?<>|\r\n]{3,260}\.(?:exe|com|bat|cmd|ps1|vbs|msc))", re.IGNORECASE)
_LNK_ASCII_PATH_RE = re.compile(rb"([A-Za-z]:\\[^\x00\"*?<>|\r\n]{3,260}\.(?:exe|com|bat|cmd|ps1|vbs|msc))", re.IGNORECASE)
_MAX_LNK_BYTES = 131_072


def _resolve_lnk_target(lnk_path: Path) -> str:
    """Safely extract an executable target path from a Windows .lnk ShellLink without executing it."""
    try:
        raw = lnk_path.read_bytes()
    except (PermissionError, OSError):
        return ""
    if not raw or len(raw) > _MAX_LNK_BYTES:
        return ""

    # Check UTF-16LE embedded target paths first (common for Unicode / Program Files paths)
    for offset in (0, 1):
        try:
            decoded = raw[offset : len(raw) - ((len(raw) - offset) % 2)].decode("utf-16-le", errors="ignore")
        except ValueError:
            continue
        match = _LNK_UTF16_PATH_RE.search(decoded)
        if match:
            return match.group(1).strip()

    # Fall back to ASCII/ANSI LinkInfo path strings
    ascii_match = _LNK_ASCII_PATH_RE.search(raw)
    if ascii_match:
        return ascii_match.group(1).decode("latin-1", errors="ignore").strip()

    return ""


def categorize_startup_item(
    name: str,
    command: str,
    source: str,
    is_policy: bool = False,
) -> str:
    """Conservatively categorize a startup item without blindly labeling items as bloat."""
    if is_policy:
        return "policy_managed"

    is_startup_folder = source in ("folder_user", "folder_common")
    if is_startup_folder:
        # Startup folder entries live under ...\Microsoft\Windows\Start Menu\Programs\Startup\.
        # Only inspect the shortcut/file name and any resolved target outside the Startup folder.
        cleaned_cmd = command.lower().replace(_STARTUP_FOLDER_PATH_MARKER, "")
        if _STARTUP_FOLDER_PATH_MARKER in command.lower():
            target_text = name.lower()
        else:
            target_text = f"{name} {cleaned_cmd}".lower()
    else:
        cleaned_cmd = command.lower().replace(_STARTUP_FOLDER_PATH_MARKER, "")
        target_text = f"{name} {cleaned_cmd}".lower()

    if _MICROSOFT_EXACT_RE.search(target_text):
        return "microsoft"
    if _OEM_EXACT_RE.search(target_text):
        return "hardware_oem"

    hint_text = f"{name} {command}".lower()
    if any(
        hint in hint_text
        for hint in ("program files", "appdata", "\\users\\", ".exe", ".lnk", ".bat", ".cmd", ".ps1", ".vbs", ".url")
    ):
        return "user_installed"
    return "unknown"


def _read_startup_approved_disabled(hive: int, subkey: str) -> set[str]:
    """Return lowercase startup item names disabled via Windows StartupApproved (odd first byte)."""
    disabled: set[str] = set()
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    val_name, val_data, _val_type = winreg.EnumValue(key, idx)
                    if isinstance(val_data, bytes) and val_data and (val_data[0] & 1) == 1:
                        disabled.add(str(val_name).strip().lower())
                    idx += 1
                except OSError:
                    break
    except OSError:
        return set()
    return disabled


def _read_run_key(hive: int, subkey: str) -> tuple[list[tuple[str, str]], MetricStatus, str]:
    items: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    val_name, val_data, _val_type = winreg.EnumValue(key, idx)
                    items.append((str(val_name), str(val_data)))
                    idx += 1
                except OSError:
                    break
        return items, MetricStatus.HEALTHY, ""
    except FileNotFoundError:
        return [], MetricStatus.HEALTHY, ""
    except PermissionError:
        return [], MetricStatus.PERMISSION_DENIED, f"Access denied reading registry key {subkey}"
    except OSError as exc:
        return [], MetricStatus.UNAVAILABLE, f"Unable to read registry key {subkey}: {exc}"


def _read_startup_folder(folder: Path | None) -> tuple[list[tuple[str, str]], MetricStatus, str]:
    if folder is None:
        return [], MetricStatus.UNAVAILABLE, "Startup folder environment variable unavailable"
    if not folder.exists():
        return [], MetricStatus.HEALTHY, ""

    items: list[tuple[str, str]] = []
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.name.lower() == "desktop.ini":
                    continue
                resolved_target = (
                    _resolve_lnk_target(Path(entry.path))
                    if entry.name.lower().endswith(".lnk")
                    else ""
                )
                items.append((entry.name, resolved_target or entry.path))
        return items, MetricStatus.HEALTHY, ""
    except PermissionError:
        return [], MetricStatus.PERMISSION_DENIED, f"Access denied listing {folder}"
    except OSError as exc:
        return [], MetricStatus.UNAVAILABLE, f"Unable to list {folder}: {exc}"


def _collect_uwp_startup_tasks() -> tuple[list[tuple[str, str]], MetricStatus, str]:
    enabled_tasks: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _UWP_STARTUP_SUBKEY,
            0,
            winreg.KEY_READ,
        ) as root_key:
            pkg_idx = 0
            while True:
                try:
                    pkg_name = winreg.EnumKey(root_key, pkg_idx)
                    pkg_idx += 1
                except OSError:
                    break

                try:
                    with winreg.OpenKey(root_key, pkg_name, 0, winreg.KEY_READ) as pkg_key:
                        sub_idx = 0
                        while True:
                            try:
                                task_sub = winreg.EnumKey(pkg_key, sub_idx)
                                sub_idx += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(pkg_key, task_sub, 0, winreg.KEY_READ) as task_key:
                                    state_val, _ = winreg.QueryValueEx(task_key, "State")
                                    # Windows StartupTaskState: 2 = Enabled, 6 = EnabledByPolicy
                                    if state_val in (2, 6):
                                        enabled_tasks.append((pkg_name, f"uwp:{task_sub}:state={state_val}"))
                            except OSError:
                                continue
                except OSError:
                    continue
        return enabled_tasks, MetricStatus.HEALTHY, ""
    except FileNotFoundError:
        return [], MetricStatus.UNAVAILABLE, "UWP startup registry subtree not found"
    except PermissionError:
        return [], MetricStatus.PERMISSION_DENIED, "Access denied reading UWP startup registry subtree"
    except OSError as exc:
        return [], MetricStatus.UNAVAILABLE, f"Unable to read UWP startup tasks: {exc}"


def _read_edge_policy_bool(value_name: str) -> tuple[bool | None, MetricStatus, str]:
    denied = False
    for hive_label, hive in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
        try:
            with winreg.OpenKey(hive, _EDGE_POLICY_SUBKEY, 0, winreg.KEY_READ) as key:
                raw_val, _ = winreg.QueryValueEx(key, value_name)
                return bool(raw_val), MetricStatus.HEALTHY, f"Enforced by Group Policy ({hive_label})"
        except FileNotFoundError:
            continue
        except PermissionError:
            denied = True
            continue
        except OSError:
            continue

    if denied:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading Edge policy registry keys"
    return None, MetricStatus.UNAVAILABLE, ""


def _read_edge_local_state(env: Mapping[str, str] | None = None) -> tuple[dict[str, Any] | None, str]:
    source_env = os.environ if env is None else env
    local_app_data = source_env.get("LOCALAPPDATA")
    if not local_app_data:
        return None, "LOCALAPPDATA not set"

    local_state_path = Path(local_app_data) / "Microsoft" / "Edge" / "User Data" / "Local State"
    if not local_state_path.exists():
        return None, "Edge Local State file not found"

    try:
        parsed = json.loads(local_state_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            return parsed, ""
        return None, "Edge Local State JSON is not an object"
    except PermissionError:
        return None, "permission_denied:Access denied reading Edge Local State"
    except (json.JSONDecodeError, OSError) as exc:
        return None, f"Unable to read Edge Local State: {exc}"


def _collect_edge_settings(env: Mapping[str, str] | None = None) -> list[Metric]:
    local_state, local_err = _read_edge_local_state(env=env)
    specs = (
        ("startup.edge.background_mode", "BackgroundModeEnabled", ("background_mode", "enabled")),
        ("startup.edge.startup_boost", "StartupBoostEnabled", ("startup_boost", "enabled")),
    )
    metrics: list[Metric] = []

    for metric_name, policy_val_name, json_path in specs:
        policy_val, policy_status, policy_reason = _read_edge_policy_bool(policy_val_name)
        if policy_val is not None:
            metrics.append(
                Metric(
                    name=metric_name,
                    value=policy_val,
                    unit="bool",
                    status=MetricStatus.HEALTHY,
                    source="winreg:edge_policy",
                    reason=policy_reason,
                )
            )
            continue

        if local_state is not None:
            cursor: Any = local_state
            found = True
            for key in json_path:
                if isinstance(cursor, dict) and key in cursor:
                    cursor = cursor[key]
                else:
                    found = False
                    break
            if found and isinstance(cursor, bool):
                metrics.append(
                    Metric(
                        name=metric_name,
                        value=cursor,
                        unit="bool",
                        status=MetricStatus.HEALTHY,
                        source="filesystem:edge_local_state",
                        reason="Configured via user Local State setting (no Group Policy override)",
                    )
                )
                continue

        if policy_status == MetricStatus.PERMISSION_DENIED or local_err.startswith("permission_denied:"):
            metrics.append(
                Metric(
                    name=metric_name,
                    value=None,
                    unit="bool",
                    status=MetricStatus.PERMISSION_DENIED,
                    source="winreg/filesystem",
                    reason=policy_reason or local_err.removeprefix("permission_denied:"),
                )
            )
        else:
            metrics.append(
                Metric(
                    name=metric_name,
                    value=None,
                    unit="bool",
                    status=MetricStatus.UNAVAILABLE,
                    source="winreg/filesystem",
                    reason=local_err or "Setting not explicitly configured in Group Policy or Edge Local State",
                )
            )

    return metrics


def _read_onedrive_startup_approved(
    hkcu_run_items: list[tuple[str, str]],
    hkcu_status: MetricStatus,
) -> tuple[bool | None, MetricStatus, str]:
    if hkcu_status == MetricStatus.PERMISSION_DENIED:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading HKCU Run key"
    if hkcu_status != MetricStatus.HEALTHY:
        return None, MetricStatus.UNAVAILABLE, "Unable to inspect HKCU Run key for OneDrive"

    has_run_entry = any(name.lower() == "onedrive" for name, _ in hkcu_run_items)
    if not has_run_entry:
        return False, MetricStatus.HEALTHY, "OneDrive not registered in HKCU Run"

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _STARTUP_APPROVED_RUN,
            0,
            winreg.KEY_READ,
        ) as key:
            raw_bytes, _ = winreg.QueryValueEx(key, "OneDrive")
            if isinstance(raw_bytes, bytes) and raw_bytes:
                first_byte = raw_bytes[0]
                if (first_byte & 1) == 1:
                    return False, MetricStatus.HEALTHY, "Disabled via StartupApproved\\Run"
                return True, MetricStatus.HEALTHY, "Enabled in HKCU Run and StartupApproved\\Run"
    except FileNotFoundError:
        return True, MetricStatus.HEALTHY, "Enabled in HKCU Run"
    except PermissionError:
        return None, MetricStatus.PERMISSION_DENIED, "Access denied reading StartupApproved\\Run"
    except OSError:
        pass

    return True, MetricStatus.HEALTHY, "Registered in HKCU Run"


def collect_memory_startup(
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
    """Run the read-only memory_startup collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    # 1. Physical RAM & pagefile via psutil
    try:
        vm = psutil.virtual_memory()
        ram_total_gb = round(vm.total / _BYTES_PER_GB, 2)
        ram_avail_gb = round(vm.available / _BYTES_PER_GB, 2)
        ram_used_pct = round(vm.percent, 1)

        if ram_used_pct >= 95.0:
            ram_status = MetricStatus.CRITICAL
            ram_reason = f"High physical RAM utilization ({ram_used_pct:.1f}%)"
        elif ram_used_pct >= 85.0 or ram_avail_gb < 1.0:
            ram_status = MetricStatus.WARNING
            ram_reason = f"Elevated physical RAM utilization ({ram_used_pct:.1f}%, {ram_avail_gb:.2f} GB available)"
        else:
            ram_status = MetricStatus.HEALTHY
            ram_reason = ""

        metrics.extend(
            [
                Metric("memory.ram.total_gb", ram_total_gb, "GB", MetricStatus.HEALTHY, "psutil"),
                Metric("memory.ram.available_gb", ram_avail_gb, "GB", ram_status, "psutil", ram_reason),
                Metric("memory.ram.used_percent", ram_used_pct, "%", ram_status, "psutil", ram_reason),
            ]
        )
        if ram_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
            alerts.append(
                Alert(
                    alert_id="memory.ram_pressure",
                    category=AlertCategory.STABILITY,
                    severity=AlertSeverity.CRITICAL if ram_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                    summary=f"Memory pressure observed ({ram_used_pct:.1f}% used, {ram_avail_gb:.2f} GB available)",
                    evidence=f"psutil.virtual_memory(): total={ram_total_gb} GB, available={ram_avail_gb} GB",
                    confidence="high",
                    fix_hint=(
                        "Inspect active processes in Task Manager (Ctrl+Shift+Esc) and review startup apps in "
                        f"{format_settings_guidance('ms-settings:startupapps')}."
                    ),
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="memory.ram_pressure",
                )
            )
    except OSError as exc:
        errors.append(f"psutil.virtual_memory failed: {exc}")
        metrics.append(
            Metric("memory.ram.used_percent", None, "%", MetricStatus.ERROR, "psutil", str(exc))
        )

    try:
        swap = psutil.swap_memory()
        pf_total_gb = round(swap.total / _BYTES_PER_GB, 2)
        pf_used_pct = round(swap.percent, 1)
        if swap.total == 0:
            pf_status = MetricStatus.HEALTHY
            pf_reason = "No pagefile configured"
        elif pf_used_pct >= 95.0:
            pf_status = MetricStatus.CRITICAL
            pf_reason = f"High pagefile utilization ({pf_used_pct:.1f}%)"
        elif pf_used_pct >= 80.0:
            pf_status = MetricStatus.WARNING
            pf_reason = f"Elevated pagefile utilization ({pf_used_pct:.1f}%)"
        else:
            pf_status = MetricStatus.HEALTHY
            pf_reason = ""
        metrics.extend(
            [
                Metric("memory.pagefile.total_gb", pf_total_gb, "GB", MetricStatus.HEALTHY, "psutil", pf_reason if swap.total == 0 else ""),
                Metric("memory.pagefile.used_percent", pf_used_pct, "%", pf_status, "psutil", pf_reason),
            ]
        )
        if pf_status in (MetricStatus.WARNING, MetricStatus.CRITICAL):
            alerts.append(
                Alert(
                    alert_id="memory.pagefile_pressure",
                    category=AlertCategory.STABILITY,
                    severity=AlertSeverity.CRITICAL if pf_status == MetricStatus.CRITICAL else AlertSeverity.WARNING,
                    summary=f"High pagefile utilization observed ({pf_used_pct:.1f}% of {pf_total_gb:.2f} GB)",
                    evidence=f"psutil.swap_memory(): total={pf_total_gb} GB, used_percent={pf_used_pct}%",
                    confidence="high",
                    fix_hint="Run `--why-slow` or open Task Manager (Ctrl+Shift+Esc) to identify memory-heavy apps driving swap usage.",
                    blast_radius=BlastRadius.SAFE,
                    dedup_key="memory.pagefile_pressure",
                )
            )
    except (OSError, RuntimeError) as exc:
        errors.append(f"psutil.swap_memory failed: {exc}")
        metrics.extend(
            [
                Metric("memory.pagefile.total_gb", None, "GB", MetricStatus.UNAVAILABLE, "psutil", str(exc)),
                Metric("memory.pagefile.used_percent", None, "%", MetricStatus.UNAVAILABLE, "psutil", str(exc)),
            ]
        )

    # 2. Startup sources categorized by source + conservative publisher bucket
    category_counts: Counter[str] = Counter()
    user_installed_names: set[str] = set()

    hkcu_items_raw, hkcu_status, hkcu_reason = _read_run_key(winreg.HKEY_CURRENT_USER, _RUN_SUBKEY)
    hklm_items_raw, hklm_status, hklm_reason = _read_run_key(winreg.HKEY_LOCAL_MACHINE, _RUN_SUBKEY)
    wow_items_raw, wow_status, wow_reason = _read_run_key(winreg.HKEY_LOCAL_MACHINE, _WOW64_RUN_SUBKEY)

    hkcu_disabled = _read_startup_approved_disabled(winreg.HKEY_CURRENT_USER, _STARTUP_APPROVED_RUN)
    hklm_disabled = _read_startup_approved_disabled(winreg.HKEY_LOCAL_MACHINE, _STARTUP_APPROVED_RUN)
    wow_disabled = _read_startup_approved_disabled(winreg.HKEY_LOCAL_MACHINE, _STARTUP_APPROVED_RUN32)
    folder_disabled = _read_startup_approved_disabled(winreg.HKEY_CURRENT_USER, _STARTUP_APPROVED_FOLDER) | _read_startup_approved_disabled(
        winreg.HKEY_LOCAL_MACHINE, _STARTUP_APPROVED_FOLDER
    )

    hkcu_items = [(n, c) for n, c in hkcu_items_raw if n.strip().lower() not in hkcu_disabled]
    hklm_items = [(n, c) for n, c in hklm_items_raw if n.strip().lower() not in hklm_disabled]
    wow_items = [(n, c) for n, c in wow_items_raw if n.strip().lower() not in wow_disabled]

    appdata = os.environ.get("APPDATA")
    progdata = os.environ.get("ProgramData") or os.environ.get("PROGRAMDATA")
    user_startup_dir = (
        Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        if appdata
        else None
    )
    common_startup_dir = (
        Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        if progdata
        else None
    )
    user_folder_raw, user_folder_status, user_folder_reason = _read_startup_folder(user_startup_dir)
    common_folder_raw, common_folder_status, common_folder_reason = _read_startup_folder(common_startup_dir)
    user_folder_items = [(n, c) for n, c in user_folder_raw if n.strip().lower() not in folder_disabled]
    common_folder_items = [(n, c) for n, c in common_folder_raw if n.strip().lower() not in folder_disabled]

    for source_name, items in (
        ("hkcu_run", hkcu_items),
        ("hklm_run", hklm_items),
        ("hklm_wow64_run", wow_items),
        ("folder_user", user_folder_items),
        ("folder_common", common_folder_items),
    ):
        for item_name, item_cmd in items:
            cat = categorize_startup_item(item_name, item_cmd, source_name)
            category_counts[cat] += 1
            if cat == "user_installed" and item_name.strip():
                user_installed_names.add(item_name.strip())

    logon_cmd = (
        "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and "
        "($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }) } "
        "| ForEach-Object { "
        "$exec = ''; "
        "if ($_.Actions) { $a = $_.Actions | Where-Object { $_.Execute } | Select-Object -First 1; "
        "if ($a) { $exec = [string]$a.Execute } }; "
        "[PSCustomObject]@{ TaskName=$_.TaskName; TaskPath=$_.TaskPath; Author=$_.Author; State=$_.State.ToString(); Execute=$exec } "
        "} | ConvertTo-Json -Compress"
    )
    if batch_context is not None and batch_context.has("memory_logon_tasks"):
        if batch_context.is_ok("memory_logon_tasks"):
            logon_data = batch_context.get("memory_logon_tasks", expect_list=True)
            logon_err = None
        else:
            logon_data = None
            logon_err = batch_context.error("memory_logon_tasks")
    else:
        logon_data, logon_err = run_powershell_json(logon_cmd, expect_list=True)
    if logon_err is not None:
        logon_status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(logon_err)
            else MetricStatus.UNAVAILABLE
        )
        logon_count: int | None = None
        logon_reason = f"Unable to query logon scheduled tasks: {logon_err}"
        errors.append(f"Logon scheduled task query failed: {logon_err}")
    else:
        logon_list = logon_data or []
        logon_status = MetricStatus.HEALTHY
        logon_count = len(logon_list)
        logon_reason = ""
        for task in logon_list:
            t_name = str(task.get("TaskName") or "")
            t_author = str(task.get("Author") or task.get("TaskPath") or "")
            t_exec = str(task.get("Execute") or "")
            combined_meta = f"{t_author} {t_exec}".strip()
            cat = categorize_startup_item(t_name, combined_meta, "logon_tasks")
            category_counts[cat] += 1
            if cat == "user_installed" and t_name.strip():
                user_installed_names.add(f"Task:{t_name.strip()}")

    uwp_items, uwp_status, uwp_reason = _collect_uwp_startup_tasks()
    for pkg_name, cmd_meta in uwp_items:
        is_policy = cmd_meta.endswith("state=6")
        cat = categorize_startup_item(pkg_name, cmd_meta, "uwp_tasks", is_policy=is_policy)
        category_counts[cat] += 1
        if cat == "user_installed" and pkg_name.strip():
            user_installed_names.add(pkg_name.strip())

    sorted_user_installed = sorted(user_installed_names, key=str.lower)

    metrics.extend(
        [
            Metric(
                "startup.hkcu_run.count",
                len(hkcu_items) if hkcu_status == MetricStatus.HEALTHY else None,
                "count",
                hkcu_status,
                "winreg:HKCU\\Run",
                hkcu_reason,
            ),
            Metric(
                "startup.hklm_run.count",
                len(hklm_items) if hklm_status == MetricStatus.HEALTHY else None,
                "count",
                hklm_status,
                "winreg:HKLM\\Run",
                hklm_reason,
            ),
            Metric(
                "startup.hklm_wow64_run.count",
                len(wow_items) if wow_status == MetricStatus.HEALTHY else None,
                "count",
                wow_status,
                "winreg:HKLM\\WOW6432Node\\Run",
                wow_reason,
            ),
            Metric(
                "startup.folder_user.count",
                len(user_folder_items) if user_folder_status == MetricStatus.HEALTHY else None,
                "count",
                user_folder_status,
                "filesystem:startup_user",
                user_folder_reason,
            ),
            Metric(
                "startup.folder_common.count",
                len(common_folder_items) if common_folder_status == MetricStatus.HEALTHY else None,
                "count",
                common_folder_status,
                "filesystem:startup_common",
                common_folder_reason,
            ),
            Metric(
                "startup.logon_tasks.count",
                logon_count,
                "count",
                logon_status,
                "cim:Get-ScheduledTask",
                logon_reason,
            ),
            Metric(
                "startup.uwp_tasks.count",
                len(uwp_items) if uwp_status == MetricStatus.HEALTHY else None,
                "count",
                uwp_status,
                "winreg:SystemAppData",
                uwp_reason,
            ),
            Metric(
                "startup.total.categorized_summary",
                (
                    f"microsoft={category_counts['microsoft']}, "
                    f"hardware_oem={category_counts['hardware_oem']}, "
                    f"user_installed={category_counts['user_installed']}, "
                    f"policy_managed={category_counts['policy_managed']}, "
                    f"unknown={category_counts['unknown']}"
                ),
                "summary",
                MetricStatus.HEALTHY,
                "aggregated",
                "Conservative publisher/source categorization (no bloat heuristics)",
            ),
            Metric(
                "startup.user_installed.count",
                len(sorted_user_installed),
                "count",
                MetricStatus.HEALTHY,
                "aggregated",
                "Distinct user-installed startup entries and logon tasks",
            ),
            Metric(
                "startup.user_installed.items",
                "; ".join(sorted_user_installed),
                "list",
                MetricStatus.HEALTHY,
                "aggregated",
                f"{len(sorted_user_installed)} user-installed startup item(s) tracked for new bloat detection",
            ),
        ]
    )

    # 3. Edge background mode & Startup Boost (Policy vs User Local State)
    metrics.extend(_collect_edge_settings())

    # 4. OneDrive auto-start
    od_val, od_status, od_reason = _read_onedrive_startup_approved(hkcu_items_raw, hkcu_status)
    metrics.append(
        Metric(
            "startup.onedrive.autostart",
            od_val,
            "bool",
            od_status,
            "winreg:HKCU\\Run",
            od_reason,
        )
    )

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
        module="memory_startup",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
