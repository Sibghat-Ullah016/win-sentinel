from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import time
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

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
from src.win_nav import format_settings_guidance, format_tool_guidance

_ENV_VAR_RE = re.compile(r"%([^%]+)%")
_NON_EXEC_CLASSES = frozenset(
    {
        "msft_taskcomhandleraction",
        "msft_taskemailaction",
        "msft_taskshowmessageaction",
    }
)


def _expand_windows_env(raw: str, env: Mapping[str, str]) -> tuple[str, bool]:
    """Expand Windows %VAR% references case-insensitively; report whether unresolved vars remain."""
    lookup = {k.upper(): v for k, v in env.items()}
    unresolved = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal unresolved
        key = match.group(1).upper()
        if key in lookup:
            return lookup[key]
        unresolved = True
        return match.group(0)

    expanded = _ENV_VAR_RE.sub(_replace, raw)
    return expanded, unresolved


def _extract_executable_token(raw_execute: str) -> str:
    text = raw_execute.strip()
    if not text:
        return ""
    if text.startswith('"'):
        end_quote = text.find('"', 1)
        if end_quote != -1:
            return text[1:end_quote].strip()
        return text.strip('"').strip()

    # Handle unquoted path that might contain spaces if it ends in an executable extension
    lowered = text.lower()
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".msc", ".dll"):
        idx = lowered.find(ext)
        if idx != -1:
            after = idx + len(ext)
            if after == len(text) or text[after].isspace():
                return text[:after].strip()

    return text.split()[0]


def _default_path_checker(path: Path) -> str:
    try:
        st = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "executable_missing"
    except (PermissionError, OSError):
        return "path_inaccessible"
    if stat.S_ISDIR(st.st_mode):
        return "executable_missing"
    return "executable_verified"


def classify_task_action(
    action: dict[str, Any],
    env: Mapping[str, str] | None = None,
    path_checker: Callable[[Path], str] | None = None,
) -> tuple[str, str]:
    """Classify a scheduled task action safely without executing or modifying anything.

    Returns `(category, detail)` where category is one of:
    `executable_verified`, `executable_missing`, `path_inaccessible`,
    `non_executable_action`, or `path_unresolved`.
    """
    source_env = os.environ if env is None else env
    checker = _default_path_checker if path_checker is None else path_checker

    cim_class = str(action.get("CimClassName") or "").strip().lower()
    raw_execute = action.get("Execute")
    class_id = action.get("ClassId")

    if cim_class in _NON_EXEC_CLASSES or (class_id and not raw_execute):
        return "non_executable_action", f"{cim_class or 'com_handler'} ({class_id or 'non-exec'})"

    if not isinstance(raw_execute, str) or not raw_execute.strip():
        return "path_unresolved", "Empty Execute field"

    token = _extract_executable_token(raw_execute)
    if not token:
        return "path_unresolved", "Could not parse executable token"

    expanded, has_unresolved = _expand_windows_env(token, source_env)
    if has_unresolved:
        return "path_unresolved", f"Unresolved environment variable in {token}"

    candidate = Path(expanded)
    if candidate.is_absolute():
        direct_status = checker(candidate)
        if direct_status == "executable_missing" and not candidate.suffix:
            raw_pathext = source_env.get("PATHEXT") or ".EXE;.COM;.BAT;.CMD"
            for ext in (e.strip() for e in raw_pathext.split(";") if e.strip()):
                dot_ext = ext if ext.startswith(".") else f".{ext}"
                with_ext = Path(f"{expanded}{dot_ext.lower()}")
                if checker(with_ext) == "executable_verified":
                    return "executable_verified", str(with_ext)
        return direct_status, str(candidate)

    # Bare executable name (e.g. powershell.exe, cmd.exe): resolve via PATH without executing
    resolved = shutil.which(expanded, path=source_env.get("PATH") or source_env.get("Path"))
    if resolved:
        return checker(Path(resolved)), resolved

    system_root = source_env.get("SystemRoot") or source_env.get("SYSTEMROOT")
    if system_root:
        sys32_candidate = Path(system_root) / "System32" / expanded
        if checker(sys32_candidate) == "executable_verified":
            return "executable_verified", str(sys32_candidate)

    return "path_unresolved", f"Relative or bare command not resolved: {expanded}"


def _detect_third_party_antivirus(
    batch_context: PowerShellBatchContext | None = None,
) -> str | None:
    """Return active non-Defender antivirus product name from root\\SecurityCenter2 if available."""
    if batch_context is not None and batch_context.has("security_antivirus_products"):
        if batch_context.is_ok("security_antivirus_products"):
            products = batch_context.get("security_antivirus_products", expect_list=True)
            err = None
        else:
            products = None
            err = batch_context.error("security_antivirus_products")
    else:
        cmd = (
            "Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop "
            "| Select-Object displayName, productState | ConvertTo-Json -Compress"
        )
        products, err = run_powershell_json(cmd, expect_list=True)
    if err is not None or not products:
        return None
    for prod in products:
        if not isinstance(prod, dict):
            continue
        name = str(prod.get("displayName") or "").strip()
        if not name or "windows defender" in name.lower() or "microsoft defender" in name.lower():
            continue
        state = prod.get("productState")
        if isinstance(state, int) and not isinstance(state, bool):
            # Bits 12..15 encode real-time scanner status: 0x10 (1) or 0x11 -> enabled
            scanner_state = (state >> 12) & 0xF
            if scanner_state in (1, 2):
                return name
    return None


def _collect_defender(
    batch_context: PowerShellBatchContext | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    if batch_context is not None and batch_context.has("security_defender"):
        if batch_context.is_ok("security_defender"):
            data = batch_context.get("security_defender", expect_list=False)
            err = None
        else:
            data = None
            err = batch_context.error("security_defender")
    else:
        cmd = (
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, "
            "IsTamperProtected, AMServiceEnabled, AntivirusEnabled | ConvertTo-Json -Compress"
        )
        data, err = run_powershell_json(cmd, expect_list=False)
    if err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Get-MpComputerStatus failed: {err}")
        metrics.extend(
            [
                Metric(
                    "security.defender.realtime_protection",
                    None,
                    "bool",
                    status,
                    "cim:Get-MpComputerStatus",
                    f"Unable to read Defender Real-Time Protection: {err}",
                ),
                Metric(
                    "security.defender.tamper_protection",
                    None,
                    "bool",
                    status,
                    "cim:Get-MpComputerStatus",
                    f"Unable to read Defender Tamper Protection: {err}",
                ),
            ]
        )
        return metrics, alerts, errors

    rtp = data.get("RealTimeProtectionEnabled") if isinstance(data, dict) else None
    tamper = data.get("IsTamperProtected") if isinstance(data, dict) else None

    # Real-Time Protection (strictly separate metric)
    if isinstance(rtp, bool):
        third_party_av = _detect_third_party_antivirus(batch_context=batch_context) if not rtp else None
        if rtp:
            rtp_status = MetricStatus.HEALTHY
            rtp_reason = ""
        elif third_party_av:
            rtp_status = MetricStatus.HEALTHY
            rtp_reason = f"Windows Defender RTP disabled; managed by active third-party AV ({third_party_av})"
        else:
            rtp_status = MetricStatus.CRITICAL
            rtp_reason = "Windows Defender Real-Time Protection is disabled"
        metrics.append(
            Metric(
                "security.defender.realtime_protection",
                rtp,
                "bool",
                rtp_status,
                "cim:Get-MpComputerStatus",
                rtp_reason,
            )
        )
        if not rtp:
            if third_party_av:
                alerts.append(
                    Alert(
                        alert_id="security.defender_rtp_disabled",
                        category=AlertCategory.CONFIG,
                        severity=AlertSeverity.INFO,
                        summary=f"Windows Defender RTP is off (managed by {third_party_av})",
                        evidence=f"cim:Get-MpComputerStatus RealTimeProtectionEnabled=False; SecurityCenter2 active AV={third_party_av}",
                        confidence="high",
                        fix_hint="Verify that your third-party antivirus is up to date and actively protecting your system.",
                        blast_radius=BlastRadius.SAFE,
                        dedup_key=f"security.defender_rtp_disabled:third_party:{third_party_av.lower()}",
                    )
                )
            else:
                alerts.append(
                    Alert(
                        alert_id="security.defender_rtp_disabled",
                        category=AlertCategory.HEALTH,
                        severity=AlertSeverity.CRITICAL,
                        summary="Windows Defender Real-Time Protection is disabled",
                        evidence="cim:Get-MpComputerStatus RealTimeProtectionEnabled=False",
                        confidence="high",
                        fix_hint=(
                            f"Review {format_settings_guidance('ms-settings:windowsdefender', sub_path='Virus & threat protection')} "
                            "unless another active AV intentionally manages protection."
                        ),
                        blast_radius=BlastRadius.NEEDS_ADMIN,
                        dedup_key="security.defender_rtp_disabled",
                    )
                )
    else:
        metrics.append(
            Metric(
                "security.defender.realtime_protection",
                None,
                "bool",
                MetricStatus.UNAVAILABLE,
                "cim:Get-MpComputerStatus",
                "RealTimeProtectionEnabled not exposed (never treated as disabled)",
            )
        )

    # Tamper Protection (strictly separate metric)
    if isinstance(tamper, bool):
        tamper_status = MetricStatus.HEALTHY if tamper else MetricStatus.WARNING
        tamper_reason = "" if tamper else "Windows Defender Tamper Protection is disabled"
        metrics.append(
            Metric(
                "security.defender.tamper_protection",
                tamper,
                "bool",
                tamper_status,
                "cim:Get-MpComputerStatus",
                tamper_reason,
            )
        )
        if not tamper:
            alerts.append(
                Alert(
                    alert_id="security.defender_tamper_disabled",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.WARNING,
                    summary="Windows Defender Tamper Protection is disabled",
                    evidence="cim:Get-MpComputerStatus IsTamperProtected=False",
                    confidence="high",
                    fix_hint=(
                        f"Verify Tamper Protection manually in "
                        f"{format_settings_guidance('ms-settings:windowsdefender', sub_path='Virus & threat protection -> Manage settings')}."
                    ),
                    blast_radius=BlastRadius.NEEDS_ADMIN,
                    dedup_key="security.defender_tamper_disabled",
                )
            )
    else:
        metrics.append(
            Metric(
                "security.defender.tamper_protection",
                None,
                "bool",
                MetricStatus.UNAVAILABLE,
                "cim:Get-MpComputerStatus",
                "IsTamperProtected not exposed (never treated as disabled)",
            )
        )

    return metrics, alerts, errors


def _collect_scheduled_tasks(
    env: Mapping[str, str] | None = None,
    batch_context: PowerShellBatchContext | None = None,
) -> tuple[list[Metric], list[Alert], list[str]]:
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    task_cmd = (
        "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } "
        "| ForEach-Object { "
        "$acts = @($_.Actions | ForEach-Object { [PSCustomObject]@{ "
        "CimClassName=$_.CimClass.CimClassName; Execute=$_.Execute; Arguments=$_.Arguments; ClassId=$_.ClassId } }); "
        "[PSCustomObject]@{ TaskName=$_.TaskName; TaskPath=$_.TaskPath; Author=$_.Author; State=$_.State.ToString(); Actions=$acts } "
        "} | ConvertTo-Json -Depth 4 -Compress"
    )
    if batch_context is not None and batch_context.has("security_scheduled_tasks"):
        if batch_context.is_ok("security_scheduled_tasks"):
            tasks = batch_context.get("security_scheduled_tasks", expect_list=True)
            err = None
        else:
            tasks = None
            err = batch_context.error("security_scheduled_tasks")
    else:
        tasks, err = run_powershell_json(task_cmd, expect_list=True)
    if err is not None:
        status = (
            MetricStatus.PERMISSION_DENIED
            if is_access_denied_error(err)
            else MetricStatus.UNAVAILABLE
        )
        errors.append(f"Scheduled Task audit failed: {err}")
        for key in (
            "non_ms_audited",
            "executable_verified",
            "executable_missing",
            "path_inaccessible",
            "non_executable_action",
            "path_unresolved",
        ):
            metrics.append(
                Metric(
                    f"security.tasks.{key}",
                    None,
                    "count",
                    status,
                    "cim:Get-ScheduledTask",
                    f"Unable to audit scheduled tasks: {err}",
                )
            )
        return metrics, alerts, errors

    counts: Counter[str] = Counter()
    missing_examples: list[str] = []
    task_list = tasks or []

    for task in task_list:
        task_label = f"{task.get('TaskPath', '')}{task.get('TaskName', '')}"
        actions = task.get("Actions") or []
        if isinstance(actions, dict):
            actions = [actions]
        for action in actions:
            if not isinstance(action, dict):
                continue
            category, detail = classify_task_action(action, env=env)
            counts[category] += 1
            if category == "executable_missing":
                missing_examples.append(f"{task_label} -> {detail}")

    missing_count = counts["executable_missing"]
    metrics.extend(
        [
            Metric("security.tasks.non_ms_audited", len(task_list), "count", MetricStatus.HEALTHY, "cim:Get-ScheduledTask"),
            Metric("security.tasks.executable_verified", counts["executable_verified"], "count", MetricStatus.HEALTHY, "cim:Get-ScheduledTask"),
            Metric(
                "security.tasks.executable_missing",
                missing_count,
                "count",
                MetricStatus.WARNING if missing_count > 0 else MetricStatus.HEALTHY,
                "cim:Get-ScheduledTask",
                f"{missing_count} non-Microsoft task action(s) reference missing executables (manual review only)"
                if missing_count
                else "",
            ),
            Metric("security.tasks.path_inaccessible", counts["path_inaccessible"], "count", MetricStatus.HEALTHY, "cim:Get-ScheduledTask"),
            Metric("security.tasks.non_executable_action", counts["non_executable_action"], "count", MetricStatus.HEALTHY, "cim:Get-ScheduledTask"),
            Metric("security.tasks.path_unresolved", counts["path_unresolved"], "count", MetricStatus.HEALTHY, "cim:Get-ScheduledTask"),
        ]
    )

    if missing_count > 0:
        sample = "; ".join(missing_examples[:3])
        digest = hashlib.sha256("\n".join(sorted(missing_examples)).encode("utf-8")).hexdigest()[:8]
        alerts.append(
            Alert(
                alert_id="security.task_executable_missing",
                category=AlertCategory.CONFIG,
                severity=AlertSeverity.WARNING,
                summary=f"{missing_count} non-Microsoft scheduled task action(s) point to missing executables",
                evidence=f"cim:Get-ScheduledTask missing targets: {sample}",
                confidence="high",
                fix_hint=(
                    f"Inspect listed tasks manually in {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
                    "before deciding whether to disable or remove them; never auto-delete."
                ),
                blast_radius=BlastRadius.MANUAL_REVIEW,
                dedup_key=f"security.task_executable_missing:{digest}",
            )
        )

    return metrics, alerts, errors


def collect_security_tasks(
    batch_context: PowerShellBatchContext | None = None,
) -> CheckResult:
    """Run the read-only security_tasks collector."""
    started = time.perf_counter()
    collected_at = utc_now_iso()
    metrics: list[Metric] = []
    alerts: list[Alert] = []
    errors: list[str] = []

    def_metrics, def_alerts, def_errors = _collect_defender(batch_context=batch_context)
    metrics.extend(def_metrics)
    alerts.extend(def_alerts)
    errors.extend(def_errors)

    task_metrics, task_alerts, task_errors = _collect_scheduled_tasks(batch_context=batch_context)
    metrics.extend(task_metrics)
    alerts.extend(task_alerts)
    errors.extend(task_errors)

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
        module="security_tasks",
        status=module_status,
        collected_at=collected_at,
        duration_ms=duration_ms,
        requires_admin=False,
        metrics=metrics,
        alerts=alerts,
        errors=errors,
    )
