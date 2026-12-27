from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from src.analyzer import AnalysisReport, SEVERITY_RANK
from src.reporter import redact_text
from src.utils import get_powershell_exe, is_reparse_or_symlink


def _powershell_exe() -> str:
    return get_powershell_exe()


def _as_dict(analysis: AnalysisReport | dict[str, Any]) -> dict[str, Any]:
    if isinstance(analysis, AnalysisReport):
        return analysis.to_dict()
    return analysis


def should_notify(analysis: AnalysisReport | dict[str, Any]) -> bool:
    """Return True only when an active warning/critical alert, unsuppressed drift, or new startup bloat exists."""
    data = _as_dict(analysis)
    active = data.get("active_alerts", [])
    has_warn_or_crit = any(
        str(a.get("severity") or "").lower() in ("warning", "critical")
        for a in active
        if isinstance(a, dict)
    )
    drift_suppressed = bool(data.get("drift_suppressed_cooldown"))
    has_unsuppressed_drift = bool(data.get("config_drift")) and not drift_suppressed
    has_bloat = bool(data.get("new_startup_items"))
    return has_warn_or_crit or has_unsuppressed_drift or has_bloat


def _build_local_file_uri(report_path: Path | str | None) -> str | None:
    """Build a strictly local RFC-8089 file:/// URI for a report path, rejecting UNC and symlinks."""
    if report_path is None:
        return None
    raw = str(report_path).strip()
    if not raw or raw.startswith(("\\\\", "//")):
        return None
    candidate = Path(raw)
    if candidate.drive.startswith("\\\\") or not candidate.is_absolute():
        return None
    if is_reparse_or_symlink(candidate):
        return None
    try:
        resolved = candidate.resolve()
        if is_reparse_or_symlink(resolved):
            return None
        uri = resolved.as_uri()
    except (OSError, ValueError):
        return None
    if not uri.startswith("file:///"):
        return None
    return uri


def build_toast_payload(
    analysis: AnalysisReport | dict[str, Any],
    report_name: str,
    report_path: Path | str | None = None,
) -> tuple[str, str, str]:
    """Build redacted, strictly XML-escaped `(title, body, toast_xml)` for Windows ToastNotificationManager."""
    data = _as_dict(analysis)
    raw_active = [a for a in data.get("active_alerts", []) if isinstance(a, dict)]
    active = sorted(
        raw_active,
        key=lambda a: SEVERITY_RANK.get(str(a.get("severity") or "info").lower(), 0),
        reverse=True,
    )
    raw_drifts = [d for d in data.get("config_drift", []) if isinstance(d, dict)]
    drift_suppressed = bool(data.get("drift_suppressed_cooldown"))
    bloat = [str(b) for b in data.get("new_startup_items", [])]

    # Deduplicate new startup bloat so it is never double-counted across active_alerts and config_drift
    has_bloat_alert = any(str(a.get("alert_id") or "") == "startup.new_bloat_added" for a in active)
    effective_drifts = (
        []
        if drift_suppressed
        else [
            d
            for d in raw_drifts
            if not (has_bloat_alert and str(d.get("metric") or "") == "startup.user_installed.items")
        ]
    )

    issue_count = len(active) + len(effective_drifts)
    if issue_count == 0 and bloat:
        issue_count = len(bloat)

    if active:
        top_summary = str(active[0].get("summary") or "Review active alerts")
    elif bloat:
        top_summary = f"New startup app(s): {', '.join(bloat[:2])}"
    elif effective_drifts:
        top_summary = str(effective_drifts[0].get("summary") or "Configuration drift detected")
    elif raw_drifts:
        top_summary = str(raw_drifts[0].get("summary") or "Configuration drift detected")
    else:
        top_summary = "System check requires attention"

    report_hint = (
        report_name
        if ("\\" in report_name or "/" in report_name)
        else f"data\\reports\\{report_name}"
    )
    raw_title = f"win-sentinel: {max(1, issue_count)} item(s) need attention"
    raw_body = f"{top_summary} | Report: {report_hint}"

    safe_title = xml_escape(redact_text(raw_title), {'"': "&quot;", "'": "&apos;"})
    safe_body = xml_escape(redact_text(raw_body), {'"': "&quot;", "'": "&apos;"})

    effective_path: Path | str | None = report_path
    if effective_path is None and report_name and Path(report_name).is_absolute():
        effective_path = report_name
    file_uri = _build_local_file_uri(effective_path)

    if file_uri is not None:
        safe_uri = xml_escape(file_uri, {'"': "&quot;", "'": "&apos;"})
        toast_xml = (
            f'<toast activationType="protocol" launch="{safe_uri}">'
            "<visual><binding template='ToastGeneric'>"
            f"<text>{safe_title}</text>"
            f"<text>{safe_body}</text>"
            "</binding></visual>"
            "<actions>"
            f'<action content="Open Report" activationType="protocol" arguments="{safe_uri}"/>'
            "</actions>"
            "</toast>"
        )
    else:
        toast_xml = (
            "<toast>"
            "<visual><binding template='ToastGeneric'>"
            f"<text>{safe_title}</text>"
            f"<text>{safe_body}</text>"
            "</binding></visual>"
            "</toast>"
        )
    return safe_title, safe_body, toast_xml


def send_windows_toast(
    analysis: AnalysisReport | dict[str, Any],
    report_name: str,
    report_path: Path | str | None = None,
) -> bool:
    """Emit a native Windows WinRT toast notification when issues exist; fail silently otherwise."""
    if not should_notify(analysis):
        return False

    _title, _body, toast_xml = build_toast_payload(analysis, report_name, report_path=report_path)
    encoded_xml = base64.b64encode(toast_xml.encode("utf-8")).decode("ascii")
    ps_script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
        f"$xmlText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{encoded_xml}')); "
        "$doc = New-Object Windows.Data.Xml.Dom.XmlDocument; "
        "$doc.LoadXml($xmlText); "
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($doc); "
        "$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'; "
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast);"
    )
    ps_exe = _powershell_exe()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(  # noqa: S603 — full-path Windows PowerShell with base64-encoded XML and shell=False
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
            creationflags=creationflags,
        )
        return completed.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
