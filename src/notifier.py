from __future__ import annotations

import base64
import subprocess
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from src.analyzer import AnalysisReport
from src.reporter import redact_text


def _as_dict(analysis: AnalysisReport | dict[str, Any]) -> dict[str, Any]:
    if isinstance(analysis, AnalysisReport):
        return analysis.to_dict()
    return analysis


def should_notify(analysis: AnalysisReport | dict[str, Any]) -> bool:
    """Return True only when an active warning/critical alert, drift, or new startup bloat exists."""
    data = _as_dict(analysis)
    active = data.get("active_alerts", [])
    has_warn_or_crit = any(
        str(a.get("severity") or "").lower() in ("warning", "critical")
        for a in active
        if isinstance(a, dict)
    )
    has_drift = bool(data.get("config_drift"))
    has_bloat = bool(data.get("new_startup_items"))
    return has_warn_or_crit or has_drift or has_bloat


def build_toast_payload(
    analysis: AnalysisReport | dict[str, Any],
    report_name: str,
) -> tuple[str, str, str]:
    """Build redacted, strictly XML-escaped `(title, body, toast_xml)` for Windows ToastNotificationManager."""
    data = _as_dict(analysis)
    active = [a for a in data.get("active_alerts", []) if isinstance(a, dict)]
    drifts = [d for d in data.get("config_drift", []) if isinstance(d, dict)]
    bloat = [str(b) for b in data.get("new_startup_items", [])]

    issue_count = len(active) + len(drifts)
    if active:
        top_summary = str(active[0].get("summary") or "Review active alerts")
    elif bloat:
        top_summary = f"New startup app(s): {', '.join(bloat[:2])}"
    elif drifts:
        top_summary = str(drifts[0].get("summary") or "Configuration drift detected")
    else:
        top_summary = "System check requires attention"

    raw_title = f"win-sentinel: {max(1, issue_count)} item(s) need attention"
    raw_body = f"{top_summary} | Report: {report_name}"

    safe_title = xml_escape(redact_text(raw_title), {'"': "&quot;", "'": "&apos;"})
    safe_body = xml_escape(redact_text(raw_body), {'"': "&quot;", "'": "&apos;"})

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
) -> bool:
    """Emit a native Windows WinRT toast notification when issues exist; fail silently otherwise."""
    if not should_notify(analysis):
        return False

    _title, _body, toast_xml = build_toast_payload(analysis, report_name)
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
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
        )
        return completed.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
