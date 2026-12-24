from __future__ import annotations

import html
import json
import os
import re
import socket
import stat
import tempfile
import zipfile
from collections.abc import Sequence
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any

from src.analyzer import AnalysisReport
from src.models import SCHEMA_VERSION, utc_now_iso

MAX_BUNDLE_BYTES: int = 5_000_000
BUNDLE_ALLOWLIST: tuple[str, ...] = (
    "manifest.json",
    "snapshot.json",
    "report.md",
    "report.html",
)

_WIN_USER_PATH_DIR_RE = re.compile(
    r'([A-Za-z]:[\\/]Users[\\/])([^\\/:"*?<>|\r\n,;]+)(?=[\\/])',
    re.IGNORECASE,
)
_WIN_USER_PATH_RE = re.compile(
    r'([A-Za-z]:[\\/]Users[\\/])([^\\/:"*?<>|\s,;]+)',
    re.IGNORECASE,
)
_POSIX_USER_PATH_DIR_RE = re.compile(
    r'(/Users/)([^/:"*?<>|\r\n,;]+)(?=/)',
    re.IGNORECASE,
)
_POSIX_USER_PATH_RE = re.compile(
    r'(/Users/)([^/:"*?<>|\s,;]+)',
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
# Matches IPv6 addresses including ::1, ::ffff:x.x.x.x, trailing :: (e.g. 2001:db8::), and %zone ids
# without matching ISO timestamps (HH:MM:SS) or PowerShell [Type]::Member syntax.
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:\]])(?:"
    r"(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,5})?"
    r"|(?<![A-Za-z0-9_\]])(?:::)(?:ffff:(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4})"
    r")(?:%[A-Za-z0-9_.-]+)?(?![0-9A-Fa-f:])"
)
_SERIAL_KV_RE = re.compile(
    r'(?i)(serial(?:\s*number|number|\s*no\.?|\s*#)?\s*[:=]\s*)'
    r'(?:"[^"\r\n]{4,}"|\'[^\'\r\n]{4,}\'|[A-Za-z0-9_.-]{6,})'
)
_CLI_SECRET_RE = re.compile(
    r'(?i)((?:(?:--|-|/)[A-Za-z0-9_-]*?(?:token|password|passwd|pwd|secret|api[_-]?key|auth|key)(?:\s*=\s*|\s+))'
    r'|(?:(?<![A-Za-z0-9_-])[A-Za-z0-9_]*?(?:token|password|passwd|pwd|secret|api[_-]?key)\s*=\s*))'
    r'("[^"]*"|\'[^\']*\'|[^\s,;]+)'
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_ISO_UTC_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)


def _local_tzinfo() -> tzinfo | None:
    return datetime.now().astimezone().tzinfo


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def format_display_timestamp(utc_iso: str | None, *, tz: tzinfo | None = None) -> str:
    """Format a UTC ISO-8601 timestamp as '24 Dec 2026, 06:59 PM (2026-12-24T13:59:00Z)'."""
    raw = str(utc_iso or "").strip()
    dt = _parse_iso_utc(raw)
    if dt is None:
        return raw
    target_tz = tz if tz is not None else _local_tzinfo()
    local_dt = dt.astimezone(target_tz)
    return f"{local_dt.strftime('%d %b %Y, %I:%M %p')} ({raw})"


def _format_embedded_timestamps(text: str, *, tz: tzinfo | None = None) -> str:
    return _ISO_UTC_RE.sub(lambda m: format_display_timestamp(m.group(0), tz=tz), text)


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _esc_md_cell(value: Any) -> str:
    return " ".join(str(value).split()).replace("|", "\\|")


def _resolve_identity(
    username: str | None = None,
    computer_name: str | None = None,
) -> tuple[list[str], list[str]]:
    users: list[str] = []
    hosts: list[str] = []

    if username is not None:
        if username.strip():
            users.append(username.strip())
    else:
        env_user = os.environ.get("USERNAME", "").strip()
        if env_user:
            users.append(env_user)
        user_profile = os.environ.get("USERPROFILE", "").strip()
        if user_profile:
            profile_name = Path(user_profile).name.strip()
            if profile_name and profile_name.lower() not in {u.lower() for u in users}:
                users.append(profile_name)

    if computer_name is not None:
        if computer_name.strip():
            hosts.append(computer_name.strip())
    else:
        for raw_host in (
            os.environ.get("COMPUTERNAME", ""),
            socket.gethostname(),
            socket.getfqdn(),
            os.environ.get("USERDOMAIN", ""),
            os.environ.get("USERDNSDOMAIN", ""),
        ):
            cleaned = (raw_host or "").strip()
            if cleaned and cleaned.lower() not in {"localhost", "workgroup"}:
                if cleaned.lower() not in {h.lower() for h in hosts}:
                    hosts.append(cleaned)

    users.sort(key=len, reverse=True)
    hosts.sort(key=len, reverse=True)
    return users, hosts


def _replace_literal_token(text: str, token: str, placeholder: str) -> str:
    cleaned = token.strip()
    if len(cleaned) < 2:
        return text
    if len(cleaned) == 2:
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_]){re.escape(cleaned)}(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
    else:
        pattern = re.compile(
            rf"(?<![A-Za-z0-9]){re.escape(cleaned)}(?![A-Za-z0-9])",
            re.IGNORECASE,
        )
    return pattern.sub(placeholder, text)


def _redact_ipv6_match(match: re.Match[str]) -> str:
    val = match.group(0)
    # Guard against HH:MM:SS time patterns (only 2 colons and no ::)
    if "::" not in val and val.count(":") < 3:
        return val
    return "<REDACTED_IP>"


def redact_text(
    text: str,
    *,
    username: str | None = None,
    computer_name: str | None = None,
    extra_tokens: Sequence[str] = (),
    redact_ipv4: bool = True,
) -> str:
    """Redact user profile paths, usernames, hostnames, IPs, MACs, serials, and secret CLI args."""
    users, hosts = _resolve_identity(username=username, computer_name=computer_name)
    out = text

    # Run literal token replacement (longest first) BEFORE path regexes so spaced names
    # like "C:\Users\John Doe\Downloads" do not lose their first word and leak surnames.
    extra_sorted = sorted((t.strip() for t in extra_tokens if t and t.strip()), key=len, reverse=True)
    for tok in extra_sorted:
        out = _replace_literal_token(out, tok, "<REDACTED>")
    for user in users:
        out = _replace_literal_token(out, user, "<USER>")
    for host in hosts:
        out = _replace_literal_token(out, host, "<HOST>")

    out = _WIN_USER_PATH_DIR_RE.sub(r"\1<USER>", out)
    out = _WIN_USER_PATH_RE.sub(r"\1<USER>", out)
    out = _POSIX_USER_PATH_DIR_RE.sub(r"\1<USER>", out)
    out = _POSIX_USER_PATH_RE.sub(r"\1<USER>", out)

    out = _MAC_RE.sub("<REDACTED_MAC>", out)
    out = _IPV6_RE.sub(_redact_ipv6_match, out)
    if redact_ipv4:
        out = _IPV4_RE.sub("<REDACTED_IP>", out)
    out = _SERIAL_KV_RE.sub(r"\1<REDACTED_SERIAL>", out)
    out = _CLI_SECRET_RE.sub(r"\1<REDACTED_ARG>", out)
    out = _BEARER_RE.sub(r"\1<REDACTED_TOKEN>", out)
    return out


def redact_payload(
    data: Any,
    *,
    username: str | None = None,
    computer_name: str | None = None,
    extra_tokens: Sequence[str] = (),
) -> Any:
    """Return a deep redacted copy of a JSON-like payload without mutating the input."""
    def _walk(node: Any, *, key_hint: str = "", preserve_version_ip: bool = False) -> Any:
        if isinstance(node, str):
            lowered_key = key_hint.lower()
            if "serial" in lowered_key:
                return "<REDACTED_SERIAL>"
            if any(tok in lowered_key for tok in ("password", "secret", "apikey", "api_key")):
                return "<REDACTED_SECRET>"
            return redact_text(
                node,
                username=username,
                computer_name=computer_name,
                extra_tokens=extra_tokens,
                redact_ipv4=not preserve_version_ip,
            )
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            is_version_metric = (
                str(node.get("unit") or "").lower() == "version"
                or str(node.get("name") or "").lower().endswith(".version")
            )
            is_version_drift = str(node.get("metric") or "").lower().endswith(".version")
            result: dict[str, Any] = {}
            for k, v in node.items():
                preserve = (is_version_metric and k == "value") or (
                    is_version_drift and k in ("baseline_value", "current_value", "summary")
                )
                result[k] = _walk(
                    v,
                    key_hint=str(k),
                    preserve_version_ip=preserve,
                )
            return result
        return node

    return _walk(data)


def _normalize_analysis(analysis: AnalysisReport | dict[str, Any] | None) -> dict[str, Any] | None:
    if analysis is None:
        return None
    if isinstance(analysis, AnalysisReport):
        return analysis.to_dict()
    return analysis


def _format_metric_value(value: Any, unit: str) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if unit in ("bool", "style", "status", "mode", "scheme", "summary", "version", ""):
        return str(value)
    return f"{value} {unit}"


def _render_alert_bullets(
    alerts: Sequence[dict[str, Any]],
    *,
    show_cooldown: bool = False,
) -> list[str]:
    lines: list[str] = []
    for alert in alerts:
        esc_tag = (
            f" · **ESCALATED from `{alert['escalated_from']}`**"
            if alert.get("escalated_from")
            else ""
        )
        lines.append(
            f"- **[{str(alert['severity']).upper()}] `{alert['alert_id']}`** "
            f"({alert['category']}, blast radius: `{alert['blast_radius']}`{esc_tag}): {alert['summary']}"
        )
        lines.append(f"  - Evidence: {alert['evidence']}")
        if show_cooldown and alert.get("cooldown_reason"):
            lines.append(f"  - Cooldown: {alert['cooldown_reason']}")
        lines.append(f"  - Manual fix hint: {alert['fix_hint']}")
        if alert.get("fix_explanation"):
            lines.append(f"  - Context: {alert['fix_explanation']}")
    return lines


def render_markdown_report(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | dict[str, Any] | None = None,
) -> str:
    """Render a structured, readable local Markdown diagnostic report."""
    analysis_dict = _normalize_analysis(analysis)
    if analysis_dict is not None:
        cov = analysis_dict["coverage"]
        coverage_line = (
            f"`{cov['collectors_completed']}/{cov['collectors_total']}` collectors completed · "
            f"`{cov['metrics_available']}/{cov['metrics_total']}` metrics available"
        )
    else:
        total_metrics = sum(len(c["metrics"]) for c in snapshot["collectors"])
        available_metrics = sum(
            1
            for c in snapshot["collectors"]
            for m in c["metrics"]
            if m["status"] in ("healthy", "warning", "critical")
        )
        completed_collectors = sum(
            1 for c in snapshot["collectors"] if c["status"] in ("ok", "partial")
        )
        coverage_line = (
            f"`{completed_collectors}/{len(snapshot['collectors'])}` collectors completed · "
            f"`{available_metrics}/{total_metrics}` metrics available"
        )

    collected_display = format_display_timestamp(snapshot.get("collected_at"))
    lines = [
        f"# win-sentinel Audit Report (`{snapshot['mode']}`)",
        "",
        f"- **Collected:** {collected_display}",
        f"- **Schema Version:** `{snapshot['schema_version']}`",
        f"- **Collection Coverage:** {coverage_line}",
    ]
    for note in notes:
        lines.append(f"- **Note:** {note}")

    if analysis_dict is not None:
        health = analysis_dict["health"]
        stability = analysis_dict["stability"]
        lines.extend(
            [
                "",
                "## Diagnostic Assessments",
                f"- **Health Assessment:** `{health['status']}`",
                *[f"  - {r}" for r in health.get("reasons", [])],
                f"- **Stability Assessment:** `{stability['status']}`"
                + (
                    f" (capped penalty: `{stability['penalty_points']}`)"
                    if stability.get("penalty_points", 0) > 0
                    else ""
                ),
                *[f"  - {r}" for r in stability.get("reasons", [])],
            ]
        )

        unavail_domains = analysis_dict["coverage"].get("unavailable_domains", [])
        if unavail_domains:
            lines.extend(["", "### Unavailable / Permission-Denied Coverage"])
            for dom in unavail_domains:
                lines.append(f"- {dom}")

        baseline_status = analysis_dict.get("baseline_status", "no_baseline")
        if snapshot["mode"] == "run" or baseline_status != "no_baseline":
            lines.extend(["", f"## Configuration Drift Observations (`{baseline_status}`)"])
            baseline_note_display = _format_embedded_timestamps(
                str(analysis_dict.get("baseline_note", ""))
            )
            lines.append(f"- {baseline_note_display}")
            drifts = analysis_dict.get("config_drift", [])
            if drifts:
                for drift in drifts:
                    lines.append(f"- **{drift['label']}** (`{drift['metric']}`): {drift['summary']}")
            elif baseline_status == "compared":
                lines.append("- _No configuration drift detected against baseline._")

        trends = analysis_dict.get("trends", [])
        if trends:
            lines.extend(["", "## Rolling Short-Term Trend Observations"])
            for trend in trends:
                lines.append(f"- {trend['summary']}")

        lines.extend(["", "## Active Alerts & Manual Fix Guides"])
        active_alerts = analysis_dict.get("active_alerts", [])
        if active_alerts:
            lines.extend(_render_alert_bullets(active_alerts))
        else:
            lines.append("_No active alerts triggered._")

        suppressed = analysis_dict.get("suppressed_cooldown_alerts", [])
        if suppressed:
            lines.extend(["", "## Suppressed Cooldown Alerts (7-Day Window)"])
            lines.extend(_render_alert_bullets(suppressed, show_cooldown=True))

    for collector in snapshot["collectors"]:
        lines.extend(
            [
                "",
                f"## Collector: `{collector['module']}` (`{collector['status']}` · {collector['duration_ms']} ms)",
                "",
                "| Metric | Value | Status | Source | Notes |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for metric in collector["metrics"]:
            val_str = _esc_md_cell(_format_metric_value(metric["value"], metric["unit"]))
            reason = _esc_md_cell(metric["reason"])
            name_cell = _esc_md_cell(metric["name"])
            status_cell = _esc_md_cell(metric["status"])
            source_cell = _esc_md_cell(metric["source"])
            lines.append(
                f"| `{name_cell}` | {val_str} | `{status_cell}` | `{source_cell}` | {reason} |"
            )

        if analysis_dict is None:
            if collector["alerts"]:
                lines.extend(["", "### Alerts"])
                lines.extend(_render_alert_bullets(collector["alerts"]))
            else:
                lines.extend(["", "_No alerts triggered._"])

        if collector["errors"]:
            lines.extend(["", "### Collection Errors"])
            for err in collector["errors"]:
                lines.append(f"- {' '.join(str(err).split())}")

    return "\n".join(lines)


_HTML_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f8fafc;
  --card: #ffffff;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --ok-bg: #dcfce7;
  --ok-fg: #166534;
  --warn-bg: #fef3c7;
  --warn-fg: #92400e;
  --crit-bg: #fee2e2;
  --crit-fg: #991b1b;
  --muted-bg: #e2e8f0;
  --muted-fg: #334155;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --ok-bg: #14532d;
    --ok-fg: #bbf7d0;
    --warn-bg: #78350f;
    --warn-fg: #fde68a;
    --crit-bg: #7f1d1d;
    --crit-fg: #fecaca;
    --muted-bg: #334155;
    --muted-fg: #cbd5e1;
  }
}
body {
  margin: 0;
  padding: 24px;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 1100px; margin: 0 auto; }
h1, h2, h3 { margin-top: 1.25rem; margin-bottom: 0.5rem; }
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 20px;
  margin-bottom: 16px;
}
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.82rem;
  font-weight: 600;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-crit { background: var(--crit-bg); color: var(--crit-fg); }
.badge-muted { background: var(--muted-bg); color: var(--muted-fg); }
table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.92rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.88em; }
.muted { color: var(--muted); }
ul { margin: 8px 0; padding-left: 20px; }
"""


def _badge_class(status: str) -> str:
    lowered = status.lower()
    if lowered in ("healthy", "stable", "ok"):
        return "badge-ok"
    if lowered in ("warning", "watch", "partial", "info"):
        return "badge-warn"
    if lowered in ("critical", "unstable", "error"):
        return "badge-crit"
    return "badge-muted"


def _render_html_alerts(alerts: Sequence[dict[str, Any]], *, show_cooldown: bool = False) -> str:
    if not alerts:
        return '<p class="muted">No alerts in this section.</p>'
    items: list[str] = ["<ul>"]
    for alert in alerts:
        sev = str(alert.get("severity") or "info")
        esc_note = ""
        if alert.get("escalated_from"):
            esc_note = f' <span class="badge badge-crit">ESCALATED from {_esc(alert["escalated_from"])}</span>'
        items.append("<li>")
        items.append(
            f'<span class="badge {_badge_class(sev)}">{_esc(sev.upper())}</span> '
            f'<code>{_esc(alert.get("alert_id", ""))}</code> '
            f'<span class="muted">({_esc(alert.get("category", ""))}, blast radius: '
            f'<code>{_esc(alert.get("blast_radius", ""))}</code>)</span>{esc_note}: '
            f'<strong>{_esc(alert.get("summary", ""))}</strong>'
        )
        items.append(f'<div class="muted">Evidence: {_esc(alert.get("evidence", ""))}</div>')
        if show_cooldown and alert.get("cooldown_reason"):
            items.append(f'<div class="muted">Cooldown: {_esc(alert["cooldown_reason"])}</div>')
        items.append(f'<div>Manual fix hint: {_esc(alert.get("fix_hint", ""))}</div>')
        if alert.get("fix_explanation"):
            items.append(f'<div class="muted">Context: {_esc(alert["fix_explanation"])}</div>')
        items.append("</li>")
    items.append("</ul>")
    return "\n".join(items)


def render_html_report(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | dict[str, Any] | None = None,
) -> str:
    """Render a self-contained, strictly escaped, zero-JS static HTML report."""
    analysis_dict = _normalize_analysis(analysis)
    mode = _esc(snapshot.get("mode", "audit"))
    raw_collected = str(snapshot.get("collected_at", ""))
    collected_dt = _parse_iso_utc(raw_collected)
    if collected_dt is not None:
        local_collected = _esc(collected_dt.astimezone(_local_tzinfo()).strftime("%d %b %Y, %I:%M %p"))
        collected_html = f"<strong>{local_collected}</strong> (<code>{_esc(raw_collected)}</code>)"
    else:
        collected_html = f"<code>{_esc(raw_collected)}</code>"
    schema_version = _esc(snapshot.get("schema_version", SCHEMA_VERSION))

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">',
        f"<title>win-sentinel Audit Report ({mode})</title>",
        f"<style>{_HTML_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="container">',
        '<div class="card">',
        f"<h1>win-sentinel Audit Report (<code>{mode}</code>)</h1>",
        f'<p class="muted">Collected: {collected_html} &middot; Schema v{schema_version} &middot; 100% Local Read-Only Audit</p>',
    ]

    if notes:
        parts.append("<ul>")
        for note in notes:
            parts.append(f"<li>{_esc(note)}</li>")
        parts.append("</ul>")
    parts.append("</div>")

    if analysis_dict is not None:
        cov = analysis_dict["coverage"]
        health = analysis_dict["health"]
        stability = analysis_dict["stability"]
        parts.extend(
            [
                '<div class="grid">',
                '<div class="card">',
                f'<h2>Health Assessment <span class="badge {_badge_class(health["status"])}">{_esc(health["status"])}</span></h2>',
                "<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in health.get("reasons", [])) + "</ul>",
                "</div>",
                '<div class="card">',
                f'<h2>Stability Assessment <span class="badge {_badge_class(stability["status"])}">{_esc(stability["status"])}</span></h2>',
                "<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in stability.get("reasons", [])) + "</ul>",
                "</div>",
                '<div class="card">',
                "<h2>Collection Coverage</h2>",
                f"<p><strong>{_esc(cov['collectors_completed'])}/{_esc(cov['collectors_total'])}</strong> collectors completed &middot; "
                f"<strong>{_esc(cov['metrics_available'])}/{_esc(cov['metrics_total'])}</strong> metrics available</p>",
            ]
        )
        unavail = cov.get("unavailable_domains", [])
        if unavail:
            parts.append("<ul>" + "".join(f"<li>{_esc(u)}</li>" for u in unavail) + "</ul>")
        parts.extend(["</div>", "</div>"])

        baseline_status = analysis_dict.get("baseline_status", "no_baseline")
        if snapshot.get("mode") == "run" or baseline_status != "no_baseline":
            parts.append('<div class="card">')
            parts.append(
                f'<h2>Configuration Drift Observations <span class="badge badge-muted">{_esc(baseline_status)}</span></h2>'
            )
            baseline_note_display = _format_embedded_timestamps(
                str(analysis_dict.get("baseline_note", ""))
            )
            parts.append(f'<p class="muted">{_esc(baseline_note_display)}</p>')
            drifts = analysis_dict.get("config_drift", [])
            if drifts:
                parts.append(
                    "<ul>"
                    + "".join(
                        f"<li><strong>{_esc(d['label'])}</strong> (<code>{_esc(d['metric'])}</code>): {_esc(d['summary'])}</li>"
                        for d in drifts
                    )
                    + "</ul>"
                )
            elif baseline_status == "compared":
                parts.append('<p class="muted">No configuration drift detected against baseline.</p>')
            parts.append("</div>")

        trends = analysis_dict.get("trends", [])
        if trends:
            parts.append('<div class="card"><h2>Rolling Short-Term Trend Observations</h2><ul>')
            for trend in trends:
                parts.append(f"<li>{_esc(trend['summary'])}</li>")
            parts.append("</ul></div>")

        parts.append('<div class="card"><h2>Active Alerts &amp; Manual Fix Guides</h2>')
        parts.append(_render_html_alerts(analysis_dict.get("active_alerts", [])))
        parts.append("</div>")

        suppressed = analysis_dict.get("suppressed_cooldown_alerts", [])
        if suppressed:
            parts.append('<div class="card"><h2>Suppressed Cooldown Alerts (7-Day Window)</h2>')
            parts.append(_render_html_alerts(suppressed, show_cooldown=True))
            parts.append("</div>")

    for collector in snapshot.get("collectors", []):
        mod_name = _esc(collector.get("module", "unknown"))
        mod_status = str(collector.get("status", "unknown"))
        duration = _esc(collector.get("duration_ms", 0))
        parts.append('<div class="card">')
        parts.append(
            f'<h2>Collector: <code>{mod_name}</code> '
            f'<span class="badge {_badge_class(mod_status)}">{_esc(mod_status)}</span> '
            f'<span class="muted">{duration} ms</span></h2>'
        )
        parts.append(
            "<table><thead><tr><th>Metric</th><th>Value</th><th>Status</th><th>Source</th><th>Notes</th></tr></thead><tbody>"
        )
        for metric in collector.get("metrics", []):
            m_status = str(metric.get("status", "unavailable"))
            val_str = _format_metric_value(metric.get("value"), str(metric.get("unit", "")))
            parts.append(
                "<tr>"
                f"<td><code>{_esc(metric.get('name', ''))}</code></td>"
                f"<td>{_esc(val_str)}</td>"
                f'<td><span class="badge {_badge_class(m_status)}">{_esc(m_status)}</span></td>'
                f"<td><code>{_esc(metric.get('source', ''))}</code></td>"
                f"<td>{_esc(metric.get('reason', ''))}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")

        errors = collector.get("errors", [])
        if errors:
            parts.append("<h3>Collection Errors</h3><ul>")
            for err in errors:
                parts.append(f"<li>{_esc(err)}</li>")
            parts.append("</ul>")
        parts.append("</div>")

    parts.extend(["</div>", "</body>", "</html>", ""])
    return "\n".join(parts)


def atomic_write_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 (no BOM) text via a same-directory temp file and os.replace."""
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
            handle.write(content)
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


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        st = os.lstat(path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)
    except OSError:
        return False


def _validate_bundle_output_path(out_path: Path) -> None:
    if ".." in out_path.parts:
        raise ValueError("Path traversal ('..') is not allowed in bundle output path")
    if out_path.exists() and _is_reparse_or_symlink(out_path):
        raise ValueError("Symlink or reparse point rejected as bundle output target")
    for parent in (out_path.parent, *out_path.parent.parents):
        if parent.exists() and _is_reparse_or_symlink(parent):
            raise ValueError(f"Symlink or reparse point rejected in bundle output parent: {parent}")


def export_redacted_bundle(
    snapshot: dict[str, Any],
    analysis: AnalysisReport | dict[str, Any] | None,
    out_path: Path,
    *,
    username: str | None = None,
    computer_name: str | None = None,
    max_bundle_bytes: int = MAX_BUNDLE_BYTES,
) -> Path:
    """Export an allowlisted, redacted shareable ZIP archive using an atomic swap."""
    _validate_bundle_output_path(out_path)

    redacted_snapshot = redact_payload(
        snapshot,
        username=username,
        computer_name=computer_name,
    )
    analysis_dict = _normalize_analysis(analysis)
    redacted_analysis = (
        redact_payload(analysis_dict, username=username, computer_name=computer_name)
        if analysis_dict is not None
        else None
    )

    md_text = redact_text(
        render_markdown_report(
            redacted_snapshot,
            notes=("Redacted shareable diagnostic bundle (usernames, hostnames, IPs, MACs, serials removed).",),
            analysis=redacted_analysis,
        ),
        username=username,
        computer_name=computer_name,
        redact_ipv4=False,
    )
    html_text = redact_text(
        render_html_report(
            redacted_snapshot,
            notes=("Redacted shareable diagnostic bundle (usernames, hostnames, IPs, MACs, serials removed).",),
            analysis=redacted_analysis,
        ),
        username=username,
        computer_name=computer_name,
        redact_ipv4=False,
    )
    snapshot_bytes = (json.dumps(redacted_snapshot, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    md_bytes = md_text.encode("utf-8")
    html_bytes = html_text.encode("utf-8")

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "created_at": utc_now_iso(),
        "redacted": True,
        "files": list(BUNDLE_ALLOWLIST),
        "redaction_rules": [
            "user_profile_paths",
            "username",
            "computer_name",
            "ipv4_ipv6",
            "mac_addresses",
            "disk_serials",
            "sensitive_cli_arguments",
        ],
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    entries: dict[str, bytes] = {
        "manifest.json": manifest_bytes,
        "snapshot.json": snapshot_bytes,
        "report.md": md_bytes,
        "report.html": html_bytes,
    }
    if tuple(entries.keys()) != BUNDLE_ALLOWLIST:
        raise ValueError(
            f"Bundle entries {tuple(entries.keys())} do not match allowlist {BUNDLE_ALLOWLIST}"
        )

    total_uncompressed = sum(len(blob) for blob in entries.values())
    if total_uncompressed > max_bundle_bytes:
        raise ValueError(
            f"Bundle payload exceeds maximum allowed size ({total_uncompressed} > {max_bundle_bytes} bytes)"
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=out_path.parent,
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)

        with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name in BUNDLE_ALLOWLIST:
                zf.writestr(name, entries[name])

        if tmp_path.stat().st_size > max_bundle_bytes:
            raise ValueError(
                f"Compressed bundle exceeds maximum allowed size ({tmp_path.stat().st_size} > {max_bundle_bytes} bytes)"
            )

        os.replace(tmp_path, out_path)
        tmp_path = None
        return out_path
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
