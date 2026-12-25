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
from src.fix_guides import get_fix_guide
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
_INLINE_BACKTICK_RE = re.compile(r"`([^`\r\n]+)`")
_COMMON_WORD_SAFELIST: frozenset[str] = frozenset(
    {
        "admin",
        "user",
        "pc",
        "hp",
        "dell",
        "asus",
        "acer",
        "lenovo",
        "intel",
        "amd",
        "pro",
        "home",
        "work",
        "dev",
    }
)
_PERMISSION_DENIED_LABELS: tuple[tuple[str, str], ...] = (
    (".wear_percent", "SSD Wear %"),
    (".temperature_c", "SSD Temp"),
    (".read_errors_uncorrected", "SSD Error Counters"),
    (".write_errors_uncorrected", "SSD Error Counters"),
    ("hardware.secure_boot.enabled", "Secure Boot"),
    ("hardware.tpm.ready", "TPM Status"),
    ("storage.efi_partition.free_mb", "EFI Free MB"),
    ("hardware.efi_partition.free_mb", "EFI Free MB"),
    ("security.defender.", "Microsoft Defender"),
    ("stability.", "System Event Logs"),
    ("servicing.", "OS Servicing Logs"),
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


def _format_tz_label(local_dt: datetime) -> str:
    tz_name = (local_dt.tzname() or "").strip()
    if 2 <= len(tz_name) <= 5 and tz_name.isalpha() and tz_name.isupper():
        return tz_name
    offset = local_dt.utcoffset()
    if offset is None:
        return "UTC"
    total_mins = int(offset.total_seconds() // 60)
    sign = "+" if total_mins >= 0 else "-"
    abs_mins = abs(total_mins)
    hours, mins = divmod(abs_mins, 60)
    return f"UTC{sign}{hours:02d}:{mins:02d}"


def format_display_timestamp(utc_iso: str | None, *, tz: tzinfo | None = None) -> str:
    """Format a UTC ISO-8601 timestamp as '24 Dec 2026, 06:59 PM UTC+05:00 (2026-12-24T13:59:00Z)'."""
    raw = str(utc_iso or "").strip()
    dt = _parse_iso_utc(raw)
    if dt is None:
        return raw
    target_tz = tz if tz is not None else _local_tzinfo()
    local_dt = dt.astimezone(target_tz)
    tz_label = _format_tz_label(local_dt)
    return f"{local_dt.strftime('%d %b %Y, %I:%M %p')} {tz_label} ({raw})"


def format_local_short_timestamp(utc_iso: str | None, *, tz: tzinfo | None = None) -> str:
    """Format a UTC ISO-8601 timestamp as '24 Dec 2026, 06:59 PM UTC+05:00'."""
    raw = str(utc_iso or "").strip()
    dt = _parse_iso_utc(raw)
    if dt is None:
        return raw
    target_tz = tz if tz is not None else _local_tzinfo()
    local_dt = dt.astimezone(target_tz)
    tz_label = _format_tz_label(local_dt)
    return f"{local_dt.strftime('%d %b %Y, %I:%M %p')} {tz_label}"


def _format_embedded_timestamps(text: str, *, tz: tzinfo | None = None) -> str:
    return _ISO_UTC_RE.sub(lambda m: format_display_timestamp(m.group(0), tz=tz), text)


def compute_verdict(
    snapshot: dict[str, Any],
    analysis: AnalysisReport | dict[str, Any] | None = None,
) -> tuple[str, str, str]:
    """Return `(verdict_label, badge_class, plain_summary)` for hero card & CLI summary."""
    analysis_dict = _normalize_analysis(analysis)
    if analysis_dict is None:
        return "Needs Attention", "badge-warn", "Snapshot collected without full diagnostic analysis."

    health_st = str(analysis_dict.get("health", {}).get("status") or "insufficient_data")
    stab_st = str(analysis_dict.get("stability", {}).get("status") or "insufficient_data")
    active_alerts = analysis_dict.get("active_alerts", [])
    suppressed_alerts = analysis_dict.get("suppressed_cooldown_alerts", [])
    all_alerts = [*active_alerts, *suppressed_alerts]
    drifts = analysis_dict.get("config_drift", [])
    new_bloat = analysis_dict.get("new_startup_items", [])

    has_crit = health_st == "critical" or stab_st == "unstable" or any(
        str(a.get("severity") or "").lower() == "critical" for a in all_alerts
    )
    if has_crit:
        return (
            "Action Required",
            "badge-crit",
            "Critical hardware, protection, or stability issue detected — review the action items below.",
        )

    has_warn = (
        health_st == "warning"
        or stab_st == "watch"
        or any(str(a.get("severity") or "").lower() == "warning" for a in all_alerts)
        or bool(drifts)
        or bool(new_bloat)
    )
    if has_warn:
        return (
            "Needs Attention",
            "badge-warn",
            "Non-critical warnings or recent configuration changes were observed — review items below when convenient.",
        )

    if health_st == "insufficient_data" or stab_st == "insufficient_data":
        return (
            "Needs Attention",
            "badge-warn",
            "No failures detected, but some core diagnostics were inaccessible in Standard Mode.",
        )

    return (
        "All Good",
        "badge-ok",
        "Your system looks healthy and stable with no active alerts or unexpected configuration drift.",
    )


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _format_inline_code_html(text: str) -> str:
    """HTML-escape text first, then render inline Markdown backticks as <code>...</code>."""
    return _INLINE_BACKTICK_RE.sub(r"<code>\1</code>", _esc(text))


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


def _replace_literal_token(
    text: str,
    token: str,
    placeholder: str,
    *,
    honor_safelist: bool = True,
) -> str:
    cleaned = token.strip()
    if len(cleaned) < 2:
        return text
    if honor_safelist and cleaned.lower() in _COMMON_WORD_SAFELIST:
        # Common words (admin, user, hp, etc.) are only redacted in explicit identity/domain contexts
        # and user paths (handled by _WIN_USER_PATH_* / _POSIX_USER_PATH_* regexes), never prose.
        id_pat = re.compile(
            rf"(?i)(\b(?:host|hostname|computer|machine|user|username|account)\s*[:=]\s*)"
            rf"{re.escape(cleaned)}(?![A-Za-z0-9_.-])"
        )
        out = id_pat.sub(rf"\1{placeholder}", text)
        if placeholder == "<USER>":
            dom_pat = re.compile(
                rf"(?<=[A-Za-z0-9_-]\\){re.escape(cleaned)}(?![A-Za-z0-9_])",
                re.IGNORECASE,
            )
            out = dom_pat.sub(placeholder, out)
        return out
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
        out = _replace_literal_token(out, tok, "<REDACTED>", honor_safelist=False)
    for user in users:
        out = _replace_literal_token(out, user, "<USER>", honor_safelist=True)
    for host in hosts:
        out = _replace_literal_token(out, host, "<HOST>", honor_safelist=True)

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
    strict_ipv4: bool = False,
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
            metric_name = str(node.get("name") or "").lower()
            metric_source = str(node.get("source") or "").lower()
            alert_id = str(node.get("alert_id") or "").lower()
            is_version_metric = (
                str(node.get("unit") or "").lower() == "version"
                or metric_name.endswith(".version")
            )
            is_driver_metric = is_version_metric or "driver" in metric_name or "driver" in metric_source
            is_driver_alert = bool(alert_id) and (
                "driver" in alert_id
                or "gpu" in alert_id
                or "audio" in alert_id
                or "bios" in alert_id
            )
            is_version_drift = str(node.get("metric") or "").lower().endswith(".version")
            result: dict[str, Any] = {}
            for k, v in node.items():
                preserve = (
                    (is_version_metric and k == "value")
                    or (is_version_drift and k in ("baseline_value", "current_value", "summary"))
                    or (not strict_ipv4 and is_driver_metric and k == "reason")
                    or (not strict_ipv4 and is_driver_alert and k in ("evidence", "summary"))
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
    if unit == "timestamp":
        return _format_embedded_timestamps(str(value))
    if unit in ("bool", "style", "status", "mode", "scheme", "summary", "version", "list", "count", ""):
        return str(value)
    return f"{value} {unit}"


def _render_playbook_markdown(playbook: dict[str, Any]) -> list[str]:
    """Render a structured fix playbook with admin flag, numbered steps, fenced commands, warning, and verify."""
    lines: list[str] = []
    admin_label = "Yes" if bool(playbook.get("requires_admin")) else "No"
    lines.append(f"  - **Requires Admin:** {admin_label}")

    warning = str(playbook.get("warning") or "").strip()
    if warning:
        lines.append(f"  - **Warning:** {warning}")

    raw_steps = playbook.get("steps") or []
    if raw_steps:
        lines.append("  - **Fix Steps:**")
        for idx, step in enumerate(raw_steps, start=1):
            if not isinstance(step, dict):
                continue
            instruction = str(step.get("instruction") or "").strip()
            if not instruction:
                continue
            lines.append(f"    {idx}. {instruction}")
            command = str(step.get("command") or "").strip()
            if command:
                lang = str(step.get("language") or "").strip()
                lines.append("")
                lines.append(f"       ```{lang}")
                for cmd_line in command.splitlines():
                    lines.append(f"       {cmd_line}")
                lines.append("       ```")
                lines.append("")

    verify = str(playbook.get("verify") or "").strip()
    if verify:
        lines.append(f"  - **Verify:** {verify}")
    return lines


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
        summary_text = _format_embedded_timestamps(str(alert["summary"]))
        evidence_text = _format_embedded_timestamps(str(alert["evidence"]))
        lines.append(
            f"- **[{str(alert['severity']).upper()}] `{alert['alert_id']}`** "
            f"({alert['category']}, blast radius: `{alert['blast_radius']}`{esc_tag}): {summary_text}"
        )
        lines.append(f"  - Evidence: {evidence_text}")
        if show_cooldown and alert.get("cooldown_reason"):
            cd_text = _format_embedded_timestamps(str(alert["cooldown_reason"]))
            lines.append(f"  - Cooldown: {cd_text}")

        playbook = alert.get("fix_playbook")
        if not isinstance(playbook, dict):
            guide = get_fix_guide(
                str(alert.get("alert_id") or ""),
                category=str(alert.get("category") or "config"),
            )
            playbook = guide.playbook.to_dict() if guide.playbook is not None else None

        if isinstance(playbook, dict) and playbook.get("steps"):
            lines.extend(_render_playbook_markdown(playbook))
        else:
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

        resolved = analysis_dict.get("resolved_alerts", [])
        if resolved:
            lines.extend(["", "## Resolved Alerts"])
            lines.extend(_render_alert_bullets(resolved))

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
            reason = _esc_md_cell(_format_embedded_timestamps(str(metric["reason"])))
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
  --bg: #f1f5f9;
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
  --info-bg: #e0f2fe;
  --info-fg: #075985;
  --muted-bg: #e2e8f0;
  --muted-fg: #334155;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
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
    --info-bg: #0c4a6e;
    --info-fg: #bae6fd;
    --muted-bg: #334155;
    --muted-fg: #cbd5e1;
    --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 20px;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 1120px; margin: 0 auto; }
h1, h2, h3 { margin: 0 0 0.5rem 0; line-height: 1.3; }
h1 { font-size: 1.45rem; }
h2 { font-size: 1.12rem; }
h3 { font-size: 0.98rem; }
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 20px;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
}
.hero { border-left: 6px solid var(--border); }
.hero-ok { border-left-color: var(--ok-fg); }
.hero-warn { border-left-color: var(--warn-fg); }
.hero-crit { border-left-color: var(--crit-fg); }
.hero-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.hero-meta { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-size: 0.88rem; color: var(--muted); margin-top: 8px; }
.banner {
  background: var(--info-bg);
  color: var(--info-fg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  margin-top: 12px;
  font-size: 0.9rem;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.kpi-tile {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  box-shadow: var(--shadow);
}
.kpi-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
.kpi-value { font-size: 1.15rem; font-weight: 700; margin: 4px 0 2px 0; }
.kpi-sub { font-size: 0.8rem; color: var(--muted); }
.action-list { display: grid; gap: 10px; }
.action-item {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  background: var(--bg);
}
.empty-state {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-radius: 8px;
  padding: 12px 14px;
  font-weight: 500;
}
.empty-state-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-radius: 8px;
  padding: 12px 14px;
  font-weight: 500;
}
.diag-bar {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 12px;
  margin-top: 8px;
}
.diag-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: 0.88rem;
}
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
}
.badge-lg { font-size: 0.92rem; padding: 4px 12px; }
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-crit { background: var(--crit-bg); color: var(--crit-fg); }
.badge-info { background: var(--info-bg); color: var(--info-fg); }
.badge-muted { background: var(--muted-bg); color: var(--muted-fg); }
details.accordion { padding: 0; overflow: hidden; }
details.accordion > summary {
  cursor: pointer;
  padding: 13px 18px;
  font-weight: 600;
  list-style: none;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
details.accordion > summary::-webkit-details-marker { display: none; }
details.accordion > summary > span:first-child::before {
  content: "\\25B8 ";
  display: inline-block;
  margin-right: 6px;
  color: var(--muted);
}
details.accordion[open] > summary > span:first-child::before {
  content: "\\25BE ";
}
details.accordion[open] > summary { border-bottom: 1px solid var(--border); }
.accordion-body { padding: 12px 18px 16px 18px; }
.table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; font-size: 0.88rem; min-width: 580px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.86em; }
.muted { color: var(--muted); }
ul { margin: 8px 0; padding-left: 20px; }
@media (max-width: 640px) {
  body { padding: 12px; }
  .card { padding: 14px; }
}
@media print {
  body { background: #ffffff; color: #000000; padding: 0; }
  .card, .kpi-tile { box-shadow: none; break-inside: avoid; }
  details.accordion { break-inside: avoid; }
}
"""


def _badge_class(status: str) -> str:
    lowered = status.lower()
    if lowered in ("healthy", "stable", "ok"):
        return "badge-ok"
    if lowered in ("warning", "watch", "partial"):
        return "badge-warn"
    if lowered in ("critical", "unstable", "error"):
        return "badge-crit"
    if lowered in ("info", "permission_denied", "admin"):
        return "badge-info"
    return "badge-muted"


def _pill_label(status: str) -> str:
    mapping = {
        "healthy": "OK",
        "ok": "OK",
        "stable": "OK",
        "warning": "WARN",
        "watch": "WARN",
        "partial": "PARTIAL",
        "critical": "CRIT",
        "unstable": "CRIT",
        "error": "ERR",
        "info": "INFO",
        "permission_denied": "ADMIN",
        "unsupported": "N/A",
        "unavailable": "N/A",
        "insufficient_data": "N/A",
    }
    return mapping.get(status.lower(), status.upper())


def _format_duration_ms(total_ms: int) -> str:
    if total_ms >= 1000:
        return f"{total_ms / 1000.0:.1f} s"
    return f"{total_ms} ms"


def _index_snapshot_metrics(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for collector in snapshot.get("collectors", []):
        for metric in collector.get("metrics", []):
            name = metric.get("name")
            if isinstance(name, str):
                indexed[name] = metric
    return indexed


def _status_severity_rank(status: str) -> int:
    low = status.lower()
    if low == "critical":
        return 3
    if low == "warning":
        return 2
    if low == "healthy":
        return 1
    if low == "permission_denied":
        return 0
    return -1


def _collect_permission_denied_labels(collectors_list: Sequence[dict[str, Any]]) -> list[str]:
    labels: list[str] = []
    seen: set[str] = set()
    for collector in collectors_list:
        for metric in collector.get("metrics", []):
            if str(metric.get("status") or "") != "permission_denied":
                continue
            m_name = str(metric.get("name") or "")
            mapped = ""
            for pattern, friendly in _PERMISSION_DENIED_LABELS:
                if (
                    (pattern.startswith(".") and m_name.endswith(pattern))
                    or (pattern.endswith(".") and m_name.startswith(pattern))
                    or m_name == pattern
                ):
                    mapped = friendly
                    break
            label = mapped or m_name or "Restricted Telemetry"
            if label not in seen:
                seen.add(label)
                labels.append(label)
    return labels


def _build_kpi_tiles(
    snapshot: dict[str, Any],
    analysis_dict: dict[str, Any] | None,
) -> list[tuple[str, str, str, str]]:
    """Build 6 compact KPI tiles: `(title, primary_val, subtext, badge_cls)`."""
    metrics = _index_snapshot_metrics(snapshot)

    # 1. Disk Free (C: / D:) — compute worst status across free_gb + free_percent per volume,
    # and highlight the worst-status volume in the primary badge so healthy volumes are never miscolored.
    vol_entries: list[tuple[int, str, str, str]] = []  # (rank, slug, display_str, badge_cls)
    for name in sorted(metrics):
        if name.startswith("storage.volume.") and name.endswith(".free_gb"):
            slug = name.split(".")[2].upper()
            m_gb = metrics[name]
            m_pct = metrics.get(f"storage.volume.{slug.lower()}.free_percent")
            if m_gb.get("value") is not None:
                pct_str = f" ({m_pct['value']}%)" if m_pct and m_pct.get("value") is not None else ""
                disp = f"{slug}: {m_gb['value']} GB{pct_str}"
                gb_st = str(m_gb.get("status") or "")
                pct_st = str(m_pct.get("status") or "") if isinstance(m_pct, dict) else ""
                worst_st = gb_st if _status_severity_rank(gb_st) >= _status_severity_rank(pct_st) else pct_st
                rank = _status_severity_rank(worst_st)
                cls = (
                    "badge-crit"
                    if worst_st == "critical"
                    else ("badge-warn" if worst_st == "warning" else "badge-ok")
                )
                vol_entries.append((rank, slug, disp, cls))

    if vol_entries:
        # Pick highest-severity volume (tie-break: alphabetical drive letter, e.g. C:)
        vol_entries_ordered = sorted(vol_entries, key=lambda e: (-e[0], e[1]))
        primary_vol = vol_entries_ordered[0]
        disk_val = primary_vol[2]
        vol_cls = primary_vol[3]
        other_vols = [e[2] for e in vol_entries_ordered[1:3]]
        disk_sub = " · ".join(other_vols) if other_vols else "System volume free space"
    else:
        disk_val = "N/A"
        vol_cls = "badge-muted"
        disk_sub = "System volume free space"

    # 2. SSD Health & Temp — aggregate worst status across ALL physical disks (never just Disk 0)
    disk_health_metrics = [
        (k, m)
        for k, m in sorted(metrics.items())
        if (k.startswith("hardware.disk.") and k.endswith(".health_status"))
        or k == "hardware.disk.health_status"
    ]
    disk_temp_metrics = [
        m
        for k, m in sorted(metrics.items())
        if k.startswith("hardware.disk.") and k.endswith(".temperature_c") and m.get("value") is not None
    ]
    disk_wear_metrics = [
        m
        for k, m in sorted(metrics.items())
        if k.startswith("hardware.disk.") and k.endswith(".wear_percent") and m.get("value") is not None
    ]

    if disk_health_metrics:
        worst_disk_key, worst_disk_m = max(
            disk_health_metrics,
            key=lambda item: _status_severity_rank(str(item[1].get("status") or "")),
        )
        worst_st = str(worst_disk_m.get("status") or "")
        if worst_disk_m.get("value") is not None:
            ssd_val = str(worst_disk_m["value"])
            ssd_cls = _badge_class(worst_st)
            if len(disk_health_metrics) > 1 and worst_st in ("warning", "critical"):
                parts_k = worst_disk_key.split(".")
                disk_id = parts_k[2] if len(parts_k) >= 4 else ""
                if disk_id:
                    ssd_val = f"Disk {disk_id}: {ssd_val}"
        elif worst_st == "permission_denied":
            ssd_val = "Admin Needed"
            ssd_cls = "badge-info"
        else:
            ssd_val = "N/A"
            ssd_cls = "badge-muted"
    else:
        ssd_val = "N/A"
        ssd_cls = "badge-muted"

    # Escalate SSD tile badge if any physical disk has warning/critical temp or wear
    for extra_m in (*disk_temp_metrics, *disk_wear_metrics):
        extra_st = str(extra_m.get("status") or "")
        if extra_st == "critical" and ssd_cls != "badge-crit":
            ssd_cls = "badge-crit"
        elif extra_st == "warning" and ssd_cls not in ("badge-crit", "badge-warn"):
            ssd_cls = "badge-warn"

    ssd_sub_parts: list[str] = []
    if disk_temp_metrics:
        max_temp_m = max(disk_temp_metrics, key=lambda m: float(m["value"]))
        ssd_sub_parts.append(f"Temp: {max_temp_m['value']} °C")
    if disk_wear_metrics:
        max_wear_m = max(disk_wear_metrics, key=lambda m: float(m["value"]))
        ssd_sub_parts.append(f"Wear: {max_wear_m['value']}%")
    if len(disk_health_metrics) > 1:
        ssd_sub_parts.append(f"{len(disk_health_metrics)} disks")
    ssd_sub = " · ".join(ssd_sub_parts) if ssd_sub_parts else "Reliability telemetry"

    # 3. Battery Health
    batt_m = metrics.get("hardware.battery.health_percent")
    cyc_m = metrics.get("hardware.battery.cycle_count")
    if batt_m and batt_m.get("value") is not None:
        batt_val = f"{batt_m['value']}%"
        batt_cls = _badge_class(str(batt_m.get("status") or ""))
        batt_sub = (
            f"{cyc_m['value']} cycles"
            if cyc_m and cyc_m.get("value") is not None
            else "Of design capacity"
        )
    elif batt_m and batt_m.get("status") == "unsupported":
        batt_val = "N/A"
        batt_cls = "badge-muted"
        batt_sub = "No battery detected"
    else:
        batt_val = "N/A"
        batt_cls = "badge-muted"
        batt_sub = "Capacity telemetry unavailable"

    # 4. Stability (7d)
    if analysis_dict is not None:
        stab = analysis_dict.get("stability", {})
        stab_st = str(stab.get("status") or "insufficient_data")
        stab_val = stab_st.replace("_", " ").title()
        stab_cls = _badge_class(stab_st)
        pts = int(stab.get("penalty_points") or 0)
        stab_sub = f"Penalty: {pts} pts (7-day log)" if pts > 0 else "7-day event log check"
    else:
        stab_val = "N/A"
        stab_cls = "badge-muted"
        stab_sub = "7-day event log check"

    # 5. Startup Apps (user_installed)
    ui_m = metrics.get("startup.user_installed.count")
    if ui_m and ui_m.get("value") is not None:
        ui_count = int(ui_m["value"])
        startup_val = f"{ui_count} app" if ui_count == 1 else f"{ui_count} apps"
        startup_cls = "badge-ok" if ui_count <= 10 else "badge-warn"
        startup_sub = "User-installed startup entries"
    else:
        hkcu = metrics.get("startup.hkcu_run.count")
        startup_val = f"{hkcu['value']} Run" if hkcu and hkcu.get("value") is not None else "N/A"
        startup_cls = "badge-muted"
        startup_sub = "User-installed startup entries"

    # 6. Security (Defender + Secure Boot)
    rtp_m = metrics.get("security.defender.realtime_protection")
    sb_m = metrics.get("hardware.secure_boot.enabled")
    if rtp_m and isinstance(rtp_m.get("value"), bool):
        sec_val = "Defender ON" if rtp_m["value"] else "Defender OFF"
        sec_cls = "badge-ok" if rtp_m["value"] else "badge-crit"
    elif rtp_m and rtp_m.get("status") == "permission_denied":
        sec_val = "Admin Needed"
        sec_cls = "badge-info"
    else:
        sec_val = "N/A"
        sec_cls = "badge-muted"
    if sb_m and isinstance(sb_m.get("value"), bool):
        sec_sub = f"Secure Boot: {'On' if sb_m['value'] else 'Off'}"
    elif sb_m and sb_m.get("status") == "permission_denied":
        sec_sub = "Secure Boot: Admin needed"
    else:
        sec_sub = "Secure Boot: N/A"

    return [
        ("Disk Free", disk_val, disk_sub, vol_cls),
        ("SSD Health & Temp", ssd_val, ssd_sub, ssd_cls),
        ("Battery Health", batt_val, batt_sub, batt_cls),
        ("Stability (7d)", stab_val, stab_sub, stab_cls),
        ("Startup Apps", startup_val, startup_sub, startup_cls),
        ("Security", sec_val, sec_sub, sec_cls),
    ]


def _render_html_alerts(alerts: Sequence[dict[str, Any]], *, show_cooldown: bool = False) -> str:
    if not alerts:
        return '<p class="muted">No items in this section.</p>'
    items: list[str] = ['<div class="action-list">']
    for alert in alerts:
        sev = str(alert.get("severity") or "info")
        esc_note = ""
        if alert.get("escalated_from"):
            esc_note = f' <span class="badge badge-crit">ESCALATED from {_esc(alert["escalated_from"])}</span>'
        evidence_text = _format_embedded_timestamps(str(alert.get("evidence", "")))
        summary_text = _format_embedded_timestamps(str(alert.get("summary", "")))
        items.append('<div class="action-item">')
        items.append(
            f'<span class="badge {_badge_class(sev)}">{_esc(_pill_label(sev))}</span> '
            f'<code>{_esc(alert.get("alert_id", ""))}</code> '
            f'<span class="muted">({_esc(alert.get("category", ""))}, blast radius: '
            f'<code>{_esc(alert.get("blast_radius", ""))}</code>)</span>{esc_note}: '
            f'<strong>{_esc(summary_text)}</strong>'
        )
        items.append(f'<div class="muted">Evidence: {_esc(evidence_text)}</div>')
        if show_cooldown and alert.get("cooldown_reason"):
            cd_text = _format_embedded_timestamps(str(alert["cooldown_reason"]))
            items.append(f'<div class="muted">Cooldown: {_esc(cd_text)}</div>')
        items.append(f'<div>Next step: {_format_inline_code_html(str(alert.get("fix_hint", "")))}</div>')
        if alert.get("fix_explanation"):
            items.append(f'<div class="muted">Context: {_esc(alert["fix_explanation"])}</div>')
        items.append("</div>")
    items.append("</div>")
    return "\n".join(items)


def render_html_report(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | dict[str, Any] | None = None,
) -> str:
    """Render a 5-second executive, strictly redacted & HTML-escaped, zero-JS static HTML report."""
    # Redact all dynamic fields before HTML escaping (preserves driver versions via redact_payload)
    safe_snapshot = redact_payload(snapshot)
    raw_analysis = _normalize_analysis(analysis)
    analysis_dict = redact_payload(raw_analysis) if raw_analysis is not None else None
    safe_notes = [redact_text(str(n), redact_ipv4=False) for n in notes]

    mode = _esc(safe_snapshot.get("mode", "audit"))
    raw_collected = str(safe_snapshot.get("collected_at", ""))
    collected_dt = _parse_iso_utc(raw_collected)
    if collected_dt is not None:
        local_collected = _esc(format_local_short_timestamp(raw_collected))
        collected_html = f"<strong>{local_collected}</strong> (<code>{_esc(raw_collected)}</code>)"
    else:
        collected_html = f"<code>{_esc(raw_collected)}</code>"
    schema_version = _esc(safe_snapshot.get("schema_version", SCHEMA_VERSION))

    collectors_list = safe_snapshot.get("collectors", [])
    total_duration_ms = sum(int(c.get("duration_ms") or 0) for c in collectors_list)
    is_admin = bool(safe_snapshot.get("is_admin", False))
    priv_label = "Admin Mode" if is_admin else "Standard Mode"
    priv_cls = "badge-ok" if is_admin else "badge-info"

    verdict_label, verdict_cls, verdict_summary = compute_verdict(safe_snapshot, analysis_dict)
    hero_border_cls = (
        "hero-ok"
        if verdict_cls == "badge-ok"
        else ("hero-crit" if verdict_cls == "badge-crit" else "hero-warn")
    )

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">',
        f"<title>win-sentinel Executive Report ({mode})</title>",
        f"<style>{_HTML_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="container">',
        # 1. 5-Second Hero Verdict Card
        f'<div class="card hero {hero_border_cls}">',
        '<div class="hero-header">',
        f'<div><h1>win-sentinel Audit Report</h1><p class="muted" style="margin:0;">{_esc(verdict_summary)}</p></div>',
        f'<span class="badge badge-lg {verdict_cls}">{_esc(verdict_label)}</span>',
        "</div>",
        '<div class="hero-meta">',
        f"<span>Collected: {collected_html}</span>",
        f"<span>&middot; Scan: <code>{_esc(_format_duration_ms(total_duration_ms))}</code></span>",
        f'<span>&middot; <span class="badge {priv_cls}">{_esc(priv_label)}</span></span>',
        f"<span>&middot; Mode: <code>{mode}</code> &middot; Schema v{schema_version}</span>",
        "</div>",
    ]

    denied_labels = _collect_permission_denied_labels(collectors_list)
    if not is_admin and denied_labels:
        formatted_labels = ", ".join(f"<strong>{_esc(lbl)}</strong>" for lbl in denied_labels)
        parts.append(
            '<div class="banner">'
            "<strong>Standard Mode Notice:</strong> Some restricted telemetry returned access denied. "
            f"Re-run from an elevated terminal (Run as Administrator) when needed to unlock {formatted_labels}."
            "</div>"
        )

    if safe_notes:
        parts.append("<ul>")
        for note in safe_notes:
            parts.append(f"<li>{_format_inline_code_html(note)}</li>")
        parts.append("</ul>")
    parts.append("</div>")

    # 2. Action Needed & Recent Changes (Immediately Visible)
    active_alerts = analysis_dict.get("active_alerts", []) if analysis_dict else []
    suppressed = analysis_dict.get("suppressed_cooldown_alerts", []) if analysis_dict else []
    raw_drifts = analysis_dict.get("config_drift", []) if analysis_dict else []
    new_bloat = analysis_dict.get("new_startup_items", []) if analysis_dict else []
    has_bloat_alert = any(str(a.get("alert_id") or "") == "startup.new_bloat_added" for a in active_alerts)
    drifts = [
        d
        for d in raw_drifts
        if not ((has_bloat_alert or new_bloat) and str(d.get("metric") or "") == "startup.user_installed.items")
    ]
    show_standalone_bloat = bool(new_bloat) and not has_bloat_alert
    baseline_status = (analysis_dict or {}).get("baseline_status", "no_baseline")
    baseline_note_display = _format_embedded_timestamps(
        str((analysis_dict or {}).get("baseline_note", ""))
    )

    parts.append('<div class="card">')
    parts.append("<h2>Action Needed &amp; Recent Changes</h2>")
    if not active_alerts and not drifts and not show_standalone_bloat:
        if verdict_label == "All Good":
            parts.append(
                '<div class="empty-state">Everything looks healthy &mdash; no active alerts, unexpected drift, or new startup bloat detected.</div>'
            )
        elif suppressed:
            parts.append(
                '<div class="empty-state-warn">'
                "No new alerts surfaced on this run, but repeat alert(s) remain active under 7-day cooldown &mdash; "
                "expand <strong>Resolved &amp; Cooldown Items</strong> and review <strong>Diagnostic Summary &amp; Coverage</strong> below."
                "</div>"
            )
        else:
            parts.append(
                '<div class="empty-state-warn">'
                "No new alerts or drift surfaced on this run, but diagnostic status requires attention &mdash; "
                "review <strong>Diagnostic Summary &amp; Coverage</strong> and technical details below."
                "</div>"
            )
    else:
        if active_alerts:
            parts.append("<h3>Active Alerts</h3>")
            parts.append(_render_html_alerts(active_alerts))
        if show_standalone_bloat:
            parts.append("<h3>New Startup Bloat Detected</h3><ul>")
            for item in new_bloat:
                parts.append(f"<li><code>{_esc(item)}</code></li>")
            parts.append("</ul>")
        if drifts:
            parts.append(
                f'<h3>Configuration Drift <span class="badge badge-muted">{_esc(baseline_status)}</span></h3>'
            )
            if baseline_note_display:
                parts.append(f'<p class="muted">{_esc(baseline_note_display)}</p>')
            parts.append("<ul>")
            for d in drifts:
                parts.append(
                    f"<li><strong>{_esc(d['label'])}</strong> (<code>{_esc(d['metric'])}</code>): {_esc(d['summary'])}</li>"
                )
            parts.append("</ul>")
    if baseline_note_display and not drifts and (safe_snapshot.get("mode") == "run" or baseline_status != "no_baseline"):
        parts.append(f'<p class="muted" style="margin-top:10px;">Baseline: {_esc(baseline_note_display)}</p>')
    parts.append("</div>")

    # 3. At-a-Glance Health Strip (6 compact KPI tiles)
    kpi_tiles = _build_kpi_tiles(safe_snapshot, analysis_dict)
    parts.append('<div class="kpi-grid" aria-label="At-a-Glance Health">')
    for title, val, sub, cls in kpi_tiles:
        parts.append(
            '<div class="kpi-tile">'
            f'<div class="kpi-label">{_esc(title)}</div>'
            f'<div class="kpi-value"><span class="badge {cls}">{_esc(val)}</span></div>'
            f'<div class="kpi-sub">{_esc(sub)}</div>'
            "</div>"
        )
    parts.append("</div>")

    # 3b. Compact Diagnostic Summary & Coverage Bar (parity with Markdown)
    if analysis_dict is not None:
        health_d = analysis_dict.get("health", {})
        stab_d = analysis_dict.get("stability", {})
        cov_d = analysis_dict.get("coverage", {})
        h_st = str(health_d.get("status") or "insufficient_data")
        s_st = str(stab_d.get("status") or "insufficient_data")
        s_pts = int(stab_d.get("penalty_points") or 0)
        h_reasons = [str(r) for r in health_d.get("reasons", [])]
        s_reasons = [str(r) for r in stab_d.get("reasons", [])]
        unavail_doms = [str(d) for d in cov_d.get("unavailable_domains", [])]
        parts.append('<div class="card">')
        parts.append(
            "<h2>Diagnostic Summary &amp; Coverage</h2>"
            f'<div class="muted">Coverage: <code>{_esc(cov_d.get("collectors_completed", 0))}/{_esc(cov_d.get("collectors_total", 0))}</code> collectors &middot; '
            f'<code>{_esc(cov_d.get("metrics_available", 0))}/{_esc(cov_d.get("metrics_total", 0))}</code> metrics available</div>'
        )
        parts.append('<div class="diag-bar">')
        parts.append(
            '<div class="diag-box">'
            f'<div><strong>Health Assessment:</strong> <span class="badge {_badge_class(h_st)}">{_esc(h_st)}</span></div>'
            + ("<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in h_reasons) + "</ul>" if h_reasons else "")
            + "</div>"
        )
        pts_note = f' <span class="muted">(penalty: {s_pts})</span>' if s_pts > 0 else ""
        parts.append(
            '<div class="diag-box">'
            f'<div><strong>Stability Assessment:</strong> <span class="badge {_badge_class(s_st)}">{_esc(s_st)}</span>{pts_note}</div>'
            + ("<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in s_reasons) + "</ul>" if s_reasons else "")
            + "</div>"
        )
        parts.append("</div>")
        if unavail_doms:
            parts.append(
                f'<div class="muted" style="margin-top:8px;">Unavailable / restricted: {_esc(" · ".join(unavail_doms))}</div>'
            )
        parts.append("</div>")

    # Rolling short-term trends (when present)
    trends = analysis_dict.get("trends", []) if analysis_dict else []
    if trends:
        parts.append('<div class="card"><h2>Rolling Short-Term Trends</h2><ul>')
        for trend in trends:
            parts.append(f"<li>{_esc(trend['summary'])}</li>")
        parts.append("</ul></div>")

    # 4. Resolved & Cooldown Items (Collapsed <details>)
    resolved_items = analysis_dict.get("resolved_alerts", []) if analysis_dict else []
    total_collapsed_items = len(resolved_items) + len(suppressed)
    if total_collapsed_items > 0:
        parts.append('<details class="card accordion">')
        parts.append(
            f'<summary><span>Resolved &amp; Cooldown Items</span>'
            f'<span class="badge badge-muted">{total_collapsed_items}</span></summary>'
        )
        parts.append('<div class="accordion-body">')
        if resolved_items:
            parts.append("<h3>Resolved Items</h3>")
            parts.append(_render_html_alerts(resolved_items))
        if suppressed:
            parts.append("<h3>Cooldown-Suppressed Alerts (7-Day Window)</h3>")
            parts.append(_render_html_alerts(suppressed, show_cooldown=True))
        parts.append("</div></details>")

    # 5. Full Technical Diagnostics (Collapsed <details> per collector)
    parts.append('<h2 style="margin:18px 0 10px 0;">Full Technical Diagnostics</h2>')
    for collector in collectors_list:
        mod_name = _esc(collector.get("module", "unknown"))
        mod_status = str(collector.get("status", "unknown"))
        duration = _esc(_format_duration_ms(int(collector.get("duration_ms") or 0)))
        metric_count = len(collector.get("metrics", []))
        parts.append('<details class="card accordion">')
        parts.append(
            f"<summary><span><code>{mod_name}</code> "
            f'<span class="muted">({metric_count} metrics &middot; {duration})</span></span>'
            f'<span class="badge {_badge_class(mod_status)}">{_esc(_pill_label(mod_status))}</span></summary>'
        )
        parts.append('<div class="accordion-body"><div class="table-wrap">')
        parts.append(
            "<table><thead><tr><th>Metric</th><th>Value</th><th>Status</th><th>Source</th><th>Notes</th></tr></thead><tbody>"
        )
        for metric in collector.get("metrics", []):
            m_status = str(metric.get("status", "unavailable"))
            val_str = _format_metric_value(metric.get("value"), str(metric.get("unit", "")))
            reason_display = _format_embedded_timestamps(str(metric.get("reason", "")))
            parts.append(
                "<tr>"
                f"<td><code>{_esc(metric.get('name', ''))}</code></td>"
                f"<td>{_esc(val_str)}</td>"
                f'<td><span class="badge {_badge_class(m_status)}">{_esc(_pill_label(m_status))}</span></td>'
                f"<td><code>{_esc(metric.get('source', ''))}</code></td>"
                f"<td>{_esc(reason_display)}</td>"
                "</tr>"
            )
        parts.append("</tbody></table></div>")

        errors = collector.get("errors", [])
        if errors:
            parts.append("<h3>Collection Errors</h3><ul>")
            for err in errors:
                parts.append(f"<li>{_esc(err)}</li>")
            parts.append("</ul>")
        parts.append("</div></details>")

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
        strict_ipv4=True,
    )
    analysis_dict = _normalize_analysis(analysis)
    redacted_analysis = (
        redact_payload(
            analysis_dict,
            username=username,
            computer_name=computer_name,
            strict_ipv4=True,
        )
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
