from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import os
import platform
import re
import tempfile
import zipfile
from collections.abc import Sequence
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Any

from src.analyzer import AnalysisReport
from src.fix_guides import get_fix_guide
from src.models import SCHEMA_VERSION, utc_now_iso
from src.utils import is_reparse_or_symlink, validate_safe_write_path
from src.win_nav import extract_allowlisted_settings_targets, extract_system_tools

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
_WIN_SID_RE = re.compile(r"(?i)S-1-5-21(?:-\d+){3,}")
_ISO_UTC_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b"
)
_INLINE_BACKTICK_RE = re.compile(r"`([^`\r\n]+)`")
_INLINE_BOLD_RE = re.compile(r"\*\*([^*\r\n]+)\*\*")
_WORD_TOKEN_RE = re.compile(r"[a-z0-9]{4,}")
_ADMIN_UNLOCK_TIP: str = (
    "Tip: Run your terminal as Administrator to unlock SMART disk wear, TPM, and Secure Boot checks."
)
_EXPECTED_LIMIT_ERROR_MARKERS: tuple[str, ...] = (
    "permissiondenied",
    "permission denied",
    "access denied",
    "access was denied",
    "access to a cim resource was not available",
    "administrator privilege",
    "requires admin",
    "elevation required",
    "notimplemented",
    "not implemented",
    "not supported",
    "unsupported",
    "no battery",
)
_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "warning": 1, "info": 2}
_HTML_COPY_JS: str = (
    "(function(){"
    "function cp(t,b,defL){"
    "function ok(){"
    'var l=b.getAttribute("data-label")||defL;'
    'b.textContent="Copied!";b.classList.add("copied");'
    'setTimeout(function(){b.textContent=l;b.classList.remove("copied");},1800);'
    "}"
    "function fb(){"
    'var a=document.createElement("textarea");'
    'a.value=t;a.setAttribute("readonly","");'
    'a.style.position="fixed";a.style.opacity="0";'
    "document.body.appendChild(a);a.select();"
    'try{if(document.execCommand("copy"))ok();}catch(_){}'
    "document.body.removeChild(a);"
    "}"
    "if(window.isSecureContext&&navigator.clipboard&&navigator.clipboard.writeText){"
    "navigator.clipboard.writeText(t).then(ok,fb);"
    "}else{fb();}"
    "}"
    'document.addEventListener("click",function(e){'
    "var tg=e.target;"
    "if(!tg||!tg.closest)return;"
    'var d=tg.closest("#dev-mode-toggle");'
    "if(d){"
    'var on=document.body.classList.toggle("dev-mode");'
    'd.setAttribute("aria-pressed",on?"true":"false");'
    'd.classList.toggle("active",on);'
    "return;"
    "}"
    'var s=tg.closest("#copy-summary-btn");'
    "if(s){"
    'var el=document.getElementById("redacted-summary-data");'
    "if(!el)return;"
    'cp(el.textContent||"",s,"Copy Redacted Summary");'
    "return;"
    "}"
    'var b=tg.closest(".copy-btn");'
    "if(!b)return;"
    'var w=b.closest(".code-block");'
    'var c=w?w.querySelector("code"):null;'
    "if(!c)return;"
    'cp(c.textContent||"",b,"Copy");'
    "});"
    "})();"
)
_HTML_COPY_JS_SHA256: str = base64.b64encode(
    hashlib.sha256(_HTML_COPY_JS.encode("utf-8")).digest()
).decode("ascii")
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
    (".uncorrected_errors", "SSD Error Counters"),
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
    clean_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{local_dt.strftime('%d %b %Y, %I:%M %p')} {tz_label} ({clean_utc})"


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


def _format_embedded_timestamps(
    text: str,
    *,
    tz: tzinfo | None = None,
    include_utc: bool = False,
) -> str:
    formatter = format_display_timestamp if include_utc else format_local_short_timestamp
    return _ISO_UTC_RE.sub(lambda m: formatter(m.group(0), tz=tz), text)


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


def _format_inline_rich_html(text: str) -> str:
    """HTML-escape text first, then render inline `code` and **bold** safely."""
    escaped = _esc(text)
    parts: list[str] = []
    last = 0
    for match in _INLINE_BACKTICK_RE.finditer(escaped):
        before = escaped[last : match.start()]
        parts.append(_INLINE_BOLD_RE.sub(r"<strong>\1</strong>", before))
        parts.append(f"<code>{match.group(1)}</code>")
        last = match.end()
    parts.append(_INLINE_BOLD_RE.sub(r"<strong>\1</strong>", escaped[last:]))
    return "".join(parts)


def _resolve_alert_playbook(alert: dict[str, Any]) -> dict[str, Any] | None:
    playbook = alert.get("fix_playbook")
    if isinstance(playbook, dict) and playbook.get("steps"):
        return playbook
    guide = get_fix_guide(
        str(alert.get("alert_id") or ""),
        category=str(alert.get("category") or "config"),
    )
    if guide.playbook is not None:
        pb_dict = guide.playbook.to_dict()
        if pb_dict.get("steps"):
            return pb_dict
    return None


def _is_explanation_redundant(explanation: str, playbook: dict[str, Any] | None) -> bool:
    """Return True when a playbook warning already communicates the same guidance as fix_explanation."""
    if not explanation or not isinstance(playbook, dict):
        return False
    warning = str(playbook.get("warning") or "").strip()
    if not warning:
        return False
    exp_tokens = {tok[:5] for tok in _WORD_TOKEN_RE.findall(explanation.lower())}
    warn_tokens = {tok[:5] for tok in _WORD_TOKEN_RE.findall(warning.lower())}
    if not exp_tokens or not warn_tokens:
        return False
    overlap = len(exp_tokens & warn_tokens) / len(exp_tokens)
    return overlap >= 0.4


def _sort_alerts_by_severity(alerts: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        alerts,
        key=lambda a: _SEVERITY_ORDER.get(str(a.get("severity") or "").lower(), 3),
    )


def _active_alerts_empty_summary(
    suppressed: Sequence[dict[str, Any]],
    *,
    health_status: str = "",
    stability_status: str = "",
) -> tuple[str, str]:
    """Return `(level, message)` explaining why Active Alerts is empty without misleading the user."""
    if suppressed:
        crit_count = sum(1 for a in suppressed if str(a.get("severity") or "").lower() == "critical")
        warn_count = sum(1 for a in suppressed if str(a.get("severity") or "").lower() == "warning")
        total = len(suppressed)
        if crit_count > 0:
            extra = f" ({total} total)" if total > crit_count else ""
            return (
                "crit",
                f"No new active alerts — {crit_count} unresolved critical alert(s){extra} are in 7-day cooldown below.",
            )
        if warn_count > 0:
            extra = f" ({total} total)" if total > warn_count else ""
            return (
                "warn",
                f"No new active alerts — {warn_count} unresolved warning alert(s){extra} are in 7-day cooldown below.",
            )
        return (
            "info",
            f"No new active alerts — {total} informational alert(s) are in 7-day cooldown below.",
        )

    if health_status in ("critical", "warning") or stability_status in ("unstable", "watch"):
        level = "crit" if health_status == "critical" or stability_status == "unstable" else "warn"
        return (
            level,
            "No new active alerts triggered, but diagnostic status requires attention — "
            "review Diagnostic Summary & Coverage and technical details below.",
        )
    return ("ok", "")


def _is_expected_limit_error(error_text: str) -> bool:
    lowered = error_text.lower()
    return any(marker in lowered for marker in _EXPECTED_LIMIT_ERROR_MARKERS)


def _partition_collector_errors(errors: Sequence[Any]) -> tuple[list[str], list[str]]:
    expected: list[str] = []
    unexpected: list[str] = []
    for raw in errors:
        cleaned = " ".join(str(raw).split())
        if not cleaned:
            continue
        if _is_expected_limit_error(cleaned):
            expected.append(cleaned)
        else:
            unexpected.append(cleaned)
    return expected, unexpected


def _format_duration_compact(total_ms: int) -> str:
    if total_ms >= 1000:
        return f"{total_ms / 1000.0:.1f}s"
    return f"{total_ms}ms"


def _has_permission_denied_metrics(collectors_list: Sequence[dict[str, Any]]) -> bool:
    return any(
        str(metric.get("status") or "") == "permission_denied"
        for collector in collectors_list
        for metric in collector.get("metrics", [])
    )


def _collector_stats(collector: dict[str, Any]) -> dict[str, Any]:
    metrics = collector.get("metrics", [])
    crit = sum(1 for m in metrics if str(m.get("status") or "") == "critical")
    warn = sum(1 for m in metrics if str(m.get("status") or "") == "warning")
    healthy = sum(1 for m in metrics if str(m.get("status") or "") == "healthy")
    perm_denied = sum(1 for m in metrics if str(m.get("status") or "") == "permission_denied")
    unsupported = sum(1 for m in metrics if str(m.get("status") or "") == "unsupported")
    other_unavail = sum(
        1 for m in metrics if str(m.get("status") or "") in ("unavailable", "error")
    )
    expected_limits, unexpected_errors = _partition_collector_errors(collector.get("errors", []))
    mod_status = str(collector.get("status") or "unknown")
    duration_ms = int(collector.get("duration_ms") or 0)
    duration_compact = _format_duration_compact(duration_ms)

    has_issues = (
        crit > 0
        or warn > 0
        or mod_status.lower() == "error"
        or bool(unexpected_errors)
    )

    if crit > 0:
        badge_status = "critical"
    elif warn > 0:
        badge_status = "warning"
    elif mod_status.lower() == "error" or unexpected_errors:
        badge_status = "error"
    else:
        badge_status = mod_status

    summary_parts: list[str] = []
    if has_issues:
        if crit > 0:
            summary_parts.append(f"{crit} critical")
        if warn > 0:
            summary_parts.append(f"{warn} warning")
        if healthy > 0:
            summary_parts.append(f"{healthy} healthy")
    else:
        if healthy > 0 or len(metrics) == 0:
            unit_lbl = "healthy metric" if healthy == 1 else "healthy metrics"
            summary_parts.append(f"{healthy} {unit_lbl}" if metrics else "0 metrics")
    if perm_denied > 0:
        summary_parts.append(f"{perm_denied} admin-restricted")
    if unsupported > 0:
        summary_parts.append(f"{unsupported} unsupported")
    if other_unavail > 0:
        summary_parts.append(f"{other_unavail} unavailable")
    if unexpected_errors:
        err_lbl = "error" if len(unexpected_errors) == 1 else "errors"
        summary_parts.append(f"{len(unexpected_errors)} {err_lbl}")
    summary_parts.append(duration_compact)

    return {
        "crit": crit,
        "warn": warn,
        "healthy": healthy,
        "perm_denied": perm_denied,
        "unsupported": unsupported,
        "other_unavail": other_unavail,
        "expected_limitations": expected_limits,
        "unexpected_errors": unexpected_errors,
        "has_issues": has_issues,
        "badge_status": badge_status,
        "duration_compact": duration_compact,
        "summary_text": " · ".join(summary_parts),
    }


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
        computer_env = os.environ.get("COMPUTERNAME", "").strip()
        node_name = platform.node().strip()
        dns_domain = os.environ.get("USERDNSDOMAIN", "").strip()
        base_host = computer_env or node_name
        fqdn_candidate = f"{base_host}.{dns_domain}" if (base_host and dns_domain) else ""
        for raw_host in (
            computer_env,
            node_name,
            fqdn_candidate,
            os.environ.get("USERDOMAIN", ""),
            dns_domain,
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
    out = _WIN_SID_RE.sub("<REDACTED_SID>", out)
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
    for alert in _sort_alerts_by_severity(alerts):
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

        playbook = _resolve_alert_playbook(alert)
        if playbook is not None:
            lines.extend(_render_playbook_markdown(playbook))
        else:
            lines.append(f"  - Manual fix hint: {alert['fix_hint']}")

        explanation = str(alert.get("fix_explanation") or "").strip()
        if explanation and not _is_explanation_redundant(explanation, playbook):
            lines.append(f"  - Context: {explanation}")
    return lines


def _render_fix_verification_markdown(fix_verification: dict[str, Any]) -> list[str]:
    """Render a concise, scannable Fix Verification section in Markdown."""
    status = str(fix_verification.get("status") or "unknown")
    headline = str(fix_verification.get("headline") or "").strip()
    message = str(fix_verification.get("message") or "").strip()
    prev_ts = fix_verification.get("previous_timestamp")
    curr_ts = fix_verification.get("current_timestamp")
    prev_verdict = fix_verification.get("previous_verdict")
    curr_verdict = fix_verification.get("current_verdict")
    counts = fix_verification.get("counts") or {}

    lines = ["", f"## Fix Verification (`{status}`)"]
    if headline:
        lines.append(f"- **Summary:** {headline}")
    if prev_ts:
        lines.append(
            f"- **Compared:** {format_display_timestamp(str(prev_ts))} -> "
            f"{format_display_timestamp(str(curr_ts or ''))}"
        )
    if prev_verdict and curr_verdict:
        verdict_text = (
            f"`{prev_verdict}` -> `{curr_verdict}`"
            if prev_verdict != curr_verdict
            else f"`{curr_verdict}` (unchanged)"
        )
        lines.append(f"- **Verdict Change:** {verdict_text}")
    elif curr_verdict:
        lines.append(f"- **Current Verdict:** `{curr_verdict}`")

    if status != "no_previous_snapshot":
        lines.append(
            f"- **Counts:** `{counts.get('resolved', 0)}` resolved · "
            f"`{counts.get('improved', 0)}` improved · "
            f"`{counts.get('persistent', 0)}` persistent · "
            f"`{counts.get('new_or_regressed', 0)}` new/regressed · "
            f"`{counts.get('inconclusive', 0)}` inconclusive"
        )
    if message:
        lines.append(f"- {message}")

    buckets = (
        ("Resolved", fix_verification.get("resolved") or ()),
        ("Improved", fix_verification.get("improved") or ()),
        ("New / Regressed", fix_verification.get("new_or_regressed") or ()),
        ("Persistent", fix_verification.get("persistent") or ()),
        ("Inconclusive (Not Marked Resolved)", fix_verification.get("inconclusive") or ()),
    )
    for title, items in buckets:
        if not items:
            continue
        lines.extend(["", f"### {title} ({len(items)})"])
        for item in items:
            metric_key = _esc_md_cell(item.get("metric_key") or "")
            label = str(item.get("label") or metric_key)
            prev_sev = str(item.get("previous_severity") or "none")
            curr_sev = str(item.get("current_severity") or "unknown")
            prev_val = item.get("previous_value")
            curr_val = item.get("current_value")
            val_chunk = ""
            if prev_val is not None or curr_val is not None:
                left = "—" if prev_val is None else str(prev_val)
                right = "—" if curr_val is None else str(curr_val)
                val_chunk = f" ({left} -> {right})"
            detail = str(item.get("detail") or "").strip()
            detail_chunk = f" — {detail}" if detail else ""
            lines.append(
                f"- **{label}** (`{metric_key}`): `{prev_sev}` -> `{curr_sev}`{val_chunk}{detail_chunk}"
            )
    return lines


def _render_checkpoint_comparison_markdown(comparison: dict[str, Any]) -> list[str]:
    """Render a concise, scannable Checkpoint Comparison section in Markdown."""
    cp_name = str(comparison.get("checkpoint_name") or "").strip()
    status = str(comparison.get("status") or "unknown")
    headline = str(comparison.get("headline") or "").strip()
    cp_ts = comparison.get("checkpoint_timestamp")
    curr_ts = comparison.get("current_timestamp")
    prev_verdict = comparison.get("previous_verdict")
    curr_verdict = comparison.get("current_verdict")
    counts = comparison.get("counts") or {}

    lines = ["", f"## Checkpoint Comparison (`{cp_name}` · `{status}`)"]
    if headline:
        lines.append(f"- **Summary:** {headline}")
    if cp_ts:
        lines.append(
            f"- **Compared:** {format_display_timestamp(str(cp_ts))} -> "
            f"{format_display_timestamp(str(curr_ts or ''))}"
        )
    if prev_verdict and curr_verdict:
        verdict_text = (
            f"`{prev_verdict}` -> `{curr_verdict}`"
            if prev_verdict != curr_verdict
            else f"`{curr_verdict}` (unchanged)"
        )
        lines.append(f"- **Verdict Change:** {verdict_text}")
    lines.append(
        f"- **Counts:** `{counts.get('improvements', 0)}` improved · "
        f"`{counts.get('regressions', 0)}` regressed · "
        f"`{counts.get('unchanged', 0)}` unchanged · "
        f"`{counts.get('inconclusive', 0)}` inconclusive · "
        f"`{counts.get('config_changes', 0)}` config change(s)"
    )

    for title, items in (
        ("Regressions", comparison.get("regressions") or ()),
        ("Improvements", comparison.get("improvements") or ()),
        ("Unchanged", comparison.get("unchanged") or ()),
        ("Inconclusive", comparison.get("inconclusive") or ()),
    ):
        if not items:
            continue
        lines.extend(["", f"### {title} ({len(items)})"])
        for item in items:
            if not isinstance(item, dict):
                continue
            metric_key = _esc_md_cell(item.get("metric_key") or "")
            label = str(item.get("label") or metric_key)
            detail = str(item.get("detail") or "").strip()
            detail_chunk = f" — {detail}" if detail else ""
            lines.append(f"- **{label}** (`{metric_key}`){detail_chunk}")

    cfg_changes = comparison.get("config_changes") or ()
    if cfg_changes:
        lines.extend(["", f"### Configuration Changes ({len(cfg_changes)})"])
        for d in cfg_changes:
            if not isinstance(d, dict):
                continue
            label = str(d.get("label") or d.get("metric") or "")
            metric = _esc_md_cell(d.get("metric") or "")
            summary = str(d.get("summary") or "").strip()
            lines.append(f"- **{label}** (`{metric}`): {summary}")
    return lines


def render_markdown_report(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | dict[str, Any] | None = None,
    *,
    redact: bool = True,
    username: str | None = None,
    computer_name: str | None = None,
    strict_ipv4: bool = False,
    fix_verification: dict[str, Any] | None = None,
    checkpoint_comparison: dict[str, Any] | None = None,
) -> str:
    """Render a structured, readable local Markdown diagnostic report (redacted by default)."""
    if redact:
        safe_snapshot = redact_payload(
            snapshot,
            username=username,
            computer_name=computer_name,
            strict_ipv4=strict_ipv4,
        )
        raw_analysis = _normalize_analysis(analysis)
        analysis_dict = (
            redact_payload(
                raw_analysis,
                username=username,
                computer_name=computer_name,
                strict_ipv4=strict_ipv4,
            )
            if raw_analysis is not None
            else None
        )
        safe_notes = [
            redact_text(
                str(n),
                username=username,
                computer_name=computer_name,
                redact_ipv4=True,
            )
            for n in notes
        ]
        safe_fix_verification = (
            redact_payload(
                fix_verification,
                username=username,
                computer_name=computer_name,
                strict_ipv4=strict_ipv4,
            )
            if fix_verification is not None
            else None
        )
        safe_checkpoint_comparison = (
            redact_payload(
                checkpoint_comparison,
                username=username,
                computer_name=computer_name,
                strict_ipv4=True,
            )
            if checkpoint_comparison is not None
            else None
        )
    else:
        safe_snapshot = snapshot
        analysis_dict = _normalize_analysis(analysis)
        safe_notes = [str(n) for n in notes]
        safe_fix_verification = fix_verification
        safe_checkpoint_comparison = checkpoint_comparison

    collectors_list = safe_snapshot["collectors"]
    has_perm_denied = _has_permission_denied_metrics(collectors_list)

    if analysis_dict is not None:
        cov = analysis_dict["coverage"]
        coverage_line = (
            f"`{cov['collectors_completed']}/{cov['collectors_total']}` collectors completed · "
            f"`{cov['metrics_available']}/{cov['metrics_total']}` metrics available"
        )
    else:
        total_metrics = sum(len(c["metrics"]) for c in collectors_list)
        available_metrics = sum(
            1
            for c in collectors_list
            for m in c["metrics"]
            if m["status"] in ("healthy", "warning", "critical")
        )
        completed_collectors = sum(
            1 for c in collectors_list if c["status"] in ("ok", "partial")
        )
        coverage_line = (
            f"`{completed_collectors}/{len(collectors_list)}` collectors completed · "
            f"`{available_metrics}/{total_metrics}` metrics available"
        )

    collected_display = format_display_timestamp(safe_snapshot.get("collected_at"))
    total_duration_ms = _snapshot_total_duration_ms(safe_snapshot)
    lines = [
        f"# win-sentinel Audit Report (`{safe_snapshot['mode']}`)",
        "",
        f"- **Collected:** {collected_display}",
        f"- **Scan:** `{_format_duration_ms(total_duration_ms)}`",
        f"- **Schema Version:** `{safe_snapshot['schema_version']}`",
        f"- **Collection Coverage:** {coverage_line}",
    ]
    for note in safe_notes:
        lines.append(f"- **Note:** {note}")

    if safe_fix_verification is not None:
        lines.extend(_render_fix_verification_markdown(safe_fix_verification))
    if safe_checkpoint_comparison is not None:
        lines.extend(_render_checkpoint_comparison_markdown(safe_checkpoint_comparison))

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
        if unavail_domains or has_perm_denied:
            lines.extend(["", "### Expected Coverage Limitations"])
            for dom in unavail_domains:
                lines.append(f"- {dom}")
            if has_perm_denied:
                lines.append(f"> {_ADMIN_UNLOCK_TIP}")

        baseline_status = analysis_dict.get("baseline_status", "no_baseline")
        if safe_snapshot["mode"] == "run" or baseline_status != "no_baseline":
            lines.extend(["", f"## Configuration Drift Observations (`{baseline_status}`)"])
            baseline_note_display = _format_embedded_timestamps(
                str(analysis_dict.get("baseline_note", "")),
                include_utc=True,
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
        suppressed = analysis_dict.get("suppressed_cooldown_alerts", [])
        if active_alerts:
            lines.extend(_render_alert_bullets(active_alerts))
        else:
            empty_level, empty_msg = _active_alerts_empty_summary(
                suppressed,
                health_status=str(health.get("status") or ""),
                stability_status=str(stability.get("status") or ""),
            )
            if empty_level != "ok" and empty_msg:
                lines.append(f"> **Attention:** {empty_msg}")
            else:
                lines.append("_No active alerts triggered._")

        if suppressed:
            lines.extend(["", "## Suppressed Cooldown Alerts (7-Day Window)"])
            lines.extend(_render_alert_bullets(suppressed, show_cooldown=True))

        resolved = analysis_dict.get("resolved_alerts", [])
        if resolved:
            lines.extend(["", "## Resolved Alerts"])
            lines.extend(_render_alert_bullets(resolved))
    elif has_perm_denied:
        lines.extend(["", "### Expected Coverage Limitations", f"> {_ADMIN_UNLOCK_TIP}"])

    lines.extend(["", "## Technical Diagnostics"])
    collectors_with_stats = [(c, _collector_stats(c)) for c in collectors_list]
    ordered_collectors = [
        *[pair for pair in collectors_with_stats if pair[1]["has_issues"]],
        *[pair for pair in collectors_with_stats if not pair[1]["has_issues"]],
    ]

    for collector, stats in ordered_collectors:
        mod_name = collector["module"]
        table_lines = [
            "| Metric | Value | Status | Source | Notes |",
            "| --- | --- | --- | --- | --- |",
        ]
        for metric in collector["metrics"]:
            val_str = _esc_md_cell(_format_metric_value(metric["value"], metric["unit"]))
            reason = _esc_md_cell(_format_embedded_timestamps(str(metric["reason"])))
            name_cell = _esc_md_cell(metric["name"])
            status_cell = _esc_md_cell(metric["status"])
            source_cell = _esc_md_cell(metric["source"])
            table_lines.append(
                f"| `{name_cell}` | {val_str} | `{status_cell}` | `{source_cell}` | {reason} |"
            )

        extra_lines: list[str] = []
        if analysis_dict is None:
            if collector["alerts"]:
                extra_lines.extend(["", "#### Alerts"])
                extra_lines.extend(_render_alert_bullets(collector["alerts"]))
            else:
                extra_lines.extend(["", "_No alerts triggered._"])

        if stats["expected_limitations"]:
            extra_lines.extend(["", "#### Expected Coverage Limitations"])
            for lim in stats["expected_limitations"]:
                extra_lines.append(f"- {lim}")

        if stats["unexpected_errors"]:
            extra_lines.extend(["", "### Collection Errors"])
            for err in stats["unexpected_errors"]:
                extra_lines.append(f"- {err}")

        if stats["has_issues"]:
            lines.extend(
                [
                    "",
                    f"### Collector: `{mod_name}` — {stats['summary_text']}",
                    "",
                    *table_lines,
                    *extra_lines,
                ]
            )
        else:
            lines.extend(
                [
                    "",
                    "<details>",
                    f"<summary><code>{_esc(mod_name)}</code> — {_esc(stats['summary_text'])}</summary>",
                    "",
                    *table_lines,
                    *extra_lines,
                    "",
                    "</details>",
                ]
            )

    return "\n".join(lines)


_HTML_DARK_VARS = """
  --bg: #121417;
  --surface: #181b20;
  --surface-alt: #1e2229;
  --border: #2b313b;
  --border-strong: #3a424f;
  --text: #e6e8ec;
  --muted: #9aa3b2;
  --accent: #7aa2f7;
  --accent-soft: rgba(122, 162, 247, 0.12);
  --ok-bg: rgba(34, 197, 94, 0.12);
  --ok-fg: #86efac;
  --ok-border: rgba(34, 197, 94, 0.35);
  --ok-accent: #22c55e;
  --warn-bg: rgba(245, 158, 11, 0.12);
  --warn-fg: #fcd34d;
  --warn-border: rgba(245, 158, 11, 0.35);
  --warn-accent: #f59e0b;
  --crit-bg: rgba(239, 68, 68, 0.13);
  --crit-fg: #fca5a5;
  --crit-border: rgba(239, 68, 68, 0.35);
  --crit-accent: #ef4444;
  --info-bg: rgba(56, 189, 248, 0.12);
  --info-fg: #7dd3fc;
  --info-border: rgba(56, 189, 248, 0.32);
  --info-accent: #38bdf8;
  --admin-yes-bg: rgba(245, 158, 11, 0.14);
  --admin-yes-fg: #f5d08a;
  --admin-yes-border: rgba(245, 158, 11, 0.35);
  --muted-bg: #242933;
  --muted-fg: #b6becb;
  --code-bg: #101318;
  --code-bar: #1a1f27;
  --code-fg: #e6e8ec;
  --inline-code-bg: #252b35;
  --callout-code-bg: rgba(255, 255, 255, 0.08);
  --row-crit-bg: rgba(239, 68, 68, 0.08);
  --row-warn-bg: rgba(245, 158, 11, 0.08);
  --shadow: 0 2px 8px rgba(0, 0, 0, 0.28);
""".strip()

_HTML_CSS = (
    """
:root {
  color-scheme: light dark;
  --bg: #f6f5f2;
  --surface: #ffffff;
  --surface-alt: #faf9f7;
  --border: #e5e2dc;
  --border-strong: #d6d3cd;
  --text: #1c1917;
  --muted: #57534e;
  --accent: #1d4ed8;
  --accent-soft: #eff6ff;
  --ok-bg: #eef7f1;
  --ok-fg: #1b5e3a;
  --ok-border: #bddfc9;
  --ok-accent: #2f855a;
  --warn-bg: #fdf6e7;
  --warn-fg: #854d0e;
  --warn-border: #ecd49a;
  --warn-accent: #c47f17;
  --crit-bg: #fdf0f0;
  --crit-fg: #991b1b;
  --crit-border: #efc1c1;
  --crit-accent: #c53030;
  --info-bg: #eef5fb;
  --info-fg: #1e4e79;
  --info-border: #c1daf0;
  --info-accent: #2b6cb0;
  --admin-yes-bg: #f4f2ee;
  --admin-yes-fg: #5c4b32;
  --admin-yes-border: #d5cbb8;
  --muted-bg: #eceae5;
  --muted-fg: #44403c;
  --code-bg: #1c1f24;
  --code-bar: #252932;
  --code-fg: #e6e8ec;
  --inline-code-bg: #efede8;
  --callout-code-bg: rgba(28, 25, 23, 0.07);
  --row-crit-bg: rgba(197, 48, 48, 0.05);
  --row-warn-bg: rgba(196, 127, 23, 0.06);
  --shadow: 0 1px 2px rgba(28, 25, 23, 0.05), 0 1px 3px rgba(28, 25, 23, 0.03);
}
:root[data-theme="light"] {
  color-scheme: light;
}
:root[data-theme="dark"] {
  color-scheme: dark;
"""
    + _HTML_DARK_VARS
    + """
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
"""
    + _HTML_DARK_VARS
    + """
  }
}
"""
    + """
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 20px 40px 20px;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; font-weight: 600; }
a:hover { text-decoration: underline; }
.container { max-width: 1120px; margin: 0 auto; }
h1, h2, h3, h4 { margin: 0 0 0.55rem 0; line-height: 1.3; letter-spacing: -0.01em; }
h1 { font-size: 1.5rem; }
h2 { font-size: 1.12rem; }
h3 { font-size: 0.98rem; margin-top: 12px; }
h4 { font-size: 0.9rem; margin-top: 12px; color: var(--muted); }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
}
.hero { border-left: 5px solid var(--border-strong); }
.hero-ok { border-left-color: var(--ok-accent); }
.hero-warn { border-left-color: var(--warn-accent); }
.hero-crit { border-left-color: var(--crit-accent); }
.vf-banner { border-left: 5px solid var(--info-accent); }
.vf-ok { border-left-color: var(--ok-accent); background: linear-gradient(90deg, var(--ok-bg), var(--surface) 45%); }
.vf-warn { border-left-color: var(--warn-accent); background: linear-gradient(90deg, var(--warn-bg), var(--surface) 45%); }
.vf-info { border-left-color: var(--info-accent); background: linear-gradient(90deg, var(--info-bg), var(--surface) 45%); }
.vf-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px; margin-bottom: 6px; }
.vf-meta { font-size: 0.84rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 6px 12px; margin-bottom: 8px; }
.vf-counts { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0; }
.vf-list { margin: 6px 0 0 0; padding-left: 18px; font-size: 0.88rem; }
.vf-list li { margin-bottom: 4px; overflow-wrap: anywhere; }
.sparkline-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 12px;
  margin-top: 10px;
}
.spark-card {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}
.spark-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.spark-title { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 700; }
.spark-val { font-size: 1rem; font-weight: 700; color: var(--text); }
.spark-svg { width: 100%; height: 56px; display: block; color: var(--accent); }
.spark-svg.spark-ok { color: var(--ok-accent); }
.spark-svg.spark-warn { color: var(--warn-accent); }
.spark-sub { font-size: 0.78rem; color: var(--muted); display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.hero-header { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px; }
.hero-meta { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; font-size: 0.85rem; color: var(--muted); margin-top: 10px; }
.hero-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 12px; }
.tool-btn {
  appearance: none;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
  color: var(--text);
  border-radius: 8px;
  padding: 5px 12px;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}
.tool-btn:hover { background: var(--accent-soft); border-color: var(--accent); }
.tool-btn.active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--accent);
}
.tool-btn.copied {
  background: var(--ok-bg);
  border-color: var(--ok-border);
  color: var(--ok-fg);
}
.metric-label { font-weight: 600; color: var(--text); }
.metric-key { margin-top: 2px; font-size: 0.78rem; color: var(--muted); }
body:not(.dev-mode) .dev-only,
body:not(.dev-mode) .dev-only-inline,
body:not(.dev-mode) col.col-source,
body:not(.dev-mode) th.col-source,
body:not(.dev-mode) td.col-source {
  display: none;
}
body.dev-mode .dev-only { display: block; }
body.dev-mode .dev-only-inline { display: inline; }
.exec-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.exec-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.exec-label { font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); font-weight: 700; }
.exec-val { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-weight: 700; font-size: 1rem; }
.exec-sub { font-size: 0.82rem; color: var(--muted); overflow-wrap: anywhere; }
.banner {
  background: var(--info-bg);
  color: var(--info-fg);
  border: 1px solid var(--info-border);
  border-radius: 10px;
  padding: 12px 15px;
  margin-top: 14px;
  font-size: 0.88rem;
  line-height: 1.5;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.kpi-tile {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  box-shadow: var(--shadow);
}
.kpi-label { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 700; }
.kpi-value { font-size: 1.08rem; font-weight: 700; margin: 5px 0 3px 0; }
.kpi-sub { font-size: 0.8rem; color: var(--muted); }
.action-list { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; min-width: 0; }
.alert-card {
  border: 1px solid var(--border);
  border-left: 4px solid var(--border-strong);
  border-radius: 10px;
  padding: 14px 16px;
  background: var(--surface-alt);
  min-width: 0;
}
.alert-crit { border-left-color: var(--crit-accent); }
.alert-warn { border-left-color: var(--warn-accent); }
.alert-info { border-left-color: var(--info-accent); }
.alert-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px 12px;
  margin-bottom: 6px;
  min-width: 0;
}
.alert-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.alert-summary { font-size: 0.98rem; color: var(--text); }
.alert-summary-note { color: var(--muted); font-weight: 500; font-size: 0.9em; }
.alert-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.alert-meta {
  font-size: 0.84rem;
  color: var(--muted);
  display: flex;
  flex-wrap: wrap;
  gap: 4px 8px;
  align-items: baseline;
  margin-bottom: 6px;
  overflow-wrap: anywhere;
}
.alert-cooldown {
  font-size: 0.83rem;
  color: var(--muted);
  margin-bottom: 8px;
}
.alert-hint {
  margin-top: 8px;
  font-size: 0.9rem;
  padding: 9px 12px;
  border-radius: 8px;
  background: var(--surface);
  border: 1px solid var(--border);
}
.alert-context {
  margin-top: 8px;
  font-size: 0.82rem;
  color: var(--muted);
}
.playbook {
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px solid var(--border);
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
  min-width: 0;
}
.playbook-steps-title {
  font-size: 0.8rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  font-weight: 700;
}
.playbook-steps {
  margin: 0;
  padding: 0;
  list-style: none;
  counter-reset: step-counter;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
  min-width: 0;
}
.playbook-steps > li {
  counter-increment: step-counter;
  position: relative;
  padding-left: 34px;
  min-width: 0;
}
.playbook-steps > li::before {
  content: counter(step-counter);
  position: absolute;
  left: 0;
  top: 1px;
  width: 24px;
  height: 24px;
  border-radius: 999px;
  background: var(--muted-bg);
  color: var(--text);
  font-size: 0.78rem;
  font-weight: 700;
  display: flex;
  align-items: center;
  justify-content: center;
}
.step-text { font-size: 0.9rem; overflow-wrap: anywhere; }
.nav-action {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 10px;
  margin-top: 8px;
}
.nav-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 12px;
  border-radius: 7px;
  border: 1px solid var(--accent);
  background: var(--accent-soft);
  color: var(--accent);
  font-size: 0.82rem;
  font-weight: 600;
  text-decoration: none;
  line-height: 1.3;
  transition: background 0.15s ease, color 0.15s ease;
}
.nav-btn:hover {
  background: var(--accent);
  color: #ffffff;
  text-decoration: none;
}
.nav-meta {
  font-size: 0.8rem;
  color: var(--muted);
  overflow-wrap: anywhere;
}
.code-block {
  margin-top: 6px;
  border-radius: 8px;
  overflow: hidden;
  border: 1px solid var(--border-strong);
  background: var(--code-bg);
  color: var(--code-fg);
  min-width: 0;
  max-width: 100%;
}
.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 5px 10px;
  background: var(--code-bar);
  border-bottom: 1px solid rgba(148, 163, 184, 0.2);
  min-width: 0;
  max-width: 100%;
}
.code-lang {
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: #94a3b8;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-weight: 600;
}
.copy-btn {
  appearance: none;
  border: 1px solid rgba(154, 163, 178, 0.35);
  background: rgba(255, 255, 255, 0.06);
  color: #e6e8ec;
  border-radius: 6px;
  padding: 3px 10px;
  font-size: 0.75rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.copy-btn:hover { background: rgba(255, 255, 255, 0.13); border-color: rgba(154, 163, 178, 0.55); }
.copy-btn.copied {
  background: rgba(34, 197, 94, 0.22);
  border-color: rgba(34, 197, 94, 0.55);
  color: #bbf7d0;
}
.code-block pre {
  margin: 0;
  padding: 10px 12px;
  overflow-x: auto;
  max-width: 100%;
  font-size: 0.84rem;
  line-height: 1.5;
}
.code-block pre code {
  background: transparent;
  padding: 0;
  color: inherit;
  font-size: inherit;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.callout {
  border-radius: 8px;
  padding: 10px 13px;
  font-size: 0.87rem;
  border: 1px solid var(--border);
  border-left-width: 4px;
}
.callout-title {
  font-size: 0.76rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  font-weight: 700;
  margin-bottom: 2px;
}
.callout-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: var(--warn-border);
  border-left-color: var(--warn-accent);
}
.callout-verify {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-color: var(--ok-border);
  border-left-color: var(--ok-accent);
}
.empty-state {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border: 1px solid var(--ok-border);
  border-radius: 8px;
  padding: 12px 14px;
  font-weight: 500;
}
.empty-state-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border: 1px solid var(--warn-border);
  border-radius: 8px;
  padding: 12px 14px;
  font-weight: 500;
}
.empty-state-crit {
  background: var(--crit-bg);
  color: var(--crit-fg);
  border: 1px solid var(--crit-border);
  border-radius: 8px;
  padding: 12px 14px;
  font-weight: 500;
}
.empty-state-crit a, .empty-state-warn a {
  color: inherit;
  text-decoration: underline;
  margin-left: 6px;
}
.diag-bar {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 12px;
  margin-top: 10px;
}
.diag-box {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  font-size: 0.88rem;
}
.limits-box {
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  font-size: 0.86rem;
}
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 700;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  white-space: nowrap;
}
.badge-lg { font-size: 0.9rem; padding: 5px 13px; }
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); border: 1px solid var(--ok-border); }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-border); }
.badge-crit { background: var(--crit-bg); color: var(--crit-fg); border: 1px solid var(--crit-border); }
.badge-info { background: var(--info-bg); color: var(--info-fg); border: 1px solid var(--info-border); }
.badge-admin-yes { background: var(--admin-yes-bg); color: var(--admin-yes-fg); border: 1px solid var(--admin-yes-border); }
.badge-admin-no { background: var(--muted-bg); color: var(--muted-fg); border: 1px solid var(--border); }
.badge-muted { background: var(--muted-bg); color: var(--muted-fg); border: 1px solid var(--border); }
details.accordion { padding: 0; overflow: hidden; }
details.accordion-crit { border-color: var(--crit-border); }
details.accordion-issue { border-color: var(--warn-border); }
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
.accordion-body { padding: 14px 18px 18px 18px; }
.table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
  table-layout: fixed;
}
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  overflow-wrap: anywhere;
  word-break: break-word;
}
th {
  color: var(--muted);
  font-weight: 700;
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
col.col-metric { width: 27%; }
col.col-value { width: 15%; }
col.col-status { width: 10%; }
col.col-source { width: 17%; }
col.col-notes { width: 31%; }
tr.row-crit { background: var(--row-crit-bg); }
tr.row-warn { background: var(--row-warn-bg); }
code {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 0.85em;
  background: var(--inline-code-bg);
  padding: 1px 5px;
  border-radius: 4px;
}
.callout code { background: var(--callout-code-bg); }
.muted { color: var(--muted); }
.section-heading { margin: 20px 0 10px 0; font-size: 1.08rem; }
ul { margin: 8px 0; padding-left: 20px; }
@media (max-width: 900px) {
  .exec-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 640px) {
  body { padding: 12px; }
  .card { padding: 14px; }
  .exec-grid { grid-template-columns: 1fr; }
  table { table-layout: auto; min-width: 540px; }
}
@media print {
  body { background: #ffffff; color: #000000; padding: 0; }
  .card, .kpi-tile, .exec-card { box-shadow: none; break-inside: avoid; }
  details.accordion { break-inside: avoid; }
  .copy-btn, .hero-actions { display: none; }
}
"""
)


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
        return f"{total_ms / 1000.0:.2f} s"
    return f"{total_ms} ms"


def _snapshot_total_duration_ms(snapshot: dict[str, Any]) -> int:
    """Return accurate total wall-clock scan duration in ms, including shared PowerShell batch time."""
    raw_scan = snapshot.get("scan_duration_ms")
    if isinstance(raw_scan, (int, float)) and not isinstance(raw_scan, bool) and raw_scan >= 0:
        return int(raw_scan)
    collectors_list = snapshot.get("collectors", [])
    collector_sum = sum(
        int(c.get("duration_ms") or 0)
        for c in collectors_list
        if isinstance(c, dict)
    )
    raw_batch = snapshot.get("batch_duration_ms")
    if isinstance(raw_batch, (int, float)) and not isinstance(raw_batch, bool) and raw_batch > 0:
        return collector_sum + int(raw_batch)
    batch_timings = snapshot.get("batch_timings")
    if isinstance(batch_timings, dict) and batch_timings:
        timings_sum = sum(
            int(v)
            for v in batch_timings.values()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
        )
        return collector_sum + timings_sum
    return collector_sum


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
        if rtp_m["value"]:
            sec_val = "Defender ON"
            sec_cls = "badge-ok"
        elif rtp_m.get("status") == "healthy":
            sec_val = "3rd-Party AV"
            sec_cls = "badge-ok"
        else:
            sec_val = "Defender OFF"
            sec_cls = "badge-crit"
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


def _render_nav_actions_html(
    text: str,
    *,
    existing_command: str = "",
    include_tool_blocks: bool = True,
) -> tuple[str, bool]:
    """Render allowlisted clickable ms-settings: links and copyable Win+R tool blocks for HTML."""
    parts: list[str] = []
    has_copy = False

    for target in extract_allowlisted_settings_targets(text):
        menu_html = _esc(target.menu_path).replace(" -&gt; ", " &rarr; ")
        parts.append(
            '<div class="nav-action">'
            f'<a class="nav-btn" href="{_esc(target.uri)}">{_esc(target.label)}</a>'
            f'<span class="nav-meta">{menu_html} &middot; '
            f'Press <code>Win + R</code>, paste <code>{_esc(target.run_command)}</code></span>'
            "</div>"
        )

    if include_tool_blocks:
        existing_low = existing_command.strip().lower()
        for tool in extract_system_tools(text):
            if existing_low and tool.command.lower() in existing_low:
                continue
            has_copy = True
            parts.append(
                '<div class="code-block">'
                '<div class="code-bar">'
                f'<span class="code-lang">{_esc(tool.language)} &middot; {_esc(tool.name)}</span>'
                '<button type="button" class="copy-btn" data-label="Copy" aria-label="Copy command">Copy</button>'
                "</div>"
                f"<pre><code>{_esc(tool.command)}</code></pre>"
                "</div>"
            )

    return "".join(parts), has_copy


def _render_playbook_html(playbook: dict[str, Any]) -> tuple[str, bool]:
    """Render a structured fix playbook as an offline-safe HTML action card block."""
    parts: list[str] = ['<div class="playbook">']
    has_copy_btn = False

    warning = str(playbook.get("warning") or "").strip()
    if warning:
        warn_nav_html, warn_copy = _render_nav_actions_html(warning)
        has_copy_btn = has_copy_btn or warn_copy
        parts.append(
            '<div class="callout callout-warn">'
            '<div class="callout-title">Warning</div>'
            f"<div>{_format_inline_rich_html(warning)}{warn_nav_html}</div>"
            "</div>"
        )

    raw_steps = playbook.get("steps") or []
    step_items: list[str] = []
    for step in raw_steps:
        if not isinstance(step, dict):
            continue
        instruction = str(step.get("instruction") or "").strip()
        if not instruction:
            continue
        command = str(step.get("command") or "").strip()
        step_nav_html, step_nav_copy = _render_nav_actions_html(
            instruction,
            existing_command=command,
        )
        has_copy_btn = has_copy_btn or step_nav_copy
        li_parts = [f'<div class="step-text">{_format_inline_rich_html(instruction)}</div>']
        if step_nav_html:
            li_parts.append(step_nav_html)
        if command:
            has_copy_btn = True
            lang = str(step.get("language") or "").strip() or "shell"
            li_parts.append(
                '<div class="code-block">'
                '<div class="code-bar">'
                f'<span class="code-lang">{_esc(lang)}</span>'
                '<button type="button" class="copy-btn" data-label="Copy" aria-label="Copy command">Copy</button>'
                "</div>"
                f"<pre><code>{_esc(command)}</code></pre>"
                "</div>"
            )
        step_items.append(f"<li>{''.join(li_parts)}</li>")

    if step_items:
        parts.append('<div class="playbook-steps-title">Fix Steps</div>')
        parts.append(f'<ol class="playbook-steps">{"".join(step_items)}</ol>')

    verify = str(playbook.get("verify") or "").strip()
    if verify:
        verify_nav_html, verify_copy = _render_nav_actions_html(verify)
        has_copy_btn = has_copy_btn or verify_copy
        parts.append(
            '<div class="callout callout-verify">'
            '<div class="callout-title">Verify</div>'
            f"<div>{_format_inline_rich_html(verify)}{verify_nav_html}</div>"
            "</div>"
        )

    parts.append("</div>")
    return "\n".join(parts), has_copy_btn


_SUMMARY_QUALIFIER_MARKERS: tuple[str, ...] = (
    "succeeded",
    "resolved",
    "recovered",
    "after last failure",
    "retrying",
    "cooldown",
    "advisory",
)


def _format_alert_summary_html(summary_text: str) -> str:
    """Render an alert summary with any trailing parenthetical recovery/status qualifier muted."""
    cleaned = summary_text.strip()
    if cleaned.endswith(")"):
        depth = 0
        open_idx = -1
        for idx in range(len(cleaned) - 1, -1, -1):
            ch = cleaned[idx]
            if ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    open_idx = idx
                    break
        if open_idx > 0:
            main_part = cleaned[:open_idx].rstrip()
            note_part = cleaned[open_idx:].strip()
            note_low = note_part.lower()
            if main_part and any(marker in note_low for marker in _SUMMARY_QUALIFIER_MARKERS):
                return (
                    f'<strong class="alert-summary">{_esc(main_part)}</strong> '
                    f'<span class="alert-summary-note">{_esc(note_part)}</span>'
                )
    return f'<strong class="alert-summary">{_esc(summary_text)}</strong>'


def _render_html_alerts(
    alerts: Sequence[dict[str, Any]],
    *,
    show_cooldown: bool = False,
) -> tuple[str, bool]:
    if not alerts:
        return '<p class="muted">No items in this section.</p>', False
    has_copy_buttons = False
    items: list[str] = ['<div class="action-list">']
    for alert in _sort_alerts_by_severity(alerts):
        sev = str(alert.get("severity") or "info").lower()
        card_sev_cls = "alert-crit" if sev == "critical" else ("alert-warn" if sev == "warning" else "alert-info")
        esc_note = ""
        if alert.get("escalated_from"):
            esc_note = f' <span class="badge badge-crit">ESCALATED from {_esc(alert["escalated_from"])}</span>'
        evidence_text = _format_embedded_timestamps(str(alert.get("evidence", "")))
        summary_text = _format_embedded_timestamps(str(alert.get("summary", "")))
        playbook = _resolve_alert_playbook(alert)

        badge_chips: list[str] = []
        if playbook is not None:
            req_admin = bool(playbook.get("requires_admin"))
            admin_cls = "badge-admin-yes" if req_admin else "badge-admin-no"
            admin_txt = "Requires Admin: Yes" if req_admin else "Requires Admin: No"
            badge_chips.append(f'<span class="badge {admin_cls}">{admin_txt}</span>')

        meta_parts: list[str] = [f'<code>{_esc(alert.get("alert_id", ""))}</code>']
        if alert.get("category"):
            meta_parts.append(f'<span>{_esc(alert.get("category", ""))}</span>')
        if alert.get("blast_radius"):
            meta_parts.append(f'<span>{_esc(alert.get("blast_radius", ""))}</span>')
        meta_parts.append(f"<span><strong>Evidence:</strong> {_esc(evidence_text)}</span>")

        items.append(f'<article class="alert-card {card_sev_cls}">')
        items.append('<div class="alert-head">')
        items.append(
            '<div class="alert-title-row">'
            f'<span class="badge {_badge_class(sev)}">{_esc(_pill_label(sev))}</span>'
            f"{_format_alert_summary_html(summary_text)}"
            f"{esc_note}"
            "</div>"
        )
        if badge_chips:
            items.append(f'<div class="alert-badges">{"".join(badge_chips)}</div>')
        items.append("</div>")
        items.append(
            '<div class="alert-meta">'
            + "<span>&middot;</span>".join(meta_parts)
            + "</div>"
        )
        if show_cooldown and alert.get("cooldown_reason"):
            cd_text = _format_embedded_timestamps(str(alert["cooldown_reason"]))
            items.append(f'<div class="alert-cooldown"><strong>Cooldown:</strong> {_esc(cd_text)}</div>')

        if playbook is not None:
            pb_html, pb_has_copy = _render_playbook_html(playbook)
            has_copy_buttons = has_copy_buttons or pb_has_copy
            items.append(pb_html)
        else:
            hint_raw = str(alert.get("fix_hint", ""))
            hint_nav_html, hint_has_copy = _render_nav_actions_html(hint_raw)
            has_copy_buttons = has_copy_buttons or hint_has_copy
            items.append(
                f'<div class="alert-hint"><strong>Next step:</strong> '
                f"{_format_inline_code_html(hint_raw)}{hint_nav_html}</div>"
            )

        explanation = str(alert.get("fix_explanation") or "").strip()
        if explanation and not _is_explanation_redundant(explanation, playbook):
            items.append(f'<div class="alert-context">Context: {_esc(explanation)}</div>')
        items.append("</article>")
    items.append("</div>")
    return "\n".join(items), has_copy_buttons


def _build_executive_summary_cards(
    snapshot: dict[str, Any],
    analysis_dict: dict[str, Any] | None,
) -> list[tuple[str, str, str, str]]:
    """Return 4 executive summary cards: `(label, badge_text, badge_cls, subtext)` for Health, Stability, Coverage, Drift."""
    collectors_list = snapshot.get("collectors", [])
    if analysis_dict is not None:
        health = analysis_dict.get("health", {})
        h_st = str(health.get("status") or "insufficient_data")
        h_reasons = [str(r) for r in health.get("reasons", [])]
        h_sub = h_reasons[0] if h_reasons else "All core hardware & protection checks healthy"

        stab = analysis_dict.get("stability", {})
        s_st = str(stab.get("status") or "insufficient_data")
        s_reasons = [str(r) for r in stab.get("reasons", [])]
        s_pts = int(stab.get("penalty_points") or 0)
        if s_reasons:
            s_sub = s_reasons[0]
        elif s_pts > 0:
            s_sub = f"7-day penalty: {s_pts} pts"
        else:
            s_sub = "No recent 7-day stability events"

        cov = analysis_dict.get("coverage", {})
        c_done = int(cov.get("collectors_completed") or 0)
        c_tot = int(cov.get("collectors_total") or 0)
        m_avail = int(cov.get("metrics_available") or 0)
        m_tot = int(cov.get("metrics_total") or 0)
        cov_val = f"{c_done}/{c_tot} collectors"
        cov_cls = "badge-ok" if c_done == c_tot and m_avail == m_tot else ("badge-info" if c_done == c_tot else "badge-warn")
        unavail_doms = [str(d) for d in cov.get("unavailable_domains", [])]
        cov_sub = f"{m_avail}/{m_tot} metrics available" + (
            f" · {len(unavail_doms)} limited" if unavail_doms else ""
        )

        drifts = analysis_dict.get("config_drift", [])
        b_status = str(analysis_dict.get("baseline_status") or "no_baseline")
        if drifts:
            d_val = f"{len(drifts)} change" if len(drifts) == 1 else f"{len(drifts)} changes"
            d_cls = "badge-warn"
            d_sub = str(drifts[0].get("label") or "Config changed vs baseline")
        elif b_status == "compared":
            d_val = "No Drift"
            d_cls = "badge-ok"
            d_sub = "Matches saved baseline"
        else:
            d_val = b_status.replace("_", " ").title()
            d_cls = "badge-muted"
            d_sub = "Baseline comparison status"
    else:
        total_m = sum(len(c.get("metrics", [])) for c in collectors_list)
        avail_m = sum(
            1
            for c in collectors_list
            for m in c.get("metrics", [])
            if str(m.get("status") or "") in ("healthy", "warning", "critical")
        )
        done_c = sum(1 for c in collectors_list if str(c.get("status") or "") in ("ok", "partial"))
        h_st, h_sub = "N/A", "Snapshot without full analysis"
        s_st, s_sub = "N/A", "Snapshot without full analysis"
        cov_val, cov_cls, cov_sub = f"{done_c}/{len(collectors_list)} collectors", "badge-info", f"{avail_m}/{total_m} metrics available"
        d_val, d_cls, d_sub = "No Baseline", "badge-muted", "Run --init to capture baseline"

    return [
        ("Health", h_st.replace("_", " ").title(), _badge_class(h_st), h_sub),
        ("Stability", s_st.replace("_", " ").title(), _badge_class(s_st), s_sub),
        ("Coverage", cov_val, cov_cls, cov_sub),
        ("Drift", d_val, d_cls, d_sub),
    ]


_VF_STATUS_STYLES: dict[str, tuple[str, str, str]] = {
    "verified_fixed": ("vf-ok", "badge-ok", "Verified Fixed"),
    "no_issues": ("vf-ok", "badge-ok", "All Clear"),
    "no_previous_snapshot": ("vf-info", "badge-info", "No Previous Snapshot"),
    "partially_fixed": ("vf-warn", "badge-warn", "Partially Fixed"),
    "inconclusive": ("vf-warn", "badge-warn", "Inconclusive"),
    "unchanged_issues": ("vf-warn", "badge-warn", "Issues Persist"),
    "regressed": ("vf-warn", "badge-crit", "New or Regressed Issues"),
}

_SPARKLINE_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    ("storage.volume.c.free_gb", "C: Drive Free Space", "GB", True),
    ("hardware.battery.health_percent", "Battery Health %", "%", True),
    ("startup.user_installed.count", "User-Installed Startup Apps", "apps", False),
)


def _render_fix_verification_html(fix_verification: dict[str, Any]) -> str:
    """Render a prominent Fix Verification confirmation card below the Hero."""
    status = str(fix_verification.get("status") or "unknown").strip().lower()
    variant_cls, badge_cls, status_label = _VF_STATUS_STYLES.get(
        status,
        ("vf-warn", "badge-warn", status.replace("_", " ").title() or "Unknown"),
    )
    headline = str(fix_verification.get("headline") or "").strip()
    message = str(fix_verification.get("message") or "").strip()
    prev_ts = fix_verification.get("previous_timestamp")
    curr_ts = fix_verification.get("current_timestamp")
    prev_verdict = fix_verification.get("previous_verdict")
    curr_verdict = fix_verification.get("current_verdict")
    counts = fix_verification.get("counts") or {}

    parts: list[str] = [
        f'<section class="card vf-banner {variant_cls}" aria-label="Fix Verification">',
        '<div class="vf-head">',
        f'<h2>Fix Verification</h2><span class="badge {badge_cls}">{_esc(status_label)}</span>',
        "</div>",
    ]
    if headline:
        parts.append(f'<p style="margin:0 0 6px 0;font-weight:600;">{_esc(headline)}</p>')
    if message:
        parts.append(f'<p class="muted" style="margin:0 0 8px 0;">{_esc(message)}</p>')

    meta_bits: list[str] = []
    if prev_ts:
        meta_bits.append(
            f"<span>Compared: <strong>{_esc(format_local_short_timestamp(str(prev_ts)))}</strong> "
            f"&rarr; <strong>{_esc(format_local_short_timestamp(str(curr_ts or '')))}</strong></span>"
        )
    if prev_verdict and curr_verdict:
        if prev_verdict != curr_verdict:
            meta_bits.append(
                f"<span>Verdict: <code>{_esc(prev_verdict)}</code> &rarr; <code>{_esc(curr_verdict)}</code></span>"
            )
        else:
            meta_bits.append(f"<span>Verdict: <code>{_esc(curr_verdict)}</code> (unchanged)</span>")
    elif curr_verdict:
        meta_bits.append(f"<span>Current Verdict: <code>{_esc(curr_verdict)}</code></span>")
    if meta_bits:
        parts.append(f'<div class="vf-meta">{"".join(meta_bits)}</div>')

    if status != "no_previous_snapshot":
        c_res = int(counts.get("resolved") or 0)
        c_imp = int(counts.get("improved") or 0)
        c_per = int(counts.get("persistent") or 0)
        c_reg = int(counts.get("new_or_regressed") or 0)
        c_inc = int(counts.get("inconclusive") or 0)
        parts.append(
            '<div class="vf-counts">'
            f'<span class="badge {"badge-ok" if c_res > 0 else "badge-muted"}">Resolved: {c_res}</span>'
            f'<span class="badge {"badge-ok" if c_imp > 0 else "badge-muted"}">Improved: {c_imp}</span>'
            f'<span class="badge {"badge-warn" if c_per > 0 else "badge-muted"}">Persistent: {c_per}</span>'
            f'<span class="badge {"badge-crit" if c_reg > 0 else "badge-muted"}">New/Regressed: {c_reg}</span>'
            f'<span class="badge {"badge-warn" if c_inc > 0 else "badge-muted"}">Inconclusive: {c_inc}</span>'
            "</div>"
        )

    buckets = (
        ("Resolved", fix_verification.get("resolved") or ()),
        ("Improved", fix_verification.get("improved") or ()),
        ("New / Regressed", fix_verification.get("new_or_regressed") or ()),
        ("Persistent", fix_verification.get("persistent") or ()),
        ("Inconclusive (Not Marked Resolved)", fix_verification.get("inconclusive") or ()),
    )
    for title, items in buckets:
        if not items:
            continue
        parts.append(f"<h3>{_esc(title)} ({len(items)})</h3>")
        parts.append('<ul class="vf-list">')
        for item in items:
            if not isinstance(item, dict):
                continue
            metric_key = str(item.get("metric_key") or "")
            label = str(item.get("label") or metric_key)
            prev_sev = str(item.get("previous_severity") or "none")
            curr_sev = str(item.get("current_severity") or "unknown")
            prev_val = item.get("previous_value")
            curr_val = item.get("current_value")
            val_html = ""
            if prev_val is not None or curr_val is not None:
                left = "—" if prev_val is None else str(prev_val)
                right = "—" if curr_val is None else str(curr_val)
                val_html = f" ({_esc(left)} &rarr; {_esc(right)})"
            detail = str(item.get("detail") or "").strip()
            detail_html = f" &mdash; {_esc(detail)}" if detail else ""
            key_html = f' <code class="dev-only-inline">{_esc(metric_key)}</code>' if metric_key else ""
            parts.append(
                f"<li><strong>{_esc(label)}</strong>{key_html}: "
                f"<code>{_esc(prev_sev)}</code> &rarr; <code>{_esc(curr_sev)}</code>"
                f"{val_html}{detail_html}</li>"
            )
        parts.append("</ul>")

    parts.append("</section>")
    return "\n".join(parts)


def _format_spark_num(val: float, unit: str) -> str:
    if unit == "apps":
        return str(int(round(val)))
    if unit == "%":
        return f"{val:.1f}%"
    return f"{val:.1f} {unit}"


def _format_spark_delta(delta: float, unit: str) -> str:
    if abs(delta) < 0.05:
        return "0" if unit == "apps" else (f"0.0{unit}" if unit == "%" else f"0.0 {unit}")
    sign = "+" if delta > 0 else ""
    if unit == "apps":
        return f"{sign}{int(round(delta))}"
    if unit == "%":
        return f"{sign}{delta:.1f}%"
    return f"{sign}{delta:.1f} {unit}"


def _extract_numeric_series(
    snapshots: Sequence[dict[str, Any]],
    metric_name: str,
) -> list[float]:
    values: list[float] = []
    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        metrics = _index_snapshot_metrics(snap)
        metric = metrics.get(metric_name)
        if not isinstance(metric, dict):
            continue
        raw_val = metric.get("value")
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            continue
        num = float(raw_val)
        if not math.isfinite(num):
            continue
        values.append(num)
    return values


def _render_single_sparkline_card(
    metric_name: str,
    label: str,
    unit: str,
    higher_is_better: bool,
    values: Sequence[float],
) -> str:
    n = len(values)
    if n < 2:
        return ""
    width = 220.0
    height = 56.0
    pad_x = 6.0
    pad_y = 8.0
    min_v = min(values)
    max_v = max(values)
    span = max_v - min_v

    coords: list[tuple[float, float]] = []
    for idx, val in enumerate(values):
        x = pad_x + (idx / (n - 1)) * (width - 2.0 * pad_x)
        if span <= 0.0 or not math.isfinite(span):
            y = height / 2.0
        else:
            norm = (val - min_v) / span
            y = pad_y + (1.0 - norm) * (height - 2.0 * pad_y)
        if not (math.isfinite(x) and math.isfinite(y)):
            return ""
        coords.append((x, y))

    polyline_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
    first_x, _ = coords[0]
    last_x, last_y = coords[-1]
    base_y = height - 2.0
    area_pts = f"{first_x:.1f},{base_y:.1f} {polyline_pts} {last_x:.1f},{base_y:.1f}"

    first_val = values[0]
    latest_val = values[-1]
    delta = latest_val - first_val
    delta_str = _format_spark_delta(delta, unit)
    latest_str = _format_spark_num(latest_val, unit)
    first_str = _format_spark_num(first_val, unit)
    range_min = _format_spark_num(min_v, unit)
    range_max = _format_spark_num(max_v, unit)

    tone_cls = ""
    if abs(delta) >= 0.05:
        improved = delta > 0 if higher_is_better else delta < 0
        tone_cls = " spark-ok" if improved else " spark-warn"

    aria_text = (
        f"{label} trend across {n} scans: {first_str} to {latest_str} "
        f"(change {delta_str}, range {range_min} to {range_max})"
    )
    svg_html = (
        f'<svg class="spark-svg{tone_cls}" viewBox="0 0 {int(width)} {int(height)}" '
        f'width="100%" height="{int(height)}" preserveAspectRatio="none" '
        f'role="img" aria-label="{_esc(aria_text)}">'
        f'<polygon points="{area_pts}" fill="currentColor" fill-opacity="0.10" />'
        f'<polyline points="{polyline_pts}" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />'
        f'<circle cx="{last_x:.1f}" cy="{last_y:.1f}" r="3" fill="currentColor" />'
        "</svg>"
    )
    return (
        f'<div class="spark-card" data-metric="{_esc(metric_name)}">'
        '<div class="spark-head">'
        f'<span class="spark-title">{_esc(label)}</span>'
        f'<span class="spark-val">{_esc(latest_str)}</span>'
        "</div>"
        f"{svg_html}"
        '<div class="spark-sub">'
        f"<span>{n} scans &middot; &Delta; {_esc(delta_str)}</span>"
        f"<span>Range: {_esc(range_min)} &ndash; {_esc(range_max)}</span>"
        "</div>"
        "</div>"
    )


def _render_history_sparklines_html(
    history_snapshots: Sequence[dict[str, Any]] | None,
) -> str:
    """Render a compact Trends card with offline inline SVG sparklines when 2+ snapshots exist."""
    if not history_snapshots:
        return ""
    valid_snaps = [s for s in history_snapshots if isinstance(s, dict)][-30:]
    if len(valid_snaps) < 2:
        return ""

    cards: list[str] = []
    for metric_name, label, unit, higher_is_better in _SPARKLINE_SPECS:
        series = _extract_numeric_series(valid_snaps, metric_name)
        if len(series) < 2:
            continue
        card_html = _render_single_sparkline_card(
            metric_name,
            label,
            unit,
            higher_is_better,
            series,
        )
        if card_html:
            cards.append(card_html)

    if not cards:
        return ""
    return (
        '<section class="card" aria-label="History Trends">'
        "<h2>Trends</h2>"
        f'<div class="sparkline-grid">{"".join(cards)}</div>'
        "</section>"
    )


_HUMAN_METRIC_LABELS: dict[str, str] = {
    "storage.efi_partition.free_mb": "EFI Boot Partition Free",
    "storage.partition_style": "System Disk Partition Style",
    "storage.windows_old.present": "Windows.old Folder Present",
    "storage.windows_old.size_gb": "Windows.old Folder Size",
    "storage.culprits.summary": "Largest Disposable Folders",
    "startup.user_installed.count": "Startup Apps",
    "startup.user_installed.items": "Startup App List",
    "startup.hkcu_run.count": "User Registry Startup Entries",
    "startup.hklm_run.count": "System Registry Startup Entries",
    "startup.logon_tasks.count": "Logon Scheduled Tasks",
    "startup.uwp_tasks.count": "Microsoft Store Startup Apps",
    "startup.edge.background_mode": "Edge Background Mode",
    "startup.edge.startup_boost": "Edge Startup Boost",
    "startup.onedrive.autostart": "OneDrive Auto-Start",
    "memory.ram.total_gb": "Total Physical RAM",
    "memory.ram.available_gb": "Available RAM",
    "memory.ram.used_percent": "RAM Usage",
    "memory.pagefile.used_percent": "Pagefile Usage",
    "servicing.os.version": "Windows OS Version",
    "servicing.pending_reboot.cbs": "Pending Reboot (CBS)",
    "servicing.pending_reboot.windows_update": "Pending Reboot (Windows Update)",
    "servicing.pending_reboot.file_rename": "Pending File Renames",
    "servicing.pending_reboot.indicator_count": "Pending Reboot Indicators",
    "servicing.windows_update_failures.7d": "Windows Update Failures (7d)",
    "servicing.windows_update_transient.7d": "Windows Update Transient Retries (7d)",
    "servicing.windows_update.resolved_at": "Windows Update Last Resolved",
    "servicing.cbs_errors.7d": "CBS Servicing Errors (7d)",
    "hardware.battery.health_percent": "Battery Health",
    "hardware.battery.current_charge_percent": "Battery Current Charge",
    "hardware.battery.cycle_count": "Battery Cycle Count",
    "hardware.thermal.max_celsius": "Max Thermal Zone Temp",
    "hardware.cpu.performance_percent": "CPU Performance Scaling",
    "hardware.bios.version": "BIOS Version",
    "hardware.driver.gpu.version": "GPU Driver Version",
    "hardware.driver.wifi.version": "Wi-Fi Driver Version",
    "hardware.driver.audio.version": "Audio Driver Version",
    "hardware.tpm.ready": "TPM Security Processor",
    "hardware.secure_boot.enabled": "UEFI Secure Boot",
    "power.fast_startup.enabled": "Fast Startup",
    "power.pcie_aspm.ac": "PCIe Power Management (AC)",
    "power.scheme.active": "Active Power Plan",
    "power.uptime.days": "System Uptime",
    "power.last_boot.type": "Last Boot Type",
    "stability.whea_errors.7d": "WHEA Hardware Errors (7d)",
    "stability.unexpected_shutdowns.7d": "Unexpected Shutdowns (7d)",
    "stability.gpu_driver_resets.7d": "GPU Driver Resets (7d)",
    "stability.audio_failures.7d": "Audio Failures (7d)",
    "stability.storage_warnings.7d": "Storage Warnings (7d)",
    "security.defender.realtime_protection": "Defender Real-Time Protection",
    "security.defender.tamper_protection": "Defender Tamper Protection",
    "security.tasks.non_microsoft_count": "Non-Microsoft Scheduled Tasks",
    "security.tasks.executable_missing": "Tasks With Missing Executables",
}
_VOL_FREE_GB_LABEL_RE = re.compile(r"^storage\.volume\.([a-z0-9_]+)\.free_gb$", re.IGNORECASE)
_VOL_FREE_PCT_LABEL_RE = re.compile(r"^storage\.volume\.([a-z0-9_]+)\.free_percent$", re.IGNORECASE)
_CULPRIT_SIZE_LABEL_RE = re.compile(r"^storage\.culprit\.([a-z0-9_]+)\.size_gb$", re.IGNORECASE)
_DISK_FIELD_LABEL_RE = re.compile(r"^hardware\.disk\.([a-z0-9_]+)\.([a-z0-9_]+)$", re.IGNORECASE)


def _human_metric_label(metric_key: str) -> str:
    """Map a dotted technical metric key to a plain-English display label."""
    if metric_key in _HUMAN_METRIC_LABELS:
        return _HUMAN_METRIC_LABELS[metric_key]
    m_gb = _VOL_FREE_GB_LABEL_RE.match(metric_key)
    if m_gb:
        return f"Drive {m_gb.group(1).upper()}: Free Space"
    m_pct = _VOL_FREE_PCT_LABEL_RE.match(metric_key)
    if m_pct:
        return f"Drive {m_pct.group(1).upper()}: Free %"
    m_culp = _CULPRIT_SIZE_LABEL_RE.match(metric_key)
    if m_culp:
        folder_lbl = m_culp.group(1).replace("_", " ").title()
        return f"Folder Size: {folder_lbl}"
    m_disk = _DISK_FIELD_LABEL_RE.match(metric_key)
    if m_disk:
        slug, field_name = m_disk.group(1), m_disk.group(2).lower()
        disk_fields = {
            "health_status": "Health",
            "wear_percent": "Wear",
            "temperature_c": "Temperature",
            "uncorrected_errors": "Uncorrected Errors",
            "read_errors_uncorrected": "Uncorrected Read Errors",
            "write_errors_uncorrected": "Uncorrected Write Errors",
        }
        suffix = disk_fields.get(field_name, field_name.replace("_", " ").title())
        return f"Disk {slug} {suffix}"
    parts = [p.replace("_", " ").strip() for p in metric_key.split(".") if p.strip()]
    if not parts:
        return metric_key
    suffix_7d = ""
    if parts[-1].lower() == "7d":
        parts = parts[:-1]
        suffix_7d = " (7d)"
    return " ".join(p.title() for p in parts) + suffix_7d


def _build_redacted_plain_summary(
    safe_snapshot: dict[str, Any],
    analysis_dict: dict[str, Any] | None,
    safe_fix_verification: dict[str, Any] | None,
    *,
    verdict_label: str,
    total_duration_ms: int,
    priv_label: str,
    username: str | None = None,
    computer_name: str | None = None,
    strict_ipv4: bool = True,
) -> str:
    """Build a strictly redacted plain-text summary suitable for clipboard sharing."""
    metrics = _index_snapshot_metrics(safe_snapshot)
    os_metric = metrics.get("servicing.os.version")
    os_label = str(os_metric.get("value") or "").strip() if isinstance(os_metric, dict) else ""
    collected_str = format_display_timestamp(safe_snapshot.get("collected_at"))
    mode_str = str(safe_snapshot.get("mode") or "audit")

    lines: list[str] = [
        "win-sentinel Redacted Summary",
        f"Collected: {collected_str} | Scan: {_format_duration_ms(total_duration_ms)} | {priv_label} ({mode_str})",
    ]
    if os_label:
        lines.append(f"OS: {os_label}")
    lines.append(f"Verdict: {verdict_label}")

    if analysis_dict is not None:
        h_st = str(analysis_dict.get("health", {}).get("status") or "insufficient_data")
        stab = analysis_dict.get("stability", {})
        s_st = str(stab.get("status") or "insufficient_data")
        s_pts = int(stab.get("penalty_points") or 0)
        pts_chunk = f" (penalty: {s_pts})" if s_pts > 0 else ""
        cov = analysis_dict.get("coverage", {})
        lines.append(f"Health: {h_st} | Stability: {s_st}{pts_chunk}")
        lines.append(
            f"Coverage: {cov.get('collectors_completed', 0)}/{cov.get('collectors_total', 0)} collectors, "
            f"{cov.get('metrics_available', 0)}/{cov.get('metrics_total', 0)} metrics"
        )

        active_alerts = analysis_dict.get("active_alerts", [])
        if active_alerts:
            lines.append(f"Active Alerts ({len(active_alerts)}):")
            for alert in _sort_alerts_by_severity(active_alerts)[:10]:
                sev = str(alert.get("severity") or "info").upper()
                summ = _format_embedded_timestamps(str(alert.get("summary") or ""))
                lines.append(f"  - [{sev}] {summ}")
        else:
            lines.append("Active Alerts: None")

        drifts = analysis_dict.get("config_drift", [])
        b_status = str(analysis_dict.get("baseline_status") or "no_baseline")
        if drifts:
            drift_labels = ", ".join(str(d.get("label") or d.get("metric") or "") for d in drifts[:6])
            lines.append(f"Configuration Drift ({len(drifts)}): {drift_labels}")
        else:
            lines.append(f"Configuration Drift: None ({b_status})")
    else:
        lines.append("Health: n/a | Stability: n/a")
        lines.append("Active Alerts: None")
        lines.append("Configuration Drift: None (no_baseline)")

    if safe_fix_verification is not None:
        vf_status = str(safe_fix_verification.get("status") or "unknown").strip().lower()
        vf_label = _VF_STATUS_STYLES.get(vf_status, ("", "", vf_status))[2]
        vf_head = str(safe_fix_verification.get("headline") or "").strip()
        counts = safe_fix_verification.get("counts") or {}
        if vf_status == "no_previous_snapshot":
            lines.append(f"Verify-Fix: {vf_label} — {vf_head}" if vf_head else f"Verify-Fix: {vf_label}")
        else:
            lines.append(
                f"Verify-Fix: {vf_label} — {vf_head} "
                f"(Resolved: {counts.get('resolved', 0)}, Improved: {counts.get('improved', 0)}, "
                f"Persistent: {counts.get('persistent', 0)}, Regressed: {counts.get('new_or_regressed', 0)}, "
                f"Inconclusive: {counts.get('inconclusive', 0)})"
            )

    raw_summary = "\n".join(lines)
    return redact_text(
        raw_summary,
        username=username,
        computer_name=computer_name,
        redact_ipv4=strict_ipv4,
    )


def _render_batch_timings_html(safe_snapshot: dict[str, Any], total_duration_ms: int) -> str:
    """Render a compact Developer Mode card showing Slice 2 PowerShell batch query timings."""
    raw_timings = safe_snapshot.get("batch_timings")
    if not isinstance(raw_timings, dict) or not raw_timings:
        return ""
    valid_rows: list[tuple[str, int]] = [
        (str(k), int(v))
        for k, v in raw_timings.items()
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0
    ]
    if not valid_rows:
        return ""
    valid_rows.sort(key=lambda item: (-item[1], item[0]))
    batch_ms = safe_snapshot.get("batch_duration_ms")
    batch_note = (
        f" &middot; Shared Batch Wall Time: <code>{_esc(_format_duration_ms(int(batch_ms)))}</code>"
        if isinstance(batch_ms, (int, float)) and not isinstance(batch_ms, bool) and batch_ms > 0
        else ""
    )
    rows_html = "".join(
        f"<tr><td><code>{_esc(k)}</code></td><td><code>{_esc(f'{ms} ms')}</code> "
        f'<span class="muted">({_esc(_format_duration_ms(ms))})</span></td></tr>'
        for k, ms in valid_rows
    )
    return (
        '<section class="card dev-only" aria-label="Batch Query Timings">'
        "<h3>Batch Query Timings (Developer Mode)</h3>"
        f'<p class="muted" style="margin:0 0 10px 0;">Total Scan: <code>{_esc(_format_duration_ms(total_duration_ms))}</code>'
        f"{batch_note} &middot; {len(valid_rows)} batched PowerShell queries</p>"
        '<div class="table-wrap"><table>'
        "<thead><tr><th>Query Key</th><th>Duration</th></tr></thead>"
        f"<tbody>{rows_html}</tbody>"
        "</table></div>"
        "</section>"
    )


def _render_checkpoint_comparison_html(comparison: dict[str, Any]) -> str:
    """Render a prominent Checkpoint Comparison banner below the Hero using existing pure-CSS styles."""
    cp_name = str(comparison.get("checkpoint_name") or "").strip()
    status = str(comparison.get("status") or "unknown").strip().lower()
    variant_cls, badge_cls, status_label = _VF_STATUS_STYLES.get(
        status,
        ("vf-warn", "badge-warn", status.replace("_", " ").title() or "Compared"),
    )
    headline = str(comparison.get("headline") or "").strip()
    cp_ts = comparison.get("checkpoint_timestamp")
    curr_ts = comparison.get("current_timestamp")
    prev_verdict = comparison.get("previous_verdict")
    curr_verdict = comparison.get("current_verdict")
    counts = comparison.get("counts") or {}

    parts: list[str] = [
        f'<section class="card vf-banner {variant_cls}" aria-label="Checkpoint Comparison">',
        '<div class="vf-head">',
        f'<h2>Checkpoint Comparison &middot; <code>{_esc(cp_name)}</code></h2>'
        f'<span class="badge {badge_cls}">{_esc(status_label)}</span>',
        "</div>",
    ]
    if headline:
        parts.append(f'<p style="margin:0 0 6px 0;font-weight:600;">{_esc(headline)}</p>')

    meta_bits: list[str] = []
    if cp_ts:
        meta_bits.append(
            f"<span>Compared: <strong>{_esc(format_local_short_timestamp(str(cp_ts)))}</strong> "
            f"&rarr; <strong>{_esc(format_local_short_timestamp(str(curr_ts or '')))}</strong></span>"
        )
    if prev_verdict and curr_verdict:
        if prev_verdict != curr_verdict:
            meta_bits.append(
                f"<span>Verdict: <code>{_esc(prev_verdict)}</code> &rarr; <code>{_esc(curr_verdict)}</code></span>"
            )
        else:
            meta_bits.append(f"<span>Verdict: <code>{_esc(curr_verdict)}</code> (unchanged)</span>")
    if meta_bits:
        parts.append(f'<div class="vf-meta">{"".join(meta_bits)}</div>')

    c_imp = int(counts.get("improvements") or 0)
    c_reg = int(counts.get("regressions") or 0)
    c_unc = int(counts.get("unchanged") or 0)
    c_inc = int(counts.get("inconclusive") or 0)
    c_cfg = int(counts.get("config_changes") or 0)
    parts.append(
        '<div class="vf-counts">'
        f'<span class="badge {"badge-ok" if c_imp > 0 else "badge-muted"}">Improved: {c_imp}</span>'
        f'<span class="badge {"badge-crit" if c_reg > 0 else "badge-muted"}">Regressed: {c_reg}</span>'
        f'<span class="badge {"badge-warn" if c_unc > 0 else "badge-muted"}">Unchanged: {c_unc}</span>'
        f'<span class="badge {"badge-warn" if c_inc > 0 else "badge-muted"}">Inconclusive: {c_inc}</span>'
        f'<span class="badge {"badge-info" if c_cfg > 0 else "badge-muted"}">Config Changes: {c_cfg}</span>'
        "</div>"
    )

    for title, items in (
        ("Regressions", comparison.get("regressions") or ()),
        ("Improvements", comparison.get("improvements") or ()),
        ("Unchanged", comparison.get("unchanged") or ()),
        ("Inconclusive", comparison.get("inconclusive") or ()),
    ):
        if not items:
            continue
        parts.append(f'<h3>{_esc(title)} ({len(items)})</h3><ul class="vf-list">')
        for item in items:
            if not isinstance(item, dict):
                continue
            metric_key = str(item.get("metric_key") or "")
            label = str(item.get("label") or metric_key)
            detail = str(item.get("detail") or "").strip()
            detail_html = f" &mdash; {_esc(detail)}" if detail else ""
            parts.append(f"<li><strong>{_esc(label)}</strong> (<code>{_esc(metric_key)}</code>){detail_html}</li>")
        parts.append("</ul>")

    cfg_changes = comparison.get("config_changes") or ()
    if cfg_changes:
        parts.append(f'<h3>Configuration Changes ({len(cfg_changes)})</h3><ul class="vf-list">')
        for d in cfg_changes:
            if not isinstance(d, dict):
                continue
            label = str(d.get("label") or d.get("metric") or "")
            metric = str(d.get("metric") or "")
            summary = str(d.get("summary") or "").strip()
            parts.append(f"<li><strong>{_esc(label)}</strong> (<code>{_esc(metric)}</code>): {_esc(summary)}</li>")
        parts.append("</ul>")

    parts.append("</section>")
    return "".join(parts)


def render_html_report(
    snapshot: dict[str, Any],
    notes: Sequence[str] = (),
    analysis: AnalysisReport | dict[str, Any] | None = None,
    *,
    username: str | None = None,
    computer_name: str | None = None,
    strict_ipv4: bool = False,
    theme: str = "auto",
    fix_verification: dict[str, Any] | None = None,
    history_snapshots: Sequence[dict[str, Any]] | None = None,
    checkpoint_comparison: dict[str, Any] | None = None,
) -> str:
    """Render an offline-first, strictly redacted & HTML-escaped executive HTML report."""
    effective_theme = (
        theme.strip().lower()
        if isinstance(theme, str) and theme.strip().lower() in ("auto", "dark", "light")
        else "auto"
    )
    # Redact all dynamic fields before HTML escaping (preserves driver versions via redact_payload)
    safe_snapshot = redact_payload(
        snapshot,
        username=username,
        computer_name=computer_name,
        strict_ipv4=strict_ipv4,
    )
    raw_analysis = _normalize_analysis(analysis)
    analysis_dict = (
        redact_payload(
            raw_analysis,
            username=username,
            computer_name=computer_name,
            strict_ipv4=strict_ipv4,
        )
        if raw_analysis is not None
        else None
    )
    safe_notes = [
        redact_text(
            str(n),
            username=username,
            computer_name=computer_name,
            redact_ipv4=True,
        )
        for n in notes
    ]
    safe_fix_verification = (
        redact_payload(
            fix_verification,
            username=username,
            computer_name=computer_name,
            strict_ipv4=strict_ipv4,
        )
        if fix_verification is not None
        else None
    )
    safe_checkpoint_comparison = (
        redact_payload(
            checkpoint_comparison,
            username=username,
            computer_name=computer_name,
            strict_ipv4=True,
        )
        if checkpoint_comparison is not None
        else None
    )

    mode = _esc(safe_snapshot.get("mode", "audit"))
    raw_collected = str(safe_snapshot.get("collected_at", ""))
    collected_dt = _parse_iso_utc(raw_collected)
    if collected_dt is not None:
        local_collected = _esc(format_local_short_timestamp(raw_collected))
        clean_utc = _esc(collected_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
        collected_html = f"<strong>{local_collected}</strong> (<code>{clean_utc}</code>)"
    else:
        collected_html = f"<code>{_esc(raw_collected)}</code>"
    schema_version = _esc(safe_snapshot.get("schema_version", SCHEMA_VERSION))

    collectors_list = safe_snapshot.get("collectors", [])
    total_duration_ms = _snapshot_total_duration_ms(safe_snapshot)
    is_admin = bool(safe_snapshot.get("is_admin", False))
    priv_label = "Admin Mode" if is_admin else "Standard Mode"
    priv_cls = "badge-ok" if is_admin else "badge-info"
    has_perm_denied = _has_permission_denied_metrics(collectors_list)

    verdict_label, verdict_cls, verdict_summary = compute_verdict(safe_snapshot, analysis_dict)
    hero_border_cls = (
        "hero-ok"
        if verdict_cls == "badge-ok"
        else ("hero-crit" if verdict_cls == "badge-crit" else "hero-warn")
    )

    redacted_summary_text = _build_redacted_plain_summary(
        safe_snapshot,
        analysis_dict,
        safe_fix_verification,
        verdict_label=verdict_label,
        total_duration_ms=total_duration_ms,
        priv_label=priv_label,
        username=username,
        computer_name=computer_name,
        strict_ipv4=True,
    )

    body_parts: list[str] = [
        '<div class="container">',
        # 1. Hero Verdict Header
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
        '<div class="hero-actions" role="toolbar" aria-label="Report actions">',
        '<button type="button" id="dev-mode-toggle" class="tool-btn" aria-pressed="false">Developer Mode</button>',
        '<button type="button" id="copy-summary-btn" class="tool-btn" data-label="Copy Redacted Summary" aria-label="Copy redacted plain-text summary">Copy Redacted Summary</button>',
        "</div>",
        f'<pre id="redacted-summary-data" hidden>{_esc(redacted_summary_text)}</pre>',
    ]

    denied_labels = _collect_permission_denied_labels(collectors_list)
    if has_perm_denied:
        formatted_labels = ", ".join(f"<strong>{_esc(lbl)}</strong>" for lbl in denied_labels)
        if not is_admin:
            body_parts.append(
                '<div class="banner">'
                "<strong>Standard Mode Notice:</strong> Some restricted telemetry returned access denied "
                f"({formatted_labels}). {_esc(_ADMIN_UNLOCK_TIP)}"
                "</div>"
            )
        else:
            body_parts.append(
                '<div class="banner">'
                "<strong>Expected Coverage Limitations:</strong> Restricted telemetry returned access denied "
                f"({formatted_labels}). {_esc(_ADMIN_UNLOCK_TIP)}"
                "</div>"
            )

    if safe_notes:
        body_parts.append("<ul>")
        for note in safe_notes:
            note_nav_html, _ = _render_nav_actions_html(note)
            body_parts.append(f"<li>{_format_inline_code_html(note)}{note_nav_html}</li>")
        body_parts.append("</ul>")
    body_parts.append("</div>")

    # 1a. Prominent Fix Verification Confirmation Banner (when --verify-fix ran)
    if safe_fix_verification is not None:
        body_parts.append(_render_fix_verification_html(safe_fix_verification))

    # 1a-bis. Prominent Checkpoint Comparison Banner (when --compare-checkpoint ran)
    if safe_checkpoint_comparison is not None:
        body_parts.append(_render_checkpoint_comparison_html(safe_checkpoint_comparison))

    # 1b. Executive Summary Cards (Health, Stability, Coverage, Drift)
    exec_cards = _build_executive_summary_cards(safe_snapshot, analysis_dict)
    body_parts.append('<div class="exec-grid" aria-label="Executive Summary">')
    for label, val, cls, sub in exec_cards:
        body_parts.append(
            '<div class="exec-card">'
            f'<div class="exec-label">{_esc(label)}</div>'
            f'<div class="exec-val"><span class="badge {cls}">{_esc(val)}</span></div>'
            f'<div class="exec-sub">{_esc(sub)}</div>'
            "</div>"
        )
    body_parts.append("</div>")

    # 2. Action Needed & Recent Changes (Immediately Visible)
    active_alerts = analysis_dict.get("active_alerts", []) if analysis_dict else []
    suppressed = analysis_dict.get("suppressed_cooldown_alerts", []) if analysis_dict else []
    resolved_items = analysis_dict.get("resolved_alerts", []) if analysis_dict else []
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
        str((analysis_dict or {}).get("baseline_note", "")),
        include_utc=True,
    )
    h_st_top = str((analysis_dict or {}).get("health", {}).get("status") or "")
    s_st_top = str((analysis_dict or {}).get("stability", {}).get("status") or "")
    crit_suppressed_count = sum(
        1 for a in suppressed if str(a.get("severity") or "").lower() == "critical"
    )
    has_crit_suppressed = crit_suppressed_count > 0

    body_parts.append('<div class="card">')
    body_parts.append("<h2>Action Needed &amp; Recent Changes</h2>")
    if not active_alerts and not drifts and not show_standalone_bloat:
        empty_level, empty_msg = _active_alerts_empty_summary(
            suppressed,
            health_status=h_st_top,
            stability_status=s_st_top,
        )
        if verdict_label == "All Good" and empty_level == "ok":
            body_parts.append(
                '<div class="empty-state">Everything looks healthy &mdash; no active alerts, unexpected drift, or new startup bloat detected.</div>'
            )
        elif suppressed:
            state_cls = "empty-state-crit" if empty_level == "crit" else "empty-state-warn"
            body_parts.append(
                f'<div class="{state_cls}">'
                f"{_esc(empty_msg)} "
                '<a href="#cooldown-alerts">Review Cooldown Alerts &darr;</a>'
                "</div>"
            )
        else:
            body_parts.append(
                '<div class="empty-state-warn">'
                "No new alerts or drift surfaced on this run, but diagnostic status requires attention &mdash; "
                "review <strong>Diagnostic Summary &amp; Coverage</strong> and technical details below."
                "</div>"
            )
    else:
        if active_alerts:
            body_parts.append("<h3>Active Alerts</h3>")
            active_html, _active_copy = _render_html_alerts(active_alerts)
            body_parts.append(active_html)
        if show_standalone_bloat:
            body_parts.append("<h3>New Startup Bloat Detected</h3><ul>")
            for item in new_bloat:
                body_parts.append(f"<li><code>{_esc(item)}</code></li>")
            body_parts.append("</ul>")
        if drifts:
            body_parts.append(
                f'<h3>Configuration Drift <span class="badge badge-muted">{_esc(baseline_status)}</span></h3>'
            )
            if baseline_note_display:
                body_parts.append(f'<p class="muted">{_esc(baseline_note_display)}</p>')
            body_parts.append("<ul>")
            for d in drifts:
                body_parts.append(
                    f"<li><strong>{_esc(d['label'])}</strong> (<code>{_esc(d['metric'])}</code>): {_esc(d['summary'])}</li>"
                )
            body_parts.append("</ul>")
    if baseline_note_display and not drifts and (safe_snapshot.get("mode") == "run" or baseline_status != "no_baseline"):
        body_parts.append(f'<p class="muted" style="margin-top:10px;margin-bottom:0;">Baseline: {_esc(baseline_note_display)}</p>')
    body_parts.append("</div>")

    # 2b. Urgent Suppressed Critical Alerts (Expanded by default right near the top!)
    if has_crit_suppressed:
        suppressed_html, _supp_copy = _render_html_alerts(suppressed, show_cooldown=True)
        badge_txt = (
            f"{crit_suppressed_count} critical · {len(suppressed)} total"
            if len(suppressed) > crit_suppressed_count
            else f"{crit_suppressed_count} critical"
        )
        body_parts.append('<details id="cooldown-alerts" class="card accordion accordion-crit" open>')
        body_parts.append(
            "<summary>"
            "<span>Cooldown-Suppressed Alerts (7-Day Window)</span>"
            f'<span class="badge badge-crit">{_esc(badge_txt)}</span>'
            "</summary>"
        )
        body_parts.append('<div class="accordion-body">')
        body_parts.append(suppressed_html)
        body_parts.append("</div></details>")

    # 3. At-a-Glance Health Strip (6 compact KPI tiles)
    kpi_tiles = _build_kpi_tiles(safe_snapshot, analysis_dict)
    body_parts.append('<div class="kpi-grid" aria-label="At-a-Glance Health">')
    for title, val, sub, cls in kpi_tiles:
        body_parts.append(
            '<div class="kpi-tile">'
            f'<div class="kpi-label">{_esc(title)}</div>'
            f'<div class="kpi-value"><span class="badge {cls}">{_esc(val)}</span></div>'
            f'<div class="kpi-sub">{_esc(sub)}</div>'
            "</div>"
        )
    body_parts.append("</div>")

    # 3a. Compact Offline SVG History Sparklines (when 2+ history snapshots exist)
    sparklines_html = _render_history_sparklines_html(history_snapshots)
    if sparklines_html:
        body_parts.append(sparklines_html)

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
        body_parts.append('<div class="card">')
        body_parts.append(
            "<h2>Diagnostic Summary &amp; Coverage</h2>"
            f'<div class="muted">Coverage: <code>{_esc(cov_d.get("collectors_completed", 0))}/{_esc(cov_d.get("collectors_total", 0))}</code> collectors &middot; '
            f'<code>{_esc(cov_d.get("metrics_available", 0))}/{_esc(cov_d.get("metrics_total", 0))}</code> metrics available</div>'
        )
        body_parts.append('<div class="diag-bar">')
        body_parts.append(
            '<div class="diag-box">'
            f'<div><strong>Health Assessment:</strong> <span class="badge {_badge_class(h_st)}">{_esc(h_st)}</span></div>'
            + ("<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in h_reasons) + "</ul>" if h_reasons else "")
            + "</div>"
        )
        pts_note = f' <span class="muted">(penalty: {s_pts})</span>' if s_pts > 0 else ""
        body_parts.append(
            '<div class="diag-box">'
            f'<div><strong>Stability Assessment:</strong> <span class="badge {_badge_class(s_st)}">{_esc(s_st)}</span>{pts_note}</div>'
            + ("<ul>" + "".join(f"<li>{_esc(r)}</li>" for r in s_reasons) + "</ul>" if s_reasons else "")
            + "</div>"
        )
        body_parts.append("</div>")
        if unavail_doms:
            body_parts.append(
                '<div class="limits-box">'
                f'<strong>Expected Coverage Limitations:</strong> {_esc(" · ".join(unavail_doms))}'
                "</div>"
            )
        body_parts.append("</div>")

    # Rolling short-term trends (when present)
    trends = analysis_dict.get("trends", []) if analysis_dict else []
    if trends:
        body_parts.append('<div class="card"><h2>Rolling Short-Term Trends</h2><ul>')
        for trend in trends:
            body_parts.append(f"<li>{_esc(trend['summary'])}</li>")
        body_parts.append("</ul></div>")

    # 4. Resolved & Non-Critical Cooldown Items (Collapsed <details>)
    if not has_crit_suppressed and (resolved_items or suppressed):
        total_collapsed_items = len(resolved_items) + len(suppressed)
        body_parts.append('<details id="cooldown-alerts" class="card accordion">')
        body_parts.append(
            "<summary><span>Resolved &amp; Cooldown Items</span>"
            f'<span class="badge badge-muted">{total_collapsed_items}</span></summary>'
        )
        body_parts.append('<div class="accordion-body">')
        if suppressed:
            body_parts.append("<h3>Cooldown-Suppressed Alerts (7-Day Window)</h3>")
            suppressed_html, _supp_copy = _render_html_alerts(suppressed, show_cooldown=True)
            body_parts.append(suppressed_html)
        if resolved_items:
            body_parts.append("<h3>Resolved Items</h3>")
            resolved_html, _res_copy = _render_html_alerts(resolved_items)
            body_parts.append(resolved_html)
        body_parts.append("</div></details>")
    elif has_crit_suppressed and resolved_items:
        body_parts.append('<details class="card accordion">')
        body_parts.append(
            "<summary><span>Resolved Items</span>"
            f'<span class="badge badge-ok">{len(resolved_items)}</span></summary>'
        )
        body_parts.append('<div class="accordion-body">')
        resolved_html, _res_copy = _render_html_alerts(resolved_items)
        body_parts.append(resolved_html)
        body_parts.append("</div></details>")

    # 5. Full Technical Diagnostics (Issue collectors expanded; healthy-only collectors collapsed)
    body_parts.append('<h2 class="section-heading">Full Technical Diagnostics</h2>')
    collectors_with_stats = [(c, _collector_stats(c)) for c in collectors_list]
    ordered_collectors = [
        *[pair for pair in collectors_with_stats if pair[1]["has_issues"]],
        *[pair for pair in collectors_with_stats if not pair[1]["has_issues"]],
    ]

    for collector, stats in ordered_collectors:
        raw_mod = str(collector.get("module", "unknown"))
        mod_name = _esc(raw_mod)
        badge_status = stats["badge_status"]
        if stats["has_issues"]:
            details_open_tag = (
                f'<details class="card accordion accordion-issue" data-collector="{mod_name}" open>'
            )
        else:
            details_open_tag = (
                f'<details class="card accordion" data-collector="{mod_name}">'
            )
        body_parts.append(details_open_tag)
        body_parts.append(
            f"<summary><span><code>{mod_name}</code> "
            f'<span class="muted">&mdash; {_esc(stats["summary_text"])}</span></span>'
            f'<span class="badge {_badge_class(badge_status)}">{_esc(_pill_label(badge_status))}</span></summary>'
        )
        body_parts.append('<div class="accordion-body"><div class="table-wrap">')
        body_parts.append(
            "<table>"
            '<colgroup><col class="col-metric"><col class="col-value"><col class="col-status">'
            '<col class="col-source"><col class="col-notes"></colgroup>'
            '<thead><tr><th>Metric</th><th>Value</th><th>Status</th><th class="col-source">Source</th><th>Notes</th></tr></thead>'
            "<tbody>"
        )
        for metric in collector.get("metrics", []):
            m_status = str(metric.get("status", "unavailable"))
            row_cls = ' class="row-crit"' if m_status == "critical" else (' class="row-warn"' if m_status == "warning" else "")
            val_str = _format_metric_value(metric.get("value"), str(metric.get("unit", "")))
            reason_display = _format_embedded_timestamps(str(metric.get("reason", "")))
            raw_metric_name = str(metric.get("name", ""))
            friendly_metric_label = _human_metric_label(raw_metric_name)
            body_parts.append(
                f"<tr{row_cls}>"
                f'<td><span class="metric-label">{_esc(friendly_metric_label)}</span>'
                f'<div class="metric-key dev-only"><code>{_esc(raw_metric_name)}</code></div></td>'
                f"<td>{_esc(val_str)}</td>"
                f'<td><span class="badge {_badge_class(m_status)}">{_esc(_pill_label(m_status))}</span></td>'
                f'<td class="col-source"><code>{_esc(metric.get("source", ""))}</code></td>'
                f"<td>{_esc(reason_display)}</td>"
                "</tr>"
            )
        body_parts.append("</tbody></table></div>")

        if stats["expected_limitations"]:
            body_parts.append("<h4>Expected Coverage Limitations</h4><ul>")
            for lim in stats["expected_limitations"]:
                body_parts.append(f'<li class="muted">{_esc(lim)}</li>')
            body_parts.append("</ul>")

        if stats["unexpected_errors"]:
            body_parts.append("<h3>Collection Errors</h3><ul>")
            for err in stats["unexpected_errors"]:
                body_parts.append(f"<li>{_esc(err)}</li>")
            body_parts.append("</ul>")
        body_parts.append("</div></details>")

    batch_timings_html = _render_batch_timings_html(safe_snapshot, total_duration_ms)
    if batch_timings_html:
        body_parts.append(batch_timings_html)

    body_parts.append("</div>")

    script_body = _HTML_COPY_JS
    script_sha256 = base64.b64encode(
        hashlib.sha256(script_body.encode("utf-8")).digest()
    ).decode("ascii")
    csp_content = (
        f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_sha256}'; "
        "base-uri 'none'; form-action 'none';"
    )
    parts: list[str] = [
        "<!DOCTYPE html>",
        f'<html lang="en" data-theme="{effective_theme}">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{csp_content}">',
        f"<title>win-sentinel Executive Report ({mode})</title>",
        f"<style>{_HTML_CSS}</style>",
        "</head>",
        "<body>",
        *body_parts,
        f"<script>{script_body}</script>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)


def atomic_write_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 (no BOM) text via a same-directory temp file and os.replace."""
    validate_safe_write_path(path, label="report")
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
    return is_reparse_or_symlink(path)


def _validate_bundle_output_path(out_path: Path) -> None:
    if ".." in out_path.parts:
        raise ValueError("Path traversal ('..') is not allowed in bundle output path")
    anchored = out_path if out_path.is_absolute() else (Path.cwd() / out_path)
    if _is_reparse_or_symlink(anchored):
        raise ValueError("Symlink or reparse point rejected as bundle output target")
    for parent in anchored.parents:
        if _is_reparse_or_symlink(parent):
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
            redact=True,
            username=username,
            computer_name=computer_name,
            strict_ipv4=True,
        ),
        username=username,
        computer_name=computer_name,
        redact_ipv4=False,
    )
    html_text = render_html_report(
        redacted_snapshot,
        notes=("Redacted shareable diagnostic bundle (usernames, hostnames, IPs, MACs, serials removed).",),
        analysis=redacted_analysis,
        username=username,
        computer_name=computer_name,
        strict_ipv4=True,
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
