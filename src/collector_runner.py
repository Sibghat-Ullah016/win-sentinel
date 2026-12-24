from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Sequence
from typing import Any

from src.config import PS_MAX_OUTPUT_BYTES, PS_TIMEOUT_SEC

_MAX_STDERR_CHARS = 200
_CLUTTER_LINE_RE = re.compile(
    r"^(?:"
    r"At\s+.+:\d+\s+char:\d+"
    r"|At\s+line:\d+"
    r"|\+\s+CategoryInfo\s*:"
    r"|\+\s+FullyQualifiedErrorId\s*:"
    r"|\+\s+~+"
    r"|\+\s+.*"
    r"|CategoryInfo\s*:"
    r"|FullyQualifiedErrorId\s*:"
    r"|#<\s*CLIXML"
    r")$",
    re.IGNORECASE,
)


def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def summarize_powershell_stderr(raw_stderr: str, max_chars: int = _MAX_STDERR_CHARS) -> str:
    """Collapse verbose PowerShell stderr traces into a concise single-line error summary."""
    meaningful: list[str] = []
    for raw_line in raw_stderr.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _CLUTTER_LINE_RE.match(line):
            continue
        meaningful.append(line)

    if not meaningful:
        summary = " ".join(raw_stderr.split())
    else:
        summary = " ".join(meaningful[0].split())

    if len(summary) > max_chars:
        return summary[: max_chars - 3].rstrip() + "..."
    return summary


def is_access_denied_error(error: str | None) -> bool:
    """Return True when an error string indicates Windows permission/elevation denial."""
    if not error:
        return False
    lowered = error.lower()
    markers = (
        "access is denied",
        "access was denied",
        "access denied",
        "permissiondenied",
        "unauthorizedaccess",
        "unauthorized operation",
        "access to a cim resource was not available",
        "requires elevation",
        "requested operation requires elevation",
    )
    return any(marker in lowered for marker in markers)


def run_command_text(
    argv: Sequence[str],
    timeout: int = PS_TIMEOUT_SEC,
    max_output_bytes: int = PS_MAX_OUTPUT_BYTES,
) -> tuple[str | None, str | None]:
    """Execute a read-only CLI command via argument list and return decoded stdout or error."""
    try:
        completed = subprocess.run(
            list(argv),
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"timeout:{timeout}s"
    except FileNotFoundError:
        return None, f"command_not_found:{argv[0] if argv else ''}"
    except OSError as exc:
        return None, f"os_error:{exc}"

    stdout_bytes = completed.stdout or b""
    stderr_bytes = completed.stderr or b""

    if len(stdout_bytes) > max_output_bytes:
        return None, f"output_exceeded_limit:{len(stdout_bytes)}>{max_output_bytes}"

    if completed.returncode != 0:
        stderr_summary = summarize_powershell_stderr(_decode_bytes(stderr_bytes))
        detail = f":{stderr_summary}" if stderr_summary else ""
        return None, f"exit_code_{completed.returncode}{detail}"

    return _decode_bytes(stdout_bytes), None


def run_powershell_json(
    command: str,
    expect_list: bool = False,
    timeout: int = PS_TIMEOUT_SEC,
    max_output_bytes: int = PS_MAX_OUTPUT_BYTES,
) -> tuple[Any, str | None]:
    """Execute a read-only PowerShell command and return parsed JSON plus error reason.

    Never raises subprocess or JSON exceptions; callers inspect `(data, error_reason)`.
    """
    wrapped_command = (
        "$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"{command}"
    )
    argv = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        wrapped_command,
    ]

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"timeout:{timeout}s"
    except FileNotFoundError:
        return None, "powershell_not_found"
    except OSError as exc:
        return None, f"os_error:{exc}"

    stdout_bytes = completed.stdout or b""
    stderr_bytes = completed.stderr or b""

    if len(stdout_bytes) > max_output_bytes:
        return None, f"output_exceeded_limit:{len(stdout_bytes)}>{max_output_bytes}"

    if completed.returncode != 0:
        stderr_summary = summarize_powershell_stderr(_decode_bytes(stderr_bytes))
        detail = f":{stderr_summary}" if stderr_summary else ""
        return None, f"exit_code_{completed.returncode}{detail}"

    stdout_text = _decode_bytes(stdout_bytes).strip()
    if not stdout_text or stdout_text.lower() == "null":
        if expect_list:
            return [], None
        return None, "empty_output"

    try:
        parsed = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        return None, f"invalid_json:{exc.msg}"

    if parsed is None:
        if expect_list:
            return [], None
        return None, "empty_output"

    if expect_list:
        if isinstance(parsed, list):
            return parsed, None
        return [parsed], None

    return parsed, None
