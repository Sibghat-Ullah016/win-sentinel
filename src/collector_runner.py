from __future__ import annotations

import json
import subprocess
from typing import Any

from src.config import PS_MAX_OUTPUT_BYTES, PS_TIMEOUT_SEC

_MAX_STDERR_CHARS = 300


def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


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
        stderr_text = " ".join(_decode_bytes(stderr_bytes).split())
        if len(stderr_text) > _MAX_STDERR_CHARS:
            stderr_text = stderr_text[:_MAX_STDERR_CHARS] + "..."
        detail = f":{stderr_text}" if stderr_text else ""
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
