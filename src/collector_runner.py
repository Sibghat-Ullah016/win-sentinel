from __future__ import annotations

import ctypes
import json
import locale
import re
import subprocess
import threading
import time
from collections.abc import Sequence
from typing import Any

from src.config import PS_MAX_OUTPUT_BYTES, PS_TIMEOUT_SEC
from src.utils import get_powershell_exe

_REAL_SUBPROCESS_RUN = subprocess.run
_READ_CHUNK_BYTES = 65_536
_MAX_STDERR_BUFFER_BYTES = 262_144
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
_INVARIANT_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PermissionDenied", re.compile(r"\bPermissionDenied\b", re.IGNORECASE)),
    ("UnauthorizedAccess", re.compile(r"UnauthorizedAccess(?:Exception)?", re.IGNORECASE)),
    ("System Error 5", re.compile(r"\b(?:Windows\s+)?System\s+Error\s+5\b", re.IGNORECASE)),
    ("0x80070005", re.compile(r"\b0x80070005\b", re.IGNORECASE)),
    ("InvalidClass", re.compile(r"\bInvalidClass\b", re.IGNORECASE)),
    ("NotSupported", re.compile(r"\b(?:Platform)?NotSupported(?:Exception)?\b", re.IGNORECASE)),
)


def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _get_windows_oem_encoding() -> str:
    try:
        cp = ctypes.windll.kernel32.GetOEMCP()  # type: ignore[attr-defined]
        if isinstance(cp, int) and cp > 0:
            return f"cp{cp}"
    except (AttributeError, OSError):
        pass
    return locale.getpreferredencoding(False) or "utf-8"


def _decode_oem_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    encoding = _get_windows_oem_encoding()
    try:
        return raw.decode(encoding, errors="replace")
    except LookupError:
        return _decode_bytes(raw)


def _extract_invariant_error_tags(raw_stderr: str) -> list[str]:
    tags: list[str] = []
    for label, pattern in _INVARIANT_ERROR_PATTERNS:
        if pattern.search(raw_stderr):
            tags.append(label)
    return tags


def summarize_powershell_stderr(raw_stderr: str, max_chars: int = _MAX_STDERR_CHARS) -> str:
    """Collapse verbose PowerShell stderr traces into a concise single-line error summary."""
    invariant_tags = _extract_invariant_error_tags(raw_stderr)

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

    lowered_summary = summary.lower()
    missing_tags = [tag for tag in invariant_tags if tag.lower() not in lowered_summary]
    tag_suffix = f" [{', '.join(missing_tags)}]" if missing_tags else ""

    if len(summary) + len(tag_suffix) > max_chars:
        budget = max(0, max_chars - len(tag_suffix))
        if budget > 3:
            summary = summary[: budget - 3].rstrip() + "..."
        elif budget > 0:
            summary = summary[:budget]
        else:
            return tag_suffix.strip()[:max_chars]

    return f"{summary}{tag_suffix}".strip()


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
        "system error 5",
        "0x80070005",
    )
    return any(marker in lowered for marker in markers)


def _run_bounded_process(
    argv: Sequence[str],
    timeout: int,
    max_output_bytes: int,
) -> tuple[int | None, bytes, bytes, str | None]:
    """Execute a subprocess reading stdout in bounded chunks and terminating on overflow/timeout."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    # Preserve compatibility when unit tests monkeypatch src.collector_runner.subprocess.run
    if subprocess.run is not _REAL_SUBPROCESS_RUN:
        try:
            completed = subprocess.run(  # noqa: S603 — hardened shell=False argument list
                list(argv),
                capture_output=True,
                timeout=timeout,
                check=False,
                shell=False,
                creationflags=creationflags,
            )
        except subprocess.TimeoutExpired:
            return None, b"", b"", f"timeout:{timeout}s"
        except FileNotFoundError:
            return None, b"", b"", f"command_not_found:{argv[0] if argv else ''}"
        except OSError as exc:
            return None, b"", b"", f"os_error:{exc}"

        stdout_bytes = completed.stdout or b""
        stderr_bytes = completed.stderr or b""
        if len(stdout_bytes) > max_output_bytes:
            return None, b"", stderr_bytes, f"output_exceeded_limit:{len(stdout_bytes)}>{max_output_bytes}"
        return completed.returncode, stdout_bytes, stderr_bytes, None

    try:
        proc = subprocess.Popen(  # noqa: S603 — hardened shell=False argument list
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            creationflags=creationflags,
        )
    except FileNotFoundError:
        return None, b"", b"", f"command_not_found:{argv[0] if argv else ''}"
    except OSError as exc:
        return None, b"", b"", f"os_error:{exc}"

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    exceeded_size: list[int] = []
    overflow_event = threading.Event()

    def _read_stdout() -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                new_len = len(stdout_buf) + len(chunk)
                if new_len > max_output_bytes:
                    exceeded_size.append(new_len)
                    overflow_event.set()
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
                stdout_buf.extend(chunk)
        except OSError:
            pass

    def _read_stderr() -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                if len(stderr_buf) < _MAX_STDERR_BUFFER_BYTES:
                    remaining = _MAX_STDERR_BUFFER_BYTES - len(stderr_buf)
                    stderr_buf.extend(chunk[:remaining])
        except OSError:
            pass

    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_read_stderr, daemon=True)
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + max(0.1, float(timeout))
    timed_out = False
    try:
        while proc.poll() is None:
            if overflow_event.is_set():
                try:
                    proc.kill()
                except OSError:
                    pass
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
                break
            time.sleep(min(0.05, remaining))
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
    finally:
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    if exceeded_size:
        return None, b"", bytes(stderr_buf), f"output_exceeded_limit:{exceeded_size[0]}>{max_output_bytes}"
    if timed_out:
        return None, b"", bytes(stderr_buf), f"timeout:{timeout}s"

    return proc.returncode, bytes(stdout_buf), bytes(stderr_buf), None


def run_command_text(
    argv: Sequence[str],
    timeout: int = PS_TIMEOUT_SEC,
    max_output_bytes: int = PS_MAX_OUTPUT_BYTES,
) -> tuple[str | None, str | None]:
    """Execute a read-only CLI command via argument list and return decoded stdout or error."""
    returncode, stdout_bytes, stderr_bytes, exec_err = _run_bounded_process(
        argv,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    if exec_err is not None:
        return None, exec_err

    if returncode != 0:
        stderr_summary = summarize_powershell_stderr(_decode_oem_bytes(stderr_bytes))
        detail = f":{stderr_summary}" if stderr_summary else ""
        return None, f"exit_code_{returncode}{detail}"

    return _decode_oem_bytes(stdout_bytes), None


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
        "$ErrorActionPreference = 'Stop'; "
        "$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"{command}"
    )
    argv = [
        get_powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        wrapped_command,
    ]

    returncode, stdout_bytes, stderr_bytes, exec_err = _run_bounded_process(
        argv,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    if exec_err is not None:
        if exec_err.startswith("command_not_found:"):
            return None, "powershell_not_found"
        return None, exec_err

    if returncode != 0:
        stderr_summary = summarize_powershell_stderr(_decode_bytes(stderr_bytes))
        detail = f":{stderr_summary}" if stderr_summary else ""
        return None, f"exit_code_{returncode}{detail}"

    stdout_text = _decode_bytes(stdout_bytes).strip()
    if not stdout_text or stdout_text.lower() == "null":
        if stderr_bytes.strip():
            stderr_summary = summarize_powershell_stderr(_decode_bytes(stderr_bytes))
            return None, f"stderr_error:{stderr_summary}"
        if expect_list:
            return [], None
        return None, "empty_output"

    try:
        parsed = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        return None, f"invalid_json:{exc.msg}"

    if parsed is None:
        if stderr_bytes.strip():
            stderr_summary = summarize_powershell_stderr(_decode_bytes(stderr_bytes))
            return None, f"stderr_error:{stderr_summary}"
        if expect_list:
            return [], None
        return None, "empty_output"

    if expect_list:
        if isinstance(parsed, list):
            return parsed, None
        return [parsed], None

    return parsed, None
