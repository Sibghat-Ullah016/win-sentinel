from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

import psutil

from src.collector_runner import run_powershell_json

_BYTES_PER_MB = float(1024**2)
_BYTES_PER_GB = float(1024**3)
_STALL_PROVIDERS = (
    "'amdkmdag','amdwddmg','igfx','igfxn','nvlddmkm','Display',"
    "'AudioSrv','Audiosrv','AudioEndpointBuilder','HDAudBus',"
    "'stornvme','storahci','disk','Microsoft-Windows-WHEA-Logger'"
)


def _query_recent_stall_events(minutes: int = 30) -> tuple[list[dict[str, Any]], str | None]:
    """Query System log Level 1..3 stall/crash events in the last N minutes (vendor-safe)."""
    cmd = (
        f"$since = (Get-Date).AddMinutes(-{int(minutes)}); "
        f"$targets = @({_STALL_PROVIDERS}); "
        "$filter = @{ LogName='System'; Level=@(1,2,3); StartTime=$since }; "
        "try { "
        "$matched = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Where-Object { "
        "$targets -contains $_.ProviderName "
        "} | Select-Object -First 50); "
        "if ($matched.Count -eq 0) { '[]' } else { "
        "$matched | Sort-Object TimeCreated -Descending | ForEach-Object { "
        "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; Level=$_.Level; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o') } "
        "} | ConvertTo-Json -Compress } "
        "} catch { "
        "if ($_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') { '[]' } "
        "else { throw } }"
    )
    events, err = run_powershell_json(cmd, expect_list=True, timeout=8)
    if err is not None:
        return [], err
    return [e for e in (events or []) if isinstance(e, dict)], None


def _format_secs_left(secs: int | float) -> str:
    if not isinstance(secs, (int, float)) or secs <= 0:
        return ""
    if secs == getattr(psutil, "POWER_TIME_UNLIMITED", -2) or secs == getattr(psutil, "POWER_TIME_UNKNOWN", -1):
        return ""
    hours, rem = divmod(int(secs), 3600)
    mins = rem // 60
    if hours > 0:
        return f"~{hours}h {mins:02d}m remaining"
    return f"~{mins}m remaining"


def collect_why_slow(sample_seconds: float = 0.8) -> dict[str, Any]:
    """Collect a fast (<5s), strictly read-only snapshot of live RAM, CPU, disk I/O, recent stalls, and battery drain."""
    vm = psutil.virtual_memory()
    total_ram_bytes = max(1, int(vm.total))
    logical_cpus = max(1, int(psutil.cpu_count(logical=True) or 1))

    # Prime overall system CPU and initial disk I/O counters before sampling sleep
    try:
        psutil.cpu_percent(interval=None)
    except (OSError, RuntimeError, AttributeError):
        pass
    try:
        io_start = psutil.disk_io_counters()
    except (OSError, RuntimeError, AttributeError):
        io_start = None

    # Prime CPU measurement across live processes (keep RAM even when cpu_percent raises AccessDenied)
    primed_procs: list[tuple[Any, bool]] = []
    inaccessible_seen: set[int] = set()
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        pid = getattr(proc, "pid", id(proc))
        try:
            proc.cpu_percent(None)
            primed_procs.append((proc, True))
        except psutil.AccessDenied:
            inaccessible_seen.add(pid)
            primed_procs.append((proc, False))
        except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

    sleep_sec = max(0.05, float(sample_seconds))
    t0 = time.perf_counter()
    time.sleep(sleep_sec)
    elapsed = max(sleep_sec, time.perf_counter() - t0)

    system_cpu_percent: float | None = None
    try:
        raw_sys_cpu = psutil.cpu_percent(interval=None)
        if isinstance(raw_sys_cpu, (int, float)) and not isinstance(raw_sys_cpu, bool):
            system_cpu_percent = round(max(0.0, min(100.0, float(raw_sys_cpu))), 1)
    except (OSError, RuntimeError, AttributeError):
        system_cpu_percent = None

    pagefile_percent: float | None = None
    pagefile_total_gb: float | None = None
    try:
        swap = psutil.swap_memory()
        if swap is not None and int(getattr(swap, "total", 0) or 0) > 0:
            pagefile_percent = round(float(swap.percent), 1)
            pagefile_total_gb = round(float(swap.total) / _BYTES_PER_GB, 2)
    except (OSError, RuntimeError, AttributeError):
        pass

    disk_io_mb_s: float | None = None
    disk_read_mb_s: float | None = None
    disk_write_mb_s: float | None = None
    try:
        io_end = psutil.disk_io_counters()
    except (OSError, RuntimeError, AttributeError):
        io_end = None
    if io_start is not None and io_end is not None:
        read_delta = max(0, int(io_end.read_bytes) - int(io_start.read_bytes))
        write_delta = max(0, int(io_end.write_bytes) - int(io_start.write_bytes))
        disk_read_mb_s = round((read_delta / _BYTES_PER_MB) / elapsed, 1)
        disk_write_mb_s = round((write_delta / _BYTES_PER_MB) / elapsed, 1)
        disk_io_mb_s = round(((read_delta + write_delta) / _BYTES_PER_MB) / elapsed, 1)

    ram_by_name: dict[str, dict[str, Any]] = defaultdict(lambda: {"name": "", "bytes": 0, "count": 0})
    cpu_by_name: dict[str, dict[str, Any]] = defaultdict(lambda: {"name": "", "cpu": 0.0, "count": 0})

    for proc, cpu_primed_ok in primed_procs:
        pid = getattr(proc, "pid", id(proc))
        try:
            info = getattr(proc, "info", None) or {}
            raw_name = info.get("name") or proc.name()
        except psutil.AccessDenied:
            inaccessible_seen.add(pid)
            continue
        except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

        if not raw_name:
            continue
        key = str(raw_name).lower()
        if key in ("system idle process", "idle"):
            continue

        try:
            mem_info = info.get("memory_info") or proc.memory_info()
            rss = int(getattr(mem_info, "rss", 0) or 0)
            r_entry = ram_by_name[key]
            r_entry["name"] = r_entry["name"] or str(raw_name)
            r_entry["bytes"] += rss
            r_entry["count"] += 1
        except psutil.AccessDenied:
            inaccessible_seen.add(pid)
        except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

        if cpu_primed_ok:
            try:
                cpu_raw = float(proc.cpu_percent(None) or 0.0)
                cpu_norm = min(100.0, cpu_raw / logical_cpus)
                c_entry = cpu_by_name[key]
                c_entry["name"] = c_entry["name"] or str(raw_name)
                c_entry["cpu"] += cpu_norm
                c_entry["count"] += 1
            except psutil.AccessDenied:
                inaccessible_seen.add(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                pass

    inaccessible_process_count = len(inaccessible_seen)

    top_ram = sorted(ram_by_name.values(), key=lambda x: x["bytes"], reverse=True)[:5]
    top_ram_formatted = [
        {
            "name": item["name"],
            "count": item["count"],
            "mb": round(item["bytes"] / _BYTES_PER_MB, 1),
            "percent": round((item["bytes"] / total_ram_bytes) * 100.0, 1),
        }
        for item in top_ram
    ]

    top_cpu = sorted(cpu_by_name.values(), key=lambda x: x["cpu"], reverse=True)[:5]
    top_cpu_formatted = [
        {
            "name": item["name"],
            "count": item["count"],
            "cpu_percent": round(min(100.0, item["cpu"]), 1),
        }
        for item in top_cpu
    ]

    recent_events, event_err = _query_recent_stall_events(minutes=30)

    battery_info: dict[str, Any] | None = None
    try:
        batt = psutil.sensors_battery()
    except OSError:
        batt = None
    if batt is not None and batt.power_plugged is False:
        battery_info = {
            "unplugged": True,
            "percent": round(float(batt.percent), 1),
            "remaining": _format_secs_left(batt.secsleft),
            "top_drainers": [p for p in top_cpu_formatted[:3] if p["cpu_percent"] > 0.5],
        }

    total_cpu_top = round(sum(p["cpu_percent"] for p in top_cpu_formatted), 1)
    hidden_cpu_gap = (system_cpu_percent - total_cpu_top) if system_cpu_percent is not None else 0.0
    if recent_events:
        verdict = f"Recent driver/disk/hardware stalls detected ({len(recent_events)} event(s) in last 30 min)"
    elif vm.percent >= 85.0:
        verdict = f"High RAM pressure ({vm.percent:.1f}% used) — memory swapping likely causing sluggishness"
    elif system_cpu_percent is not None and system_cpu_percent >= 70.0:
        if hidden_cpu_gap >= 25.0 and inaccessible_process_count > 0:
            verdict = (
                f"High system CPU load ({system_cpu_percent:.0f}% overall, ~{total_cpu_top:.0f}% visible) — "
                f"elevated/system processes ({inaccessible_process_count} inaccessible) likely driving load"
            )
        else:
            verdict = (
                f"High active CPU load ({system_cpu_percent:.0f}% system CPU, "
                f"~{total_cpu_top:.0f}% across top visible apps)"
            )
    elif total_cpu_top >= 60.0:
        verdict = f"High active CPU load (~{total_cpu_top:.0f}% across top apps)"
    elif pagefile_percent is not None and pagefile_percent >= 80.0:
        verdict = (
            f"High pagefile/commit pressure ({pagefile_percent:.1f}% used) — "
            "heavy paging may be slowing the system"
        )
    elif disk_io_mb_s is not None and disk_io_mb_s >= 100.0:
        verdict = (
            f"Heavy disk I/O activity ({disk_io_mb_s:.1f} MB/s) — "
            "storage throughput saturation may be slowing the system"
        )
    else:
        verdict = f"System looks responsive right now (RAM {vm.percent:.1f}% used, no recent crashes/stalls)"

    return {
        "verdict": verdict,
        "ram_total_gb": round(vm.total / _BYTES_PER_GB, 2),
        "ram_available_gb": round(vm.available / _BYTES_PER_GB, 2),
        "ram_percent": round(float(vm.percent), 1),
        "system_cpu_percent": system_cpu_percent,
        "inaccessible_process_count": inaccessible_process_count,
        "pagefile_percent": pagefile_percent,
        "pagefile_total_gb": pagefile_total_gb,
        "disk_io_mb_s": disk_io_mb_s,
        "disk_read_mb_s": disk_read_mb_s,
        "disk_write_mb_s": disk_write_mb_s,
        "top_ram": top_ram_formatted,
        "top_cpu": top_cpu_formatted,
        "recent_events": recent_events,
        "event_error": event_err,
        "battery": battery_info,
    }


def format_why_slow_report(data: dict[str, Any]) -> str:
    """Render a crisp 10-15 line plain-language diagnosis for terminal display."""
    pf_pct = data.get("pagefile_percent")
    pf_suffix = f" | Pagefile: {pf_pct:.1f}%" if isinstance(pf_pct, (int, float)) else ""
    lines = [
        f"Why-Slow Diagnosis: {data['verdict']}",
        f"RAM Pressure: {data['ram_percent']:.1f}% used ({data['ram_available_gb']:.2f} GB free of {data['ram_total_gb']:.2f} GB){pf_suffix}",
    ]

    telemetry_parts: list[str] = []
    sys_cpu = data.get("system_cpu_percent")
    if isinstance(sys_cpu, (int, float)):
        telemetry_parts.append(f"System CPU: {sys_cpu:.1f}%")
    disk_io = data.get("disk_io_mb_s")
    if isinstance(disk_io, (int, float)):
        telemetry_parts.append(f"Disk I/O: {disk_io:.1f} MB/s")
    inacc = int(data.get("inaccessible_process_count") or 0)
    if inacc > 0:
        telemetry_parts.append(f"{inacc} elevated/protected proc(s) CPU hidden")
    if telemetry_parts:
        lines.append("Live Load: " + " | ".join(telemetry_parts))

    lines.append("Top RAM Consumers:")
    if data["top_ram"]:
        for item in data["top_ram"]:
            proc_word = "proc" if item["count"] == 1 else "procs"
            lines.append(
                f"  - {item['name']} ({item['count']} {proc_word}) - {item['mb']:,.0f} MB ({item['percent']:.1f}%)"
            )
    else:
        lines.append("  - No process memory data accessible")

    lines.append("Top CPU Consumers (sampled):")
    if data["top_cpu"]:
        for item in data["top_cpu"]:
            proc_word = "proc" if item["count"] == 1 else "procs"
            lines.append(f"  - {item['name']} ({item['count']} {proc_word}) - {item['cpu_percent']:.1f}% CPU")
    else:
        lines.append("  - No active CPU consumers sampled")

    events = data.get("recent_events") or []
    if events:
        summary = ", ".join(f"{e.get('Provider')}#{e.get('Id')}" for e in events[:4])
        lines.append(f"Last 30m Stalls/Crashes: {len(events)} event(s) ({summary})")
    elif data.get("event_error"):
        lines.append(f"Last 30m Stalls/Crashes: unavailable ({data['event_error']})")
    else:
        lines.append("Last 30m Stalls/Crashes: None detected")

    batt = data.get("battery")
    if isinstance(batt, dict) and batt.get("unplugged"):
        rem = f" ({batt['remaining']})" if batt.get("remaining") else ""
        drainers = ", ".join(
            f"{d['name']} ({d['cpu_percent']:.1f}%)" for d in batt.get("top_drainers", [])
        ) or "none above idle"
        lines.append(f"Battery Drain (Unplugged): {batt['percent']:.1f}%{rem} | Top active: {drainers}")

    return "\n".join(lines)
