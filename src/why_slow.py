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
    events, err = run_powershell_json(cmd, expect_list=True, timeout=5)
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
    """Collect a fast (<5s), strictly read-only snapshot of live RAM, CPU, recent stalls, and battery drain."""
    vm = psutil.virtual_memory()
    total_ram_bytes = max(1, int(vm.total))
    logical_cpus = max(1, int(psutil.cpu_count(logical=True) or 1))

    # Prime CPU measurement across live processes (never report raw 0.0% first-call output)
    live_procs: list[Any] = []
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            proc.cpu_percent(None)
            live_procs.append(proc)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

    time.sleep(max(0.05, float(sample_seconds)))

    ram_by_name: dict[str, dict[str, Any]] = defaultdict(lambda: {"name": "", "bytes": 0, "count": 0})
    cpu_by_name: dict[str, dict[str, Any]] = defaultdict(lambda: {"name": "", "cpu": 0.0, "count": 0})

    for proc in live_procs:
        try:
            info = getattr(proc, "info", None) or {}
            raw_name = info.get("name") or proc.name()
            if not raw_name:
                continue
            key = str(raw_name).lower()
            if key in ("system idle process", "idle"):
                continue

            mem_info = info.get("memory_info") or proc.memory_info()
            rss = int(getattr(mem_info, "rss", 0) or 0)
            cpu_raw = float(proc.cpu_percent(None) or 0.0)
            cpu_norm = min(100.0, cpu_raw / logical_cpus)

            r_entry = ram_by_name[key]
            r_entry["name"] = r_entry["name"] or str(raw_name)
            r_entry["bytes"] += rss
            r_entry["count"] += 1

            c_entry = cpu_by_name[key]
            c_entry["name"] = c_entry["name"] or str(raw_name)
            c_entry["cpu"] += cpu_norm
            c_entry["count"] += 1
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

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
    if recent_events:
        verdict = f"Recent driver/disk/hardware stalls detected ({len(recent_events)} event(s) in last 30 min)"
    elif vm.percent >= 85.0:
        verdict = f"High RAM pressure ({vm.percent:.1f}% used) — memory swapping likely causing sluggishness"
    elif total_cpu_top >= 60.0:
        verdict = f"High active CPU load (~{total_cpu_top:.0f}% across top apps)"
    else:
        verdict = f"System looks responsive right now (RAM {vm.percent:.1f}% used, no recent crashes/stalls)"

    return {
        "verdict": verdict,
        "ram_total_gb": round(vm.total / _BYTES_PER_GB, 2),
        "ram_available_gb": round(vm.available / _BYTES_PER_GB, 2),
        "ram_percent": round(float(vm.percent), 1),
        "top_ram": top_ram_formatted,
        "top_cpu": top_cpu_formatted,
        "recent_events": recent_events,
        "event_error": event_err,
        "battery": battery_info,
    }


def format_why_slow_report(data: dict[str, Any]) -> str:
    """Render a crisp 10-15 line plain-language diagnosis for terminal display."""
    lines = [
        f"Why-Slow Diagnosis: {data['verdict']}",
        f"RAM Pressure: {data['ram_percent']:.1f}% used ({data['ram_available_gb']:.2f} GB free of {data['ram_total_gb']:.2f} GB)",
        "Top RAM Consumers:",
    ]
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
