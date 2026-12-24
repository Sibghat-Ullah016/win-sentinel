# win-sentinel

A portable, 100% local, strictly read-only Windows diagnostic and configuration-drift monitor built for modest Windows 10/11 laptops (e.g., 8 GB RAM / 256 GB NVMe) with zero cloud accounts, zero telemetry, and zero background daemons.

## Core Design Boundaries

- **100% Local & Offline-First:** Zero network calls, zero external APIs, zero webhooks, and zero remote assets (static HTML reports enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';` with zero JavaScript).
- **No Resident Daemon:** Runs on demand via CLI or weekly via Windows Task Scheduler (~5–15 seconds per run) and exits cleanly.
- **Strict Read-Only vs. Owned-Write Separation:** Inspected Windows state (registry, volumes, partitions, EFI, Event Logs, Defender, scheduled tasks, user/system files) is strictly read-only. Sentinel writes only inside its own gitignored `data/` directory using atomic swaps (`os.replace()`).
- **Evidence & Uncertainty Transparency:** Missing or restricted sensors report `unavailable`, `unsupported`, or `permission_denied`—never falsely marked `healthy` or `disabled`. Hardware health, 7-day operational stability, and configuration drift are reported separately alongside collection coverage.
- **Human-Only Remediation:** Alerts pair evidence with manual `ms-settings:` URIs, safe commands, and explicit `blast_radius` labels (`safe`, `needs_admin`, `backup_first`, `manual_review`). Sentinel never auto-modifies system settings or deletes files.

## Architecture Pipeline

```text
CLI Orchestrator (src/main.py)
        │
        ▼
Hardened Collector Runner (src/collector_runner.py: argument lists, timeouts, JSON normalization)
        │
        ▼
Six Independent Read-Only Collectors (src/collectors/)
  ├─ memory_startup   (RAM, pagefile, categorized startup sources, Edge policy vs user, OneDrive)
  ├─ storage_hygiene  (Volumes GB + %, Windows.old, Storage Sense, GPT/MBR & non-mutating EFI, bounded cache scan)
  ├─ hardware_smart   (Layered disk reliability, battery health vs charge %, thermal, BIOS/drivers, TPM/Secure Boot)
  ├─ power_stability  (Power plan, Fast Startup, PCIe ASPM, uptime, 4 separated 7-day Event Log categories)
  ├─ os_servicing     (Advisory pending-reboot flags, 7-day Windows Update & CBS servicing events)
  └─ security_tasks   (Separate Defender RTP & Tamper metrics, non-Microsoft scheduled task path audit)
        │
        ▼
Analyzer Engine & Fix Guides (src/analyzer.py, src/fix_guides.py)
  ├─ Coverage accounting + separated Health / Stability / Config Drift assessments
  ├─ 4-run rolling trend observations + 7-day alert deduplication & escalation cooldown
  └─ Manual remediation guidance with blast-radius tags
        │
        ├──> Local Markdown & Escaped Static HTML Reports (src/reporter.py -> data/reports/)
        ├──> Allowlisted Redacted Shareable ZIP Bundle (--bundle -> data/bundles/)
        └──> Atomic Local Storage (src/storage.py -> data/baseline.json, state.json, history/)
```

## Quickstart (Windows 10/11, Python 3.11+)

```powershell
git clone <your-repo-url> win-sentinel
cd win-sentinel
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

To run the unit test suite:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\pytest.exe -v
```

## CLI Modes

| Command | Behavior | Writes to `data/` |
| --- | --- | --- |
| `.\.venv\Scripts\python.exe -m src.main --dry-run` | Prints planned collectors, thresholds, allowlisted culprit paths, and write boundaries without running queries. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --portable-audit` | One-time stateless read-only audit printed to stdout (ideal for inspecting another Windows laptop). | **None** |
| `.\.venv\Scripts\python.exe -m src.main --init` | Explicitly creates or replaces `data/baseline.json` (preserving prior baseline as `baseline.prev.json`; warns if critical alerts exist). | `baseline.json`, `baseline.prev.json` |
| `.\.venv\Scripts\python.exe -m src.main --run` | Audits against `baseline.json`, updates 4-run rolling history and 7-day alert cooldowns, and writes Markdown + HTML reports. Defers if unplugged with battery `< 20%` (use `--force` to override). | `history/`, `reports/`, `state.json` (never modifies `baseline.json`) |
| `.\.venv\Scripts\python.exe -m src.main --bundle [--out path.zip]` | Exports an allowlisted, redacted ZIP (`manifest.json`, `snapshot.json`, `report.md`, `report.html`) stripping usernames, hostnames, IPs, MACs, disk serials, and secret CLI args. | `bundles/` (or `--out`) |

Add `--json` to `--portable-audit`, `--init`, or `--run` for raw JSON output.

## Weekly Local Automation (Task Scheduler)

Preview the weekly task configuration first with `-WhatIf` (no changes made):

```powershell
.\scripts\register_task.ps1 -Register -WhatIf
```

Register a weekly non-elevated, battery-friendly Sunday 10:00 AM audit (`StartWhenAvailable`, `PT10M` limit, `IgnoreNew`):

```powershell
.\scripts\register_task.ps1 -Register -DayOfWeek Sunday -Time 10:00
```

Remove the scheduled task cleanly:

```powershell
.\scripts\register_task.ps1 -Unregister
```

## Sample Redacted Report Excerpt

```markdown
# win-sentinel Audit Report (`run`)

- **Collected (UTC):** `2026-12-24T10:00:00Z`
- **Schema Version:** `1`
- **Collection Coverage:** `6/6` collectors completed · `61/65` metrics available

## Diagnostic Assessments
- **Health Assessment:** `healthy`
  - Verified storage reliability and hardware diagnostics show no warnings.
- **Stability Assessment:** `watch` (capped penalty: `15`)
  - 1 unexpected shutdown(s) (Kernel-Power 41 — evidence only, not proof of overheating) (+15 capped/30)

## Configuration Drift Observations (`compared`)
- Compared against baseline from 2026-12-17T10:00:00Z.
- **Fast Startup** (`power.fast_startup.enabled`): Fast Startup changed from False to True

## Rolling Short-Term Trend Observations
- C: free space decreased by 4.20 GB (79.80 -> 75.60 GB; observed change across last 4 snapshots)

## Active Alerts & Manual Fix Guides
- **[INFO] `storage.windows_old_present`** (config, blast radius: `backup_first`): Windows.old folder detected (~8.56 GB bounded estimate)
  - Evidence: filesystem:C:\Windows.old: Previous Windows installation folder present
  - Manual fix hint: Open Storage Settings (ms-settings:storagesense) -> Cleanup recommendations -> Previous Windows installation(s).
```

## Specification

For full technical contracts, data schemas, and phase roadmap, see [docs/PRD_AND_TECH_SPEC.md](docs/PRD_AND_TECH_SPEC.md).
