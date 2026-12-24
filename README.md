# win-sentinel

A portable, 100% local, privacy-first Windows 10/11 diagnostic, drift-monitoring, and everyday utility toolkit built for modest laptops (e.g., 8 GB RAM / 256 GB NVMe) with zero cloud accounts, zero telemetry, and zero background daemons.

## Core Design Boundaries

- **100% Local & Offline-First:** Zero network calls, zero external APIs, zero webhooks, and zero remote assets. Static HTML reports enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';` with zero JavaScript and pure-CSS print/accordion support.
- **No Resident Daemon:** Runs on demand via CLI / Desktop Menu or via native Windows Task Scheduler (`pythonw.exe` invisible runs, ~3–10 seconds) and exits cleanly.
- **Strict Read-Only Diagnostics vs. Explicit Opt-In Remediation:**
  - All audit modes (`--dry-run`, `--portable-audit`, `--run`, `--init`, `--bundle`, `--why-slow`, `--preflight`) are **strictly read-only** against inspected Windows state (registry, volumes, partitions, EFI, Event Logs, Defender, scheduled tasks, files).
  - Sentinel-owned persistence writes only inside its gitignored `data/` directory using atomic swaps (`os.replace()`), with rolling retention (`4` history snapshots, `12` report pairs).
  - Everyday opt-in utilities (`--fix-safe`, `--clean-preview`) are strictly allowlisted, default-No interactive confirmation, support `--dry-run`, and never touch personal folders (`Downloads`, `Documents`, `Desktop`, `Pictures`, `Music`, `Videos`, `Projects`).
- **Evidence & Uncertainty Transparency:** Missing or restricted sensors report `unavailable`, `unsupported`, or `permission_denied`—never falsely marked `healthy` or `disabled`. Hardware health, 7-day operational stability, and configuration drift are reported separately alongside collection coverage.
- **Human-Only Remediation Guides:** Alerts pair evidence (with 12-hour local timestamps) with manual `ms-settings:` URIs, safe commands, and explicit `blast_radius` labels (`safe`, `needs_admin`, `backup_first`, `manual_review`).

## Architecture Pipeline

```text
CLI Orchestrator (src/main.py)  /  1-Click Desktop Menu (scripts/win_sentinel_menu.ps1)
        │
        ▼
Hardened Collector Runner (src/collector_runner.py: CREATE_NO_WINDOW, timeouts, bounded I/O)
        │
        ▼
Six Independent Read-Only Collectors (src/collectors/)
  ├─ memory_startup   (RAM, pagefile pressure, StartupApproved-aware startup audit, Edge policy vs user, OneDrive)
  ├─ storage_hygiene  (Volumes GB + %, Windows.old, Storage Sense, non-mounting GPT EFI Free MB, depth-6 cache scan)
  ├─ hardware_smart   (Batched CIM disk reliability, battery health vs charge %, thermal, BIOS/drivers, TPM/Secure Boot)
  ├─ power_stability  (Power plan, Fast Startup, PCIe ASPM, boot type, per-provider capped 7-day Event Log queries)
  ├─ os_servicing     (Separated OS servicing vs benign file-rename reboot flags, KB-aware WU resolution, CBS events)
  └─ security_tasks   (Defender RTP + 3rd-party AV awareness, Tamper Protection, PATHEXT-aware task audit)
        │
        ▼
Analyzer Engine & Fix Guides (src/analyzer.py, src/fix_guides.py)
  ├─ Coverage accounting + separated Health / Stability / Config Drift assessments
  ├─ 4-run rolling trends + 7-day alert/drift-fingerprint cooldown & escalation tracking
  └─ Human-only remediation guidance with blast-radius tags
        │
        ├──> Local Markdown & 5-Second Executive Static HTML Reports (src/reporter.py -> data/reports/)
        ├──> Smart Windows WinRT Toast Notifier (--notify -> src/notifier.py)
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

To run tests and lint checks:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\pytest.exe -q
ruff check src tests
```

## CLI Modes

| Command | Behavior | Writes / Modifications |
| --- | --- | --- |
| `.\.venv\Scripts\python.exe -m src.main --dry-run` | Prints planned collectors, thresholds, allowlisted culprit paths, and write boundaries without running queries. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --portable-audit` | One-time stateless read-only audit printed to stdout. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --init` | Creates or replaces `data/baseline.json` (backing up prior baseline to `baseline.prev.json`; warns if critical issues exist). | `data/baseline.json`, `baseline.prev.json` |
| `.\.venv\Scripts\python.exe -m src.main --run [--open] [--notify] [--force]` | Audits against baseline, updates 4-run history & 7-day alert/drift cooldowns, writes MD + executive HTML reports (auto-pruning beyond 12 pairs). Defers if unplugged `< 20%` battery unless `--force`. `--open` opens the HTML report; `--notify` sends a Windows Toast only when actionable issues/new drift exist. | `data/history/`, `data/reports/`, `data/state.json` |
| `.\.venv\Scripts\python.exe -m src.main --bundle [--out path.zip]` | Exports an allowlisted, strictly redacted ZIP (`manifest.json`, `snapshot.json`, `report.md`, `report.html`). | `data/bundles/` (or `--out`) |
| `.\.venv\Scripts\python.exe -m src.main --why-slow` | Fast (<5s) read-only live diagnosis of RAM, overall vs visible CPU (detecting hidden elevated load), pagefile, disk I/O, 30-min stalls, and battery drain. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --preflight` | Fast read-only Windows Update pre-flight check (`C:` free space, EFI >= 20 MB, OS servicing pending reboot, AC/battery >= 50%, Defender RTP). 3-tier verdict: `SAFE TO UPDATE`, `PROCEED WITH CAUTION`, or `FIX THIS FIRST` (exit code `1`). | **None** |
| `.\.venv\Scripts\python.exe -m src.main --fix-safe [--dry-run]` | Interactively restores ONLY 3 allowlisted reversible settings (`Fast Startup`, `PCIe ASPM AC`, existing `Edge Background Mode` policy) to baseline. Never silently creates new Edge policy keys. | Opt-in (`[y/N]`) allowlisted settings only |
| `.\.venv\Scripts\python.exe -m src.main --clean-preview [--dry-run]` | Previews and optionally reclaims 4 strictly allowlisted disposable caches (`%TEMP%` >10 min old, `pip`, `npm`, `CrashDumps`), skipping symlinks/junctions and pruning empty cache subdirs. | Opt-in (`[y/N]`) disposable caches only |

Add `--json` to `--portable-audit`, `--init`, `--run`, `--bundle`, `--why-slow`, `--preflight`, or `--fix-safe --dry-run` / `--clean-preview --dry-run` for machine-readable JSON output.

## 1-Click Desktop Menu

Launch the interactive PowerShell utility menu directly:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\win_sentinel_menu.ps1
```

Or create a Desktop shortcut (preview first with `-WhatIf`):

```powershell
.\scripts\create_shortcut.ps1 -WhatIf
.\scripts\create_shortcut.ps1
```

Menu options include `[1]` Quick Health Check (`--run --open --force`), `[2]` Full Hardware Check (Admin UAC with pause-on-exit summary), `[3]` Why-Slow, `[4]` Fix-Safe (with optional Admin rerun for HKLM settings), `[5]` Clean-Preview, `[6]` Pre-Flight Check, `[7]` Update Baseline (`--init`), `[8]` Export Redacted Bundle (`--bundle`), and `[9]` Open Latest HTML Report.

## Silent Event-Driven Automation (Task Scheduler)

Preview the task configuration first with `-WhatIf` (works in a non-admin terminal without making changes):

```powershell
.\scripts\register_task.ps1 -Register -WhatIf
```

Register from an **Administrator** PowerShell terminal (runs invisibly via `.venv\Scripts\pythonw.exe` with `MultipleInstances = IgnoreNew` and battery protection):

```powershell
.\scripts\register_task.ps1 -Register -DayOfWeek Sunday -Time 10:00
```

Triggers attached:
1. **Weekly schedule** (default Sunday at 10:00 AM)
2. **Post-OS-Servicing** (`Setup` log `Microsoft-Windows-Servicing` Event ID `2`, `PT5M` delay — ignores daily Defender definition updates and coalesces multi-package cumulative updates)
3. **Post-Crash / Freeze** (`System` log `Microsoft-Windows-Kernel-Power` Event ID `41`, `PT2M` delay)

Remove the scheduled task cleanly:

```powershell
.\scripts\register_task.ps1 -Unregister
```

## Sample Redacted Report Excerpt

```markdown
# win-sentinel Audit Report (`run`)

- **Collected:** 24 Dec 2026, 03:00 PM UTC+05:00 (2026-12-24T10:00:00Z)
- **Schema Version:** `1`
- **Collection Coverage:** `6/6` collectors completed · `61/65` metrics available

## Diagnostic Assessments
- **Health Assessment:** `healthy`
  - Verified storage reliability and hardware diagnostics show no warnings.
- **Stability Assessment:** `watch` (capped penalty: `15`)
  - 1 unexpected shutdown(s) (Kernel-Power 41 — evidence only, not proof of overheating) (+15 capped/30)

## Configuration Drift Observations (`compared`)
- Compared against baseline from 17 Dec 2026, 03:00 PM UTC+05:00 (2026-12-17T10:00:00Z).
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
