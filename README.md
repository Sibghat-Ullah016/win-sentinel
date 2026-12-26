# win-sentinel

Keep your Windows 10/11 laptop fast, healthy, and easy to troubleshoot—without cloud accounts, telemetry, or heavy background software.
Built for everyday modest laptops (such as 8 GB RAM / 256 GB NVMe), `win-sentinel` checks hardware health, pinpoints slowdowns, catches settings drift after updates, and gives you clear step-by-step fix playbooks.

## Why win-sentinel?

- **100% Offline & Private:** Zero cloud accounts, zero telemetry, zero external APIs, and zero remote assets.
- **Zero Background Bloat:** No always-on resident daemon—runs only when you click it (or via an optional ~3–10 second silent weekly check) and exits cleanly.
- **Read-Only Diagnostics:** Audits inspect Windows safely without changing settings; optional cleanup and fix tools always preview first and default to **No**.
- **Actionable Fix Playbooks:** Plain-English health reports pair evidence with step-by-step fix guides, `ms-settings:` links, offline copy buttons, and safety labels.

## Quick Start

### Option A — Quick Start (No Terminal Needed, Recommended)

1. **[Download win-sentinel (ZIP)](https://github.com/Sibghat-Ullah016/win-sentinel/archive/refs/heads/main.zip)**
2. Right-click the downloaded ZIP file and choose **Extract All**.
3. Open the extracted folder and double-click **`start.bat`**.
   - On the first run, `start.bat` automatically creates `.venv`, installs dependencies, builds your initial baseline (`data\baseline.json`), and opens the interactive utility menu.
   - *Requires **Python 3.11+**. If Python isn't installed yet, `start.bat` prints plain-English steps to install it from `python.org` (remembering to check "Add Python to PATH").*

### Option B — Developer Quick Start

```powershell
git clone https://github.com/Sibghat-Ullah016/win-sentinel.git
cd win-sentinel
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m src.main --init
.\.venv\Scripts\python.exe -m src.main --run --open --force
```

## Everyday Features

- **Health Audit (`--run`):** Checks RAM, startup bloat, C: and EFI disk space, SSD/battery health, recent crashes, Windows Update servicing, and Defender/antivirus in one 5-second executive HTML report.
- **Why-Slow (`--why-slow`):** Fast (<5s) live diagnosis showing which apps, hidden elevated system CPU load, pagefile pressure, disk I/O, recent stalls, or battery drain are slowing your laptop right now.
- **Update Pre-Flight (`--preflight`):** Checks disk space, EFI space, pending reboots, battery/AC power, and antivirus status before a Windows Update—returning `SAFE TO UPDATE`, `PROCEED WITH CAUTION`, or `FIX THIS FIRST`.
- **Safe Cache Cleanup (`--clean-preview`):** Previews resolved paths and optionally clears only 4 safe disposable caches (`%TEMP%` >10 min old, `pip`, `npm`, `CrashDumps`) while strictly blocking personal, system, and repo folders.
- **Fix-Safe (`--fix-safe`):** Interactively restores up to 3 reversible settings (`Fast Startup`, `PCIe ASPM AC`, and existing `Edge Background Mode` policy) back to your baseline if an update flips them.
- **Weekly Silent Check (`register_task.ps1`):** Optional invisible Task Scheduler check (`pythonw.exe`) that stays silent when healthy and only sends a Windows Toast when an actionable issue or new drift appears.
- **Redacted Support Bundle (`--bundle`):** Exports an allowlisted, PII-redacted ZIP (`data/bundles/`) that is safe to share when asking for troubleshooting help.

---

## Technical Reference (`v1.3.0`)

<details>
<summary><strong>1. All CLI Commands &amp; Flags</strong></summary>

| Command | Behavior | Writes / Modifications |
| --- | --- | --- |
| `.\.venv\Scripts\python.exe -m src.main --version` | Prints the installed version (`win-sentinel 1.3.0`) and exits `0`. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --dry-run` | Prints planned collectors, thresholds, allowlisted culprit paths, and write boundaries without running queries. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --portable-audit` | One-time stateless read-only audit printed to stdout. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --init` | Creates or replaces `data/baseline.json` (backing up prior baseline to `baseline.prev.json`; warns if critical issues exist). | `data/baseline.json`, `baseline.prev.json` |
| `.\.venv\Scripts\python.exe -m src.main --run [--open] [--notify] [--force]` | Audits against baseline, updates 4-run history & 7-day alert/drift cooldowns, writes local MD (unredacted) + executive HTML (redacted) reports (auto-pruning beyond 12 pairs). Defers if unplugged `< 20%` battery unless `--force` (emitting JSON when `--json` is set). `--open` opens the HTML report; `--notify` sends a Windows Toast only when actionable issues/new drift exist. | `data/history/`, `data/reports/`, `data/state.json` |
| `.\.venv\Scripts\python.exe -m src.main --bundle [--out path.zip]` | Exports an allowlisted, strictly redacted ZIP (`manifest.json`, `snapshot.json`, `report.md`, `report.html`). | `data/bundles/` (or `--out`) |
| `.\.venv\Scripts\python.exe -m src.main --why-slow` | Fast (<5s) read-only live diagnosis of RAM, overall vs visible CPU (detecting hidden elevated load), pagefile, disk I/O, 30-min stalls, and battery drain. | **None** |
| `.\.venv\Scripts\python.exe -m src.main --preflight` | Fast read-only Windows Update pre-flight check (`C:` free space, EFI >= 20 MB, OS servicing pending reboot, AC/battery >= 50%, Defender RTP / active 3rd-party AV). 3-tier verdict: `SAFE TO UPDATE`, `PROCEED WITH CAUTION`, or `FIX THIS FIRST` (exit code `1`). | **None** |
| `.\.venv\Scripts\python.exe -m src.main --fix-safe [--dry-run]` | Interactively restores ONLY 3 allowlisted reversible settings (`Fast Startup`, `PCIe ASPM AC`, existing `Edge Background Mode` policy) to baseline. Never silently creates new Edge policy keys. | Opt-in (`[y/N]`) allowlisted settings only |
| `.\.venv\Scripts\python.exe -m src.main --clean-preview [--dry-run]` | Previews resolved target paths and optionally reclaims 4 strictly allowlisted disposable caches (`%TEMP%` >10 min old, `pip`, `npm`, `CrashDumps`), blocking personal/system/repo directories, skipping symlinks/junctions, and pruning empty cache subdirs. | Opt-in (`[y/N]`) disposable caches only |

Common options:
- `--data-dir <path>` overrides the Sentinel-owned persistent data directory (default: `./data`).
- `--json` outputs machine-readable JSON for `--portable-audit`, `--init`, `--run` (including low-battery deferral), `--bundle`, `--why-slow`, `--preflight`, `--fix-safe --dry-run`, and `--clean-preview --dry-run`.

</details>

<details>
<summary><strong>2. Security, Privacy &amp; Offline Architecture</strong></summary>

### Core Design Boundaries

- **100% Local & Offline-First:** Zero network calls, zero external APIs, zero webhooks, and zero remote assets. Static HTML reports enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';` with pure-CSS print/accordion layout, and conditionally include a single SHA-256 hash-locked (`script-src 'sha256-...'`) offline clipboard script only when playbook command copy buttons are rendered.
- **Privacy & Redaction Boundaries:** Local HTML reports (`data/reports/*.html`) are automatically redacted before HTML escaping, whereas companion local Markdown reports (`data/reports/*.md`) remain unredacted for direct local inspection — always export via `--bundle` before sharing diagnostics externally.
- **No Resident Daemon:** Runs on demand via `start.bat` / CLI / Desktop Menu or via native Windows Task Scheduler (`pythonw.exe` invisible runs, ~3–10 seconds) and exits cleanly.
- **Strict Read-Only Diagnostics vs. Explicit Opt-In Remediation:**
  - All audit modes (`--dry-run`, `--portable-audit`, `--run`, `--init`, `--bundle`, `--why-slow`, `--preflight`) are **strictly read-only** against inspected Windows state (registry, volumes, partitions, EFI, Event Logs, Defender, scheduled tasks, files).
  - Sentinel-owned persistence writes only inside its gitignored `data/` directory using atomic swaps (`os.replace()`), with rolling retention (`4` history snapshots, `12` report pairs).
  - Everyday opt-in utilities (`--fix-safe`, `--clean-preview`) are strictly allowlisted, default-No interactive confirmation, support `--dry-run`, display resolved target paths before confirmation, skip symlinks/junctions, and never touch personal folders (`Downloads`, `Documents`, `Desktop`, `Pictures`, `Music`, `Videos`, `Projects`) or protected system/repo directories (`%SystemRoot%`, `%ProgramFiles%`, `%ProgramData%`, repository root).
- **Evidence & Uncertainty Transparency:** Missing or restricted sensors report `unavailable`, `unsupported`, or `permission_denied`—never falsely marked `healthy` or `disabled`. Hardware health, 7-day operational stability, and configuration drift are reported separately alongside collection coverage.
- **Human-Only Structured Fix Playbooks:** Alerts pair evidence (with 12-hour local timestamps) with structured step-by-step fix playbooks (`Requires Admin`, `Warning`, `Fix Steps` with offline copy buttons in HTML, and `Verify`), manual `ms-settings:` URIs, safe commands, and explicit `blast_radius` labels (`safe`, `needs_admin`, `backup_first`, `manual_review`).

### Architecture Pipeline

```text
1-Click Launcher (start.bat)  /  CLI Orchestrator (src/main.py)  /  Desktop Menu (scripts/win_sentinel_menu.ps1)
        │
        ▼
Hardened Collector Runner (src/collector_runner.py: CREATE_NO_WINDOW, timeouts, bounded I/O)
        │
        ▼
Six Independent Read-Only Collectors (src/collectors/)
  ├─ memory_startup   (RAM, pagefile pressure, StartupApproved-aware startup audit, Edge policy vs user, OneDrive)
  ├─ storage_hygiene  (Volumes GB + %, Windows.old, Storage Sense, non-mounting GPT EFI Free MB, depth-6 cache scan)
  ├─ hardware_smart   (Batched CIM disk reliability, Standard Mode skips admin-only CIM queries, battery health vs charge %, thermal, BIOS/drivers, TPM/Secure Boot)
  ├─ power_stability  (Power plan, Fast Startup, PCIe ASPM, boot type, per-provider capped 7-day Event Log queries)
  ├─ os_servicing     (Separated OS servicing vs benign file-rename reboot flags, Event ID 19 recovery awareness & KB-aware WU resolution, CBS events)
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

</details>

<details>
<summary><strong>3. Weekly Silent Automation &amp; Desktop Shortcut</strong></summary>

### 1-Click Desktop Menu & Shortcut

Double-click `start.bat`, or launch the interactive PowerShell utility menu directly:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\win_sentinel_menu.ps1
```

Create a Desktop shortcut (preview first with `-WhatIf`):

```powershell
.\scripts\create_shortcut.ps1 -WhatIf
.\scripts\create_shortcut.ps1
```

Menu options include `[1]` Quick Health Check (`--run --open --force`), `[2]` Full Hardware Check (Admin UAC `--run --force` with pause-on-exit summary, then opens the generated HTML report from the non-elevated parent menu with reparse-point checks), `[3]` Why-Slow, `[4]` Fix-Safe (with optional Admin rerun for HKLM settings), `[5]` Clean-Preview, `[6]` Pre-Flight Check, `[7]` Update Baseline (`--init`), `[8]` Export Redacted Bundle (`--bundle`), and `[9]` Open Latest HTML Report.

### Silent Event-Driven Automation (Task Scheduler)

Preview the task configuration first with `-WhatIf` (defaults safely to `-RunLevel Limited` for user-writable workspaces, without making changes):

```powershell
.\scripts\register_task.ps1 -Register -WhatIf
```

Register a safe non-elevated scheduled task (runs invisibly via `.venv\Scripts\pythonw.exe` with `MultipleInstances = IgnoreNew` and battery protection):

```powershell
.\scripts\register_task.ps1 -Register -DayOfWeek Sunday -Time 10:00
```

> **Elevated Scheduled Tasks (`-RunLevel Highest`):** Opt-in only. To prevent Local Privilege Escalation on user-writable folders, `-RunLevel Highest` requires an Administrator terminal **and** strictly verifies that the repo root, `.venv`, `src`, and `pythonw.exe` have no NTFS reparse points and grant write/modify NTFS ACLs only to `Administrators` / `SYSTEM` (e.g., an ACL-hardened `%ProgramFiles%\win-sentinel` deployment).

Triggers attached:
1. **Weekly schedule** (default Sunday at 10:00 AM)
2. **Post-OS-Servicing** (`Setup` log `Microsoft-Windows-Servicing` Event ID `2`, `PT5M` delay — ignores daily Defender definition updates and coalesces multi-package cumulative updates)
3. **Post-Crash / Freeze** (`System` log `Microsoft-Windows-Kernel-Power` Event ID `41`, `PT2M` delay)

Remove the scheduled task cleanly:

```powershell
.\scripts\register_task.ps1 -Unregister
```

</details>

<details>
<summary><strong>4. Sample Redacted Report Excerpt</strong></summary>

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
- **[WARNING] `storage.windows_old_present`** (config, blast radius: `backup_first`): Windows.old folder detected (~8.56 GB bounded estimate)
  - Evidence: filesystem:C:\Windows.old: Previous Windows installation folder present
  - **Requires Admin:** Yes
  - **Warning:** Deleting `C:\Windows.old` permanently removes the option to roll back to your previous Windows build. Proceed only if your current build is stable.
  - **Fix Steps:**
    1. Try Windows Storage Settings first: open `ms-settings:storagesense` -> Cleanup recommendations -> Previous Windows installation(s) -> Clean up.
    2. If Storage Sense does not list or remove `Windows.old`, use Disk Cleanup as the reliable fallback: press `Win + R`, run `cleanmgr`, select `C:`, click "Clean up system files", select `C:` again, check "Previous Windows installation(s)", and click OK.
  - **Verify:** Confirm `C:\Windows.old` no longer exists and C: free space increased on the next win-sentinel run.
```

</details>

<details>
<summary><strong>5. For Developers: Tests, Lint &amp; Spec</strong></summary>

Install dev dependencies and run the full test and lint suite:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\pytest.exe -q
.\.venv\Scripts\ruff.exe check src tests
```

For the foundational v1.1 technical specification, data schemas, and phase roadmap, see [docs/PRD_AND_TECH_SPEC.md](docs/PRD_AND_TECH_SPEC.md).

</details>
