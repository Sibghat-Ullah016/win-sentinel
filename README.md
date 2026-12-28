# win-sentinel

Keep your Windows 10/11 laptop fast, healthy, and easy to troubleshoot—without cloud accounts, telemetry, or heavy background software.
Built for everyday modest laptops (such as 8 GB RAM / 256 GB NVMe), `win-sentinel` checks hardware health, pinpoints slowdowns, catches settings drift after updates, verifies whether fixes worked, and gives you clear step-by-step fix playbooks.

## Why win-sentinel?

- **100% Offline & Private:** Zero cloud accounts, zero telemetry, zero external APIs, and zero remote assets—enforced by an automated zero-network AST static guard across `src/` and `scripts/*.ps1`, with PII redaction enabled by default.
- **Fast & Zero Background Bloat:** Batched single-subprocess read-only PowerShell/CIM queries keep scans fast with per-query fault isolation and timing telemetry—no always-on resident daemon.
- **Read-Only Diagnostics & Verified Fixes:** Audits inspect Windows safely without changing settings; optional cleanup/fix tools preview first and default to **No**, and `--verify-fix` confirms before-vs-after results without false positives.
- **Actionable Windows 11 Playbooks:** Plain-English executive HTML reports pair evidence with a Developer Mode toggle, allowlisted clickable `ms-settings:` links, Windows 11 menu paths, `Win + R` fallbacks, copyable `.msc`/`.cpl` command blocks, and one-click redacted summary copy.

## Quick Start

### Option A — Quick Start (No Terminal Needed, Recommended)

1. **[Download win-sentinel (ZIP)](https://github.com/Sibghat-Ullah016/win-sentinel/archive/refs/heads/main.zip)**
2. Right-click the downloaded ZIP file and choose **Extract All**.
3. Open the extracted folder and double-click **`start.bat`**.
   - On the first run, `start.bat` automatically creates `.venv`, installs dependencies, builds your initial baseline (`data\baseline.json`), and opens the interactive utility menu.
   - *Requires **Python 3.11+**. If Python isn't installed yet, `start.bat` prints plain-English steps to install it from `python.org` (remembering to check "Add Python to PATH").*

### Option B — Developer Quick Start (`win-sentinel` CLI)

```powershell
git clone https://github.com/Sibghat-Ullah016/win-sentinel.git
cd win-sentinel
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
.\.venv\Scripts\win-sentinel.exe --init
.\.venv\Scripts\win-sentinel.exe --run --open --force
```

> You can invoke every command either via `.\.venv\Scripts\win-sentinel.exe ...` (once installed via `pyproject.toml`) or directly via `.\.venv\Scripts\python.exe -m src.main ...`.

## Everyday Features

- **Health Audit (`--run`):** Runs six read-only collectors backed by a batched single-subprocess PowerShell/CIM runner, generating an executive HTML report with a **Plain-English / Developer Mode** toggle (raw metric keys, `Source` column, and **Batch Query Timings**), **One-Click Copy Redacted Summary** (with `file://` clipboard fallback), inline **SVG Trends** sparklines (`C:` free space, Battery Health %, Startup Apps), and accurate total scan duration.
- **Fix Verification (`--verify-fix`):** Runs a fresh scan and diffs it against the immediately preceding history snapshot—displaying resolved, improved, unchanged, regressed, and anti-false-positive `inconclusive` outcomes (when a previously unhealthy sensor becomes unreadable/permission-denied) alongside a Verify-Fix confirmation banner in the HTML report and structured `--verify-fix --json` output.
- **Named Checkpoints (`--checkpoint`, `--compare-checkpoint`, `--list-checkpoints`):** Save labeled snapshots (e.g., before a driver or Windows update) under `data/checkpoints/` and compare a fresh scan later—showing improvements, regressions, unchanged items, inconclusive sensors, and configuration changes in a redacted Checkpoint Comparison banner in HTML and Markdown reports.
- **Offline BSOD & Wi-Fi Event Correlator:** Correlates 7-day bugcheck/unexpected-shutdown events (`1001`, `41`, `6008`) with recent Windows Updates (`19`) and newly installed services/drivers (`7045`) within 48 hours prior as probable-cause hints (no binary `.dmp` parsing), and detects repeated non-benign WLAN-AutoConfig instability (`8002`, `8003`, `11002`; excluding informational `11004` and benign disconnect reasons, capped at `warning`).
- **Fixed-Path Hidden Space Hogs:** Measures a strict fixed allowlist (`SoftwareDistribution\Download`, `Minidump`, `hiberfil.sys` via single `stat`, `Windows.old`, vendor caches `AMD`/`NVIDIA`/`Intel`/`Dell`/`HP`/`SWSetup`, and `%TEMP%`) under bounded depth, file, and time caps without following symlinks or scanning personal documents.
- **Suspicious Startup Watchdog:** Flags startup entries and logon scheduled tasks pointing to high-risk user-writable paths (`\AppData\Local\Temp\`, `\Users\Public\`, `\Downloads\`), script/LOLBin launchers (`powershell`, `wscript`, `cscript`, `mshta`, `cmd /c`), or unsigned/invalid non-Microsoft executables (capped at 20 batched read-only `Get-AuthenticodeSignature` checks), with source-aware routing to Startup Settings or Task Scheduler.
- **Why-Slow (`--why-slow`):** Fast (<5s) live diagnosis showing which apps, hidden elevated system CPU load, pagefile pressure, disk I/O, recent stalls, or battery drain are slowing your laptop right now.
- **Update Pre-Flight (`--preflight`):** Checks disk space, EFI space, pending reboots, battery/AC power, and antivirus status before a Windows Update—returning `SAFE TO UPDATE`, `PROCEED WITH CAUTION`, or `FIX THIS FIRST`.
- **Safe Cache Cleanup (`--clean-preview`):** Previews resolved paths and optionally clears only 4 safe disposable caches (`%TEMP%` >10 min old, `pip`, `npm`, `CrashDumps`) while strictly blocking personal, system, and repo folders.
- **Fix-Safe (`--fix-safe`):** Interactively restores up to 3 reversible settings (`Fast Startup`, `PCIe ASPM AC`, and existing `Edge Background Mode` policy) back to your baseline if an update flips them.
- **Hardened Preferences (`--config`) & Everyday Menu:** Configure report format (`html`/`md`/`both`), auto-open, theme (`auto`/`dark`/`light`), battery deferral threshold, report retention, and Markdown PII redaction in `data/config.json`—via `--config` or the plain-English grouped Main Menu (13 options) and Settings Submenu.
- **Weekly Silent Check (`register_task.ps1`):** Optional invisible Task Scheduler check (`pythonw.exe`) that stays silent when healthy and sends a click-to-open Windows Toast notification when an actionable issue or new drift appears.
- **Redacted Support Bundle (`--bundle`):** Exports an allowlisted, PII-redacted ZIP (`data/bundles/`) that is safe to share when asking for troubleshooting help.

---

## Technical Reference (`v1.6.0`)

<details>
<summary><strong>1. All CLI Commands &amp; Flags</strong></summary>

Every command below works with `.\.venv\Scripts\win-sentinel.exe` or `.\.venv\Scripts\python.exe -m src.main`:

| Command | Behavior | Writes / Modifications |
| --- | --- | --- |
| `win-sentinel --version` | Prints the installed version (`win-sentinel 1.6.0`) and exits `0`. | **None** |
| `win-sentinel --dry-run` | Prints planned collectors, thresholds, allowlisted culprit paths, and write boundaries without running queries. | **None** |
| `win-sentinel --portable-audit` | One-time stateless read-only audit printed to stdout. | **None** |
| `win-sentinel --init` | Creates or replaces `data/baseline.json` (backing up prior baseline to `baseline.prev.json`; warns if critical issues exist). | `data/baseline.json`, `baseline.prev.json` |
| `win-sentinel --run [--open] [--notify] [--force]` | Audits against baseline, updates 4-run history & 7-day alert/drift cooldowns, and writes reports according to `data/config.json` (`both`/`html`/`md`, redacted by default, auto-pruning beyond `retention_count`). Defers if unplugged under `battery_deferral_pct` (default `20%`) unless `--force` (emitting JSON when `--json` is set). `--open` explicitly opens the HTML report; `--notify` sends a click-to-open Windows Toast only when actionable issues or new drift exist. | `data/history/`, `data/reports/`, `data/state.json` |
| `win-sentinel --verify-fix [--open] [--json]` | Runs a fresh scan and compares against the immediately preceding compatible snapshot in `data/history/` (before saving the new snapshot) to verify fixes without self-diffing, classifying sensors that drop to unavailable/permission-denied as `inconclusive`. Writes reports with a Verify-Fix confirmation banner; `--open` explicitly opens the HTML report. | `data/history/`, `data/reports/`, `data/state.json` |
| `win-sentinel --checkpoint <name> [--json]` | Runs a read-only scan and atomically saves a named checkpoint under `data/checkpoints/<name>.json`. Names must match `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$` (rejects traversal/separators/spaces). | `data/checkpoints/<name>.json` |
| `win-sentinel --compare-checkpoint <name> [--open] [--json]` | Runs a fresh scan and compares against a saved named checkpoint (reusing fix-verification and drift diffing), rendering a redacted Checkpoint Comparison banner in HTML and Markdown reports. | `data/reports/` |
| `win-sentinel --list-checkpoints [--json]` | Lists saved named checkpoints under `data/checkpoints/` newest-first without modifying or following symlinks. | **None** |
| `win-sentinel --config show \| set <key>=<value> \| reset` | Displays, updates, or resets hardened user preferences in `data/config.json` (`report_format`, `auto_open`, `theme`, `battery_deferral_pct`, `retention_count`, `redact_markdown`). Rejects symlinks, validates/clamps values, and writes atomically. | `data/config.json` (`set`/`reset` only) |
| `win-sentinel --bundle [--out path.zip]` | Exports an allowlisted, strictly redacted ZIP (`manifest.json`, `snapshot.json`, `report.md`, `report.html`). | `data/bundles/` (or `--out`) |
| `win-sentinel --why-slow` | Fast (<5s) read-only live diagnosis of RAM, overall vs visible CPU (detecting hidden elevated load), pagefile, disk I/O, 30-min stalls, and battery drain. | **None** |
| `win-sentinel --preflight` | Fast read-only Windows Update pre-flight check (`C:` free space, EFI >= 20 MB, OS servicing pending reboot, AC/battery >= 50%, Defender RTP / active 3rd-party AV). 3-tier verdict: `SAFE TO UPDATE`, `PROCEED WITH CAUTION`, or `FIX THIS FIRST` (exit code `1`). | **None** |
| `win-sentinel --fix-safe [--dry-run]` | Interactively restores ONLY 3 allowlisted reversible settings (`Fast Startup`, `PCIe ASPM AC`, existing `Edge Background Mode` policy) to baseline. Never silently creates new Edge policy keys. | Opt-in (`[y/N]`) allowlisted settings only |
| `win-sentinel --clean-preview [--dry-run]` | Previews resolved target paths and optionally reclaims 4 strictly allowlisted disposable caches (`%TEMP%` >10 min old, `pip`, `npm`, `CrashDumps`), blocking personal/system/repo directories, skipping symlinks/junctions, and pruning empty cache subdirs. | Opt-in (`[y/N]`) disposable caches only |

Common options & preferences:
- `--data-dir <path>` overrides the Sentinel-owned persistent data directory (default: `./data`).
- `--json` outputs machine-readable JSON for `--portable-audit`, `--init`, `--run` (including low-battery deferral), `--verify-fix`, `--checkpoint`, `--compare-checkpoint`, `--list-checkpoints`, `--bundle`, `--why-slow`, `--preflight`, `--fix-safe --dry-run`, `--clean-preview --dry-run`, and `--config`.
- `--open` is an explicit CLI override for `--run`, `--verify-fix`, and `--compare-checkpoint` (CLI runs do not unexpectedly launch a browser without `--open`; the interactive menu reads `auto_open` from `data/config.json` and passes `--open` accordingly).
- `data/config.json` defaults: `report_format=both`, `auto_open=true`, `theme=auto`, `battery_deferral_pct=20` (`5`–`80`), `retention_count=30` (`5`–`365`), `redact_markdown=true`.

</details>

<details>
<summary><strong>2. Security, Privacy &amp; Offline Architecture</strong></summary>

### Core Design Boundaries

- **100% Local & Offline-First (AST-Guarded):** Zero network calls, zero external APIs, zero webhooks, and zero remote assets. An automated static guard (`TestZeroNetworkAstGuard`) scans `src/` and `scripts/*.ps1` to block network imports and PowerShell network cmdlets. Static HTML reports enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; base-uri 'none'; form-action 'none';` with pure-CSS layout, inline SVG Trends sparklines, and a single dynamically SHA-256 hash-locked offline UX script (Plain-English/Developer Mode toggle, One-Click Copy Redacted Summary with `file://` clipboard fallback, and playbook/tool copy buttons).
- **Privacy & Redaction by Default:** Local HTML reports (`data/reports/*.html`), local Markdown reports (`data/reports/*.md`, controlled by `redact_markdown=true` default in `data/config.json`), and `--bundle` ZIP exports all redact usernames, hostnames, MAC/IP addresses, serial numbers, and CLI secrets by default.
- **No Resident Daemon:** Runs on demand via `start.bat` / `win-sentinel` CLI / Desktop Menu or via native Windows Task Scheduler (`pythonw.exe` invisible runs) and exits cleanly.
- **Strict Read-Only Diagnostics vs. Explicit Opt-In Remediation:**
  - All audit modes (`--dry-run`, `--portable-audit`, `--run`, `--verify-fix`, `--init`, `--bundle`, `--why-slow`, `--preflight`) are **strictly read-only** against inspected Windows state (registry, volumes, partitions, EFI, Event Logs, Defender, scheduled tasks, files).
  - Sentinel-owned persistence writes only inside its gitignored `data/` directory using atomic swaps (`os.replace()`) and symlink/reparse-point checks, with rolling retention (`4` history snapshots, configurable `retention_count` defaulting to `30` report pairs).
  - Everyday opt-in utilities (`--fix-safe`, `--clean-preview`) are strictly allowlisted, default-No interactive confirmation, support `--dry-run`, display resolved target paths before confirmation, skip symlinks/junctions, and never touch personal folders (`Downloads`, `Documents`, `Desktop`, `Pictures`, `Music`, `Videos`, `Projects`) or protected system/repo directories (`%SystemRoot%`, `%ProgramFiles%`, `%ProgramData%`, repository root).
- **Signal Quality & Uncertainty Transparency:**
  - Missing or restricted sensors report `unavailable`, `unsupported`, or `permission_denied`—never falsely marked `healthy` or `disabled`, and classified as `inconclusive` during `--verify-fix` rather than falsely claiming a fix succeeded.
  - Windows Update servicing filters offline/transient Event ID 25 noise, normalizes Windows 11 builds (`>= 22000`) so they are never mislabeled as Windows 10, and tracks Event ID 19 recovery & KB resolution.
  - Hardware health, 7-day operational stability, and configuration drift are reported separately alongside collection coverage.
- **Allowlisted Windows 11 Navigation & Source-Aware Playbooks:** Alerts pair evidence (with 12-hour local timestamps) with structured step-by-step fix playbooks (`Requires Admin`, `Warning`, `Fix Steps` with offline copy buttons, and `Verify`), allowlisted clickable `ms-settings:` links in HTML paired with plain-English Windows 11 menu paths and explicit `Win + R` fallback commands, copyable `.msc`/`.cpl` system tool blocks (never linkified as executable schemes), source-aware `startup.new_bloat_added` routing (`Task:` logon tasks -> `taskschd.msc`, Registry/Startup-folder/UWP apps -> `ms-settings:startupapps`, mixed -> both), and explicit `blast_radius` labels (`safe`, `needs_admin`, `backup_first`, `manual_review`).

### Architecture Pipeline

```text
1-Click Launcher (start.bat)  /  CLI Entrypoint (win-sentinel / src/main.py)  /  Everyday Menu (scripts/win_sentinel_menu.ps1)
        │
        ▼
Batched Read-Only PowerShell/CIM Runner (src/collectors/powershell_batch.py + src/collector_runner.py)
  └─ Single-subprocess CIM/Event/Servicing batching, per-query fault isolation, timing telemetry, CREATE_NO_WINDOW
        │
        ▼
Six Independent Read-Only Collectors (src/collectors/)
  ├─ memory_startup   (RAM, pagefile pressure, StartupApproved-aware startup audit, suspicious path/LOLBin/Authenticode watchdog capped at 20 checks, Edge policy vs user, OneDrive)
  ├─ storage_hygiene  (Volumes GB + %, Windows.old, Storage Sense, non-mounting GPT EFI Free MB, depth-6 cache scan, fixed-path hidden space hogs)
  ├─ hardware_smart   (Batched CIM disk reliability, Standard Mode skips admin-only CIM queries, battery health vs charge %, thermal, BIOS/drivers, TPM/Secure Boot)
  ├─ power_stability  (Power plan, Fast Startup, PCIe ASPM, boot type, per-provider capped 7-day Event Log queries, BSOD 48h correlator, noise-calibrated Wi-Fi instability)
  ├─ os_servicing     (Windows 11 build normalization, separated servicing vs file-rename reboot flags, Event ID 25 offline/transient filtering, Event ID 19 & KB recovery, CBS events)
  └─ security_tasks   (Defender RTP + 3rd-party AV awareness, Tamper Protection, PATHEXT-aware task audit)
        │
        ▼
Analyzer, Verify-Fix Diff Engine & Navigation Playbooks (src/analyzer.py, src/verify_fix.py, src/fix_guides.py, src/win_nav.py)
  ├─ Coverage accounting + separated Health / Stability / Config Drift assessments
  ├─ Before-vs-after fix verification diff engine with anti-false-positive inconclusive handling
  ├─ 4-run rolling trends + 7-day alert/drift-fingerprint cooldown & escalation tracking
  └─ Allowlisted ms-settings: links, Windows 11 menu paths, Win + R fallbacks, source-aware startup routing
        │
        ├──> Redacted Markdown & Executive HTML Reports (src/reporter.py -> data/reports/: Plain-English/Dev toggle, SVG sparklines, Verify-Fix & Checkpoint banners)
        ├──> Click-to-Open Windows WinRT Toast Notifier (--notify -> src/notifier.py)
        ├──> Allowlisted Redacted Shareable ZIP Bundle (--bundle -> data/bundles/)
        └──> Atomic Local Storage, Checkpoints & Hardened Preferences (src/storage.py, src/checkpoints.py, src/config.py -> data/baseline.json, checkpoints/, config.json, state.json, history/)
```

</details>

<details>
<summary><strong>3. Weekly Silent Automation, Everyday Menu &amp; Desktop Shortcut</strong></summary>

### 1-Click Everyday Menu & Desktop Shortcut

Double-click `start.bat`, or launch the interactive PowerShell utility menu directly:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\win_sentinel_menu.ps1
```

Create a Desktop shortcut (preview first with `-WhatIf`):

```powershell
.\scripts\create_shortcut.ps1 -WhatIf
.\scripts\create_shortcut.ps1
```

The plain-English grouped **Main Menu** provides 13 options (`[0]` Exit):
- **Health & Checks:** `[1]` Quick Health Check (`--run --force`, auto-opening per settings), `[2]` Full Hardware Check (Admin UAC `--run --force` with pause-on-exit summary, then opens the new report from the non-elevated parent menu after reparse-point checks), `[3]` Why Is My Laptop Slow? (`--why-slow`), `[4]` Check If a Fix Worked (`--verify-fix`).
- **Maintenance & Safety:** `[5]` Check Safe Cache to Clean (`--clean-preview`), `[6]` Pre-Update Safety Check (`--preflight`), `[7]` Restore Safe Settings (`--fix-safe`, with optional Admin rerun for HKLM settings), `[8]` Save Current PC as Normal (`--init`).
- **Reports & Settings:** `[9]` Open Latest Report, `[10]` Create Shareable Report (`--bundle`), `[11]` Settings, `[12]` Save Named Checkpoint (`--checkpoint <name>`), `[13]` Compare Against Checkpoint (`--list-checkpoints` + `--compare-checkpoint <name>`).

Option `[11]` opens the plain-English **Settings Submenu** (`[1]`–`[7]` + `[0]` Back), accepting human-friendly values (`Web Page` / `Text` / `Both`, `On` / `Off`, `Auto` / `Dark` / `Light`, battery `%`, report retention count, privacy redaction toggle, and default reset) backed by `data/config.json`.

### Silent Event-Driven Automation (Task Scheduler)

Preview the task configuration first with `-WhatIf` (defaults safely to `-RunLevel Limited` for user-writable workspaces, without making changes):

```powershell
.\scripts\register_task.ps1 -Register -WhatIf
```

Register a safe non-elevated scheduled task (runs invisibly via `.venv\Scripts\pythonw.exe` with `MultipleInstances = IgnoreNew`, battery deferral protection, and click-to-open Toast notifications):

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
    1. Try Windows Storage Settings first: open `Settings -> System -> Storage` (or press `Win + R` and run `ms-settings:storagesense`) -> Cleanup recommendations -> Previous Windows installation(s) -> Clean up.
    2. If Storage Sense does not list or remove `Windows.old`, use Disk Cleanup as the reliable fallback: press `Win + R`, run `cleanmgr`, select `C:`, click "Clean up system files", select `C:` again, check "Previous Windows installation(s)", and click OK.
  - **Verify:** Confirm `C:\Windows.old` no longer exists and C: free space increased on the next win-sentinel run (or run `--verify-fix`).
```

</details>

<details>
<summary><strong>5. For Developers: Tests, Lint &amp; Spec</strong></summary>

Install dev dependencies and run the full test suite (including `TestZeroNetworkAstGuard` and strict CSP checks) and linter:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\pytest.exe -q
.\.venv\Scripts\ruff.exe check src tests
```

For the foundational v1.1 technical specification, data schemas, and phase roadmap, see [docs/PRD_AND_TECH_SPEC.md](docs/PRD_AND_TECH_SPEC.md).

</details>
