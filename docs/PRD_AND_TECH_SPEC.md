# PRD & Technical Specification v1.1 — Windows Health Sentinel (`win-sentinel`)

**Owner:** Sibghat Ullah  
**Status:** Canonical v1.1 Specification (Locked for Implementation)  
**Target Environment:** Windows 10/11 (x64) · Python 3.11+ · 100% Local & Offline-First  
**Design Principles:** Strictly Read-Only System Inspection · No Resident Daemon · Evidence & Uncertainty Transparency · Human-Controlled Remediation  

---

## 1. Product Vision & Core Boundaries

`win-sentinel` is a portable, open-source, 100% local Windows diagnostic and configuration-drift monitoring tool built for modest laptops (such as 8 GB RAM / 256 GB NVMe systems) and shareable on GitHub so any user can run it locally with zero cloud accounts, zero external APIs, and zero background bloat.

### Formal Operational Boundaries
- **No Resident Process:** No persistent Sentinel process, system-tray app, or background daemon remains running between executions. Runtime memory is temporary and limited strictly to the active diagnostic run (~5–15 seconds via CLI or Windows Task Scheduler).
- **100% Local & Offline-First:** Zero external network calls, zero Telegram/webhook complexity, zero cloud sync, and zero remote assets (no external fonts, scripts, or images in generated HTML reports).
- **Strict Read-Only vs. Owned-Write Separation:**
  - **Inspected Windows State (Read-Only):** Registry, services, scheduled tasks, power policies, Defender settings, Event Logs, disk partitions, and user/system files are strictly read-only. Collectors must never modify settings, delete/move files, mount/format EFI partitions, or run repair commands.
  - **Sentinel-Owned `data/` Directory (Explicit Read/Write):** Sentinel writes only to its own documented `data/` directory (snapshots, `baseline.json`, `state.json`, rolling history, local reports, logs) using atomic writes.
  - **Remediation (Human-Only):** Fix guides display safe manual steps and `ms-settings:` URIs with explicit blast-radius labels; Sentinel never executes them automatically.

---

## 2. Scope Lock (v1.1 MVP vs. Strict Non-Goals)

### In Scope (v1.1)
1. **Six Independent Read-Only Collectors** (`memory_startup`, `storage_hygiene`, `hardware_smart`, `power_stability`, `os_servicing`, `security_tasks`).
2. **Hardened PowerShell/CIM + `psutil` Execution Layer** with per-query timeouts, structured JSON contracts, and graceful non-admin degradation.
3. **Metric-Level Availability & Evidence Provenance** (`healthy`, `warning`, `critical`, `unsupported`, `unavailable`, `permission_denied`, `error`).
4. **Explicit Baseline Lifecycle (`--init`) & 4-Run Rolling Trend Observations.**
5. **Separated Diagnostic Assessments:** Health Assessment, Stability Assessment, and Configuration Drift Observations — reported alongside collection coverage and `insufficient_data` states.
6. **Local Markdown & Self-Contained HTML Reports** (HTML-escaped, zero JS/remote assets) plus a **Redacted `--bundle` ZIP Export** for safe sharing.
7. **Weekly Windows Task Scheduler Script** (register + clean unregister) and **Portable One-Time Audit (`--portable-audit`)** for running on any other Windows laptop without modifying its state.

### Strict Non-Goals (Out of Scope)
- No Telegram bot, email alerts, cloud dashboards, or LLM/AI API integrations.
- No auto-cleaners, registry fixers, service disablers, or "RAM booster" features.
- No GUI / Electron app or always-on system tray listener.
- No full-disk recursive file scanner (targeted, allowlisted paths only).
- No heavy data-science dependencies (no Pandas, NumPy, Docker, or local LLMs).

---

## 3. System Architecture & Lean Repository Structure

### Execution Pipeline
```text
CLI Orchestrator (main.py)
        │
        ▼
Hardened Collector Runner (timeouts, non-admin isolation, JSON normalization)
        │
        ▼
Six Independent Read-Only Collectors
        │
        ▼
Schema Validation & Normalization (models.py)
        │
        ▼
Analyzer Engine (baseline diff, 4-run trends, event dedup, Health / Stability / Config)
        │
        ├──> Local Markdown & Escaped HTML Report (reporter.py)
        ├──> Redacted Shareable ZIP Bundle (--bundle)
        └──> Manual Fix Guides with Blast-Radius Labels (fix_guides.py)
        │
        ▼
Sentinel-Owned Atomic Storage (data/baseline.json, state.json, history/)
```

### Repository Structure (Cohesive & Learner-Friendly)
```text
win-sentinel/
├── docs/
│   └── PRD_AND_TECH_SPEC.md       # Canonical v1.1 specification
├── src/
│   ├── __init__.py
│   ├── models.py                  # Typed dataclasses, status enums, validation helpers
│   ├── config.py                  # Configurable thresholds, allowlisted cache paths, redaction rules
│   ├── collector_runner.py        # Safe subprocess PowerShell/CIM runner + JSON array normalization
│   ├── collectors/
│   │   ├── __init__.py
│   │   ├── memory_startup.py      # Collector 1: RAM, pagefile, categorized startup entries, Edge/OneDrive
│   │   ├── storage_hygiene.py     # Collector 2: Volumes (GB + %), Windows.old, GPT/MBR & EFI, safe cache scan
│   │   ├── hardware_smart.py      # Collector 3: Layered SSD/HDD health, battery wear, thermal, BIOS/drivers, TPM/SB
│   │   ├── power_stability.py     # Collector 4: Power plan, Fast Startup, ASPM, uptime, separated crash/reset events
│   │   ├── os_servicing.py        # Collector 5: Pending reboot indicators, Windows Update & CBS servicing errors
│   │   └── security_tasks.py      # Collector 6: Defender RTP & Tamper (separate), scheduled task path audit
│   ├── storage.py                 # Atomic JSON writes, explicit baseline lifecycle, 4-run history, .bak recovery
│   ├── analyzer.py                # Baseline diff, trend observations, event correlation, Health/Stability/Config
│   ├── fix_guides.py              # Alert -> manual steps, ms-settings URIs, blast-radius tags
│   ├── reporter.py                # Local Markdown + HTML-escaped report + allowlisted redacted ZIP --bundle
│   └── main.py                    # CLI entrypoint (--init, --run, --portable-audit, --bundle, --dry-run)
├── tests/
│   ├── test_models_runner.py      # Schema validation, PowerShell single-item vs list JSON, timeouts
│   ├── test_collectors.py         # Mocked collector tests (non-admin, missing sensors, GPT/MBR, symlinks)
│   ├── test_analyzer_storage.py   # Baseline protection, 4-run trends, scoring coverage, corrupt JSON recovery
│   ├── test_security_redaction.py # HTML XSS escaping, bundle allowlist, redaction verification
│   └── fixtures/                  # Realistic mocked PowerShell/CIM JSON & event payloads
├── scripts/
│   └── register_task.ps1          # Weekly Task Scheduler register/unregister (StartWhenAvailable + battery policy)
├── data/                          # Gitignored; Sentinel-owned runtime data only
├── .gitignore                     # Ignores .venv/, .env, data/, __pycache__/, *.bak, .pytest_cache/
├── requirements.txt               # Runtime direct deps only (psutil)
├── requirements-dev.txt           # Dev/test deps (pytest)
└── README.md                      # Architecture, local usage, sample redacted report
```

---

## 4. Six Independent Collectors — Technical Contracts

### 4.1 `memory_startup.py` — Memory & Startup Profiler
- **Interfaces:** `psutil` for physical RAM and pagefile usage; Python `winreg` for `HKCU\...\Run`, `HKLM\...\Run`, and 32-bit `WOW6432Node` views; resolved user/common Startup folder paths; structured PowerShell/CIM for logon scheduled tasks and supported UWP startup tasks.
- **Rules:** Keep startup mechanisms categorized by source. Do not blindly label items as "bloat"; categorize conservatively (`microsoft`, `hardware_oem`, `user_installed`, `policy_managed`, `unknown`). For Edge background mode, distinguish user settings from Group Policy-enforced values.

### 4.2 `storage_hygiene.py` — Storage, EFI & Targeted Culprit Scanner
- **Volumes:** Use `psutil.disk_usage()` / structured volume APIs. Report both **free GB** and **free %**, evaluating both a configurable absolute threshold (default `25 GB`) and percentage threshold (default `15%`), explicitly stating which rule triggered. Low free space is a capacity warning, not proof of disk hardware failure.
- **Partition Style & EFI:** Detect `GPT` vs `MBR` first. Never mount, format, or modify the EFI System Partition during routine collection; inspect only via non-mutating volume metadata if exposed, otherwise record `unavailable`.
- **Targeted Cache/Culprit Scan:** Triggered on low space or explicit audit. Scan **only** explicitly allowlisted paths (`Downloads`, `%TEMP%`, `pip` cache, `npm` cache, `C:\Windows.old`, WSL `.vhdx` host file). Never follow symlinks, junctions, or reparse points; enforce bounded depth and file-count caps; handle locked/access-denied paths cleanly; note that `.vhdx` host size does not equal live virtual filesystem usage.

### 4.3 `hardware_smart.py` — Storage Reliability, Battery, Thermal & Firmware Profile
- **Storage Reliability (Layered Evidence):** Use `Get-PhysicalDisk` and `Get-StorageReliabilityCounter` (wear, temperature, read/write errors) where supported, correlated with Event Log storage warnings. Do **not** rely solely on legacy `PredictFailure` and never treat a missing counter as disk failure or Event `129/153` alone as proof of physical SSD death.
- **Battery Health:** Query `root\wmi` (`BatteryStaticData` and `BatteryFullChargedCapacity`) where supported and compute `Battery Health (%) = (Full Charge Capacity / Design Capacity) * 100` only when both values are positive and unit-compatible. Keep current charge % strictly separate from battery health %.
- **Thermal Telemetry:** Report temperature only if a verified Windows sensor interface exposes valid readings; otherwise mark `unsupported` or `unavailable` — never infer a "safe" temperature from missing data.
- **Firmware & Security State:** Collect BIOS version (`Win32_BIOS`), key driver metadata (`Win32_PnPSignedDriver` for GPU, Wi-Fi, Audio — compared against local baseline, not claiming comparison against latest vendor release), and TPM / Secure Boot state while preserving `false` vs `unavailable` vs `permission_denied`.

### 4.4 `power_stability.py` — Power Configuration & Separated Stability Events
- **Power Config (Observations, Not Failures):** Active power plan (`powercfg`), Fast Startup configuration (`HiberbootEnabled`), PCIe ASPM (AC/DC), and uptime since last full restart (distinguishing full restart, hybrid startup, sleep/resume, and unexpected shutdown). Never penalize uptime > 7 days as hardware failure.
- **Separated Stability Event Categories (Last 7 Days):** Query structured Event Log fields (Provider, Event ID, UTC timestamp) — never parse localized display text:
  1. `WHEA-Logger` hardware error reports
  2. Unexpected shutdowns (`Kernel-Power` Event `41` — reported as unexpected shutdown evidence, not proof of overheating)
  3. Display/GPU driver resets (e.g., `Display` / `amdwddmg` / `nvlddmkm` / `igfx`)
  4. Audio subsystem failures (e.g., `Audiosrv` / audio driver crash events)

### 4.5 `os_servicing.py` — OS Servicing & Pending Reboot
- Check known pending-reboot indicators (Component Based Servicing, Windows Update `RebootRequired`, `PendingFileRenameOperations`) without treating any single flag as absolute proof.
- Query structured Windows Update failure events and CBS/servicing error events from the last 7 days.

### 4.6 `security_tasks.py` — Defender & Scheduled Task Path Audit
- **Defender:** Report **Real-Time Protection** and **Tamper Protection** as separate metrics, preserving `permission_denied` or `unavailable` rather than misreporting them as disabled.
- **Scheduled Task Audit:** Inspect non-Microsoft logon/startup tasks and classify each action safely into: `executable_verified`, `executable_missing`, `path_inaccessible`, `non_executable_action` (e.g., COM handlers), or `path_unresolved`. Account for environment variables, quoted paths, and arguments. Flag `executable_missing` strictly for human review — never recommend automatic deletion.

---

## 5. Data Contracts & Scoring Design

### Typed Data Models (`src/models.py`)
All timestamps are stored in **UTC ISO-8601** (converted to local time only in display reports). Every persisted file includes `schema_version: 1`.

```python
@dataclass
class Metric:
    name: str
    value: float | int | str | bool | None
    unit: str
    status: str          # healthy | warning | critical | unsupported | unavailable | permission_denied | error
    source: str          # e.g., "psutil", "winreg", "cim:Get-StorageReliabilityCounter"
    reason: str = ""     # Populated when status != healthy

@dataclass
class Alert:
    alert_id: str        # Stable identifier (e.g., "storage.c_low_space")
    category: str        # health | stability | config
    severity: str        # info | warning | critical
    summary: str
    evidence: str        # Source, observed values, timestamp
    confidence: str      # high | medium | low
    fix_hint: str        # Manual command or ms-settings URI
    blast_radius: str    # safe | needs_admin | backup_first | manual_review
    dedup_key: str

@dataclass
class CheckResult:
    module: str
    status: str          # ok | partial | skipped_admin | error
    collected_at: str    # UTC ISO-8601
    duration_ms: int
    requires_admin: bool
    schema_version: int
    metrics: list[Metric]
    alerts: list[Alert]
    errors: list[str]
```

### Separated Diagnostic Assessments (`src/analyzer.py`)
Never collapse hardware faults, operational crashes, and configuration preferences into one misleading number. Report three distinct outputs alongside **collection coverage** (e.g., `6/6 collectors completed · 11/13 metrics available`):

1. **Health Assessment (`healthy` | `warning` | `critical` | `insufficient_data`):** Driven strictly by verified storage reliability warnings, battery degradation thresholds, and persistent hardware diagnostics. If core storage/hardware metrics are unavailable, report `insufficient_data` rather than a perfect score.
2. **Stability Assessment (`stable` | `watch` | `unstable` | `insufficient_data`):** Driven by deduplicated, time-windowed (7-day) unexpected shutdowns, recurring driver resets, and `WHEA` error clusters with capped penalties and transparent explanations.
3. **Configuration Drift Observations:** Lists changes against `baseline.json` (e.g., Fast Startup toggled, Edge background mode re-enabled, new startup app added, driver version changed, uptime > 7 days) cleanly without falsely marking the laptop "unhealthy."

---

## 6. Hardened Execution, Baseline Lifecycle & Security

### PowerShell Runner (`src/collector_runner.py`)
- Invoke PowerShell strictly via `subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ...])` using an argument list (zero shell string interpolation of untrusted inputs).
- Enforce per-query timeout (default `15s`), capture `stdout`/`stderr` separately, cap output size, normalize UTF-8 encoding, and normalize PowerShell's `ConvertTo-Json` quirk (wrapping single dict objects into a 1-element list when an array is expected).

### Baseline Lifecycle & Atomic Persistence (`src/storage.py`)
- **Explicit `--init` Only:** Baseline creation or replacement happens only when the user explicitly runs `--init` (preserving the prior baseline as `baseline.prev.json` and warning if critical alerts exist in the current snapshot).
- **Zero Implicit Mutation:** `--portable-audit` and `--run` never overwrite `baseline.json`. Missing or failed metrics are never treated as `0` or as configuration drift.
- **4-Run Rolling History:** Stored in `data/history/` for short-term trend observations (phrased transparently as *"observed increase across last N snapshots"*).
- **Atomic Writes & Recovery:** Write temp files in the same directory and swap via `os.replace()`. If `baseline.json` or `state.json` is corrupt, move it to `*.corrupt.bak`, log the recovery, and rebuild cleanly.

### Local Security & Privacy (`src/reporter.py`)
- **HTML Injection Protection:** Escape every collected string (`html.escape()`) before rendering HTML reports. Zero `<script>`, zero inline handlers, zero remote fonts/CDN links.
- **Redacted `--bundle` Export:** Uses an explicit file allowlist (never includes `.env` or raw private state), blocks symlinks/path traversal, enforces total size limits, and redacts usernames (`C:\Users\<USER>`), computer names, disk serials, IP/MAC addresses, and private command arguments before packaging.

### CLI Modes (`src/main.py`)
- `python -m src.main --init`: Runs collectors, validates output, and explicitly creates/updates `data/baseline.json`.
- `python -m src.main --run`: Standard weekly/manual audit against `baseline.json`; updates 4-run history, applies 7-day alert cooldown in `state.json`, writes local Markdown/HTML report.
- `python -m src.main --portable-audit`: One-time read-only audit for any Windows laptop; writes a single standalone report in the output folder without creating persistent baseline/state or touching Task Scheduler.
- `python -m src.main --bundle`: Exports a verified, redacted diagnostic ZIP archive.
- `python -m src.main --dry-run`: Prints planned collectors, thresholds, and target write paths without executing system queries or writing files.

---

## 7. Implementation Roadmap (Vertical Slice First)

### Phase 1 — Vertical Slice Foundation (`feat/phase-1-foundation`)
- Build `models.py`, `config.py`, `collector_runner.py`, `storage.py`, `main.py` CLI skeleton, and **one complete collector (`storage_hygiene.py`)** end-to-end.
- **Exit Gate:** Running `python -m src.main --portable-audit` produces a validated JSON snapshot and Markdown output on Windows with unit tests passing for `models.py`, `collector_runner.py`, and `storage_hygiene.py`.

### Phase 2 — Remaining Five Collectors (`feat/phase-2-collectors`)
- Implement `memory_startup.py`, `hardware_smart.py`, `power_stability.py`, `os_servicing.py`, and `security_tasks.py`.
- Test each collector with realistic fixtures covering non-admin restrictions, unsupported sensors, GPT vs MBR, and empty/malformed PowerShell output.

### Phase 3 — Analysis Engine & Fix Guides (`feat/phase-3-analyzer`)
- Implement `analyzer.py` (explicit baseline diff, 4-run trend observations, event deduplication, separated Health/Stability/Config outputs + coverage/insufficient-data handling) and `fix_guides.py`.
- Add full unit tests for boundary thresholds, corrupt JSON recovery, and cooldown logic.

### Phase 4 — Reporting, Security & Local Automation (`feat/phase-4-reporting-automation`)
- Implement `reporter.py` (Markdown + HTML-escaped self-contained report + redacted `--bundle` ZIP), security tests (`test_security_redaction.py`), `scripts/register_task.ps1` (register + unregister, `StartWhenAvailable`, battery policy), and final GitHub `README.md`.

### Definition of Done (Every Phase)
1. Verified strictly read-only on inspected Windows state; writes restricted to `data/`.
2. Every metric supports `unavailable` / `unsupported` / `permission_denied` without false healthy scores.
3. `pytest` passes cleanly on both happy paths and degraded/edge-case fixtures.
4. Zero hardcoded usernames, paths, or machine-specific assumptions; merged via Conventional Commits.
