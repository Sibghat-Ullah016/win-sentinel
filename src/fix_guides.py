from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from src.models import AlertCategory, BlastRadius
from src.win_nav import (
    ALLOWLISTED_SETTINGS_URIS,
    SETTINGS_NAV_REGISTRY,
    SYSTEM_TOOL_REGISTRY,
    SettingsNavTarget,
    SystemToolTarget,
    format_settings_guidance,
    format_tool_guidance,
    get_settings_nav,
)

__all__ = [
    "ALLOWLISTED_SETTINGS_URIS",
    "FixGuide",
    "FixPlaybook",
    "PlaybookStep",
    "SETTINGS_NAV_REGISTRY",
    "SYSTEM_TOOL_REGISTRY",
    "SettingsNavTarget",
    "SystemToolTarget",
    "build_startup_bloat_guidance",
    "build_suspicious_startup_guidance",
    "enrich_alert_with_fix_guide",
    "format_settings_guidance",
    "format_tool_guidance",
    "get_fix_guide",
    "get_settings_nav",
]

_LOGON_TASKS_PS_COMMAND: str = (
    "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and "
    "($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }) } "
    "| Select-Object TaskPath, TaskName, State, Author"
)
_BROWSER_UPDATER_WARNING: str = (
    "Known browser updater tasks (such as Brave, Chrome, or Edge updater tasks) are usually "
    "legitimate updaters — disabling them can pause browser security updates."
)


@dataclass(frozen=True)
class PlaybookStep:
    instruction: str
    command: str = ""
    language: str = ""

    def to_dict(self) -> dict[str, str]:
        data: dict[str, str] = {"instruction": self.instruction}
        if self.command:
            data["command"] = self.command
            if self.language:
                data["language"] = self.language
        return data


@dataclass(frozen=True)
class FixPlaybook:
    requires_admin: bool
    steps: tuple[PlaybookStep, ...]
    verify: str
    warning: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "requires_admin": self.requires_admin,
            "steps": [step.to_dict() for step in self.steps],
            "verify": self.verify,
        }
        if self.warning:
            data["warning"] = self.warning
        return data


@dataclass(frozen=True)
class FixGuide:
    alert_id: str
    title: str
    fix_hint: str
    blast_radius: BlastRadius
    explanation: str
    playbook: FixPlaybook | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "alert_id": self.alert_id,
            "title": self.title,
            "fix_hint": self.fix_hint,
            "blast_radius": self.blast_radius.value,
            "explanation": self.explanation,
        }
        if self.playbook is not None:
            data["playbook"] = self.playbook.to_dict()
        return data


_EXACT_GUIDES: dict[str, FixGuide] = {
    "storage.windows_old_present": FixGuide(
        alert_id="storage.windows_old_present",
        title="Previous Windows Installation Folder (Windows.old)",
        fix_hint=(
            f"If your current Windows build is stable, open "
            f"{format_settings_guidance('ms-settings:storagesense', sub_path='Cleanup recommendations -> Previous Windows installation(s)')}, "
            f"or use {format_tool_guidance('cleanmgr')} -> select C: -> Clean up system files -> "
            f"Previous Windows installation(s)."
        ),
        blast_radius=BlastRadius.BACKUP_FIRST,
        explanation="Removing Windows.old reclaims disk space but disables rolling back to the previous Windows version.",
        playbook=FixPlaybook(
            requires_admin=True,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Try Windows Storage Settings first: open "
                        f"{format_settings_guidance('ms-settings:storagesense', sub_path='Cleanup recommendations -> Previous Windows installation(s) -> Clean up')}."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        f"If Storage Sense does not list or remove `Windows.old`, use "
                        f"{format_tool_guidance('cleanmgr')} as the reliable fallback: select `C:`, "
                        f'click "Clean up system files", select `C:` again, check '
                        f'"Previous Windows installation(s)", and click OK.'
                    ),
                    command="cleanmgr",
                    language="Win + R",
                ),
            ),
            warning=(
                "Deleting `C:\\Windows.old` permanently removes the option to roll back to your previous "
                "Windows build. Proceed only if your current build is stable."
            ),
            verify="Confirm `C:\\Windows.old` no longer exists and C: free space increased on the next win-sentinel run.",
        ),
    ),
    "storage.efi_low_space": FixGuide(
        alert_id="storage.efi_low_space",
        title="Low EFI System Partition Free Space",
        fix_hint=(
            "From an elevated terminal, mount EFI temporarily (`mountvol Y: /s`), inspect large unused files "
            "(e.g., `Y:\\EFI\\Microsoft\\Boot\\Fonts` or stale OEM folders), then always unmount afterward "
            "(`mountvol Y: /d`). Never format the EFI partition or delete core boot files (`BCD`, `bootmgfw.efi`) "
            "or unknown files."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Windows cumulative and feature updates typically require at least 20 MB free on the EFI System Partition.",
        playbook=FixPlaybook(
            requires_admin=True,
            steps=(
                PlaybookStep(
                    instruction="Open Windows Terminal or Command Prompt as Administrator.",
                ),
                PlaybookStep(
                    instruction="Mount the EFI System Partition temporarily to drive `Y:` (read/inspect only):",
                    command="mountvol Y: /s",
                    language="cmd",
                ),
                PlaybookStep(
                    instruction="Inspect EFI usage and large unused font or stale OEM files:",
                    command="dir Y:\\EFI\ndir Y:\\EFI\\Microsoft\\Boot\\Fonts",
                    language="cmd",
                ),
                PlaybookStep(
                    instruction=(
                        "Only after verifying unused non-essential files (such as unneeded language font `.ttf` "
                        "files if freeing space), unmount `Y:` immediately:"
                    ),
                    command="mountvol Y: /d",
                    language="cmd",
                ),
            ),
            warning="Never format the EFI partition or delete `BCD`, `bootmgfw.efi`, or unknown boot files.",
            verify="Re-run win-sentinel and confirm `storage.efi_partition.free_mb` is at least 20 MB.",
        ),
    ),
    "memory.ram_pressure": FixGuide(
        alert_id="memory.ram_pressure",
        title="High Physical Memory Utilization",
        fix_hint=(
            "Review active processes in Task Manager (Ctrl+Shift+Esc) and disable unnecessary "
            f"startup apps manually in {format_settings_guidance('ms-settings:startupapps')}."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="High RAM usage on 8 GB systems is typically driven by browser tabs and background startup apps.",
    ),
    "memory.pagefile_pressure": FixGuide(
        alert_id="memory.pagefile_pressure",
        title="High Pagefile / Commit Charge Utilization",
        fix_hint=(
            "Inspect top memory-consuming processes in Task Manager (Ctrl+Shift+Esc) or run "
            "`python -m src.main --why-slow`, and confirm adequate free space on C: for pagefile growth."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Pagefile usage above 80% signals heavy memory commit pressure that can cause stuttering if disk space is also tight.",
    ),
    "hardware.battery_degraded": FixGuide(
        alert_id="hardware.battery_degraded",
        title="Battery Full-Charge Capacity Degradation",
        fix_hint=(
            "Run `powercfg /batteryreport` manually in a terminal to inspect full charge/cycle history "
            "and plan battery service if runtime no longer meets your needs."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Full-charge capacity below 80% of design capacity indicates chemical battery aging.",
    ),
    "hardware.thermal_high": FixGuide(
        alert_id="hardware.thermal_high",
        title="Elevated ACPI Thermal Zone Temperature",
        fix_hint=(
            "Check laptop cooling vents, airflow, and fan behavior, and run `python -m src.main --why-slow` "
            "to identify processes driving sustained CPU load."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="ACPI thermal zone readings >= 85 C indicate elevated thermal load; persistent readings >= 95 C can trigger throttling or thermal shutdown.",
    ),
    "hardware.tpm_not_ready": FixGuide(
        alert_id="hardware.tpm_not_ready",
        title="TPM Security Processor Not Ready",
        fix_hint=(
            f"Open {format_settings_guidance('ms-settings:windowsdefender', sub_path='Open Windows Security -> Device security -> Security processor details')} "
            "and review firmware TPM status before making changes."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="A non-ready TPM can affect BitLocker and Windows Hello; never clear the TPM without verified recovery keys.",
    ),
    "hardware.secure_boot_disabled": FixGuide(
        alert_id="hardware.secure_boot_disabled",
        title="UEFI Secure Boot Disabled",
        fix_hint=(
            "Review UEFI firmware Secure Boot settings at boot if disabled unintentionally, "
            "and ensure BitLocker recovery keys are backed up before changing firmware security settings."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Secure Boot verifies bootloader signatures at startup; toggling firmware boot settings can prompt for BitLocker recovery keys.",
    ),
    "power.uptime_over_7_days": FixGuide(
        alert_id="power.uptime_over_7_days",
        title="Extended System Uptime (> 7 Days)",
        fix_hint=(
            "Use Start -> Restart (not Shutdown with Fast Startup enabled) when convenient "
            "to complete pending kernel and driver updates."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Long uptime is a configuration observation, not evidence of hardware failure.",
    ),
    "stability.whea_errors_7d": FixGuide(
        alert_id="stability.whea_errors_7d",
        title="WHEA Hardware Error Reports",
        fix_hint=(
            f"Open {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} -> filter by "
            "`Microsoft-Windows-WHEA-Logger` and verify BIOS/chipset driver versions manually."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="WHEA events indicate corrected or uncorrected hardware-level errors that merit manual inspection.",
    ),
    "stability.unexpected_shutdowns_7d": FixGuide(
        alert_id="stability.unexpected_shutdowns_7d",
        title="Unexpected Shutdown Events (Kernel-Power 41)",
        fix_hint=(
            f"Inspect surrounding timestamps in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            "around Event ID 41 to distinguish power loss, battery drop, sleep/resume hang, or driver bugcheck."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Kernel-Power 41 confirms an unclean shutdown occurred, not by itself proof of overheating or hardware failure.",
    ),
    "stability.gpu_driver_resets_7d": FixGuide(
        alert_id="stability.gpu_driver_resets_7d",
        title="Display / GPU Driver Resets",
        fix_hint=(
            f"Inspect Display / Event ID 4101 timestamps in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            f"and check {format_settings_guidance('ms-settings:windowsupdate')} or OEM GPU driver release notes manually."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Repeated GPU timeouts (TDR) can stem from driver regressions, heavy workloads, or power transitions.",
    ),
    "stability.audio_failures_7d": FixGuide(
        alert_id="stability.audio_failures_7d",
        title="Audio Subsystem Failure Events",
        fix_hint=(
            f"Review Windows Audio events in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            f"and verify OEM audio driver status in {format_settings_guidance('ms-settings:sound')}."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Audio service or driver resets point to audio driver instability rather than hardware failure.",
    ),
    "servicing.pending_reboot_indicators": FixGuide(
        alert_id="servicing.pending_reboot_indicators",
        title="Pending Reboot Indicators Detected",
        fix_hint=(
            f"Check {format_settings_guidance('ms-settings:windowsupdate')} and perform a manual Restart when convenient."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Pending-reboot registry flags are advisory signals; some installers leave benign file-rename entries until restart.",
        playbook=FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        "Save your open work and choose **Restart** from the Start menu "
                        "(do not use Shut Down, because Windows Fast Startup does not clear pending reboot flags)."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        f"After restarting, open {format_settings_guidance('ms-settings:windowsupdate')} "
                        "to confirm no remaining updates are waiting."
                    ),
                ),
            ),
            verify="Re-run win-sentinel and confirm `servicing.pending_reboot.indicator_count` drops to `0`.",
        ),
    ),
    "servicing.windows_update_failures_7d": FixGuide(
        alert_id="servicing.windows_update_failures_7d",
        title="Windows Update Installation Failures",
        fix_hint=(
            f"Inspect failed KB error codes in {format_settings_guidance('ms-settings:windowsupdate-history')} "
            "and verify adequate free space on the system drive."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Reviewing the exact KB error code avoids blindly running invasive repair tools.",
        playbook=FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_settings_guidance('ms-settings:windowsupdate-history')} "
                        "to identify the failing KB or driver name."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        "Run this read-only PowerShell command to inspect recent update successes (`Id=19`) "
                        "vs failures (`Id=20,25`) and exact error codes:"
                    ),
                    command=(
                        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational'; "
                        "Id=19,20,25} -MaxEvents 15 | Format-List TimeCreated, Id, Message"
                    ),
                    language="powershell",
                ),
                PlaybookStep(
                    instruction="Review the exact error code before running any invasive repair tool (like DISM/SFC).",
                ),
            ),
            verify="Confirm recent `Id=19` (install succeeded) entries appear after the last failure timestamp.",
        ),
    ),
    "servicing.cbs_errors_7d": FixGuide(
        alert_id="servicing.cbs_errors_7d",
        title="Component-Based Servicing (CBS) Errors",
        fix_hint=(
            "From an elevated terminal, run the read-only health check "
            "`DISM /Online /Cleanup-Image /ScanHealth` manually before considering any servicing repair."
        ),
        blast_radius=BlastRadius.NEEDS_ADMIN,
        explanation="CBS servicing errors may affect cumulative updates; always run read-only ScanHealth before any repair action.",
    ),
    "security.defender_rtp_disabled": FixGuide(
        alert_id="security.defender_rtp_disabled",
        title="Microsoft Defender Real-Time Protection Disabled",
        fix_hint=(
            f"Open {format_settings_guidance('ms-settings:windowsdefender', sub_path='Virus & threat protection')} "
            "and verify whether Real-Time Protection should be re-enabled or is intentionally managed by another AV."
        ),
        blast_radius=BlastRadius.NEEDS_ADMIN,
        explanation="Disabled real-time protection removes active malware monitoring unless a third-party AV is active.",
    ),
    "security.defender_tamper_disabled": FixGuide(
        alert_id="security.defender_tamper_disabled",
        title="Microsoft Defender Tamper Protection Disabled",
        fix_hint=(
            f"Open {format_settings_guidance('ms-settings:windowsdefender', sub_path='Virus & threat protection -> Manage settings')} "
            "and review Tamper Protection manually."
        ),
        blast_radius=BlastRadius.NEEDS_ADMIN,
        explanation="Tamper Protection helps prevent unauthorized changes to Microsoft Defender security settings.",
    ),
    "security.task_executable_missing": FixGuide(
        alert_id="security.task_executable_missing",
        title="Scheduled Task Points to Missing Executable",
        fix_hint=(
            f"Open {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} and inspect the listed "
            "non-Microsoft task manually to confirm whether it is a leftover from an uninstalled app before disabling it."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Orphaned tasks should always be reviewed by a human before disabling; never auto-delete tasks.",
    ),
    "startup.new_bloat_added": FixGuide(
        alert_id="startup.new_bloat_added",
        title="New Third-Party Startup Item Detected",
        fix_hint=(
            f"Review newly added third-party startup apps in {format_settings_guidance('ms-settings:startupapps')} "
            f"(or inspect `Task:` logon tasks in {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')})."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Tracking newly added third-party startup entries helps prevent silent login slowdown.",
    ),
    "startup.suspicious_entries": FixGuide(
        alert_id="startup.suspicious_entries",
        title="Suspicious Startup Entry Detected",
        fix_hint=(
            f"Review flagged startup apps in {format_settings_guidance('ms-settings:startupapps')} "
            f"and flagged `Task:` logon tasks in {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
            "manually before disabling anything."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Entries launching from user-writable temp/public/download paths, script/LOLBin interpreters, or unsigned non-Microsoft executables warrant manual verification.",
    ),
    "servicing.windows_update_resolved": FixGuide(
        alert_id="servicing.windows_update_resolved",
        title="Windows Update Failure Resolved",
        fix_hint="No action needed; a subsequent Windows Update installation succeeded.",
        blast_radius=BlastRadius.SAFE,
        explanation="A later Event ID 19 success timestamp superseded the earlier failure.",
    ),
    "stability.storage_warnings_7d": FixGuide(
        alert_id="stability.storage_warnings_7d",
        title="Storage Subsystem Warning Events",
        fix_hint=(
            f"Correlate storage events (129/153) in {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            "with SSD reliability counters and ensure backups are current."
        ),
        blast_radius=BlastRadius.BACKUP_FIRST,
        explanation="Storage reset/retry events alone are not proof of physical SSD failure, but warrant correlation with drive counters.",
    ),
    "stability.bsod_crash_correlation": FixGuide(
        alert_id="stability.bsod_crash_correlation",
        title="BSOD / Unexpected Shutdown Correlation",
        fix_hint=(
            f"Review Event IDs 1001, 41, 6008, 19, and 7045 in "
            f"{format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            "around each crash timestamp before rolling back any recent update or driver."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Time-window correlations highlight updates or drivers installed within 48h prior to a crash; they are probable-cause hints, not 100% certainty (binary .dmp files are not parsed).",
        playbook=FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
                        "and filter by Event IDs `1001, 41, 6008` to inspect exact crash timestamps."
                    ),
                    command="eventvwr.msc",
                    language="Win + R",
                ),
                PlaybookStep(
                    instruction=(
                        "Run this read-only PowerShell command to list recent WER Bugcheck (`1001`) entries "
                        "alongside newly installed services/drivers (`7045`):"
                    ),
                    command=(
                        "Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(1001,7045); "
                        "StartTime=(Get-Date).AddDays(-7)} -MaxEvents 20 | Format-List TimeCreated, Id, ProviderName, Message"
                    ),
                    language="powershell",
                ),
                PlaybookStep(
                    instruction=(
                        f"If a crash closely follows a Windows Update, inspect recent updates in "
                        f"{format_settings_guidance('ms-settings:windowsupdate-history')} before taking any rollback action."
                    ),
                ),
            ),
            warning="Temporal correlation does not prove causation. Back up important data before uninstalling drivers or updates.",
            verify="Confirm no new Event ID 1001 bugchecks occur across the next 7 days.",
        ),
    ),
    "stability.wifi_instability_7d": FixGuide(
        alert_id="stability.wifi_instability_7d",
        title="Repeated Wi-Fi Disconnects / Failures",
        fix_hint=(
            f"Check Wi-Fi settings in {format_settings_guidance('ms-settings:network-wifi')} "
            f"and inspect your wireless adapter driver and power management in "
            f"{format_tool_guidance('devmgmt.msc', sub_path='Network adapters')}."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Repeated WLAN-AutoConfig failure events (8002, 11002, 11004) or non-user disconnects (8003) indicate unstable Wi-Fi connectivity or driver/power transitions.",
        playbook=FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_settings_guidance('ms-settings:network-wifi')} to verify signal strength, "
                        "band selection, and network stability."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        f"Open {format_tool_guidance('devmgmt.msc', sub_path='Network adapters')} and check your Wi-Fi "
                        "adapter driver date/version and Power Management settings."
                    ),
                    command="devmgmt.msc",
                    language="Win + R",
                ),
                PlaybookStep(
                    instruction="Run this read-only PowerShell command to inspect recent WLAN-AutoConfig disconnect/failure IDs:",
                    command=(
                        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; "
                        "Id=@(8002,8003,11002,11004); StartTime=(Get-Date).AddDays(-7)} -MaxEvents 15 | "
                        "Format-Table TimeCreated, Id -AutoSize"
                    ),
                    language="powershell",
                ),
            ),
            verify="Re-run `python -m src.main --portable-audit` after updating drivers or adjusting adapter settings to confirm drop counts stabilize.",
        ),
    ),
    "storage.hidden_space_hogs": FixGuide(
        alert_id="storage.hidden_space_hogs",
        title="Hidden System / Installer Cache Space Usage",
        fix_hint=(
            f"Review safe cleanup options in {format_settings_guidance('ms-settings:storagesense', sub_path='Cleanup recommendations')}, "
            f"or run {format_tool_guidance('cleanmgr')} (copyable Win + R command) to reclaim temporary, "
            "Windows Update, and previous-installation files manually."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Fixed-path caches (Windows Update downloads, minidumps, vendor installer folders, %TEMP%, and hiberfil.sys) can quietly consume gigabytes of disk space.",
        playbook=FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_settings_guidance('ms-settings:storagesense', sub_path='Cleanup recommendations')} "
                        "and review Temporary files, Windows Update cleanup, and Delivery Optimization caches."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        f"Run {format_tool_guidance('cleanmgr')} to inspect and manually clean system-managed caches:"
                    ),
                    command="cleanmgr",
                    language="Win + R",
                ),
            ),
            warning="Do not manually delete `hiberfil.sys`; it is managed by Windows Hibernation and Fast Startup. Review vendor installer folders (`C:\\AMD`, `C:\\NVIDIA`, `C:\\Intel`, `C:\\Dell`, `C:\\HP`, `C:\\SWSetup`) before removing anything manually.",
            verify="Re-run `python -m src.main --portable-audit` to confirm `storage.hidden_hogs.reclaimable_gb` decreased.",
        ),
    ),
}

_CATEGORY_FALLBACKS: dict[AlertCategory, FixGuide] = {
    AlertCategory.HEALTH: FixGuide(
        alert_id="fallback.health",
        title="Hardware or System Health Warning",
        fix_hint="Back up important data and inspect the reported evidence manually before taking remediation steps.",
        blast_radius=BlastRadius.BACKUP_FIRST,
        explanation="Health alerts indicate potential hardware, capacity, or protection concerns requiring manual verification.",
    ),
    AlertCategory.STABILITY: FixGuide(
        alert_id="fallback.stability",
        title="System Stability Event Observation",
        fix_hint=(
            f"Inspect {format_tool_guidance('eventvwr.msc', sub_path='Windows Logs -> System')} "
            "around the reported UTC timestamps to confirm root cause."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Stability alerts summarize structured Event Log evidence for manual review.",
    ),
    AlertCategory.CONFIG: FixGuide(
        alert_id="fallback.config",
        title="Configuration Observation",
        fix_hint=f"Review the setting manually in {format_settings_guidance('ms-settings:home')} if unexpected.",
        blast_radius=BlastRadius.SAFE,
        explanation="Configuration observations highlight settings or state changes without implying hardware failure.",
    ),
}


def build_startup_bloat_guidance(items: Sequence[str]) -> tuple[str, FixPlaybook]:
    """Build source-aware fix_hint and playbook for startup.new_bloat_added entries.

    Routes `Task:` logon scheduled tasks to Task Scheduler (`taskschd.msc` + read-only
    `Get-ScheduledTask` inspection + browser updater note), Registry/Startup-folder/UWP
    entries to Startup Settings (`ms-settings:startupapps`), and mixed entries to both.
    """
    cleaned = [str(item).strip() for item in items if str(item).strip()]
    task_items = [item for item in cleaned if item.lower().startswith("task:")]
    app_items = [item for item in cleaned if not item.lower().startswith("task:")]

    if task_items and not app_items:
        fix_hint = (
            f"Open {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
            "to inspect the newly added logon scheduled task(s). "
            f"{_BROWSER_UPDATER_WARNING}"
        )
        playbook = FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
                        "and locate the newly listed `Task:` entry (scheduled logon tasks do not appear in Startup Apps):"
                    ),
                    command="taskschd.msc",
                    language="Win + R",
                ),
                PlaybookStep(
                    instruction=(
                        "Run this read-only PowerShell command to list active logon-triggered scheduled tasks "
                        "with their paths and authors:"
                    ),
                    command=_LOGON_TASKS_PS_COMMAND,
                    language="powershell",
                ),
                PlaybookStep(
                    instruction=(
                        "Only disable a task if you are sure you do not want it running at sign-in; "
                        "leave known browser updater tasks (e.g., Brave, Chrome, Edge) enabled unless you manage updates manually."
                    ),
                ),
            ),
            warning=_BROWSER_UPDATER_WARNING,
            verify="Re-run win-sentinel after any change to confirm only expected logon scheduled tasks remain active.",
        )
        return fix_hint, playbook

    if app_items and not task_items:
        fix_hint = (
            f"Open {format_settings_guidance('ms-settings:startupapps')} and review newly added "
            "third-party startup apps to disable any you do not need at sign-in."
        )
        playbook = FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_settings_guidance('ms-settings:startupapps')} and locate the newly added app(s)."
                    ),
                ),
                PlaybookStep(
                    instruction=(
                        "Toggle **Off** any third-party app you do not need launching automatically at sign-in."
                    ),
                ),
            ),
            verify="Re-run win-sentinel to confirm disabled apps no longer appear in active startup items.",
        )
        return fix_hint, playbook

    # Mixed entries (or empty fallback): provide both Startup Settings and Task Scheduler guidance clearly
    fix_hint = (
        f"Review newly added startup apps in {format_settings_guidance('ms-settings:startupapps')}, "
        f"and inspect newly added `Task:` logon scheduled tasks in "
        f"{format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')}. "
        f"{_BROWSER_UPDATER_WARNING}"
    )
    playbook = FixPlaybook(
        requires_admin=False,
        steps=(
            PlaybookStep(
                instruction=(
                    f"For Registry, Startup folder, or Store startup apps, open "
                    f"{format_settings_guidance('ms-settings:startupapps')} and toggle **Off** any app you do not need at sign-in."
                ),
            ),
            PlaybookStep(
                instruction=(
                    f"For `Task:` scheduled tasks, open "
                    f"{format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} to inspect them:"
                ),
                command="taskschd.msc",
                language="Win + R",
            ),
            PlaybookStep(
                instruction=(
                    "Run this read-only PowerShell command to list active logon-triggered scheduled tasks "
                    "with their paths and authors:"
                ),
                command=_LOGON_TASKS_PS_COMMAND,
                language="powershell",
            ),
        ),
        warning=_BROWSER_UPDATER_WARNING,
        verify="Re-run win-sentinel to confirm only expected startup apps and logon tasks remain active.",
    )
    return fix_hint, playbook


def build_suspicious_startup_guidance(items: Sequence[str]) -> tuple[str, FixPlaybook]:
    """Build source-aware fix_hint and playbook for startup.suspicious_entries alerts."""
    cleaned = [str(item).strip() for item in items if str(item).strip()]
    task_items = [item for item in cleaned if item.lower().startswith("task:")]
    app_items = [item for item in cleaned if not item.lower().startswith("task:")]

    sig_check_step = PlaybookStep(
        instruction="Verify file publisher/signature read-only before deciding whether to disable an entry:",
        command="Get-AuthenticodeSignature -LiteralPath '<path-to-file>' | Format-List Status, SignerCertificate",
        language="powershell",
    )

    if task_items and not app_items:
        fix_hint = (
            f"Inspect flagged logon scheduled task(s) in "
            f"{format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
            "before deciding whether to disable them."
        )
        playbook = FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} "
                        "and locate the flagged `Task:` entry to inspect its Actions tab."
                    ),
                    command="taskschd.msc",
                    language="Win + R",
                ),
                PlaybookStep(
                    instruction="List active logon-triggered scheduled tasks read-only:",
                    command=_LOGON_TASKS_PS_COMMAND,
                    language="powershell",
                ),
                sig_check_step,
            ),
            warning="Some legitimate developer tools or updaters run scripts or unsigned binaries. Verify the publisher before disabling.",
            verify="Re-run `python -m src.main --portable-audit` to confirm resolved entries are no longer flagged.",
        )
        return fix_hint, playbook

    if app_items and not task_items:
        fix_hint = (
            f"Review flagged startup app(s) in {format_settings_guidance('ms-settings:startupapps')} "
            "and verify file signatures before disabling anything unexpected."
        )
        playbook = FixPlaybook(
            requires_admin=False,
            steps=(
                PlaybookStep(
                    instruction=(
                        f"Open {format_settings_guidance('ms-settings:startupapps')} and locate the flagged startup entry."
                    ),
                ),
                sig_check_step,
            ),
            warning="Legitimate portable or developer apps may lack Authenticode signatures. Never delete unknown files blindly.",
            verify="Re-run `python -m src.main --portable-audit` to confirm disabled entries are no longer flagged.",
        )
        return fix_hint, playbook

    fix_hint = (
        f"Review flagged startup apps in {format_settings_guidance('ms-settings:startupapps')} "
        f"and flagged `Task:` logon scheduled tasks in "
        f"{format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} manually."
    )
    playbook = FixPlaybook(
        requires_admin=False,
        steps=(
            PlaybookStep(
                instruction=(
                    f"For Registry or Startup folder entries, open "
                    f"{format_settings_guidance('ms-settings:startupapps')} and review the flagged items."
                ),
            ),
            PlaybookStep(
                instruction=(
                    f"For `Task:` logon tasks, open "
                    f"{format_tool_guidance('taskschd.msc', sub_path='Task Scheduler Library')} to inspect their Actions:"
                ),
                command="taskschd.msc",
                language="Win + R",
            ),
            sig_check_step,
        ),
        warning="Verify publisher identity before disabling any startup entry or scheduled task.",
        verify="Re-run `python -m src.main --portable-audit` to confirm only expected startup items remain active.",
    )
    return fix_hint, playbook


def get_fix_guide(
    alert_id: str,
    category: AlertCategory | str = AlertCategory.CONFIG,
) -> FixGuide:
    """Return human-only remediation guidance for an alert_id with safe pattern/category fallbacks."""
    if alert_id in _EXACT_GUIDES:
        return _EXACT_GUIDES[alert_id]

    if alert_id.startswith("storage.") and alert_id.endswith("_low_space"):
        return FixGuide(
            alert_id=alert_id,
            title="Low Volume Free Space",
            fix_hint=(
                f"Open {format_settings_guidance('ms-settings:storagesense')} and manually review large Downloads, "
                "temporary files, or package caches (`pip`, `npm`)."
            ),
            blast_radius=BlastRadius.SAFE,
            explanation="Low free space is a capacity warning (not disk hardware failure) that can impact updates and pagefile growth.",
        )

    if alert_id.startswith("hardware.disk_") and alert_id.endswith("_health_degraded"):
        return FixGuide(
            alert_id=alert_id,
            title="Physical Disk Health Status Degraded",
            fix_hint="Back up critical files immediately and run the SSD/HDD manufacturer's official diagnostic utility manually.",
            blast_radius=BlastRadius.BACKUP_FIRST,
            explanation="Windows Storage reported a non-Healthy physical disk state; prioritize data backup before troubleshooting.",
        )

    if alert_id.startswith("hardware.disk_") and alert_id.endswith("_wear_high"):
        return FixGuide(
            alert_id=alert_id,
            title="Elevated SSD Wear Level",
            fix_hint="Maintain verified backups and plan proactive drive replacement as wear approaches 100%.",
            blast_radius=BlastRadius.BACKUP_FIRST,
            explanation="SSD wear percentage estimates remaining flash endurance based on controller telemetry.",
        )

    if alert_id.startswith("hardware.disk_") and alert_id.endswith("_temp_high"):
        return FixGuide(
            alert_id=alert_id,
            title="Elevated Physical Disk Temperature",
            fix_hint="Check laptop ventilation and airflow, verify no runaway disk activity, and monitor SSD temperature across subsequent snapshots.",
            blast_radius=BlastRadius.BACKUP_FIRST,
            explanation="Sustained NVMe/SSD temperatures above 65 C can cause thermal throttling and accelerate controller/flash wear.",
        )

    if alert_id.startswith("hardware.disk_") and alert_id.endswith("_uncorrected_errors"):
        return FixGuide(
            alert_id=alert_id,
            title="Uncorrected Storage Read/Write Errors",
            fix_hint="Back up important data and monitor whether the error count increases across upcoming snapshots.",
            blast_radius=BlastRadius.BACKUP_FIRST,
            explanation="Uncorrected media errors warrant backup and trend monitoring alongside Event Log storage evidence.",
        )

    if isinstance(category, AlertCategory):
        resolved_cat = category
    else:
        try:
            resolved_cat = AlertCategory(category)
        except ValueError:
            resolved_cat = AlertCategory.CONFIG
    return _CATEGORY_FALLBACKS[resolved_cat]


def enrich_alert_with_fix_guide(alert: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of an alert dict enriched with centralized fix guide metadata."""
    enriched = dict(alert)
    guide = get_fix_guide(
        str(enriched.get("alert_id") or ""),
        category=str(enriched.get("category") or AlertCategory.CONFIG.value),
    )
    enriched["fix_guide_title"] = guide.title
    if not str(enriched.get("fix_hint") or "").strip():
        enriched["fix_hint"] = guide.fix_hint
    if not str(enriched.get("blast_radius") or "").strip():
        enriched["blast_radius"] = guide.blast_radius.value
    enriched["fix_explanation"] = guide.explanation
    if not enriched.get("fix_playbook") and guide.playbook is not None:
        enriched["fix_playbook"] = guide.playbook.to_dict()
    return enriched
