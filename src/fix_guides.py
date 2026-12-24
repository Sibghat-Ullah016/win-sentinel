from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.models import AlertCategory, BlastRadius


@dataclass(frozen=True)
class FixGuide:
    alert_id: str
    title: str
    fix_hint: str
    blast_radius: BlastRadius
    explanation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "alert_id": self.alert_id,
            "title": self.title,
            "fix_hint": self.fix_hint,
            "blast_radius": self.blast_radius.value,
            "explanation": self.explanation,
        }


_EXACT_GUIDES: dict[str, FixGuide] = {
    "storage.windows_old_present": FixGuide(
        alert_id="storage.windows_old_present",
        title="Previous Windows Installation Folder (Windows.old)",
        fix_hint=(
            "Open Storage Settings (ms-settings:storagesense) -> Cleanup recommendations -> "
            "Previous Windows installation(s) only after verifying your current Windows build is stable."
        ),
        blast_radius=BlastRadius.BACKUP_FIRST,
        explanation="Removing Windows.old reclaims disk space but disables rolling back to the previous Windows version.",
    ),
    "storage.efi_low_space": FixGuide(
        alert_id="storage.efi_low_space",
        title="Low EFI System Partition Free Space",
        fix_hint=(
            "Inspect EFI System Partition boot/font files carefully from an elevated terminal "
            "before installing cumulative or feature updates; never format or delete unknown EFI boot files."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Windows cumulative and feature updates typically require at least 20 MB free on the EFI System Partition.",
    ),
    "memory.ram_pressure": FixGuide(
        alert_id="memory.ram_pressure",
        title="High Physical Memory Utilization",
        fix_hint=(
            "Review active processes in Task Manager (Ctrl+Shift+Esc) and disable unnecessary "
            "startup apps manually in Startup Settings (ms-settings:startupapps)."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="High RAM usage on 8 GB systems is typically driven by browser tabs and background startup apps.",
    ),
    "memory.pagefile_pressure": FixGuide(
        alert_id="memory.pagefile_pressure",
        title="High Pagefile / Commit Charge Utilization",
        fix_hint=(
            "Inspect top memory-consuming processes in Task Manager (Ctrl+Shift+Esc) or run "
            "`win-sentinel --why-slow`, and confirm adequate free space on C: for pagefile growth."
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
            "Check laptop cooling vents, airflow, and fan behavior, and run `win-sentinel --why-slow` "
            "to identify processes driving sustained CPU load."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="ACPI thermal zone readings >= 85 C indicate elevated thermal load; persistent readings >= 95 C can trigger throttling or thermal shutdown.",
    ),
    "hardware.tpm_not_ready": FixGuide(
        alert_id="hardware.tpm_not_ready",
        title="TPM Security Processor Not Ready",
        fix_hint=(
            "Open Windows Security -> Device security -> Security processor details (ms-settings:deviceencryption) "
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
            "Open Event Viewer (eventvwr.msc) -> Windows Logs -> System -> filter by "
            "`Microsoft-Windows-WHEA-Logger` and verify BIOS/chipset driver versions manually."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="WHEA events indicate corrected or uncorrected hardware-level errors that merit manual inspection.",
    ),
    "stability.unexpected_shutdowns_7d": FixGuide(
        alert_id="stability.unexpected_shutdowns_7d",
        title="Unexpected Shutdown Events (Kernel-Power 41)",
        fix_hint=(
            "Inspect surrounding timestamps in Event Viewer (eventvwr.msc) -> System log around "
            "Event ID 41 to distinguish power loss, battery drop, sleep/resume hang, or driver bugcheck."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Kernel-Power 41 confirms an unclean shutdown occurred, not by itself proof of overheating or hardware failure.",
    ),
    "stability.gpu_driver_resets_7d": FixGuide(
        alert_id="stability.gpu_driver_resets_7d",
        title="Display / GPU Driver Resets",
        fix_hint=(
            "Inspect Display / Event ID 4101 timestamps in Event Viewer (eventvwr.msc) and check "
            "Windows Update (ms-settings:windowsupdate) or OEM GPU driver release notes manually."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Repeated GPU timeouts (TDR) can stem from driver regressions, heavy workloads, or power transitions.",
    ),
    "stability.audio_failures_7d": FixGuide(
        alert_id="stability.audio_failures_7d",
        title="Audio Subsystem Failure Events",
        fix_hint=(
            "Review Windows Audio events in Event Viewer (eventvwr.msc) and verify OEM audio driver "
            "status in Sound Settings (ms-settings:sound)."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Audio service or driver resets point to audio driver instability rather than hardware failure.",
    ),
    "servicing.pending_reboot_indicators": FixGuide(
        alert_id="servicing.pending_reboot_indicators",
        title="Pending Reboot Indicators Detected",
        fix_hint=(
            "Check Windows Update (ms-settings:windowsupdate) and perform a manual Restart when convenient."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Pending-reboot registry flags are advisory signals; some installers leave benign file-rename entries until restart.",
    ),
    "servicing.windows_update_failures_7d": FixGuide(
        alert_id="servicing.windows_update_failures_7d",
        title="Windows Update Installation Failures",
        fix_hint=(
            "Inspect failed KB error codes in Update History (ms-settings:windowsupdate-history) "
            "and verify adequate free space on the system drive."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Reviewing the exact KB error code avoids blindly running invasive repair tools.",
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
            "Open Windows Security (ms-settings:windowsdefender) -> Virus & threat protection "
            "and verify whether Real-Time Protection should be re-enabled or is intentionally managed by another AV."
        ),
        blast_radius=BlastRadius.NEEDS_ADMIN,
        explanation="Disabled real-time protection removes active malware monitoring unless a third-party AV is active.",
    ),
    "security.defender_tamper_disabled": FixGuide(
        alert_id="security.defender_tamper_disabled",
        title="Microsoft Defender Tamper Protection Disabled",
        fix_hint=(
            "Open Windows Security (ms-settings:windowsdefender) -> Virus & threat protection settings "
            "and review Tamper Protection manually."
        ),
        blast_radius=BlastRadius.NEEDS_ADMIN,
        explanation="Tamper Protection helps prevent unauthorized changes to Microsoft Defender security settings.",
    ),
    "security.task_executable_missing": FixGuide(
        alert_id="security.task_executable_missing",
        title="Scheduled Task Points to Missing Executable",
        fix_hint=(
            "Open Task Scheduler (taskschd.msc) and inspect the listed non-Microsoft task manually "
            "to confirm whether it is a leftover from an uninstalled app before disabling it."
        ),
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Orphaned tasks should always be reviewed by a human before disabling; never auto-delete tasks.",
    ),
    "startup.new_bloat_added": FixGuide(
        alert_id="startup.new_bloat_added",
        title="New Third-Party Startup Item Detected",
        fix_hint=(
            "Open Startup Settings (ms-settings:startupapps) and review newly added third-party apps "
            "to disable any you do not need at sign-in."
        ),
        blast_radius=BlastRadius.SAFE,
        explanation="Tracking newly added third-party startup entries helps prevent silent login slowdown.",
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
        fix_hint="Correlate Event Viewer storage events (129/153) with SSD reliability counters and ensure backups are current.",
        blast_radius=BlastRadius.BACKUP_FIRST,
        explanation="Storage reset/retry events alone are not proof of physical SSD failure, but warrant correlation with drive counters.",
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
        fix_hint="Inspect Event Viewer (eventvwr.msc) around the reported UTC timestamps to confirm root cause.",
        blast_radius=BlastRadius.MANUAL_REVIEW,
        explanation="Stability alerts summarize structured Event Log evidence for manual review.",
    ),
    AlertCategory.CONFIG: FixGuide(
        alert_id="fallback.config",
        title="Configuration Observation",
        fix_hint="Review the setting manually in Windows Settings (ms-settings:home) if unexpected.",
        blast_radius=BlastRadius.SAFE,
        explanation="Configuration observations highlight settings or state changes without implying hardware failure.",
    ),
}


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
                "Open Storage Settings (ms-settings:storagesense) and manually review large Downloads, "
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
    return enriched
