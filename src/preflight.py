from __future__ import annotations

from dataclasses import dataclass, field

import psutil

from src.collectors.storage_hygiene import collect_efi_free_mb
from src.collectors.os_servicing import (
    _CBS_REBOOT_KEY,
    _WU_REBOOT_KEY,
    _check_pending_file_rename,
    _check_reg_key_exists,
)
from src.collectors.security_tasks import _collect_defender
from src.config import MIN_FREE_GB, get_system_drive
from src.models import Metric, MetricStatus
from src.win_nav import format_settings_guidance


def _collect_efi_free_mb() -> tuple[Metric, str | None]:
    """Thin adapter delegating to canonical storage_hygiene.collect_efi_free_mb()."""
    metric, _alert, err = collect_efi_free_mb()
    return metric, err

_BYTES_PER_GB = float(1024**3)
MIN_EFI_FREE_MB: float = 20.0
MIN_PREFLIGHT_BATTERY_PERCENT: float = 50.0


@dataclass(frozen=True)
class PreflightCheck:
    key: str
    name: str
    status: str  # PASS | WARN | FAIL | ADMIN
    detail: str
    next_step: str = ""


@dataclass
class PreflightReport:
    checks: list[PreflightCheck] = field(default_factory=list)
    verdict: str = "SAFE TO UPDATE"


def run_preflight() -> PreflightReport:
    """Run a fast (<5s), strictly read-only Windows Update pre-flight safety check."""
    checks: list[PreflightCheck] = []

    # 1. System drive (C:) free space >= 25 GB
    sys_drive = get_system_drive()
    try:
        usage = psutil.disk_usage(f"{sys_drive}\\")
        free_gb = round(usage.free / _BYTES_PER_GB, 1)
        if free_gb >= MIN_FREE_GB:
            checks.append(
                PreflightCheck("disk_c", f"{sys_drive} Free Space", "PASS", f"{free_gb:.1f} GB free (>= {MIN_FREE_GB:.0f} GB)")
            )
        else:
            checks.append(
                PreflightCheck(
                    "disk_c",
                    f"{sys_drive} Free Space",
                    "FAIL",
                    f"Only {free_gb:.1f} GB free (need >= {MIN_FREE_GB:.0f} GB)",
                    f"Free space via `--clean-preview` or {format_settings_guidance('ms-settings:storagesense')}.",
                )
            )
    except OSError as exc:
        checks.append(
            PreflightCheck("disk_c", f"{sys_drive} Free Space", "FAIL", f"Unable to inspect {sys_drive}: {exc}")
        )

    # 2. EFI partition free space >= 20 MB (non-mounting GetDiskFreeSpaceExW)
    efi_metric, _efi_err = _collect_efi_free_mb()
    if efi_metric.status == MetricStatus.PERMISSION_DENIED:
        checks.append(
            PreflightCheck(
                "efi",
                "EFI Partition Free Space",
                "ADMIN",
                "Requires elevated terminal to inspect EFI free MB (left unmounted)",
                "Optional: re-run `--preflight` as Administrator to verify EFI >= 20 MB.",
            )
        )
    elif efi_metric.status == MetricStatus.UNSUPPORTED:
        checks.append(
            PreflightCheck("efi", "EFI Partition Free Space", "PASS", "MBR/non-EFI system (not applicable)")
        )
    elif isinstance(efi_metric.value, (int, float)) and not isinstance(efi_metric.value, bool):
        free_mb = float(efi_metric.value)
        if free_mb >= MIN_EFI_FREE_MB:
            checks.append(
                PreflightCheck("efi", "EFI Partition Free Space", "PASS", f"{free_mb:.1f} MB free (>= {MIN_EFI_FREE_MB:.0f} MB)")
            )
        else:
            checks.append(
                PreflightCheck(
                    "efi",
                    "EFI Partition Free Space",
                    "FAIL",
                    f"Only {free_mb:.1f} MB free (need >= {MIN_EFI_FREE_MB:.0f} MB)",
                    "Inspect EFI partition boot files carefully before installing feature updates.",
                )
            )
    else:
        checks.append(
            PreflightCheck(
                "efi",
                "EFI Partition Free Space",
                "WARN",
                efi_metric.reason or "EFI free space unavailable",
            )
        )

    # 3. No stuck OS servicing pending reboot (inspect registry check statuses; never silent PASS)
    cbs_val, cbs_st, _ = _check_reg_key_exists(_CBS_REBOOT_KEY)
    wu_val, wu_st, _ = _check_reg_key_exists(_WU_REBOOT_KEY)
    pfr_val, pfr_st, _ = _check_pending_file_rename()

    os_reboot_flags = [
        label
        for label, flag in (("CBS", cbs_val), ("WindowsUpdate", wu_val))
        if flag is True
    ]
    reboot_statuses = (
        ("CBS", cbs_st),
        ("WindowsUpdate", wu_st),
        ("PendingFileRename", pfr_st),
    )
    denied_checks = [label for label, st in reboot_statuses if st == MetricStatus.PERMISSION_DENIED]
    unavail_checks = [
        label
        for label, st in reboot_statuses
        if st in (MetricStatus.UNAVAILABLE, MetricStatus.ERROR)
    ]

    if os_reboot_flags:
        checks.append(
            PreflightCheck(
                "pending_reboot",
                "Pending Reboot State",
                "WARN",
                f"OS servicing pending reboot indicator(s) active: {', '.join(os_reboot_flags)}",
                "Perform a normal Restart before starting a major Windows Update.",
            )
        )
    elif denied_checks:
        checks.append(
            PreflightCheck(
                "pending_reboot",
                "Pending Reboot State",
                "ADMIN",
                f"Registry access denied checking pending reboot ({', '.join(denied_checks)})",
                "Re-run `--preflight` in an elevated terminal to verify pending reboot registry keys.",
            )
        )
    elif unavail_checks:
        checks.append(
            PreflightCheck(
                "pending_reboot",
                "Pending Reboot State",
                "WARN",
                f"Unable to verify pending reboot registry state ({', '.join(unavail_checks)})",
                "Perform a normal Restart before major Windows Updates if you recently installed updates.",
            )
        )
    elif pfr_val is True:
        checks.append(
            PreflightCheck(
                "pending_reboot",
                "Pending Reboot State",
                "PASS",
                "No OS servicing reboot pending (benign app PendingFileRenameOperations present)",
            )
        )
    else:
        checks.append(PreflightCheck("pending_reboot", "Pending Reboot State", "PASS", "No pending reboot flags active"))

    # 4. Power safety (AC plugged in OR battery >= 50%; desktop = PASS)
    try:
        batt = psutil.sensors_battery()
    except OSError:
        batt = None
    if batt is None:
        checks.append(PreflightCheck("power", "Power Safety", "PASS", "Desktop / AC power (no battery)"))
    elif batt.power_plugged:
        checks.append(PreflightCheck("power", "Power Safety", "PASS", f"Plugged in ({float(batt.percent):.0f}% charge)"))
    elif float(batt.percent) >= MIN_PREFLIGHT_BATTERY_PERCENT:
        checks.append(
            PreflightCheck(
                "power",
                "Power Safety",
                "PASS",
                f"Battery at {float(batt.percent):.0f}% (>= {MIN_PREFLIGHT_BATTERY_PERCENT:.0f}%)",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                "power",
                "Power Safety",
                "FAIL",
                f"Unplugged at {float(batt.percent):.0f}% (need AC or >= {MIN_PREFLIGHT_BATTERY_PERCENT:.0f}%)",
                "Plug in your AC power adapter before installing Windows Updates.",
            )
        )

    # 5. Defender Real-Time Protection enabled
    def_metrics, _def_alerts, _def_errs = _collect_defender()
    rtp = next((m for m in def_metrics if m.name == "security.defender.realtime_protection"), None)
    if rtp is not None and rtp.value is True:
        checks.append(PreflightCheck("defender", "Defender Real-Time Protection", "PASS", "Enabled"))
    elif rtp is not None and rtp.value is False and rtp.status == MetricStatus.HEALTHY:
        detail = rtp.reason or "Managed by active third-party antivirus"
        checks.append(PreflightCheck("defender", "Defender Real-Time Protection", "PASS", detail))
    elif rtp is not None and rtp.value is False:
        checks.append(
            PreflightCheck(
                "defender",
                "Defender Real-Time Protection",
                "FAIL",
                "Real-Time Protection is disabled",
                (
                    f"Re-enable Real-Time Protection in "
                    f"{format_settings_guidance('ms-settings:windowsdefender', sub_path='Virus & threat protection')} "
                    "unless another AV manages it."
                ),
            )
        )
    elif rtp is not None and rtp.status == MetricStatus.PERMISSION_DENIED:
        checks.append(
            PreflightCheck(
                "defender",
                "Defender Real-Time Protection",
                "ADMIN",
                "Requires elevated terminal to verify Defender status",
                f"Re-run as Administrator or check {format_settings_guidance('ms-settings:windowsdefender')}.",
            )
        )
    else:
        checks.append(
            PreflightCheck(
                "defender",
                "Defender Real-Time Protection",
                "WARN",
                rtp.reason if rtp else "Unable to query Defender status",
            )
        )

    if any(c.status == "FAIL" for c in checks):
        verdict = "FIX THIS FIRST"
    elif any(c.status in ("WARN", "ADMIN") for c in checks):
        verdict = "PROCEED WITH CAUTION"
    else:
        verdict = "SAFE TO UPDATE"
    return PreflightReport(checks=checks, verdict=verdict)


def format_preflight_report(report: PreflightReport) -> str:
    """Render a clean 5-row pre-flight status table with 3-tier verdict and next steps."""
    lines = ["Windows Update Pre-Flight Safety Check", "-" * 64]
    for check in report.checks:
        badge = f"[{check.status}]"
        lines.append(f"{badge:<7} {check.name:<30} | {check.detail}")
    lines.append("-" * 64)
    lines.append(f"VERDICT: {report.verdict}")

    steps = [f"  - {c.name}: {c.next_step}" for c in report.checks if c.next_step]
    if steps:
        lines.append("Next Steps:")
        lines.extend(steps)
    return "\n".join(lines)
