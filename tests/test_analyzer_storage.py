from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from src.analyzer import analyze_snapshot
from src.fix_guides import get_fix_guide
from src.main import main
from src.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    BlastRadius,
    CheckResult,
    Metric,
    MetricStatus,
    ModuleStatus,
)


def _make_snapshot(
    *,
    collected_at: str = "2026-12-24T12:00:00Z",
    schema_version: int = 1,
    disk_status: str = "healthy",
    disk_value: object = "Healthy",
    battery_health: tuple[object, str] = (88.0, "healthy"),
    c_free_gb: tuple[object, str] = (75.0, "healthy"),
    ram_pct: tuple[object, str] = (50.0, "healthy"),
    fast_startup: tuple[object, str] = (False, "healthy"),
    edge_bg: tuple[object, str] = (False, "healthy"),
    hkcu_run_count: tuple[object, str] = (2, "healthy"),
    bios_ver: tuple[object, str] = ("F.24", "healthy"),
    whea: tuple[object, str] = (0, "healthy"),
    kp41: tuple[object, str] = (0, "healthy"),
    gpu_resets: tuple[object, str] = (0, "healthy"),
    audio_fail: tuple[object, str] = (0, "healthy"),
    defender_rtp: tuple[object, str] = (True, "healthy"),
    alerts: list[dict] | None = None,
) -> dict:
    return {
        "schema_version": schema_version,
        "collected_at": collected_at,
        "mode": "run",
        "collectors": [
            {
                "module": "memory_startup",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "memory.ram.used_percent",
                        "value": ram_pct[0],
                        "unit": "%",
                        "status": ram_pct[1],
                        "source": "psutil",
                        "reason": "",
                    },
                    {
                        "name": "startup.hkcu_run.count",
                        "value": hkcu_run_count[0],
                        "unit": "count",
                        "status": hkcu_run_count[1],
                        "source": "winreg",
                        "reason": "",
                    },
                    {
                        "name": "startup.edge.background_mode",
                        "value": edge_bg[0],
                        "unit": "bool",
                        "status": edge_bg[1],
                        "source": "filesystem",
                        "reason": "",
                    },
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "storage_hygiene",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "storage.volume.c.free_gb",
                        "value": c_free_gb[0],
                        "unit": "GB",
                        "status": c_free_gb[1],
                        "source": "psutil",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "hardware_smart",
                "status": "ok" if disk_status == "healthy" else "partial",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "hardware.disk.0.health_status",
                        "value": disk_value,
                        "unit": "status",
                        "status": disk_status,
                        "source": "cim:Get-PhysicalDisk",
                        "reason": "",
                    },
                    {
                        "name": "hardware.battery.health_percent",
                        "value": battery_health[0],
                        "unit": "%",
                        "status": battery_health[1],
                        "source": "wmi:root\\wmi",
                        "reason": "",
                    },
                    {
                        "name": "hardware.bios.version",
                        "value": bios_ver[0],
                        "unit": "version",
                        "status": bios_ver[1],
                        "source": "cim:Win32_BIOS",
                        "reason": "",
                    },
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "power_stability",
                "status": "ok" if whea[1] in ("healthy", "warning", "critical") else "partial",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "power.fast_startup.enabled",
                        "value": fast_startup[0],
                        "unit": "bool",
                        "status": fast_startup[1],
                        "source": "winreg",
                        "reason": "",
                    },
                    {
                        "name": "stability.whea_errors.7d",
                        "value": whea[0],
                        "unit": "events",
                        "status": whea[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.unexpected_shutdowns.7d",
                        "value": kp41[0],
                        "unit": "events",
                        "status": kp41[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.gpu_driver_resets.7d",
                        "value": gpu_resets[0],
                        "unit": "events",
                        "status": gpu_resets[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.audio_failures.7d",
                        "value": audio_fail[0],
                        "unit": "events",
                        "status": audio_fail[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                ],
                "alerts": alerts or [],
                "errors": [],
            },
            {
                "module": "os_servicing",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "security_tasks",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "security.defender.realtime_protection",
                        "value": defender_rtp[0],
                        "unit": "bool",
                        "status": defender_rtp[1],
                        "source": "cim:Get-MpComputerStatus",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            },
        ],
    }


class TestFixGuides:
    def test_exact_dynamic_and_fallback_fix_guides_have_blast_radius(self) -> None:
        exact = get_fix_guide("security.defender_rtp_disabled")
        assert "ms-settings:windowsdefender" in exact.fix_hint
        assert exact.blast_radius == BlastRadius.NEEDS_ADMIN

        dynamic_disk = get_fix_guide("hardware.disk_0_wear_high")
        assert dynamic_disk.blast_radius == BlastRadius.BACKUP_FIRST

        dynamic_vol = get_fix_guide("storage.c_low_space")
        assert "ms-settings:storagesense" in dynamic_vol.fix_hint
        assert dynamic_vol.blast_radius == BlastRadius.SAFE

        fallback = get_fix_guide("unknown.custom_alert", category=AlertCategory.STABILITY)
        assert fallback.blast_radius == BlastRadius.MANUAL_REVIEW
        assert fallback.fix_hint

    def test_efi_thermal_tpm_secure_boot_pagefile_and_disk_temp_have_specific_fix_guides(self) -> None:
        efi = get_fix_guide("storage.efi_low_space", category=AlertCategory.HEALTH)
        assert efi.alert_id == "storage.efi_low_space"
        assert "efi" in efi.title.lower()
        assert "ms-settings:storagesense" not in efi.fix_hint
        assert "mountvol Y: /s" in efi.fix_hint
        assert "mountvol Y: /d" in efi.fix_hint
        assert r"Y:\EFI\Microsoft\Boot\Fonts" in efi.fix_hint
        assert "BCD" in efi.fix_hint and "bootmgfw.efi" in efi.fix_hint
        assert "never format" in efi.fix_hint.lower()
        assert efi.blast_radius == BlastRadius.MANUAL_REVIEW

        win_old = get_fix_guide("storage.windows_old_present", category=AlertCategory.CONFIG)
        assert win_old.alert_id == "storage.windows_old_present"
        assert "ms-settings:storagesense" in win_old.fix_hint
        assert "cleanmgr" in win_old.fix_hint.lower()
        assert "clean up system files" in win_old.fix_hint.lower()
        assert "previous windows installation" in win_old.fix_hint.lower()
        assert win_old.blast_radius == BlastRadius.BACKUP_FIRST

        thermal = get_fix_guide("hardware.thermal_high", category=AlertCategory.HEALTH)
        assert thermal.alert_id == "hardware.thermal_high"
        assert thermal.blast_radius == BlastRadius.MANUAL_REVIEW

        tpm = get_fix_guide("hardware.tpm_not_ready", category=AlertCategory.CONFIG)
        assert tpm.alert_id == "hardware.tpm_not_ready"
        assert tpm.blast_radius == BlastRadius.MANUAL_REVIEW

        sb = get_fix_guide("hardware.secure_boot_disabled", category=AlertCategory.CONFIG)
        assert sb.alert_id == "hardware.secure_boot_disabled"
        assert sb.blast_radius == BlastRadius.MANUAL_REVIEW

        pf = get_fix_guide("memory.pagefile_pressure", category=AlertCategory.STABILITY)
        assert pf.alert_id == "memory.pagefile_pressure"
        assert pf.blast_radius == BlastRadius.SAFE

        disk_temp = get_fix_guide("hardware.disk_0_temp_high", category=AlertCategory.HEALTH)
        assert disk_temp.alert_id == "hardware.disk_0_temp_high"
        assert "temperature" in disk_temp.title.lower()
        assert disk_temp.blast_radius == BlastRadius.BACKUP_FIRST

    def test_structured_playbooks_defined_for_four_target_alerts_and_omitted_for_others(self) -> None:
        from src.fix_guides import enrich_alert_with_fix_guide

        # 1. storage.efi_low_space
        efi = get_fix_guide("storage.efi_low_space", category=AlertCategory.HEALTH)
        assert efi.playbook is not None
        assert efi.playbook.requires_admin is True
        assert len(efi.playbook.steps) == 4
        efi_cmds = "\n".join(s.command for s in efi.playbook.steps if s.command)
        assert "mountvol Y: /s" in efi_cmds
        assert r"dir Y:\EFI" in efi_cmds
        assert r"dir Y:\EFI\Microsoft\Boot\Fonts" in efi_cmds
        assert "mountvol Y: /d" in efi_cmds
        assert all(s.language == "cmd" for s in efi.playbook.steps if s.command)
        assert "BCD" in efi.playbook.warning and "bootmgfw.efi" in efi.playbook.warning
        assert "storage.efi_partition.free_mb" in efi.playbook.verify

        # 2. storage.windows_old_present
        win_old = get_fix_guide("storage.windows_old_present", category=AlertCategory.CONFIG)
        assert win_old.playbook is not None
        assert win_old.playbook.requires_admin is True
        assert len(win_old.playbook.steps) == 2
        joined_wo = " ".join(s.instruction for s in win_old.playbook.steps)
        assert "ms-settings:storagesense" in joined_wo
        assert "cleanmgr" in joined_wo
        assert "Clean up system files" in joined_wo
        assert "Windows.old" in win_old.playbook.warning
        assert "Windows.old" in win_old.playbook.verify

        # 3. servicing.windows_update_failures_7d
        wu = get_fix_guide("servicing.windows_update_failures_7d", category=AlertCategory.STABILITY)
        assert wu.playbook is not None
        assert wu.playbook.requires_admin is False
        assert len(wu.playbook.steps) == 3
        cmd_step = next(s for s in wu.playbook.steps if s.command)
        assert cmd_step.language == "powershell"
        assert "Get-WinEvent" in cmd_step.command
        assert "Id=19,20,25" in cmd_step.command
        assert "Id=19" in wu.playbook.verify

        # 4. servicing.pending_reboot_indicators
        reboot = get_fix_guide("servicing.pending_reboot_indicators", category=AlertCategory.CONFIG)
        assert reboot.playbook is not None
        assert reboot.playbook.requires_admin is False
        assert len(reboot.playbook.steps) == 2
        assert "Restart" in reboot.playbook.steps[0].instruction
        assert "Fast Startup" in reboot.playbook.steps[0].instruction
        assert "ms-settings:windowsupdate" in reboot.playbook.steps[1].instruction
        assert "servicing.pending_reboot.indicator_count" in reboot.playbook.verify

        # Enrichment attaches fix_playbook dict for playbook alerts and omits for plain alerts
        enriched_efi = enrich_alert_with_fix_guide({"alert_id": "storage.efi_low_space", "category": "health"})
        assert enriched_efi["fix_playbook"]["requires_admin"] is True
        assert len(enriched_efi["fix_playbook"]["steps"]) == 4

        plain_guide = get_fix_guide("stability.gpu_driver_resets_7d", category=AlertCategory.STABILITY)
        assert plain_guide.playbook is None
        enriched_plain = enrich_alert_with_fix_guide({"alert_id": "stability.gpu_driver_resets_7d", "category": "stability"})
        assert "fix_playbook" not in enriched_plain


class TestSeparatedAssessments:
    def test_healthy_and_stable_when_all_core_signals_verified_clean(self) -> None:
        snap = _make_snapshot()
        report = analyze_snapshot(snap)

        assert report.health.status == "healthy"
        assert report.stability.status == "stable"
        assert report.coverage.collectors_completed == 6
        assert report.coverage.collectors_total == 6
        assert report.coverage.metrics_available == report.coverage.metrics_total

    def test_insufficient_data_when_hardware_or_event_logs_inaccessible(self) -> None:
        snap = _make_snapshot(
            disk_status="permission_denied",
            disk_value=None,
            battery_health=(None, "permission_denied"),
            whea=(None, "permission_denied"),
            kp41=(None, "permission_denied"),
            gpu_resets=(None, "permission_denied"),
            audio_fail=(None, "permission_denied"),
        )
        report = analyze_snapshot(snap)

        assert report.health.status == "insufficient_data"
        assert report.stability.status == "insufficient_data"
        assert len(report.coverage.unavailable_domains) >= 2

    def test_stability_penalties_are_capped_and_separate_from_health(self) -> None:
        # Many crashes & driver resets, but disk & battery health remain healthy
        snap = _make_snapshot(
            whea=(10, "critical"),
            kp41=(5, "critical"),
            gpu_resets=(8, "critical"),
            audio_fail=(6, "critical"),
        )
        report = analyze_snapshot(snap)

        assert report.health.status == "healthy"
        assert report.stability.status == "unstable"
        # Capped at 30 (WHEA) + 30 (KP41) + 20 (GPU) + 15 (Audio) = 95
        assert report.stability.penalty_points == 95
        assert any("not proof of overheating" in r.lower() for r in report.stability.reasons)

    def test_config_drift_does_not_mark_health_unhealthy(self) -> None:
        baseline = _make_snapshot(
            fast_startup=(False, "healthy"),
            edge_bg=(False, "healthy"),
            bios_ver=("F.24", "healthy"),
        )
        current = _make_snapshot(
            fast_startup=(True, "healthy"),
            edge_bg=(True, "healthy"),
            bios_ver=("F.25", "healthy"),
        )

        report = analyze_snapshot(current, baseline=baseline)

        assert report.health.status == "healthy"
        assert report.stability.status == "stable"
        assert report.baseline_status == "compared"
        drifted = {d.metric for d in report.config_drift}
        assert drifted == {
            "power.fast_startup.enabled",
            "startup.edge.background_mode",
            "hardware.bios.version",
        }

    def test_health_integrates_efi_thermal_tpm_and_secure_boot(self) -> None:
        # 1. Critical EFI low space escalates health to critical
        efi_crit_snap = _make_snapshot()
        efi_crit_snap["collectors"][1]["metrics"].append(
            {
                "name": "storage.efi_partition.free_mb",
                "value": 10.0,
                "unit": "MB",
                "status": "critical",
                "source": "win32:GetDiskFreeSpaceExW",
                "reason": "EFI System Partition critically low (10.0 MB free)",
            }
        )
        efi_rep = analyze_snapshot(efi_crit_snap)
        assert efi_rep.health.status == "critical"
        assert any("storage.efi_partition.free_mb" in r for r in efi_rep.health.reasons)

        # 2. Critical thermal reading escalates health to critical
        therm_snap = _make_snapshot()
        therm_snap["collectors"][2]["metrics"].append(
            {
                "name": "hardware.thermal.max_celsius",
                "value": 97.0,
                "unit": "C",
                "status": "critical",
                "source": "wmi:MSAcpi_ThermalZoneTemperature",
                "reason": "High ACPI thermal reading (97.0 C)",
            }
        )
        therm_rep = analyze_snapshot(therm_snap)
        assert therm_rep.health.status == "critical"
        assert any("hardware.thermal.max_celsius" in r for r in therm_rep.health.reasons)

        # 3. TPM not ready (warning) escalates health to warning
        tpm_snap = _make_snapshot()
        tpm_snap["collectors"][2]["metrics"].append(
            {
                "name": "hardware.tpm.ready",
                "value": False,
                "unit": "bool",
                "status": "warning",
                "source": "cim:Get-Tpm",
                "reason": "TPM is not ready",
            }
        )
        tpm_rep = analyze_snapshot(tpm_snap)
        assert tpm_rep.health.status == "warning"
        assert any("hardware.tpm.ready" in r for r in tpm_rep.health.reasons)

        # 4. Secure Boot disabled (warning) escalates health to warning
        sb_snap = _make_snapshot()
        sb_snap["collectors"][2]["metrics"].append(
            {
                "name": "hardware.secure_boot.enabled",
                "value": False,
                "unit": "bool",
                "status": "warning",
                "source": "powershell:Confirm-SecureBootUEFI",
                "reason": "Secure Boot is disabled",
            }
        )
        sb_rep = analyze_snapshot(sb_snap)
        assert sb_rep.health.status == "warning"
        assert any("hardware.secure_boot.enabled" in r for r in sb_rep.health.reasons)

        # 5. permission_denied / unsupported TPM or Secure Boot must NOT cause false warnings
        unavail_snap = _make_snapshot()
        unavail_snap["collectors"][2]["metrics"].extend(
            [
                {
                    "name": "hardware.tpm.ready",
                    "value": None,
                    "unit": "bool",
                    "status": "permission_denied",
                    "source": "cim:Get-Tpm",
                    "reason": "Requires elevation",
                },
                {
                    "name": "hardware.secure_boot.enabled",
                    "value": None,
                    "unit": "bool",
                    "status": "unsupported",
                    "source": "powershell:Confirm-SecureBootUEFI",
                    "reason": "Legacy BIOS",
                },
            ]
        )
        unavail_rep = analyze_snapshot(unavail_snap)
        assert unavail_rep.health.status == "healthy"

    def test_volume_health_dedup_keeps_worst_severity_per_volume(self) -> None:
        # free_gb sorts alphabetically before free_percent; critical free_percent must win
        snap = _make_snapshot(c_free_gb=(14.0, "warning"))
        snap["collectors"][1]["metrics"][0]["reason"] = "C: low free GB (14.0 GB)"
        snap["collectors"][1]["metrics"].append(
            {
                "name": "storage.volume.c.free_percent",
                "value": 4.0,
                "unit": "%",
                "status": "critical",
                "source": "psutil",
                "reason": "C: critically low free percent (4.0%)",
            }
        )
        report = analyze_snapshot(snap)
        assert report.health.status == "critical"
        c_reasons = [r for r in report.health.reasons if "storage.volume.c." in r]
        assert len(c_reasons) == 1
        assert "storage.volume.c.free_percent" in c_reasons[0]

        # Reverse: critical free_gb beats warning free_percent and stays deduplicated to 1 reason
        snap_rev = _make_snapshot(c_free_gb=(5.0, "critical"))
        snap_rev["collectors"][1]["metrics"][0]["reason"] = "C: critically low free GB (5.0 GB)"
        snap_rev["collectors"][1]["metrics"].append(
            {
                "name": "storage.volume.c.free_percent",
                "value": 8.0,
                "unit": "%",
                "status": "warning",
                "source": "psutil",
                "reason": "C: low free percent (8.0%)",
            }
        )
        rep_rev = analyze_snapshot(snap_rev)
        assert rep_rev.health.status == "critical"
        c_reasons_rev = [r for r in rep_rev.health.reasons if "storage.volume.c." in r]
        assert len(c_reasons_rev) == 1
        assert "storage.volume.c.free_gb" in c_reasons_rev[0]


class TestBaselineSafetyAndTrends:
    def test_missing_or_unavailable_metrics_never_reported_as_zero_or_drift(self) -> None:
        baseline = _make_snapshot(
            fast_startup=(True, "healthy"),
            hkcu_run_count=(3, "healthy"),
            defender_rtp=(True, "healthy"),
        )
        current = _make_snapshot(
            fast_startup=(None, "unavailable"),
            hkcu_run_count=(None, "permission_denied"),
            defender_rtp=(None, "permission_denied"),
        )

        report = analyze_snapshot(current, baseline=baseline)

        assert report.baseline_status == "compared"
        assert report.config_drift == []

    def test_schema_version_mismatch_skips_baseline_diff_cleanly(self) -> None:
        baseline = _make_snapshot(schema_version=99, fast_startup=(False, "healthy"))
        current = _make_snapshot(schema_version=1, fast_startup=(True, "healthy"))

        report = analyze_snapshot(current, baseline=baseline)

        assert report.baseline_status == "schema_mismatch"
        assert report.config_drift == []
        assert "schema" in report.baseline_note.lower()

    def test_four_run_rolling_trends_phrase_observations_transparently(self) -> None:
        h1 = _make_snapshot(
            collected_at="2026-12-01T10:00:00Z",
            c_free_gb=(90.0, "healthy"),
            ram_pct=(45.0, "healthy"),
            hkcu_run_count=(2, "healthy"),
        )
        h2 = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            c_free_gb=(85.0, "healthy"),
            ram_pct=(52.0, "healthy"),
            hkcu_run_count=(3, "healthy"),
        )
        h3 = _make_snapshot(
            collected_at="2026-12-15T10:00:00Z",
            c_free_gb=(80.0, "healthy"),
            ram_pct=(58.0, "healthy"),
            hkcu_run_count=(3, "healthy"),
        )
        current = _make_snapshot(
            collected_at="2026-12-22T10:00:00Z",
            c_free_gb=(74.5, "healthy"),
            ram_pct=(65.0, "healthy"),
            hkcu_run_count=(5, "healthy"),
        )

        report = analyze_snapshot(current, history=[h1, h2, h3])

        by_metric = {t.metric: t for t in report.trends}
        assert "storage.volume.c.free_gb" in by_metric
        assert by_metric["storage.volume.c.free_gb"].direction == "decreased"
        assert by_metric["storage.volume.c.free_gb"].snapshots_compared == 4
        assert "observed change across last 4 snapshots" in by_metric["storage.volume.c.free_gb"].summary

        assert "memory.ram.used_percent" in by_metric
        assert by_metric["memory.ram.used_percent"].direction == "increased"
        assert "startup.total_count" in by_metric
        assert by_metric["startup.total_count"].delta == 3.0

    def test_trends_skip_unavailable_earliest_snapshot_and_handle_max_history_one(self) -> None:
        h1_unavail = _make_snapshot(
            collected_at="2026-12-01T10:00:00Z",
            battery_health=(None, "permission_denied"),
            c_free_gb=(None, "permission_denied"),
        )
        h2 = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            battery_health=(90.0, "healthy"),
            c_free_gb=(80.0, "healthy"),
        )
        current = _make_snapshot(
            collected_at="2026-12-15T10:00:00Z",
            battery_health=(85.0, "healthy"),
            c_free_gb=(74.0, "healthy"),
        )

        report = analyze_snapshot(current, history=[h1_unavail, h2])
        by_metric = {t.metric: t for t in report.trends}
        assert "hardware.battery.health_percent" in by_metric
        assert by_metric["hardware.battery.health_percent"].delta == -5.0
        assert "storage.volume.c.free_gb" in by_metric
        assert by_metric["storage.volume.c.free_gb"].delta == -6.0

        with patch("src.analyzer.MAX_HISTORY_RUNS", 1):
            single_report = analyze_snapshot(current, history=[h1_unavail, h2])
        assert single_report.trends == []

    def test_trend_n_snaps_is_consistent_across_middle_unavailable_gap(self) -> None:
        h1 = _make_snapshot(
            collected_at="2026-12-01T10:00:00Z",
            c_free_gb=(90.0, "healthy"),
            ram_pct=(45.0, "healthy"),
            hkcu_run_count=(2, "healthy"),
        )
        h2_gap = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            c_free_gb=(None, "permission_denied"),
            ram_pct=(None, "unavailable"),
            hkcu_run_count=(None, "permission_denied"),
        )
        h3_gap = _make_snapshot(
            collected_at="2026-12-15T10:00:00Z",
            c_free_gb=(None, "permission_denied"),
            ram_pct=(None, "unavailable"),
            hkcu_run_count=(None, "permission_denied"),
        )
        current = _make_snapshot(
            collected_at="2026-12-22T10:00:00Z",
            c_free_gb=(75.0, "healthy"),
            ram_pct=(65.0, "healthy"),
            hkcu_run_count=(5, "healthy"),
        )

        report = analyze_snapshot(current, history=[h1, h2_gap, h3_gap])
        by_metric = {t.metric: t for t in report.trends}
        assert by_metric["storage.volume.c.free_gb"].snapshots_compared == 2
        assert by_metric["memory.ram.used_percent"].snapshots_compared == 2
        assert by_metric["startup.total_count"].snapshots_compared == 2

        # When current snapshot is missing a metric, do not emit a stale trend from older snapshots
        current_missing = _make_snapshot(
            collected_at="2026-12-22T10:00:00Z",
            c_free_gb=(None, "unavailable"),
        )
        h2_ok = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            c_free_gb=(80.0, "healthy"),
        )
        stale_report = analyze_snapshot(current_missing, history=[h1, h2_ok])
        assert not any(t.metric == "storage.volume.c.free_gb" for t in stale_report.trends)

    def test_new_bloat_uses_per_item_dedup_hash_so_distinct_new_app_alerts_during_cooldown(self) -> None:
        def _with_items(snap: dict, items: str) -> dict:
            snap["collectors"][0]["metrics"].append(
                {
                    "name": "startup.user_installed.items",
                    "value": items,
                    "unit": "list",
                    "status": "healthy",
                    "source": "aggregated",
                    "reason": "",
                }
            )
            return snap

        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        base = _with_items(_make_snapshot(collected_at="2026-12-20T12:00:00Z"), "Obsidian")
        day1 = _with_items(_make_snapshot(collected_at="2026-12-24T12:00:00Z"), "Obsidian; AppA")

        rep1 = analyze_snapshot(day1, baseline=base, now_utc=now)
        alert1 = next(a for a in rep1.active_alerts if a["alert_id"] == "startup.new_bloat_added")
        assert alert1["dedup_key"].startswith("startup.new_bloat_added:")
        assert len(alert1["dedup_key"].split(":", 1)[1]) >= 8

        # Repeating exact same bloat within cooldown is suppressed
        rep_repeat = analyze_snapshot(
            day1,
            baseline=base,
            state=rep1.updated_state,
            now_utc=now + timedelta(days=1),
        )
        assert not any(a["alert_id"] == "startup.new_bloat_added" for a in rep_repeat.active_alerts)
        assert any(
            a["alert_id"] == "startup.new_bloat_added" for a in rep_repeat.suppressed_cooldown_alerts
        )

        # Adding a DIFFERENT app within cooldown produces a new dedup_key and surfaces actively
        day2 = _with_items(
            _make_snapshot(collected_at="2026-12-25T12:00:00Z"),
            "Obsidian; AppA; AppB",
        )
        rep2 = analyze_snapshot(
            day2,
            baseline=base,
            history=[day1],
            state=rep1.updated_state,
            now_utc=now + timedelta(days=1),
        )
        alert2 = next(a for a in rep2.active_alerts if a["alert_id"] == "startup.new_bloat_added")
        assert alert2["dedup_key"] != alert1["dedup_key"]
        assert "AppB" in alert2["summary"]

    def test_new_bloat_watchdog_detects_added_startup_items_and_skips_init_and_first_run(self) -> None:
        def _with_startup_items(snap: dict, items: str, mode: str = "run") -> dict:
            snap["mode"] = mode
            snap["collectors"][0]["metrics"].append(
                {
                    "name": "startup.user_installed.items",
                    "value": items,
                    "unit": "list",
                    "status": "healthy",
                    "source": "aggregated",
                    "reason": "",
                }
            )
            return snap

        base = _with_startup_items(_make_snapshot(), "Obsidian; KDE Connect.lnk")
        curr = _with_startup_items(
            _make_snapshot(),
            r"Obsidian; KDE Connect.lnk; C:\Users\alice_dev\AppData\ShadyUpdater.exe",
        )

        # First run (no baseline, no history) -> NO false new bloat alert
        first_rep = analyze_snapshot(curr)
        assert first_rep.new_startup_items == []
        assert not any(a["alert_id"] == "startup.new_bloat_added" for a in first_rep.active_alerts)

        # --init mode -> NO false new bloat alert even if baseline provided
        init_snap = _with_startup_items(_make_snapshot(), "Obsidian; NewApp", mode="init")
        init_rep = analyze_snapshot(init_snap, baseline=base)
        assert init_rep.new_startup_items == []

        # Subsequent --run -> detects exact newly added item, redacted
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            run_rep = analyze_snapshot(curr, baseline=base)

        assert len(run_rep.new_startup_items) == 1
        assert "ShadyUpdater.exe" in run_rep.new_startup_items[0]
        assert "alice_dev" not in run_rep.new_startup_items[0]
        assert any(d.metric == "startup.user_installed.items" for d in run_rep.config_drift)
        bloat_alert = next(a for a in run_rep.active_alerts if a["alert_id"] == "startup.new_bloat_added")
        assert bloat_alert["severity"] == "info"
        assert "ShadyUpdater.exe" in bloat_alert["summary"]

    def test_resolved_windows_update_alert_routed_to_resolved_and_does_not_penalize_stability(
        self,
    ) -> None:
        snap = _make_snapshot()
        snap["collectors"][4]["metrics"].append(
            {
                "name": "servicing.windows_update_failures.7d",
                "value": 1,
                "unit": "events",
                "status": "healthy",
                "source": "eventlog:WindowsUpdateClient",
                "reason": "Resolved by later Event ID 19 at 2026-12-23T14:30:00Z",
            }
        )
        snap["collectors"][4]["alerts"].append(
            {
                "alert_id": "servicing.windows_update_resolved",
                "category": "config",
                "severity": "info",
                "summary": "Windows Update failure(s) resolved by later successful install",
                "evidence": "Latest Event ID 19 (2026-12-23T14:30:00Z) > failure (2026-12-22T09:00:00Z)",
                "confidence": "high",
                "fix_hint": "No action needed.",
                "blast_radius": "safe",
                "dedup_key": "servicing.windows_update_resolved",
            }
        )
        report = analyze_snapshot(snap)
        assert report.stability.status == "stable"
        assert report.stability.penalty_points == 0
        assert not any(a["alert_id"] == "servicing.windows_update_resolved" for a in report.active_alerts)
        assert any(a["alert_id"] == "servicing.windows_update_resolved" for a in report.resolved_alerts)

    def test_stability_penalty_reduced_for_recovered_windows_update_warning_vs_critical(self) -> None:
        unrecovered_snap = _make_snapshot()
        unrecovered_snap["collectors"][4]["metrics"].append(
            {
                "name": "servicing.windows_update_failures.7d",
                "value": 13,
                "unit": "events",
                "status": "critical",
                "source": "eventlog:WindowsUpdateClient",
                "reason": "13 Windows Update failure event(s) in last 7 days (last failure at 2026-12-24T11:20:59Z)",
            }
        )
        unrec_rep = analyze_snapshot(unrecovered_snap)
        assert unrec_rep.stability.status == "watch"
        assert unrec_rep.stability.penalty_points == 10

        recovered_snap = _make_snapshot()
        recovered_snap["collectors"][4]["metrics"].append(
            {
                "name": "servicing.windows_update_failures.7d",
                "value": 13,
                "unit": "events",
                "status": "warning",
                "source": "eventlog:WindowsUpdateClient",
                "reason": (
                    "13 Windows Update failure event(s) in last 7 days — newer update(s) succeeded after last failure "
                    "(last_failure=2026-12-24T11:20:59Z, last_success=2026-12-24T18:27:10Z); verify Update History"
                ),
            }
        )
        rec_rep = analyze_snapshot(recovered_snap)
        assert rec_rep.stability.status == "watch"
        assert 0 < rec_rep.stability.penalty_points < 10

    def test_windows_old_and_pending_reboot_warning_alerts_do_not_degrade_health_or_stability(
        self,
    ) -> None:
        snap = _make_snapshot()
        snap["collectors"][1]["metrics"].extend(
            [
                {
                    "name": "storage.windows_old.present",
                    "value": True,
                    "unit": "bool",
                    "status": "warning",
                    "source": "filesystem",
                    "reason": "Previous Windows installation folder exists",
                },
                {
                    "name": "storage.windows_old.size_gb",
                    "value": 8.5,
                    "unit": "GB",
                    "status": "warning",
                    "source": "filesystem",
                    "reason": "Previous Windows installation folder present",
                },
            ]
        )
        snap["collectors"][1]["alerts"].append(
            {
                "alert_id": "storage.windows_old_present",
                "category": "config",
                "severity": "warning",
                "summary": "Windows.old folder detected (~8.50 GB bounded estimate)",
                "evidence": r"filesystem:C:\Windows.old",
                "confidence": "high",
                "fix_hint": "Clean Windows.old",
                "blast_radius": "backup_first",
                "dedup_key": "storage.windows_old_present",
            }
        )
        snap["collectors"][4]["metrics"].append(
            {
                "name": "servicing.pending_reboot.indicator_count",
                "value": 1,
                "unit": "count",
                "status": "warning",
                "source": "winreg",
                "reason": "1 of 3 checked pending-reboot indicators active",
            }
        )
        snap["collectors"][4]["alerts"].append(
            {
                "alert_id": "servicing.pending_reboot_indicators",
                "category": "config",
                "severity": "warning",
                "summary": "1 pending-reboot indicator(s) present",
                "evidence": "winreg: cbs=True",
                "confidence": "medium",
                "fix_hint": "Restart Windows",
                "blast_radius": "safe",
                "dedup_key": "servicing.pending_reboot_indicators",
            }
        )

        report = analyze_snapshot(snap)
        assert report.health.status == "healthy"
        assert report.stability.status == "stable"
        assert report.stability.penalty_points == 0
        alert_sevs = {a["alert_id"]: a["severity"] for a in report.active_alerts}
        assert alert_sevs["storage.windows_old_present"] == "warning"
        assert alert_sevs["servicing.pending_reboot_indicators"] == "warning"


class TestAlertCooldownAndEscalation:
    def test_suppresses_unchanged_repeat_within_7_days_but_surfaces_escalation(self) -> None:
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        three_days_ago = (now - timedelta(days=3)).isoformat(timespec="seconds").replace("+00:00", "Z")

        repeat_alert = {
            "alert_id": "stability.gpu_driver_resets_7d",
            "category": "stability",
            "severity": "warning",
            "summary": "2 GPU resets",
            "evidence": "eventlog:System",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "manual_review",
            "dedup_key": "stability.gpu_driver_resets_7d",
        }
        escalated_alert = {
            "alert_id": "stability.unexpected_shutdowns_7d",
            "category": "stability",
            "severity": "critical",
            "summary": "4 unexpected shutdowns",
            "evidence": "eventlog:System",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "manual_review",
            "dedup_key": "stability.unexpected_shutdowns_7d",
        }

        prior_state = {
            "schema_version": 1,
            "alerts": {
                "stability.gpu_driver_resets_7d": {
                    "last_seen_at": three_days_ago,
                    "last_surfaced_at": three_days_ago,
                    "last_severity": "warning",
                },
                "stability.unexpected_shutdowns_7d": {
                    "last_seen_at": three_days_ago,
                    "last_surfaced_at": three_days_ago,
                    "last_severity": "warning",
                },
            },
        }

        snap = _make_snapshot(
            collected_at=now.isoformat(timespec="seconds").replace("+00:00", "Z"),
            alerts=[repeat_alert, escalated_alert],
        )
        report = analyze_snapshot(snap, state=prior_state, now_utc=now)

        assert len(report.suppressed_cooldown_alerts) == 1
        assert report.suppressed_cooldown_alerts[0]["dedup_key"] == "stability.gpu_driver_resets_7d"
        assert report.suppressed_cooldown_alerts[0]["suppressed_cooldown"] is True

        assert len(report.active_alerts) == 1
        assert report.active_alerts[0]["dedup_key"] == "stability.unexpected_shutdowns_7d"
        assert report.active_alerts[0]["escalated_from"] == "warning"
        assert "eventvwr.msc" in report.active_alerts[0]["fix_hint"]

        # Verify cooldown state updated surfaced timestamp only for the escalated alert
        alerts_state = report.updated_state["alerts"]
        assert alerts_state["stability.gpu_driver_resets_7d"]["last_surfaced_at"] == three_days_ago
        assert alerts_state["stability.unexpected_shutdowns_7d"]["last_severity"] == "critical"

    def test_cooldown_handles_null_alerts_schema_mismatch_clock_skew_pruning_and_deescalation(self) -> None:
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        now_iso = now.isoformat(timespec="seconds").replace("+00:00", "Z")
        future_iso = (now + timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")

        warn_alert = {
            "alert_id": "storage.c_low_space",
            "category": "health",
            "severity": "warning",
            "summary": "Low space",
            "evidence": "psutil",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "safe",
            "dedup_key": "storage.c_low_space",
        }
        crit_alert = dict(warn_alert, severity="critical")

        # 1. state with alerts: None must not crash
        snap_warn = _make_snapshot(collected_at=now_iso, alerts=[warn_alert])
        rep_null = analyze_snapshot(snap_warn, state={"schema_version": 1, "alerts": None}, now_utc=now)
        assert len(rep_null.active_alerts) == 1

        # 2. Incompatible state schema_version must ignore stale cooldown entries
        stale_schema_state = {
            "schema_version": 99,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "warning",
                }
            },
        }
        rep_schema = analyze_snapshot(snap_warn, state=stale_schema_state, now_utc=now)
        assert len(rep_schema.active_alerts) == 1
        assert rep_schema.suppressed_cooldown_alerts == []

        # 3. Negative clock skew (last_surfaced_at in future) must NOT suppress alerts
        future_state = {
            "schema_version": 1,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": future_iso,
                    "last_surfaced_at": future_iso,
                    "last_severity": "warning",
                }
            },
        }
        rep_skew = analyze_snapshot(snap_warn, state=future_state, now_utc=now)
        assert len(rep_skew.active_alerts) == 1
        assert rep_skew.suppressed_cooldown_alerts == []

        # 4. Resolved alerts are pruned from updated_state
        snap_clean = _make_snapshot(collected_at=now_iso, alerts=[])
        prior_crit_state = {
            "schema_version": 1,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "critical",
                }
            },
        }
        rep_resolved = analyze_snapshot(snap_clean, state=prior_crit_state, now_utc=now)
        assert "storage.c_low_space" not in rep_resolved.updated_state["alerts"]

        # 5. De-escalation (critical -> warning) updates last_severity so re-escalation to critical surfaces
        rep_deesc = analyze_snapshot(snap_warn, state=prior_crit_state, now_utc=now)
        assert len(rep_deesc.suppressed_cooldown_alerts) == 1
        assert rep_deesc.updated_state["alerts"]["storage.c_low_space"]["last_severity"] == "warning"

        snap_reesc = _make_snapshot(
            collected_at=(now + timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            alerts=[crit_alert],
        )
        rep_reesc = analyze_snapshot(
            snap_reesc, state=rep_deesc.updated_state, now_utc=now + timedelta(days=1)
        )
        assert len(rep_reesc.active_alerts) == 1
        assert rep_reesc.active_alerts[0]["escalated_from"] == "warning"

    def test_drift_fingerprint_tracks_cooldown_and_resurfaces_on_change_or_expiry(self) -> None:
        day0 = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
        day0_iso = day0.isoformat(timespec="seconds").replace("+00:00", "Z")
        baseline = _make_snapshot(
            collected_at="2026-12-19T12:00:00Z",
            fast_startup=(False, "healthy"),
            bios_ver=("F.24", "healthy"),
        )

        # 0. Clean snapshot (no drift) -> empty fingerprint, not suppressed, no stale drift state
        clean_rep = analyze_snapshot(_make_snapshot(collected_at=day0_iso), baseline=baseline, now_utc=day0)
        assert clean_rep.drift_fingerprint == ""
        assert clean_rep.drift_suppressed_cooldown is False
        assert "drift_fingerprint" not in clean_rep.updated_state

        # 1. First drift observation -> non-empty fingerprint, NOT suppressed, persisted in state
        drifted_snap = _make_snapshot(
            collected_at=day0_iso,
            fast_startup=(True, "healthy"),
            bios_ver=("F.24", "healthy"),
        )
        rep0 = analyze_snapshot(drifted_snap, baseline=baseline, now_utc=day0)
        assert len(rep0.drift_fingerprint) >= 8
        assert rep0.drift_suppressed_cooldown is False
        assert rep0.to_dict()["drift_fingerprint"] == rep0.drift_fingerprint
        assert rep0.to_dict()["drift_suppressed_cooldown"] is False
        assert rep0.updated_state["drift_fingerprint"] == rep0.drift_fingerprint
        assert rep0.updated_state["drift_last_surfaced_at"] == day0_iso

        # 2. Same drift 2 days later -> same fingerprint, suppressed within 7-day cooldown
        day2 = day0 + timedelta(days=2)
        rep2 = analyze_snapshot(drifted_snap, baseline=baseline, state=rep0.updated_state, now_utc=day2)
        assert rep2.drift_fingerprint == rep0.drift_fingerprint
        assert rep2.drift_suppressed_cooldown is True
        assert rep2.updated_state["drift_last_surfaced_at"] == day0_iso

        # 3. Different drift on day 3 -> new fingerprint, surfaces immediately
        day3 = day0 + timedelta(days=3)
        day3_iso = day3.isoformat(timespec="seconds").replace("+00:00", "Z")
        drifted_more = _make_snapshot(
            collected_at=day3_iso,
            fast_startup=(True, "healthy"),
            bios_ver=("F.25", "healthy"),
        )
        rep3 = analyze_snapshot(drifted_more, baseline=baseline, state=rep2.updated_state, now_utc=day3)
        assert rep3.drift_fingerprint != rep0.drift_fingerprint
        assert rep3.drift_suppressed_cooldown is False
        assert rep3.updated_state["drift_last_surfaced_at"] == day3_iso

        # 4. Same drift after 7-day cooldown expires -> resurfaces
        day11 = day3 + timedelta(days=8)
        rep11 = analyze_snapshot(drifted_more, baseline=baseline, state=rep3.updated_state, now_utc=day11)
        assert rep11.drift_fingerprint == rep3.drift_fingerprint
        assert rep11.drift_suppressed_cooldown is False

        # 5. Drift resolved -> fingerprint cleared and pruned from state
        day12 = day11 + timedelta(days=1)
        resolved_rep = analyze_snapshot(
            _make_snapshot(collected_at=day12.isoformat(timespec="seconds").replace("+00:00", "Z")),
            baseline=baseline,
            state=rep11.updated_state,
            now_utc=day12,
        )
        assert resolved_rep.drift_fingerprint == ""
        assert resolved_rep.drift_suppressed_cooldown is False
        assert "drift_fingerprint" not in resolved_rep.updated_state

    def test_windows_update_unchanged_signature_suppresses_repeat_toast_and_resurfaces_on_change(
        self,
    ) -> None:
        from src.collectors import os_servicing
        from src.notifier import should_notify

        day0 = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
        ev_one = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-26T09:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            }
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(ev_one, None), ([], None)]),
        ):
            res1 = os_servicing.collect_os_servicing(now_utc=day0)

        snap1 = _make_snapshot(collected_at="2026-12-27T10:00:00Z")
        snap1["collectors"][4] = res1.to_dict()
        rep1 = analyze_snapshot(snap1, now_utc=day0)
        assert any(a["alert_id"] == "servicing.windows_update_failures_7d" for a in rep1.active_alerts)
        assert should_notify(rep1) is True

        # Run 2: exact same active failure signature/count -> suppressed, zero repeat toast
        day0_later = day0 + timedelta(hours=6)
        snap2 = _make_snapshot(collected_at="2026-12-27T16:00:00Z")
        snap2["collectors"][4] = res1.to_dict()
        rep2 = analyze_snapshot(snap2, state=rep1.updated_state, now_utc=day0_later)
        assert not any(a["alert_id"] == "servicing.windows_update_failures_7d" for a in rep2.active_alerts)
        assert any(a["alert_id"] == "servicing.windows_update_failures_7d" for a in rep2.suppressed_cooldown_alerts)
        assert should_notify(rep2) is False

        # Run 3: a NEW failure occurs (count 1 -> 2, signature changes even though still WARNING) -> resurfaces!
        ev_two = [
            *ev_one,
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-27T18:00:00Z",
                "ErrorCode": "0x80070005",
                "Title": "2026-12 .NET Update (KB5049999)",
            },
        ]
        day1 = day0 + timedelta(days=1)
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(ev_two, None), ([], None)]),
        ):
            res3 = os_servicing.collect_os_servicing(now_utc=day1)

        snap3 = _make_snapshot(collected_at="2026-12-28T10:00:00Z")
        snap3["collectors"][4] = res3.to_dict()
        rep3 = analyze_snapshot(snap3, state=rep2.updated_state, now_utc=day1)
        assert any(a["alert_id"] == "servicing.windows_update_failures_7d" for a in rep3.active_alerts)
        assert should_notify(rep3) is True

        # Run 4: unchanged 2 failures repeated again -> suppressed again!
        day1_later = day1 + timedelta(hours=4)
        snap4 = _make_snapshot(collected_at="2026-12-28T14:00:00Z")
        snap4["collectors"][4] = res3.to_dict()
        rep4 = analyze_snapshot(snap4, state=rep3.updated_state, now_utc=day1_later)
        assert not any(a["alert_id"] == "servicing.windows_update_failures_7d" for a in rep4.active_alerts)
        assert should_notify(rep4) is False


class TestCliInitAndRunLifecycle:
    def test_init_backs_up_prior_baseline_and_warns_on_critical_alert(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        existing = {"schema_version": 1, "marker": "previous-baseline"}
        (data_dir / "baseline.json").write_text(json.dumps(existing), encoding="utf-8")

        critical_result = CheckResult(
            module="security_tasks",
            status=ModuleStatus.OK,
            metrics=[
                Metric(
                    "security.defender.realtime_protection",
                    False,
                    "bool",
                    MetricStatus.CRITICAL,
                    "cim:Get-MpComputerStatus",
                )
            ],
            alerts=[
                Alert(
                    alert_id="security.defender_rtp_disabled",
                    category=AlertCategory.HEALTH,
                    severity=AlertSeverity.CRITICAL,
                    summary="Defender RTP disabled",
                    evidence="RealTimeProtectionEnabled=False",
                    confidence="high",
                    fix_hint="ms-settings:windowsdefender",
                    blast_radius=BlastRadius.NEEDS_ADMIN,
                    dedup_key="security.defender_rtp_disabled",
                )
            ],
        )

        with patch("src.main.run_collectors", return_value=[critical_result]):
            rc = main(["--init", "--data-dir", str(data_dir)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "critical" in out.lower()
        assert (data_dir / "baseline.prev.json").exists()
        assert json.loads((data_dir / "baseline.prev.json").read_text(encoding="utf-8")) == existing
        assert json.loads((data_dir / "baseline.json").read_text(encoding="utf-8"))["mode"] == "init"

    def test_run_updates_history_and_state_without_mutating_baseline(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        baseline_snap = _make_snapshot(fast_startup=(False, "healthy"))
        (data_dir / "baseline.json").write_text(json.dumps(baseline_snap), encoding="utf-8")

        current_snap = _make_snapshot(fast_startup=(True, "healthy"))
        fake_results = [
            CheckResult(
                module=c["module"],
                status=ModuleStatus(c["status"]),
                collected_at=c["collected_at"],
                duration_ms=c["duration_ms"],
                metrics=[
                    Metric(
                        name=m["name"],
                        value=m["value"],
                        unit=m["unit"],
                        status=MetricStatus(m["status"]),
                        source=m["source"],
                        reason=m["reason"],
                    )
                    for m in c["metrics"]
                ],
                alerts=[],
                errors=[],
            )
            for c in current_snap["collectors"]
        ]

        with (
            patch("src.main.run_collectors", return_value=fake_results),
            patch("src.main.psutil.sensors_battery", return_value=None),
        ):
            rc = main(["--run", "--data-dir", str(data_dir)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "Health Assessment" in out
        assert "Stability Assessment" in out
        assert "Configuration Drift" in out
        assert "Fast Startup" in out
        # Baseline MUST remain untouched
        assert json.loads((data_dir / "baseline.json").read_text(encoding="utf-8")) == baseline_snap
        assert (data_dir / "state.json").exists()
        assert len(list((data_dir / "history").glob("snapshot_*.json"))) == 1
