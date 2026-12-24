from __future__ import annotations

import json
import time
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

from src.collectors import (
    hardware_smart,
    memory_startup,
    os_servicing,
    power_stability,
    security_tasks,
)
from src.main import PLANNED_COLLECTORS, main, run_collectors
from src.models import (
    AlertCategory,
    AlertSeverity,
    BlastRadius,
    CheckResult,
    MetricStatus,
    ModuleStatus,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
HW_FIXTURES = json.loads((FIXTURES_DIR / "hardware_smart_payloads.json").read_text(encoding="utf-8"))
EVT_FIXTURES = json.loads(
    (FIXTURES_DIR / "events_and_tasks_payloads.json").read_text(encoding="utf-8")
)

FakeVirtualMemory = namedtuple("FakeVirtualMemory", ["total", "available", "percent", "used", "free"])
FakeSwapMemory = namedtuple("FakeSwapMemory", ["total", "used", "free", "percent", "sin", "sout"])
FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])

GB = 1024**3


class TestMemoryStartupCollector:
    def test_categorizes_startup_conservatively_without_bloat_labels(self) -> None:
        assert memory_startup.categorize_startup_item("SecurityHealth", "C:\\Windows\\System32\\SecurityHealthSystray.exe", "hklm_run") == "microsoft"
        assert memory_startup.categorize_startup_item("RtkAudUService", "C:\\Program Files\\Realtek\\Audio.exe", "hklm_run") == "hardware_oem"
        assert memory_startup.categorize_startup_item("Obsidian", "C:\\Users\\demo\\AppData\\Local\\Obsidian\\Obsidian.exe", "hkcu_run") == "user_installed"
        assert memory_startup.categorize_startup_item("CorpAgent", "agent.exe", "hklm_run", is_policy=True) == "policy_managed"
        assert memory_startup.categorize_startup_item("Mystery", "mystery", "hkcu_run") == "unknown"

    def test_common_and_user_startup_folder_shortcuts_not_misclassified_as_microsoft(self) -> None:
        common_kde = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\KDE Connect.lnk"
        user_tool = r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MyLauncher.lnk"
        common_od = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\OneDrive.lnk"
        common_oem = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Realtek Audio.lnk"

        assert memory_startup.categorize_startup_item("KDE Connect.lnk", common_kde, "folder_common") == "user_installed"
        assert memory_startup.categorize_startup_item("MyLauncher.lnk", user_tool, "folder_user") == "user_installed"
        assert memory_startup.categorize_startup_item("OneDrive.lnk", common_od, "folder_common") == "microsoft"
        assert memory_startup.categorize_startup_item("Realtek Audio.lnk", common_oem, "folder_common") == "hardware_oem"
        # "edge" substring inside non-Edge app name must not misclassify as Microsoft
        assert memory_startup.categorize_startup_item("KnowledgeBase", r"C:\Program Files\Knowledge\app.exe", "hkcu_run") == "user_installed"

    def test_edge_policy_overrides_user_local_state(self, tmp_path: Path) -> None:
        local_state = tmp_path / "Microsoft" / "Edge" / "User Data" / "Local State"
        local_state.parent.mkdir(parents=True)
        local_state.write_text(
            json.dumps(
                {
                    "background_mode": {"enabled": True},
                    "startup_boost": {"enabled": True},
                }
            ),
            encoding="utf-8",
        )

        # Policy disables BackgroundModeEnabled=0, leaves StartupBoostEnabled unset (falls back to user)
        def fake_read_policy(name: str) -> tuple[bool | None, MetricStatus, str]:
            if name == "BackgroundModeEnabled":
                return False, MetricStatus.HEALTHY, "Group Policy (HKLM)"
            return None, MetricStatus.UNAVAILABLE, "not set"

        with patch("src.collectors.memory_startup._read_edge_policy_bool", side_effect=fake_read_policy):
            metrics = memory_startup._collect_edge_settings(env={"LOCALAPPDATA": str(tmp_path)})

        bg = next(m for m in metrics if m.name == "startup.edge.background_mode")
        sb = next(m for m in metrics if m.name == "startup.edge.startup_boost")
        assert bg.value is False
        assert "policy" in bg.reason.lower()
        assert sb.value is True
        assert "user" in sb.reason.lower()

    def test_collect_memory_startup_handles_non_admin_cim_gracefully(self, tmp_path: Path) -> None:
        vm = FakeVirtualMemory(total=8 * GB, available=2 * GB, percent=75.0, used=6 * GB, free=2 * GB)
        swap = FakeSwapMemory(total=4 * GB, used=1 * GB, free=3 * GB, percent=25.0, sin=0, sout=0)

        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch(
                "src.collectors.memory_startup._read_run_key",
                return_value=([("OneDrive", '"C:\\OneDrive\\OneDrive.exe" /background')], MetricStatus.HEALTHY, ""),
            ),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.memory_startup.run_powershell_json",
                return_value=(None, "exit_code_1:Access is denied."),
            ),
            patch(
                "src.collectors.memory_startup._collect_uwp_startup_tasks",
                return_value=([], MetricStatus.UNAVAILABLE, "UWP startup key not present"),
            ),
            patch(
                "src.collectors.memory_startup._collect_edge_settings",
                return_value=[],
            ),
            patch(
                "src.collectors.memory_startup._read_onedrive_startup_approved",
                return_value=(True, MetricStatus.HEALTHY, "Enabled in HKCU Run"),
            ),
        ):
            result = memory_startup.collect_memory_startup()

        assert result.module == "memory_startup"
        assert result.status == ModuleStatus.PARTIAL
        ram_total = next(m for m in result.metrics if m.name == "memory.ram.total_gb")
        logon_tasks = next(m for m in result.metrics if m.name == "startup.logon_tasks.count")
        uwp_tasks = next(m for m in result.metrics if m.name == "startup.uwp_tasks.count")
        onedrive = next(m for m in result.metrics if m.name == "startup.onedrive.autostart")

        assert ram_total.value == 8.0
        assert logon_tasks.status == MetricStatus.PERMISSION_DENIED
        assert uwp_tasks.status == MetricStatus.UNAVAILABLE
        assert onedrive.value is True

    def test_swap_memory_pdh_runtime_error_degrades_gracefully(self) -> None:
        vm = FakeVirtualMemory(total=8 * GB, available=4 * GB, percent=50.0, used=4 * GB, free=4 * GB)
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch(
                "src.collectors.memory_startup.psutil.swap_memory",
                side_effect=RuntimeError("PdhAddEnglishCounterW failed."),
            ),
            patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json", return_value=([], None)),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            result = memory_startup.collect_memory_startup()

        assert result.status == ModuleStatus.PARTIAL
        pf = next(m for m in result.metrics if m.name == "memory.pagefile.used_percent")
        assert pf.value is None
        assert pf.status == MetricStatus.UNAVAILABLE
        assert "PdhAddEnglishCounterW" in pf.reason


class TestHardwareSmartCollector:
    def test_missing_reliability_counters_never_reported_as_disk_failure(self) -> None:
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (HW_FIXTURES["physical_disks_healthy"], None),
                (HW_FIXTURES["reliability_missing_counters"], None),
            ],
        ):
            metrics, alerts, errors = hardware_smart._collect_storage_reliability()

        assert errors == []
        assert alerts == []
        health = next(m for m in metrics if m.name == "hardware.disk.0.health_status")
        wear = next(m for m in metrics if m.name == "hardware.disk.0.wear_percent")
        temp = next(m for m in metrics if m.name == "hardware.disk.0.temperature_c")
        assert health.status == MetricStatus.HEALTHY
        assert wear.status == MetricStatus.UNAVAILABLE
        assert wear.value is None
        assert temp.status == MetricStatus.UNAVAILABLE

    def test_degraded_wear_and_uncorrected_errors_trigger_alerts(self) -> None:
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (HW_FIXTURES["physical_disks_healthy"], None),
                (HW_FIXTURES["reliability_degraded"], None),
            ],
        ):
            metrics, alerts, _errors = hardware_smart._collect_storage_reliability()

        wear = next(m for m in metrics if m.name == "hardware.disk.0.wear_percent")
        assert wear.value == 88
        assert wear.status == MetricStatus.WARNING
        assert any(a.alert_id == "hardware.disk_0_wear_high" for a in alerts)
        assert any(a.alert_id == "hardware.disk_0_uncorrected_errors" for a in alerts)

    def test_battery_health_kept_separate_from_charge_and_rejects_unit_mismatch(self) -> None:
        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=62.0, secsleft=7200, power_plugged=False),
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[
                    (HW_FIXTURES["battery_static_valid"], None),
                    (HW_FIXTURES["battery_full_valid"], None),
                ],
            ),
        ):
            metrics, alerts, _errors = hardware_smart._collect_battery()

        charge = next(m for m in metrics if m.name == "hardware.battery.current_charge_percent")
        health = next(m for m in metrics if m.name == "hardware.battery.health_percent")
        assert charge.value == 62.0
        assert health.value == 85.0
        assert health.status == MetricStatus.HEALTHY
        assert alerts == []

        # Unit mismatch (95000 / 45000 = 211%) must report unavailable, not bogus health %
        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=62.0, secsleft=7200, power_plugged=False),
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[
                    (HW_FIXTURES["battery_static_valid"], None),
                    (HW_FIXTURES["battery_full_unit_mismatch"], None),
                ],
            ),
        ):
            mismatch_metrics, _, _ = hardware_smart._collect_battery()

        mismatch_health = next(m for m in mismatch_metrics if m.name == "hardware.battery.health_percent")
        assert mismatch_health.value is None
        assert mismatch_health.status == MetricStatus.UNAVAILABLE

    def test_unsupported_thermal_never_infers_safe_temp(self) -> None:
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            return_value=(None, "exit_code_1:Not supported"),
        ):
            metric, _err = hardware_smart._collect_thermal()

        assert metric.name == "hardware.thermal.max_celsius"
        assert metric.value is None
        assert metric.status in (MetricStatus.UNSUPPORTED, MetricStatus.UNAVAILABLE)

    def test_tpm_and_secure_boot_preserve_false_vs_permission_denied(self) -> None:
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (None, "exit_code_1:Access is denied."),
                (HW_FIXTURES["secure_boot_disabled"], None),
            ],
        ) as mock_ps:
            metrics, _errors = hardware_smart._collect_tpm_and_secure_boot()

        tpm = next(m for m in metrics if m.name == "hardware.tpm.ready")
        sb = next(m for m in metrics if m.name == "hardware.secure_boot.enabled")
        assert tpm.value is None
        assert tpm.status == MetricStatus.PERMISSION_DENIED
        assert sb.value is False
        assert sb.status == MetricStatus.WARNING
        sb_cmd = mock_ps.call_args_list[1].args[0]
        assert "} | ConvertTo-Json" not in sb_cmd

    def test_reliability_counter_per_disk_permission_denied_is_preserved(self) -> None:
        per_disk_err = [
            {
                "DeviceId": "0",
                "FriendlyName": "NVMe KBG50ZNS256G",
                "Error": "Access to a CIM resource was not available to the client.",
                "Category": "PermissionDenied",
            }
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (HW_FIXTURES["physical_disks_healthy"], None),
                (per_disk_err, None),
            ],
        ) as mock_ps:
            metrics, _alerts, errors = hardware_smart._collect_storage_reliability()

        wear = next(m for m in metrics if m.name == "hardware.disk.0.wear_percent")
        assert wear.status == MetricStatus.PERMISSION_DENIED
        assert wear.value is None
        assert len(errors) >= 1
        rel_cmd = mock_ps.call_args_list[1].args[0]
        assert "-ErrorAction SilentlyContinue" not in rel_cmd

    def test_battery_oserror_reports_error_and_dual_battery_joins_by_instance_name(self) -> None:
        with patch(
            "src.collectors.hardware_smart.psutil.sensors_battery",
            side_effect=OSError("battery API failure"),
        ):
            err_metrics, _alerts, errors = hardware_smart._collect_battery()

        charge = next(m for m in err_metrics if m.name == "hardware.battery.current_charge_percent")
        health = next(m for m in err_metrics if m.name == "hardware.battery.health_percent")
        assert charge.status in (MetricStatus.ERROR, MetricStatus.UNAVAILABLE)
        assert health.status in (MetricStatus.ERROR, MetricStatus.UNAVAILABLE)
        assert len(errors) == 1

        # Reversed order between BatteryStaticData and BatteryFullChargedCapacity must join by InstanceName
        static_dual = [
            {"InstanceName": "ACPI\\PNP0C0A\\1_0", "DesignedCapacity": 24000},
            {"InstanceName": "ACPI\\PNP0C0A\\2_0", "DesignedCapacity": 48000},
        ]
        full_dual_reversed = [
            {"InstanceName": "ACPI\\PNP0C0A\\2_0", "FullChargedCapacity": 43200},
            {"InstanceName": "ACPI\\PNP0C0A\\1_0", "FullChargedCapacity": 21600},
        ]
        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=80.0, secsleft=3600, power_plugged=True),
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[(static_dual, None), (full_dual_reversed, None)],
            ),
        ):
            dual_metrics, _alerts, _errors = hardware_smart._collect_battery()

        dual_health = next(m for m in dual_metrics if m.name == "hardware.battery.health_percent")
        # Both batteries are at 90% -> combined 64800 / 72000 = 90.0% (unjoined index 0 would give 43200/24000=180% -> unavailable!)
        assert dual_health.value == 90.0
        assert dual_health.status == MetricStatus.HEALTHY

    def test_drivers_query_uses_wql_filter_and_deterministic_ordering(self) -> None:
        drivers_order_a = [
            {"DeviceClass": "Display", "DeviceName": "NVIDIA GeForce RTX", "DriverVersion": "32.0.1.1"},
            {"DeviceClass": "Display", "DeviceName": "Intel Iris Xe Graphics", "DriverVersion": "31.0.101.5333"},
            {"DeviceClass": "MEDIA", "DeviceName": "Realtek Audio", "DriverVersion": "6.0.9605.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Intel Display Audio", "DriverVersion": "10.27.0.12"},
        ]
        drivers_order_b = list(reversed(drivers_order_a))

        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (HW_FIXTURES["bios_valid"], None),
                (drivers_order_a, None),
                (HW_FIXTURES["bios_valid"], None),
                (drivers_order_b, None),
            ],
        ) as mock_ps:
            m_a, _ = hardware_smart._collect_bios_and_drivers()
            m_b, _ = hardware_smart._collect_bios_and_drivers()

        drv_cmd = mock_ps.call_args_list[1].args[0]
        assert "-Filter" in drv_cmd
        gpu_a = next(m for m in m_a if m.name == "hardware.driver.gpu.version")
        gpu_b = next(m for m in m_b if m.name == "hardware.driver.gpu.version")
        aud_a = next(m for m in m_a if m.name == "hardware.driver.audio.version")
        aud_b = next(m for m in m_b if m.name == "hardware.driver.audio.version")
        assert gpu_a.value == gpu_b.value
        assert aud_a.value == aud_b.value

    def test_wifi_driver_excludes_virtual_adapters_and_prefers_physical_wireless(self) -> None:
        drivers = [
            {"DeviceClass": "Net", "DeviceName": "Bluetooth Device (Personal Area Network)", "DriverVersion": "10.0.22621.1"},
            {"DeviceClass": "Net", "DeviceName": "Hyper-V Virtual Ethernet Adapter", "DriverVersion": "10.0.22621.1"},
            {"DeviceClass": "Net", "DeviceName": "Microsoft Kernel Debug Network Adapter", "DriverVersion": "10.0.22621.1"},
            {"DeviceClass": "Net", "DeviceName": "Microsoft Wi-Fi Direct Virtual Adapter", "DriverVersion": "10.0.22621.1"},
            {"DeviceClass": "Net", "DeviceName": "Microsoft Wi-Fi Direct Virtual Adapter #2", "DriverVersion": "10.0.22621.1"},
            {"DeviceClass": "Net", "DeviceName": "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter", "DriverVersion": "6001.15.145.0"},
            {"DeviceClass": "Net", "DeviceName": "TAP-Windows Adapter V9", "DriverVersion": "9.24.7.601"},
            {"DeviceClass": "Net", "DeviceName": "WAN Miniport (IP)", "DriverVersion": "10.0.22621.1"},
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (drivers, None)],
        ):
            metrics, _errors = hardware_smart._collect_bios_and_drivers()

        wifi = next(m for m in metrics if m.name == "hardware.driver.wifi.version")
        assert wifi.status == MetricStatus.HEALTHY
        assert wifi.value == "6001.15.145.0"
        assert "Realtek RTL8852BE" in wifi.reason

        # If ONLY virtual adapters exist, never report a virtual adapter as physical Wi-Fi
        virtual_only = [d for d in drivers if "Realtek" not in d["DeviceName"]]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (virtual_only, None)],
        ):
            virt_metrics, _errors = hardware_smart._collect_bios_and_drivers()

        virt_wifi = next(m for m in virt_metrics if m.name == "hardware.driver.wifi.version")
        assert virt_wifi.value is None
        assert virt_wifi.status == MetricStatus.UNAVAILABLE

    def test_secure_boot_localized_error_with_exception_type_maps_permission_denied(self) -> None:
        localized_sb = {
            "Supported": None,
            "Enabled": None,
            "Error": "Zugriff verweigert.",
            "ExceptionType": "System.UnauthorizedAccessException",
        }
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["tpm_ready"], None), (localized_sb, None)],
        ) as mock_ps:
            metrics, _errors = hardware_smart._collect_tpm_and_secure_boot()

        sb = next(m for m in metrics if m.name == "hardware.secure_boot.enabled")
        assert sb.status == MetricStatus.PERMISSION_DENIED
        sb_cmd = mock_ps.call_args_list[1].args[0]
        assert "ExceptionType" in sb_cmd


class TestPowerStabilityCollector:
    def test_uptime_over_7_days_is_config_observation_not_hardware_failure(self) -> None:
        ten_days_ago = time.time() - (10.5 * 86400)
        with (
            patch(
                "src.collectors.power_stability.run_command_text",
                side_effect=[
                    (EVT_FIXTURES["powercfg_active_scheme"], None),
                    (EVT_FIXTURES["powercfg_aspm"], None),
                ],
            ),
            patch(
                "src.collectors.power_stability._read_fast_startup",
                return_value=(True, MetricStatus.HEALTHY, ""),
            ),
            patch("src.collectors.power_stability.psutil.boot_time", return_value=ten_days_ago),
            patch(
                "src.collectors.power_stability.run_powershell_json",
                return_value=(EVT_FIXTURES["stability_events"], None),
            ),
        ):
            result = power_stability.collect_power_stability()

        assert result.module == "power_stability"
        uptime = next(m for m in result.metrics if m.name == "power.uptime.days")
        assert uptime.status == MetricStatus.HEALTHY
        assert uptime.value >= 10.0

        uptime_alert = next(a for a in result.alerts if a.alert_id == "power.uptime_over_7_days")
        assert uptime_alert.category == AlertCategory.CONFIG
        assert uptime_alert.severity == AlertSeverity.INFO

        aspm_ac = next(m for m in result.metrics if m.name == "power.pcie_aspm.ac")
        aspm_dc = next(m for m in result.metrics if m.name == "power.pcie_aspm.dc")
        assert aspm_ac.value == "moderate"
        assert aspm_dc.value == "maximum"

        whea = next(m for m in result.metrics if m.name == "stability.whea_errors.7d")
        kp41 = next(m for m in result.metrics if m.name == "stability.unexpected_shutdowns.7d")
        gpu = next(m for m in result.metrics if m.name == "stability.gpu_driver_resets.7d")
        audio = next(m for m in result.metrics if m.name == "stability.audio_failures.7d")
        assert (whea.value, kp41.value, gpu.value, audio.value) == (1, 1, 1, 1)

        kp41_alert = next(a for a in result.alerts if a.alert_id == "stability.unexpected_shutdowns_7d")
        assert "not proof of overheating" in kp41_alert.evidence.lower()

    def test_stability_events_filter_level_and_ignore_informational_events(self) -> None:
        info_events = [
            {"Provider": "Microsoft-Windows-Kernel-Power", "Id": 506, "Level": 4, "TimeUtc": "2026-12-23T08:00:00Z"},
            {"Provider": "Display", "Id": 4000, "Level": 4, "TimeUtc": "2026-12-23T09:00:00Z"},
            {"Provider": "Audiosrv", "Id": 100, "Level": 4, "TimeUtc": "2026-12-23T10:00:00Z"},
            {"Provider": "Microsoft-Windows-WHEA-Logger", "Id": 1, "Level": 4, "TimeUtc": "2026-12-23T11:00:00Z"},
        ]
        with patch(
            "src.collectors.power_stability.run_powershell_json",
            return_value=(info_events, None),
        ) as mock_ps:
            metrics, alerts, errors = power_stability._collect_stability_events()

        assert errors == []
        assert alerts == []
        counts = {m.name: m.value for m in metrics}
        assert counts == {
            "stability.whea_errors.7d": 0,
            "stability.unexpected_shutdowns.7d": 0,
            "stability.gpu_driver_resets.7d": 0,
            "stability.audio_failures.7d": 0,
        }
        ps_cmd = mock_ps.call_args.args[0]
        assert "Level=@(1,2,3)" in ps_cmd
        # Must NOT pass unverified vendor providers inside FilterHashtable (crashes AMD/Intel machines missing nvlddmkm)
        assert "ProviderName=" not in ps_cmd
        assert "$_.Id -eq 41" in ps_cmd
        assert "Where-Object" in ps_cmd
        assert "Level=$_.Level" in ps_cmd


class TestOsServicingCollector:
    def test_pending_reboot_indicators_and_servicing_events(self) -> None:
        with (
            patch(
                "src.collectors.os_servicing._check_reg_key_exists",
                side_effect=[
                    (True, MetricStatus.HEALTHY, ""),
                    (False, MetricStatus.HEALTHY, ""),
                ],
            ),
            patch(
                "src.collectors.os_servicing._check_pending_file_rename",
                return_value=(True, MetricStatus.HEALTHY, "2 pending entries"),
            ),
            patch(
                "src.collectors.os_servicing.run_powershell_json",
                side_effect=[
                    (EVT_FIXTURES["servicing_wu_failures"], None),
                    (EVT_FIXTURES["servicing_cbs_errors"], None),
                ],
            ),
        ):
            result = os_servicing.collect_os_servicing()

        assert result.module == "os_servicing"
        count = next(m for m in result.metrics if m.name == "servicing.pending_reboot.indicator_count")
        wu = next(m for m in result.metrics if m.name == "servicing.windows_update_failures.7d")
        cbs = next(m for m in result.metrics if m.name == "servicing.cbs_errors.7d")
        assert count.value == 2
        assert "not absolute proof" in count.reason.lower()
        assert wu.value == 1
        assert wu.status == MetricStatus.WARNING
        assert cbs.value == 1
        assert cbs.status == MetricStatus.WARNING


class TestSecurityTasksCollector:
    def test_defender_keeps_rtp_and_tamper_separate_and_preserves_unavailable(self) -> None:
        with patch(
            "src.collectors.security_tasks.run_powershell_json",
            return_value=(EVT_FIXTURES["defender_rtp_disabled_tamper_unknown"], None),
        ):
            metrics, alerts, _errors = security_tasks._collect_defender()

        rtp = next(m for m in metrics if m.name == "security.defender.realtime_protection")
        tamper = next(m for m in metrics if m.name == "security.defender.tamper_protection")
        assert rtp.value is False
        assert rtp.status == MetricStatus.CRITICAL
        assert tamper.value is None
        assert tamper.status == MetricStatus.UNAVAILABLE
        assert any(a.alert_id == "security.defender_rtp_disabled" for a in alerts)
        assert not any(a.alert_id == "security.defender_tamper_disabled" for a in alerts)

    def test_defender_permission_denied_never_misreported_as_disabled(self) -> None:
        with patch(
            "src.collectors.security_tasks.run_powershell_json",
            return_value=(None, "exit_code_1:Access is denied."),
        ):
            metrics, alerts, _errors = security_tasks._collect_defender()

        rtp = next(m for m in metrics if m.name == "security.defender.realtime_protection")
        tamper = next(m for m in metrics if m.name == "security.defender.tamper_protection")
        assert rtp.value is None
        assert rtp.status == MetricStatus.PERMISSION_DENIED
        assert tamper.value is None
        assert tamper.status == MetricStatus.PERMISSION_DENIED
        assert alerts == []

    def test_task_action_path_classification_all_categories(self, tmp_path: Path) -> None:
        existing_exe = tmp_path / "Contoso" / "updater.exe"
        existing_exe.parent.mkdir(parents=True)
        existing_exe.write_bytes(b"MZ")

        env = {"LOCALAPPDATA": str(tmp_path)}
        tasks = EVT_FIXTURES["scheduled_tasks_non_ms"]

        assert security_tasks.classify_task_action(tasks[0]["Actions"][0], env=env)[0] == "executable_verified"
        assert security_tasks.classify_task_action(tasks[1]["Actions"][0], env=env)[0] == "executable_missing"
        assert security_tasks.classify_task_action(tasks[2]["Actions"][0], env=env)[0] == "non_executable_action"
        assert security_tasks.classify_task_action(tasks[3]["Actions"][0], env=env)[0] == "path_unresolved"

        # Verify path_inaccessible classification
        inaccessible_action = {
            "CimClassName": "MSFT_TaskExecAction",
            "Execute": str(existing_exe),
            "Arguments": "",
        }
        status, _detail = security_tasks.classify_task_action(
            inaccessible_action,
            env=env,
            path_checker=lambda _p: "path_inaccessible",
        )
        assert status == "path_inaccessible"

    def test_missing_task_executable_triggers_manual_review_alert(self, tmp_path: Path) -> None:
        existing_exe = tmp_path / "Contoso" / "updater.exe"
        existing_exe.parent.mkdir(parents=True)
        existing_exe.write_bytes(b"MZ")

        with patch(
            "src.collectors.security_tasks.run_powershell_json",
            return_value=(EVT_FIXTURES["scheduled_tasks_non_ms"], None),
        ):
            metrics, alerts, _errors = security_tasks._collect_scheduled_tasks(
                env={"LOCALAPPDATA": str(tmp_path)}
            )

        missing = next(m for m in metrics if m.name == "security.tasks.executable_missing")
        assert missing.value == 1
        assert missing.status == MetricStatus.WARNING
        assert len(alerts) == 1
        assert alerts[0].blast_radius == BlastRadius.MANUAL_REVIEW
        assert alerts[0].alert_id == "security.task_executable_missing"

    def test_default_path_checker_uses_os_stat_for_permission_denied_and_directories(
        self, tmp_path: Path
    ) -> None:
        real_exe = tmp_path / "app.exe"
        real_exe.write_bytes(b"MZ")
        subdir = tmp_path / "folder"
        subdir.mkdir()

        assert security_tasks._default_path_checker(real_exe) == "executable_verified"
        assert security_tasks._default_path_checker(tmp_path / "absent.exe") == "executable_missing"
        assert security_tasks._default_path_checker(subdir) == "executable_missing"

        with patch("src.collectors.security_tasks.os.stat", side_effect=PermissionError(13, "Access denied")):
            assert security_tasks._default_path_checker(real_exe) == "path_inaccessible"


class TestSixCollectorOrchestration:
    def test_all_six_collectors_registered(self) -> None:
        assert PLANNED_COLLECTORS == (
            "memory_startup",
            "storage_hygiene",
            "hardware_smart",
            "power_stability",
            "os_servicing",
            "security_tasks",
        )

    def test_isolated_collector_failure_does_not_crash_remaining_collectors(self) -> None:
        def ok_collector() -> CheckResult:
            return CheckResult(module="healthy_mod", status=ModuleStatus.OK)

        def boom_collector() -> CheckResult:
            raise RuntimeError("simulated unexpected crash")

        results = run_collectors(
            [
                ("first_ok", ok_collector),
                ("broken_mod", boom_collector),
                ("last_ok", ok_collector),
            ]
        )

        assert len(results) == 3
        assert results[0].status == ModuleStatus.OK
        assert results[1].module == "broken_mod"
        assert results[1].status == ModuleStatus.ERROR
        assert any("RuntimeError" in e for e in results[1].errors)
        assert results[2].status == ModuleStatus.OK

    def test_dry_run_lists_all_six_collectors(self, tmp_path: Path, capsys) -> None:
        rc = main(["--dry-run", "--data-dir", str(tmp_path / "data")])
        assert rc == 0
        out = capsys.readouterr().out
        for name in PLANNED_COLLECTORS:
            assert name in out
