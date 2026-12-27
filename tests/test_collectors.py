from __future__ import annotations

import json
import time
from collections import namedtuple
from datetime import datetime, timezone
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

    def test_lnk_target_resolver_handles_unicode_broken_links_and_permission_error(
        self, tmp_path: Path
    ) -> None:
        # Synthetic .lnk binary containing an ASCII/UTF-16 target path under Program Files
        lnk_ok = tmp_path / "KDE Connect.lnk"
        target_str = r"C:\Program Files\KDE Connect\bin\kdeconnect-indicator.exe"
        lnk_ok.write_bytes(b"\x4c\x00\x00\x00" + target_str.encode("utf-16-le") + b"\x00\x00")
        resolved = memory_startup._resolve_lnk_target(lnk_ok)
        assert "kdeconnect-indicator.exe" in resolved.lower()

        # Broken / corrupt .lnk must not crash
        lnk_broken = tmp_path / "Broken — App.lnk"
        lnk_broken.write_bytes(b"\x00\xff\xfe\x01garbage")
        assert memory_startup._resolve_lnk_target(lnk_broken) == ""

        # PermissionError must not crash
        with patch.object(Path, "read_bytes", side_effect=PermissionError("locked")):
            assert memory_startup._resolve_lnk_target(lnk_ok) == ""

    def test_memory_startup_emits_user_installed_count_and_items_list(self) -> None:
        vm = FakeVirtualMemory(total=8 * GB, available=4 * GB, percent=50.0, used=4 * GB, free=4 * GB)
        swap = FakeSwapMemory(total=4 * GB, used=1 * GB, free=3 * GB, percent=25.0, sin=0, sout=0)
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch(
                "src.collectors.memory_startup._read_run_key",
                side_effect=[
                    ([("Obsidian", r"C:\Users\demo\AppData\Local\Obsidian\Obsidian.exe")], MetricStatus.HEALTHY, ""),
                    ([("SecurityHealth", r"C:\Windows\System32\SecurityHealthSystray.exe")], MetricStatus.HEALTHY, ""),
                    ([], MetricStatus.HEALTHY, ""),
                ],
            ),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch(
                "src.collectors.memory_startup._read_startup_folder",
                side_effect=[
                    ([], MetricStatus.HEALTHY, ""),
                    (
                        [("KDE Connect.lnk", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\KDE Connect.lnk")],
                        MetricStatus.HEALTHY,
                        "",
                    ),
                ],
            ),
            patch("src.collectors.memory_startup.run_powershell_json", return_value=([], None)),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            result = memory_startup.collect_memory_startup()

        ui_count = next(m for m in result.metrics if m.name == "startup.user_installed.count")
        ui_items = next(m for m in result.metrics if m.name == "startup.user_installed.items")
        assert ui_count.value == 2
        assert "Obsidian" in str(ui_items.value)
        assert "KDE Connect.lnk" in str(ui_items.value)
        assert "SecurityHealth" not in str(ui_items.value)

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
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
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
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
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

    def test_startup_approved_disabled_items_excluded_and_odd_byte_handled(self) -> None:
        vm = FakeVirtualMemory(total=8 * GB, available=4 * GB, percent=50.0, used=4 * GB, free=4 * GB)
        swap = FakeSwapMemory(total=4 * GB, used=3.5 * GB, free=0.5 * GB, percent=87.5, sin=0, sout=0)

        def fake_disabled(_hive: int, subkey: str) -> set[str]:
            if subkey.endswith(r"\Run"):
                return {"spotify"}
            return set()

        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch(
                "src.collectors.memory_startup._read_run_key",
                side_effect=[
                    (
                        [
                            ("Spotify", r"C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe"),
                            ("Obsidian", r"C:\Users\demo\AppData\Local\Obsidian\Obsidian.exe"),
                        ],
                        MetricStatus.HEALTHY,
                        "",
                    ),
                    ([], MetricStatus.HEALTHY, ""),
                    ([], MetricStatus.HEALTHY, ""),
                ],
            ),
            patch(
                "src.collectors.memory_startup._read_startup_approved_disabled",
                side_effect=fake_disabled,
            ),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.memory_startup.run_powershell_json",
                return_value=(
                    [
                        {
                            "TaskName": "ThirdPartySync",
                            "TaskPath": "\\",
                            "Author": "Contoso",
                            "State": "Ready",
                            "Execute": r"C:\Program Files\Contoso\sync.exe",
                        }
                    ],
                    None,
                ),
            ),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            result = memory_startup.collect_memory_startup()

        hkcu = next(m for m in result.metrics if m.name == "startup.hkcu_run.count")
        ui_items = next(m for m in result.metrics if m.name == "startup.user_installed.items")
        assert hkcu.value == 1  # Spotify disabled via StartupApproved excluded
        assert "Spotify" not in str(ui_items.value)
        assert "Obsidian" in str(ui_items.value)
        assert "Task:ThirdPartySync" in str(ui_items.value)
        # Elevated pagefile (87.5%) emits memory.pagefile_pressure alert
        assert any(a.alert_id == "memory.pagefile_pressure" for a in result.alerts)

        # Odd-byte StartupApproved check (e.g. 0x05) disables OneDrive
        with (
            patch("src.collectors.memory_startup.winreg.OpenKey") as mock_open,
            patch("src.collectors.memory_startup.winreg.QueryValueEx", return_value=(b"\x05\x00\x00\x00", 3)),
        ):
            mock_open.return_value.__enter__.return_value = mock_open.return_value
            od_val, od_st, _ = memory_startup._read_onedrive_startup_approved(
                [("OneDrive", r"C:\OneDrive.exe")], MetricStatus.HEALTHY
            )
        assert od_val is False
        assert od_st == MetricStatus.HEALTHY

    def test_categorize_startup_avoids_substring_false_positives_and_ram_alert_uses_stability(self) -> None:
        # Must NOT misclassify amd64, hp, acer, elan, teams, or Foo-Windows as OEM/Microsoft
        assert memory_startup.categorize_startup_item("MyTool", r"C:\Program Files\MyTool\amd64\tool.exe", "hkcu_run") == "user_installed"
        assert memory_startup.categorize_startup_item("PhpStorm", r"C:\Program Files\JetBrains\PhpStorm\bin\phpstorm64.exe", "hkcu_run") == "user_installed"
        assert memory_startup.categorize_startup_item("Tracer", r"C:\Program Files\Tracer\tracer.exe", "hkcu_run") == "user_installed"
        assert memory_startup.categorize_startup_item("Freelancer", r"C:\Program Files\Freelancer\app.exe", "hkcu_run") == "user_installed"
        assert memory_startup.categorize_startup_item("Foo-Windows", r"C:\Program Files\Foo\Foo-Windows.exe", "hkcu_run") == "user_installed"

        # High RAM alert uses STABILITY category (not hardware HEALTH)
        vm_hi = FakeVirtualMemory(total=8 * GB, available=0.4 * GB, percent=95.5, used=7.6 * GB, free=0.4 * GB)
        swap_ok = FakeSwapMemory(total=4 * GB, used=1 * GB, free=3 * GB, percent=25.0, sin=0, sout=0)
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm_hi),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap_ok),
            patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json", return_value=([], None)),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            res = memory_startup.collect_memory_startup()
        ram_alert = next(a for a in res.alerts if a.alert_id == "memory.ram_pressure")
        assert ram_alert.category == AlertCategory.STABILITY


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

        # If ONLY virtual or non-Wi-Fi adapters exist, never report a virtual adapter as physical Wi-Fi
        virtual_only = [
            d for d in drivers if "Realtek" not in d["DeviceName"]
        ] + [
            {"DeviceClass": "Net", "DeviceName": "VMware Virtual Ethernet Adapter", "DriverVersion": "1.0.0.1"},
            {"DeviceClass": "Net", "DeviceName": "VirtualBox Host-Only Ethernet Adapter", "DriverVersion": "7.0.0.1"},
            {"DeviceClass": "Net", "DeviceName": "Npcap Loopback Adapter", "DriverVersion": "1.79.0.0"},
            {"DeviceClass": "Net", "DeviceName": "Intel(R) Ethernet Connection I219-V", "DriverVersion": "12.19.1.37"},
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (virtual_only, None)],
        ):
            virt_metrics, _errors = hardware_smart._collect_bios_and_drivers()

        virt_wifi = next(m for m in virt_metrics if m.name == "hardware.driver.wifi.version")
        assert virt_wifi.value is None
        assert virt_wifi.status == MetricStatus.UNSUPPORTED
        assert "not_applicable" in virt_wifi.reason.lower()

    def test_battery_powercfg_xml_fallback_parses_health_and_cycle_count_and_cleans_temp_file(
        self, tmp_path: Path
    ) -> None:
        sample_xml = """<?xml version="1.0" encoding="utf-8"?>
<BatteryReport xmlns="http://schemas.microsoft.com/battery/2012">
  <SystemInformation>
    <ComputerName>SECRET-LAPTOP-99</ComputerName>
  </SystemInformation>
  <Batteries>
    <Battery>
      <Id>BAT0</Id>
      <SerialNumber>SECRET-SN-98765</SerialNumber>
      <DesignCapacity>50000</DesignCapacity>
      <FullChargeCapacity>42500</FullChargeCapacity>
      <CycleCount>142</CycleCount>
    </Battery>
  </Batteries>
</BatteryReport>
"""
        created_xml_paths: list[Path] = []

        def fake_powercfg(argv, **_kwargs):
            out_idx = argv.index("/output") + 1
            xml_file = Path(argv[out_idx])
            created_xml_paths.append(xml_file)
            xml_file.write_text(sample_xml, encoding="utf-8")
            return "Battery life report saved.", None

        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=75.0, secsleft=5000, power_plugged=False),
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[(None, "exit_code_1:Generic failure"), (None, "exit_code_1:Generic failure")],
            ),
            patch("src.collectors.hardware_smart.run_command_text", side_effect=fake_powercfg),
        ):
            metrics, alerts, _errors = hardware_smart._collect_battery()

        assert len(created_xml_paths) == 1
        assert not created_xml_paths[0].exists(), "Temporary batteryreport XML must always be deleted"
        health = next(m for m in metrics if m.name == "hardware.battery.health_percent")
        cycles = next(m for m in metrics if m.name == "hardware.battery.cycle_count")
        assert health.value == 85.0
        assert health.status == MetricStatus.HEALTHY
        assert cycles.value == 142
        assert cycles.status == MetricStatus.HEALTHY
        assert alerts == []
        # Never leak serial number or computer name into any metric reason/value
        dumped = json.dumps([m.to_dict() for m in metrics])
        assert "SECRET-SN-98765" not in dumped
        assert "SECRET-LAPTOP-99" not in dumped

        # Temp file must STILL be deleted on malformed XML parse failure
        corrupt_paths: list[Path] = []

        def fake_powercfg_corrupt(argv, **_kwargs):
            xml_file = Path(argv[argv.index("/output") + 1])
            corrupt_paths.append(xml_file)
            xml_file.write_text("<not valid xml", encoding="utf-8")
            return "ok", None

        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=75.0, secsleft=5000, power_plugged=False),
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[(None, "exit_code_1:Generic failure"), (None, "exit_code_1:Generic failure")],
            ),
            patch("src.collectors.hardware_smart.run_command_text", side_effect=fake_powercfg_corrupt),
        ):
            bad_metrics, _, _ = hardware_smart._collect_battery()

        assert len(corrupt_paths) == 1
        assert not corrupt_paths[0].exists()
        bad_health = next(m for m in bad_metrics if m.name == "hardware.battery.health_percent")
        assert bad_health.value is None
        assert bad_health.status == MetricStatus.UNAVAILABLE

    def test_non_mounting_efi_free_mb_handles_success_access_denied_and_mbr(self) -> None:
        combined_gpt = {
            "Disks": [{"Number": 0, "PartitionStyle": "GPT", "IsBoot": True, "IsSystem": True}],
            "EfiPartitions": [
                {
                    "DiskNumber": 0,
                    "PartitionNumber": 1,
                    "Size": 260 * 1024 * 1024,
                    "AccessPaths": [r"\\?\Volume{11111111-2222-3333-4444-555555555555}\\"],
                }
            ],
            "EfiError": None,
        }
        # 1. Backwards-compatible alias in hardware_smart delegates to storage_hygiene (single PS call)
        with (
            patch(
                "src.collectors.storage_hygiene.run_powershell_json",
                return_value=(combined_gpt, None),
            ) as mock_ps,
            patch(
                "src.collectors.storage_hygiene._get_volume_free_bytes",
                return_value=(180 * 1024 * 1024, 0),
            ),
        ):
            metric, err = hardware_smart._collect_efi_free_mb()

        assert err is None
        assert metric.name == "storage.efi_partition.free_mb"
        assert metric.value == 180.0
        assert metric.status == MetricStatus.HEALTHY
        assert mock_ps.call_count == 1
        for call in mock_ps.call_args_list:
            cmd_l = call.args[0].lower()
            assert "mountvol" not in cmd_l
            assert "set-partition" not in cmd_l
            assert "add-partitionaccesspath" not in cmd_l

        # 2. Win32 ERROR_ACCESS_DENIED (5) -> permission_denied
        with (
            patch(
                "src.collectors.storage_hygiene.run_powershell_json",
                return_value=(combined_gpt, None),
            ),
            patch(
                "src.collectors.storage_hygiene._get_volume_free_bytes",
                return_value=(None, 5),
            ),
        ):
            denied_metric, _ = hardware_smart._collect_efi_free_mb()

        assert denied_metric.value is None
        assert denied_metric.status == MetricStatus.PERMISSION_DENIED

        # 3. MBR system -> UNSUPPORTED (not_applicable)
        combined_mbr = {
            "Disks": [{"Number": 0, "PartitionStyle": "MBR", "IsBoot": True, "IsSystem": True}],
            "EfiPartitions": [],
            "EfiError": None,
        }
        with patch(
            "src.collectors.storage_hygiene.run_powershell_json",
            return_value=(combined_mbr, None),
        ):
            mbr_metric, mbr_err = hardware_smart._collect_efi_free_mb()

        assert mbr_err is None
        assert mbr_metric.value is None
        assert mbr_metric.status == MetricStatus.UNSUPPORTED
        assert "not_applicable" in mbr_metric.reason.lower()

        # 4. collect_hardware_smart() must NOT emit duplicate hardware.efi_partition.free_mb
        with (
            patch("src.collectors.hardware_smart._fetch_hardware_cim_batch", return_value=(None, None)),
            patch("src.collectors.hardware_smart._collect_storage_reliability", return_value=([], [], [])),
            patch("src.collectors.hardware_smart._collect_battery", return_value=([], [], [])),
            patch(
                "src.collectors.hardware_smart._collect_thermal",
                return_value=(hardware_smart.Metric("hardware.thermal.max_celsius", None, "C", MetricStatus.UNSUPPORTED, "wmi"), None),
            ),
            patch(
                "src.collectors.hardware_smart._collect_cpu_throttling",
                return_value=(hardware_smart.Metric("hardware.cpu.performance_percent", 90, "%", MetricStatus.HEALTHY, "cim"), None),
            ),
            patch("src.collectors.hardware_smart._collect_bios_and_drivers", return_value=([], [])),
            patch("src.collectors.hardware_smart._collect_tpm_and_secure_boot", return_value=([], [])),
            patch("src.collectors.hardware_smart._collect_efi_free_mb") as mock_dup_efi,
        ):
            hw_res = hardware_smart.collect_hardware_smart()

        mock_dup_efi.assert_not_called()
        assert not any("efi_partition" in m.name for m in hw_res.metrics)

    def test_zero_driver_cpu_throttling_signal_and_graceful_fallback(self) -> None:
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            return_value=(
                {
                    "Name": "_Total",
                    "PercentProcessorPerformance": 95,
                    "PercentofMaximumFrequency": 100,
                    "PercentProcessorTime": 40,
                },
                None,
            ),
        ):
            ok_metric, ok_err = hardware_smart._collect_cpu_throttling()

        assert ok_err is None
        assert ok_metric.name == "hardware.cpu.performance_percent"
        assert ok_metric.value == 95
        assert ok_metric.status == MetricStatus.HEALTHY

        # Low frequency while IDLE (load=12% < 50%) is normal power-saving scaling, NOT throttling
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            return_value=(
                {
                    "Name": "_Total",
                    "PercentProcessorPerformance": 42,
                    "PercentofMaximumFrequency": 45,
                    "PercentProcessorTime": 12,
                },
                None,
            ),
        ):
            idle_metric, _ = hardware_smart._collect_cpu_throttling()

        assert idle_metric.value == 42
        assert idle_metric.status == MetricStatus.HEALTHY
        assert "idle" in idle_metric.reason.lower() or "scaling" in idle_metric.reason.lower()

        # Low frequency UNDER LOAD (load=85% >= 50%) flags throttling warning
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            return_value=(
                {
                    "Name": "_Total",
                    "PercentProcessorPerformance": 42,
                    "PercentofMaximumFrequency": 45,
                    "PercentProcessorTime": 85,
                },
                None,
            ),
        ):
            throttled_metric, _ = hardware_smart._collect_cpu_throttling()

        assert throttled_metric.value == 42
        assert throttled_metric.status == MetricStatus.WARNING

        # Unsupported WMI class degrades gracefully
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            return_value=(None, "exit_code_1:Invalid class [InvalidClass]"),
        ):
            unsup_metric, _ = hardware_smart._collect_cpu_throttling()

        assert unsup_metric.value is None
        assert unsup_metric.status == MetricStatus.UNSUPPORTED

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

    def test_get_tpm_string_admin_message_maps_to_permission_denied(self) -> None:
        # Case A: Get-Tpm exits 0 returning plain JSON string "Administrator privilege is required..."
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                ("Administrator privilege is required to execute this command.", None),
                (HW_FIXTURES["secure_boot_disabled"], None),
            ],
        ):
            metrics_a, _ = hardware_smart._collect_tpm_and_secure_boot()
        tpm_a = next(m for m in metrics_a if m.name == "hardware.tpm.ready")
        assert tpm_a.value is None
        assert tpm_a.status == MetricStatus.PERMISSION_DENIED

        # Case B: Wrapped RawError dict from isolated PowerShell query
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[
                (
                    {
                        "TpmPresent": None,
                        "TpmReady": None,
                        "TpmEnabled": None,
                        "RawError": "Administrator privilege is required to execute this command.",
                    },
                    None,
                ),
                (HW_FIXTURES["secure_boot_disabled"], None),
            ],
        ):
            metrics_b, _ = hardware_smart._collect_tpm_and_secure_boot()
        tpm_b = next(m for m in metrics_b if m.name == "hardware.tpm.ready")
        assert tpm_b.value is None
        assert tpm_b.status == MetricStatus.PERMISSION_DENIED

    def test_battery_cycle_count_zero_omitted_dual_uses_max_and_doctype_xml_rejected(self) -> None:
        zero_cycle_xml = """<?xml version="1.0" encoding="utf-8"?>
<BatteryReport xmlns="http://schemas.microsoft.com/battery/2012">
  <Batteries>
    <Battery>
      <DesignCapacity>51300</DesignCapacity>
      <FullChargeCapacity>51300</FullChargeCapacity>
      <CycleCount>0</CycleCount>
    </Battery>
  </Batteries>
</BatteryReport>
"""
        dual_cycle_xml = """<?xml version="1.0" encoding="utf-8"?>
<BatteryReport xmlns="http://schemas.microsoft.com/battery/2012">
  <Batteries>
    <Battery><DesignCapacity>24000</DesignCapacity><FullChargeCapacity>21600</FullChargeCapacity><CycleCount>120</CycleCount></Battery>
    <Battery><DesignCapacity>48000</DesignCapacity><FullChargeCapacity>43200</FullChargeCapacity><CycleCount>210</CycleCount></Battery>
  </Batteries>
</BatteryReport>
"""
        evil_doctype_xml = """<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE foo [<!ENTITY lol "lololol">]>
<BatteryReport><Batteries><Battery><DesignCapacity>50000</DesignCapacity><FullChargeCapacity>45000</FullChargeCapacity></Battery></Batteries></BatteryReport>
"""

        def _run_xml_fallback(xml_body: str):
            created: list[Path] = []

            def fake_powercfg(argv, **_kwargs):
                p = Path(argv[argv.index("/output") + 1])
                created.append(p)
                p.write_text(xml_body, encoding="utf-8")
                return "ok", None

            with (
                patch(
                    "src.collectors.hardware_smart.psutil.sensors_battery",
                    return_value=FakeBattery(percent=75.0, secsleft=5000, power_plugged=False),
                ),
                patch(
                    "src.collectors.hardware_smart.run_powershell_json",
                    side_effect=[(None, "exit_code_1:Generic failure"), (None, "exit_code_1:Generic failure")],
                ),
                patch("src.collectors.hardware_smart.run_command_text", side_effect=fake_powercfg),
            ):
                res = hardware_smart._collect_battery()
            assert len(created) == 1 and not created[0].exists()
            return res

        # 1. CycleCount == 0 omitted
        m_zero, _, _ = _run_xml_fallback(zero_cycle_xml)
        assert not any(m.name == "hardware.battery.cycle_count" for m in m_zero)

        # 2. Dual battery reports max(120, 210) == 210, not sum 330
        m_dual, _, _ = _run_xml_fallback(dual_cycle_xml)
        cyc = next(m for m in m_dual if m.name == "hardware.battery.cycle_count")
        assert cyc.value == 210

        # 3. XML containing <!DOCTYPE / <!ENTITY is rejected safely
        m_evil, _, _ = _run_xml_fallback(evil_doctype_xml)
        evil_health = next(m for m in m_evil if m.name == "hardware.battery.health_percent")
        assert evil_health.value is None
        assert evil_health.status == MetricStatus.UNAVAILABLE

    def test_audio_driver_prefers_realtek_over_hdmi_and_gpu_excludes_virtual(self) -> None:
        drivers = [
            {"DeviceClass": "Display", "DeviceName": "Citrix Indirect Display Adapter", "DriverVersion": "12.0.0.1"},
            {"DeviceClass": "Display", "DeviceName": "AMD Radeon (TM) Graphics", "DriverVersion": "31.0.12042.4"},
            {"DeviceClass": "MEDIA", "DeviceName": "AMD High Definition Audio Device", "DriverVersion": "10.0.1.24"},
            {"DeviceClass": "MEDIA", "DeviceName": "Realtek(R) Audio", "DriverVersion": "6.0.9605.1"},
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (drivers, None)],
        ):
            metrics, _errors = hardware_smart._collect_bios_and_drivers()

        gpu = next(m for m in metrics if m.name == "hardware.driver.gpu.version")
        audio = next(m for m in metrics if m.name == "hardware.driver.audio.version")
        assert gpu.value == "31.0.12042.4"
        assert "AMD Radeon" in gpu.reason
        assert audio.value == "6.0.9605.1"
        assert "Realtek" in audio.reason

    def test_disk_temp_thermal_tpm_and_secure_boot_emit_alerts_and_batch_isolates_failures(
        self,
    ) -> None:
        batched_payload = {
            "PhysicalDisks": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "NVMe SSD",
                    "MediaType": "SSD",
                    "HealthStatus": "Healthy",
                    "OperationalStatus": "OK",
                }
            ],
            "DiskError": None,
            "ReliabilityCounters": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "NVMe SSD",
                    "Wear": 15,
                    "Temperature": 72,
                    "ReadErrorsUncorrected": 0,
                    "WriteErrorsUncorrected": 0,
                    "Error": None,
                    "Category": None,
                }
            ],
            "ReliabilityError": None,
            "BatteryStatic": [],
            "BatteryStaticError": None,
            "BatteryFull": [],
            "BatteryFullError": None,
            "Thermal": [{"InstanceName": "ACPI\\ThermalZone\\TZ00", "CurrentTemperature": 3692}],  # 96.1 C
            "ThermalError": None,
            "CpuPerf": {
                "Name": "_Total",
                "PercentProcessorPerformance": 45,
                "PercentofMaximumFrequency": 45,
                "PercentProcessorTime": 10,
            },
            "CpuPerfError": None,
            "Bios": {"SMBIOSBIOSVersion": "F.20", "Manufacturer": "AMI"},
            "BiosError": None,
            "Drivers": [
                {"DeviceClass": "Display", "DeviceName": "AMD Radeon (TM) Graphics", "DriverVersion": "31.0.12042.4"},
                {"DeviceClass": "MEDIA", "DeviceName": "Realtek(R) Audio", "DriverVersion": "6.0.9605.1"},
            ],
            "DriversError": None,
            "Tpm": {"TpmPresent": True, "TpmReady": False, "TpmEnabled": True, "RawError": None},
            "TpmError": None,
            "SecureBoot": {"Supported": True, "Enabled": False, "Error": None, "ExceptionType": None},
            "SecureBootError": None,
        }

        with (
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=None,
            ),
            patch(
                "src.collectors.hardware_smart.is_admin",
                return_value=True,
            ),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                return_value=(batched_payload, None),
            ) as mock_ps,
        ):
            res = hardware_smart.collect_hardware_smart()

        # Entire hardware_smart CIM collection executes in ONE isolated batched PS call
        assert mock_ps.call_count == 1
        alert_map = {a.alert_id: a for a in res.alerts}
        assert "hardware.disk_0_temp_high" in alert_map
        assert alert_map["hardware.disk_0_temp_high"].severity == AlertSeverity.CRITICAL
        assert "hardware.thermal_high" in alert_map
        assert alert_map["hardware.thermal_high"].severity == AlertSeverity.CRITICAL
        assert "hardware.tpm_not_ready" in alert_map
        assert alert_map["hardware.tpm_not_ready"].severity == AlertSeverity.WARNING
        assert "hardware.secure_boot_disabled" in alert_map
        assert alert_map["hardware.secure_boot_disabled"].severity == AlertSeverity.WARNING

        # Partial failure isolation: Thermal Not Supported + TPM Admin Denied must NOT abort other sections
        partial_payload = dict(batched_payload)
        partial_payload["Thermal"] = []
        partial_payload["ThermalError"] = "NotSupported: Not supported"
        partial_payload["Tpm"] = {
            "TpmPresent": None,
            "TpmReady": None,
            "TpmEnabled": None,
            "RawError": "Administrator privilege is required to execute this command.",
        }
        with (
            patch("src.collectors.hardware_smart.psutil.sensors_battery", return_value=None),
            patch("src.collectors.hardware_smart.is_admin", return_value=True),
            patch("src.collectors.hardware_smart.run_powershell_json", return_value=(partial_payload, None)),
        ):
            partial_res = hardware_smart.collect_hardware_smart()

        m_map = {m.name: m for m in partial_res.metrics}
        assert m_map["hardware.thermal.max_celsius"].status == MetricStatus.UNSUPPORTED
        assert m_map["hardware.tpm.ready"].status == MetricStatus.PERMISSION_DENIED
        assert m_map["hardware.bios.version"].value == "F.20"
        assert m_map["hardware.disk.0.health_status"].value == "Healthy"
        assert m_map["hardware.cpu.performance_percent"].status == MetricStatus.HEALTHY
        # Verify batch PowerShell command isolates every CIM/WMI section in its own try/catch
        batch_cmd = mock_ps.call_args.args[0]
        assert batch_cmd.count("try {") >= 8
        assert "ExceptionType" in batch_cmd

    def test_audio_driver_excludes_streaming_proxies_and_selects_real_hardware_driver(self) -> None:
        drivers = [
            {"DeviceClass": "MEDIA", "DeviceName": "AMD High Definition Audio Device", "DriverVersion": "10.0.1.24"},
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Streaming Clock Proxy", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Streaming Quality Manager Proxy", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Streaming Service Proxy", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Streaming Tee/Sink-to-Sink Converter", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Trusted Audio Drivers", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "Senary Audio", "DriverVersion": "3.48.56.21"},
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (drivers, None)],
        ):
            metrics, _errors = hardware_smart._collect_bios_and_drivers()

        audio = next(m for m in metrics if m.name == "hardware.driver.audio.version")
        assert audio.status == MetricStatus.HEALTHY
        assert audio.value == "3.48.56.21"
        assert "Senary Audio" in audio.reason
        assert "Streaming Service Proxy" not in audio.reason

        # If ONLY streaming/virtual proxies exist, never report a proxy as hardware audio
        proxies_only = [d for d in drivers if d["DeviceName"].startswith("Microsoft ")]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (proxies_only, None)],
        ):
            proxy_metrics, _ = hardware_smart._collect_bios_and_drivers()
        proxy_audio = next(m for m in proxy_metrics if m.name == "hardware.driver.audio.version")
        assert proxy_audio.value is None
        assert proxy_audio.status == MetricStatus.UNAVAILABLE

    def test_audio_driver_falls_back_to_generic_microsoft_hd_audio_when_only_option(self) -> None:
        drivers = [
            {"DeviceClass": "MEDIA", "DeviceName": "Microsoft Streaming Service Proxy", "DriverVersion": "10.0.26100.1"},
            {"DeviceClass": "MEDIA", "DeviceName": "High Definition Audio Device", "DriverVersion": "10.0.26100.1150"},
        ]
        with patch(
            "src.collectors.hardware_smart.run_powershell_json",
            side_effect=[(HW_FIXTURES["bios_valid"], None), (drivers, None)],
        ):
            metrics, _errors = hardware_smart._collect_bios_and_drivers()

        audio = next(m for m in metrics if m.name == "hardware.driver.audio.version")
        assert audio.status == MetricStatus.HEALTHY
        assert audio.value == "10.0.26100.1150"
        assert "High Definition Audio Device" in audio.reason

    def test_non_admin_fast_path_skips_admin_queries_and_emits_five_permission_denied_metrics(
        self,
    ) -> None:
        non_admin_batch = {
            "PhysicalDisks": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "NVMe SSD",
                    "MediaType": "SSD",
                    "HealthStatus": "Healthy",
                    "OperationalStatus": "OK",
                }
            ],
            "DiskError": None,
            "ReliabilityCounters": [],
            "ReliabilityError": None,
            "BatteryStatic": [],
            "BatteryStaticError": None,
            "BatteryFull": [],
            "BatteryFullError": None,
            "Thermal": [],
            "ThermalError": None,
            "CpuPerf": {
                "Name": "_Total",
                "PercentProcessorPerformance": 95,
                "PercentofMaximumFrequency": 100,
                "PercentProcessorTime": 10,
            },
            "CpuPerfError": None,
            "Bios": {"SMBIOSBIOSVersion": "F.20", "Manufacturer": "AMI"},
            "BiosError": None,
            "Drivers": [
                {"DeviceClass": "Display", "DeviceName": "AMD Radeon (TM) Graphics", "DriverVersion": "31.0.12042.4"},
                {"DeviceClass": "MEDIA", "DeviceName": "Senary Audio", "DriverVersion": "3.48.56.21"},
            ],
            "DriversError": None,
            "Tpm": None,
            "TpmError": None,
            "SecureBoot": None,
            "SecureBootError": None,
        }

        with (
            patch("src.collectors.hardware_smart.psutil.sensors_battery", return_value=None),
            patch("src.collectors.hardware_smart.is_admin", return_value=False),
            patch("src.collectors.hardware_smart.run_powershell_json", return_value=(non_admin_batch, None)) as mock_ps,
        ):
            res = hardware_smart.collect_hardware_smart()

        assert mock_ps.call_count == 1
        batch_cmd = mock_ps.call_args.args[0]
        assert "Get-StorageReliabilityCounter" not in batch_cmd
        assert "Get-Tpm" not in batch_cmd
        assert "Confirm-SecureBootUEFI" not in batch_cmd

        m_map = {m.name: m for m in res.metrics}
        expected_denied = (
            "hardware.disk.0.wear_percent",
            "hardware.disk.0.temperature_c",
            "hardware.disk.0.uncorrected_errors",
            "hardware.tpm.ready",
            "hardware.secure_boot.enabled",
        )
        for name in expected_denied:
            assert name in m_map, f"Missing expected metric {name}"
            assert m_map[name].status == MetricStatus.PERMISSION_DENIED
            assert m_map[name].value is None
            assert "administrator" in m_map[name].reason.lower()

        assert m_map["hardware.disk.0.health_status"].status == MetricStatus.HEALTHY
        assert res.errors == []
        assert res.status == ModuleStatus.PARTIAL

        # Fallback (non-batched) path must also never spawn admin-only subprocesses when is_admin() is False
        with (
            patch("src.collectors.hardware_smart.psutil.sensors_battery", return_value=None),
            patch("src.collectors.hardware_smart.is_admin", return_value=False),
            patch("src.collectors.hardware_smart._fetch_hardware_cim_batch", return_value=(None, None)),
            patch(
                "src.collectors.hardware_smart.run_powershell_json",
                side_effect=[
                    (HW_FIXTURES["physical_disks_healthy"], None),
                    ([], None),  # thermal
                    ({"Name": "_Total", "PercentProcessorPerformance": 95, "PercentofMaximumFrequency": 100, "PercentProcessorTime": 10}, None),  # cpu
                    (HW_FIXTURES["bios_valid"], None),  # bios
                    ([{"DeviceClass": "MEDIA", "DeviceName": "Senary Audio", "DriverVersion": "3.48.56.21"}], None),  # drivers
                ],
            ) as mock_fb_ps,
        ):
            fb_res = hardware_smart.collect_hardware_smart()

        all_fb_cmds = "\n".join(call.args[0] for call in mock_fb_ps.call_args_list)
        assert "Get-StorageReliabilityCounter" not in all_fb_cmds
        assert "Get-Tpm" not in all_fb_cmds
        assert "Confirm-SecureBootUEFI" not in all_fb_cmds
        fb_map = {m.name: m for m in fb_res.metrics}
        for name in expected_denied:
            assert fb_map[name].status == MetricStatus.PERMISSION_DENIED

    def test_admin_mode_invokes_storage_reliability_tpm_and_secure_boot_queries(self) -> None:
        admin_batch = {
            "PhysicalDisks": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "NVMe SSD",
                    "MediaType": "SSD",
                    "HealthStatus": "Healthy",
                    "OperationalStatus": "OK",
                }
            ],
            "DiskError": None,
            "ReliabilityCounters": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "NVMe SSD",
                    "Wear": 5,
                    "Temperature": 39,
                    "ReadErrorsUncorrected": 0,
                    "WriteErrorsUncorrected": 0,
                    "Error": None,
                    "Category": None,
                }
            ],
            "ReliabilityError": None,
            "BatteryStatic": [],
            "BatteryStaticError": None,
            "BatteryFull": [],
            "BatteryFullError": None,
            "Thermal": [],
            "ThermalError": None,
            "CpuPerf": {
                "Name": "_Total",
                "PercentProcessorPerformance": 95,
                "PercentofMaximumFrequency": 100,
                "PercentProcessorTime": 10,
            },
            "CpuPerfError": None,
            "Bios": {"SMBIOSBIOSVersion": "F.20", "Manufacturer": "AMI"},
            "BiosError": None,
            "Drivers": [
                {"DeviceClass": "MEDIA", "DeviceName": "Senary Audio", "DriverVersion": "3.48.56.21"},
            ],
            "DriversError": None,
            "Tpm": {"TpmPresent": True, "TpmReady": True, "TpmEnabled": True, "RawError": None},
            "TpmError": None,
            "SecureBoot": {"Supported": True, "Enabled": True, "Error": None, "ExceptionType": None},
            "SecureBootError": None,
        }
        with (
            patch("src.collectors.hardware_smart.psutil.sensors_battery", return_value=None),
            patch("src.collectors.hardware_smart.is_admin", return_value=True),
            patch("src.collectors.hardware_smart.run_powershell_json", return_value=(admin_batch, None)) as mock_ps,
        ):
            res = hardware_smart.collect_hardware_smart()

        batch_cmd = mock_ps.call_args.args[0]
        assert "Get-StorageReliabilityCounter" in batch_cmd
        assert "Get-Tpm" in batch_cmd
        assert "Confirm-SecureBootUEFI" in batch_cmd

        m_map = {m.name: m for m in res.metrics}
        assert m_map["hardware.disk.0.wear_percent"].value == 5
        assert m_map["hardware.disk.0.temperature_c"].value == 39
        assert m_map["hardware.disk.0.uncorrected_errors"].value == 0
        assert m_map["hardware.tpm.ready"].value is True
        assert m_map["hardware.secure_boot.enabled"].value is True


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
            "stability.storage_warnings.7d": 0,
        }
        ps_cmd = mock_ps.call_args.args[0]
        assert "Level=@(1,2,3)" in ps_cmd
        # Must NOT pass unverified vendor providers inside FilterHashtable (crashes AMD/Intel machines missing nvlddmkm)
        assert "ProviderName=" not in ps_cmd
        assert "$_.Id -eq 41" in ps_cmd
        assert "Where-Object" in ps_cmd
        assert "Level=$_.Level" in ps_cmd
        assert "Select-Object -First" in ps_cmd

    def test_stability_per_category_cap_boot_type_and_zero_storage_metric(self) -> None:
        payload = {
            "Events": [
                {"Provider": "Microsoft-Windows-Kernel-Power", "Id": 41, "Level": 1, "TimeUtc": "2026-12-23T08:00:00Z"},
            ],
            "LastBootType": 1,
        }
        with patch(
            "src.collectors.power_stability.run_powershell_json",
            return_value=(payload, None),
        ) as mock_ps:
            metrics, _alerts, errors = power_stability._collect_stability_events()

        assert errors == []
        by_name = {m.name: m for m in metrics}
        assert by_name["stability.storage_warnings.7d"].value == 0
        assert by_name["stability.storage_warnings.7d"].status == MetricStatus.HEALTHY
        assert by_name["power.last_boot.type"].value == "hybrid_fast_startup"
        assert by_name["power.last_boot.type"].status == MetricStatus.HEALTHY
        # Must cap per-category rather than a single global -First 200 before separating categories
        ps_cmd = mock_ps.call_args.args[0]
        assert "Group-Object" in ps_cmd or "buckets" in ps_cmd.lower()

    def test_empty_system_event_log_returns_zero_counts_and_ok_status(self) -> None:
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
                return_value=(False, MetricStatus.HEALTHY, ""),
            ),
            patch("src.collectors.power_stability.psutil.boot_time", return_value=time.time() - 3600),
            patch("src.collectors.power_stability.run_powershell_json", return_value=([], None)),
        ):
            result = power_stability.collect_power_stability()

        assert result.status == ModuleStatus.OK
        assert result.errors == []
        for name in (
            "stability.whea_errors.7d",
            "stability.unexpected_shutdowns.7d",
            "stability.gpu_driver_resets.7d",
            "stability.audio_failures.7d",
        ):
            metric = next(m for m in result.metrics if m.name == name)
            assert metric.value == 0
            assert metric.status == MetricStatus.HEALTHY


class TestOsServicingCollector:
    _FIXED_NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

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
            result = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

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

    def test_windows_update_failure_downgraded_to_resolved_when_later_event_19_exists(self) -> None:
        wu_events_resolved = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-22T09:00:00Z",
            },
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-23T14:30:00Z",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing.run_powershell_json",
                side_effect=[(wu_events_resolved, None), ([], None)],
            ) as mock_ps,
        ):
            result = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        wu_cmd = mock_ps.call_args_list[0].args[0]
        assert "19" in wu_cmd
        assert "WindowsUpdateClient/Operational" in wu_cmd

        wu = next(m for m in result.metrics if m.name == "servicing.windows_update_failures.7d")
        assert wu.status == MetricStatus.HEALTHY
        assert "resolved" in wu.reason.lower()
        resolved_ts = next(m for m in result.metrics if m.name == "servicing.windows_update.resolved_at")
        assert resolved_ts.value == "2026-12-23T14:30:00Z"

        assert not any(a.alert_id == "servicing.windows_update_failures_7d" for a in result.alerts)
        res_alert = next(a for a in result.alerts if a.alert_id == "servicing.windows_update_resolved")
        assert res_alert.severity == AlertSeverity.INFO
        assert "2026-12-23T14:30:00Z" in res_alert.evidence

        # When failure is NEWER than success, keep active WARNING with exact last failure timestamp
        wu_events_still_failing = [
            {"Provider": "Microsoft-Windows-WindowsUpdateClient", "Id": 19, "TimeUtc": "2026-12-21T09:00:00Z"},
            {"Provider": "Microsoft-Windows-WindowsUpdateClient", "Id": 25, "TimeUtc": "2026-12-23T18:00:00Z"},
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing.run_powershell_json",
                side_effect=[(wu_events_still_failing, None), ([], None)],
            ),
        ):
            fail_result = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        fail_wu = next(m for m in fail_result.metrics if m.name == "servicing.windows_update_failures.7d")
        assert fail_wu.status == MetricStatus.WARNING
        fail_alert = next(a for a in fail_result.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert fail_alert.severity == AlertSeverity.WARNING
        assert "2026-12-23T18:00:00Z" in fail_alert.evidence

    def test_wu_defender_definition_success_does_not_resolve_failed_cumulative_update(self) -> None:
        wu_mixed = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-24T10:00:00Z",
                "Title": "2026-12 Cumulative Update for Windows 11 Version 24H2 (KB5045594)",
            },
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-24T10:05:00Z",
                "Title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.10.0)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing.run_powershell_json",
                side_effect=[(wu_mixed, None), ([], None)],
            ) as mock_ps,
        ):
            res = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        # Defender definition success must NOT mark cumulative update KB5045594 resolved
        wu_m = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        assert wu_m.status == MetricStatus.WARNING
        assert any(a.alert_id == "servicing.windows_update_failures_7d" for a in res.alerts)
        assert not any(a.alert_id == "servicing.windows_update_resolved" for a in res.alerts)
        # CBS query must also include a bounded Select-Object -First cap
        cbs_cmd = mock_ps.call_args_list[1].args[0]
        assert "Select-Object -First" in cbs_cmd

        # Same KB succeeding later DOES mark it resolved
        wu_same_kb = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-24T10:00:00Z",
                "Title": "2026-12 Cumulative Update for Windows 11 Version 24H2 (KB5045594)",
            },
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-24T12:00:00Z",
                "Title": "2026-12 Cumulative Update for Windows 11 Version 24H2 (KB5045594)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(wu_same_kb, None), ([], None)]),
        ):
            res_ok = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)
        wu_ok = next(m for m in res_ok.metrics if m.name == "servicing.windows_update_failures.7d")
        assert wu_ok.status == MetricStatus.HEALTHY
        assert any(a.alert_id == "servicing.windows_update_resolved" for a in res_ok.alerts)

    def test_pending_file_rename_alone_is_benign_advisory_not_warning(self) -> None:
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing._check_pending_file_rename",
                return_value=(True, MetricStatus.HEALTHY, "15 queued rename entry/entries"),
            ),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[([], None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing()

        ind = next(m for m in res.metrics if m.name == "servicing.pending_reboot.indicator_count")
        assert ind.value == 1
        assert ind.status == MetricStatus.HEALTHY
        assert not any(a.alert_id == "servicing.pending_reboot_indicators" for a in res.alerts)

    def test_windows_update_unrecovered_failures_stay_critical(self) -> None:
        # Case A1: 6 actionable OS update failures with NO Id=19 -> CRITICAL metric & CRITICAL alert
        no_success_events = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": f"2026-12-24T1{i}:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update for Windows 11 (KB5045594)",
            }
            for i in range(6)
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(no_success_events, None), ([], None)]),
        ):
            res_no_succ = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        wu_no_succ = next(m for m in res_no_succ.metrics if m.name == "servicing.windows_update_failures.7d")
        alert_no_succ = next(a for a in res_no_succ.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert wu_no_succ.status == MetricStatus.CRITICAL
        assert alert_no_succ.severity == AlertSeverity.CRITICAL

        # Case A2: 6 failures with an older or equal Id=19 (last_success <= last_failure) -> stays CRITICAL
        older_success_events = [
            *no_success_events,
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-24T15:00:00Z",
                "Title": "2026-12 Update (KB5143899)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(older_success_events, None), ([], None)]),
        ):
            res_older = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        wu_older = next(m for m in res_older.metrics if m.name == "servicing.windows_update_failures.7d")
        alert_older = next(a for a in res_older.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert wu_older.status == MetricStatus.CRITICAL
        assert alert_older.severity == AlertSeverity.CRITICAL

    def test_windows_update_recovered_after_newer_event_19_downgrades_critical_to_warning(self) -> None:
        # Case B: 6 actionable failures followed by strictly newer Id=19 for a different update (last_success > last_failure)
        recovered_events = [
            *[
                {
                    "Provider": "Microsoft-Windows-WindowsUpdateClient",
                    "Id": 20 if i % 2 == 0 else 25,
                    "TimeUtc": f"2026-12-24T1{i}:00:00Z",
                    "ErrorCode": "0x800F0922",
                    "Title": "2026-12 Cumulative Update for Windows 11 (KB5045594)",
                }
                for i in range(6)
            ],
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-24T18:27:10Z",
                "Title": "2026-12 Update (KB5143899) (26300.10253)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(recovered_events, None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing(now_utc=self._FIXED_NOW)

        wu = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        alert = next(a for a in res.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert wu.value == 6
        assert wu.status == MetricStatus.WARNING
        assert "2026-12-24T15:00:00Z" in wu.reason
        assert "2026-12-24T18:27:10Z" in wu.reason
        assert "last_success=" in wu.reason

        assert alert.severity == AlertSeverity.WARNING
        assert "newer update" in alert.summary.lower()
        assert "succeeded" in alert.summary.lower()
        assert "last_failure=2026-12-24T15:00:00Z" in alert.evidence
        assert "last_success=2026-12-24T18:27:10Z" in alert.evidence
        assert "update history" in alert.evidence.lower() or "update history" in wu.reason.lower()

    def test_pending_reboot_alert_severity_matches_warning_metric(self) -> None:
        with (
            patch(
                "src.collectors.os_servicing._check_reg_key_exists",
                side_effect=[(True, MetricStatus.HEALTHY, ""), (False, MetricStatus.HEALTHY, "")],
            ),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[([], None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing()

        ind = next(m for m in res.metrics if m.name == "servicing.pending_reboot.indicator_count")
        alert = next(a for a in res.alerts if a.alert_id == "servicing.pending_reboot_indicators")
        assert ind.status == MetricStatus.WARNING
        assert alert.severity == AlertSeverity.WARNING
        assert alert.category.value == "config"

    def test_os_version_label_corrects_lagging_windows_10_product_name_for_win11_builds(self) -> None:
        # Windows 11 builds (CurrentBuildNumber >= 22000) often retain ProductName="Windows 10 ..."
        win11_label = os_servicing.format_windows_os_label(
            product_name="Windows 10 Home",
            current_build_number="26100",
            display_version="24H2",
            ubr=4351,
        )
        assert win11_label.startswith("Windows 11 Home")
        assert "Windows 10" not in win11_label
        assert "24H2" in win11_label
        assert "26100.4351" in win11_label

        # Exact boundary build 22000 is Windows 11
        boundary = os_servicing.format_windows_os_label("Windows 10 Pro", "22000")
        assert boundary.startswith("Windows 11 Pro")
        assert "Windows 10" not in boundary

        # Windows 10 build 19045 stays Windows 10
        win10_label = os_servicing.format_windows_os_label(
            product_name="Windows 10 Pro",
            current_build_number="19045",
            display_version="22H2",
            ubr=5011,
        )
        assert win10_label.startswith("Windows 10 Pro")
        assert "19045.5011" in win10_label

        # End-to-end collector emits servicing.os.version metric
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing._read_os_version_info",
                return_value=("Windows 11 Home 24H2 (Build 26100.4351)", MetricStatus.HEALTHY, ""),
            ),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[([], None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing()
        os_metric = next(m for m in res.metrics if m.name == "servicing.os.version")
        assert os_metric.value == "Windows 11 Home 24H2 (Build 26100.4351)"
        assert os_metric.status == MetricStatus.HEALTHY

    def test_windows_update_enforces_bounded_7d_lookback_and_deduplicates_channels(self) -> None:
        from datetime import datetime, timezone

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        events = [
            # Stale events outside 7-day lookback window must be excluded
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 20,
                "TimeUtc": "2026-11-10T09:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-11 Cumulative Update (KB5044000)",
            },
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "Microsoft-Windows-WindowsUpdateClient/Operational",
                "Id": 20,
                "TimeUtc": "2026-12-10T09:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5044111)",
            },
            # Same recent failure mirrored in BOTH Operational and System at identical second -> deduplicated to 1
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "Microsoft-Windows-WindowsUpdateClient/Operational",
                "Id": 20,
                "TimeUtc": "2026-12-26T10:15:30.123456Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            },
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 20,
                "TimeUtc": "2026-12-26T10:15:30.987654Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(events, None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing(now_utc=now)

        wu = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        assert wu.value == 1
        assert wu.status == MetricStatus.WARNING

    def test_windows_update_excludes_superseded_kb_failures_individually(self) -> None:
        from datetime import datetime, timezone

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        events = [
            # 5 failures for KB5045594 that later SUCCEEDED -> all 5 superseded & excluded
            *[
                {
                    "Provider": "Microsoft-Windows-WindowsUpdateClient",
                    "Id": 20,
                    "TimeUtc": f"2026-12-25T1{i}:00:00Z",
                    "ErrorCode": "0x800F0922",
                    "Title": "2026-12 Cumulative Update for Windows 11 (KB5045594)",
                }
                for i in range(5)
            ],
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 19,
                "TimeUtc": "2026-12-25T18:00:00Z",
                "Title": "2026-12 Cumulative Update for Windows 11 (KB5045594)",
            },
            # 1 still-unresolved failure for a DIFFERENT KB -> only 1 active failure (WARNING, not CRITICAL)
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-26T09:00:00Z",
                "ErrorCode": "0x80070005",
                "Title": "2026-12 .NET Framework Update (KB5049999)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(events, None), ([], None)]) as mock_ps,
        ):
            res = os_servicing.collect_os_servicing(now_utc=now)

        # PowerShell query extracts both ErrorCode and Title (not Properties[0] blindly as Title)
        wu_cmd = mock_ps.call_args_list[0].args[0]
        assert "ErrorCode" in wu_cmd
        assert "Properties[1]" in wu_cmd

        wu = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        alert = next(a for a in res.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert wu.value == 1
        assert wu.status == MetricStatus.WARNING
        assert alert.severity == AlertSeverity.WARNING
        assert "superseded" in wu.reason.lower()

    def test_windows_update_classifies_benign_transient_codes_without_high_severity_alarm(self) -> None:
        from datetime import datetime, timezone

        from src.analyzer import analyze_snapshot
        from src.notifier import should_notify

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        # Simulate live dogfooding: 12 benign transient events (0x80240016 concurrent lock & 0x80073D02 Store app in use)
        transient_only_events = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "Microsoft-Windows-WindowsUpdateClient/Operational",
                "Id": 20,
                "TimeUtc": f"2026-12-25T1{i}:00:00Z",
                "ErrorCode": "-2147009278",  # 0x80073D02 ERROR_PACKAGES_IN_USE
                "Title": "9NKSQGP7F2NH-WhatsApp",
            }
            for i in range(6)
        ] + [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 20,
                "TimeUtc": f"2026-12-26T1{i}:00:00Z",
                "ErrorCode": "0x80240016",  # WU_E_INSTALL_NOT_ALLOWED
                "Title": "Microsoft Store App Update",
            }
            for i in range(6)
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.collectors.os_servicing.run_powershell_json",
                side_effect=[(transient_only_events, None), ([], None)],
            ),
        ):
            res = os_servicing.collect_os_servicing(now_utc=now)

        wu = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        transient = next(m for m in res.metrics if m.name == "servicing.windows_update_transient.7d")
        assert wu.value == 0
        assert wu.status == MetricStatus.HEALTHY
        assert transient.value == 12
        assert transient.status == MetricStatus.HEALTHY
        assert "0x80073D02" in transient.reason
        assert "0x80240016" in transient.reason
        assert not any(
            a.severity in (AlertSeverity.WARNING, AlertSeverity.CRITICAL) for a in res.alerts
        )

        # Must NOT penalize stability or trigger a noisy toast notification
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
                res.to_dict(),
                {
                    "module": "power_stability",
                    "status": "ok",
                    "metrics": [
                        {"name": "stability.whea_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.unexpected_shutdowns.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.gpu_driver_resets.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.audio_failures.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        analysis = analyze_snapshot(snap, now_utc=now)
        assert analysis.stability.status == "stable"
        assert analysis.stability.penalty_points == 0
        assert should_notify(analysis) is False

        # Mixed: 5 transient + 1 genuine actionable OS failure -> only 1 actionable failure (WARNING, not CRITICAL)
        mixed_events = [
            *transient_only_events[:5],
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "Id": 20,
                "TimeUtc": "2026-12-26T20:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            },
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(mixed_events, None), ([], None)]),
        ):
            mixed_res = os_servicing.collect_os_servicing(now_utc=now)

        mixed_wu = next(m for m in mixed_res.metrics if m.name == "servicing.windows_update_failures.7d")
        mixed_alert = next(a for a in mixed_res.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert mixed_wu.value == 1
        assert mixed_wu.status == MetricStatus.WARNING
        assert mixed_alert.severity == AlertSeverity.WARNING

    def test_event_25_offline_connectivity_codes_classified_as_benign_transient_not_failure(self) -> None:
        from datetime import datetime, timezone

        from src.analyzer import analyze_snapshot
        from src.notifier import should_notify
        from src.reporter import compute_verdict

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        # All 6 standard offline/transient WinHTTP connectivity codes on Event ID 25 (update check)
        offline_check_codes = [
            ("-2145107924", "0x8024402C"),  # signed decimal form of 0x8024402C (DNS/offline)
            ("0x80240438", "0x80240438"),
            ("0x8024402F", "0x8024402F"),
            ("0x80072EE7", "0x80072EE7"),
            ("0x80072EFD", "0x80072EFD"),
            ("0x80072EFE", "0x80072EFE"),
        ]
        events = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "Microsoft-Windows-WindowsUpdateClient/Operational",
                "Id": 25,
                "TimeUtc": f"2026-12-26T1{idx}:00:00Z",
                "ErrorCode": raw_code,
                "Title": "",
            }
            for idx, (raw_code, _norm) in enumerate(offline_check_codes)
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(events, None), ([], None)]),
        ):
            res = os_servicing.collect_os_servicing(now_utc=now)

        wu = next(m for m in res.metrics if m.name == "servicing.windows_update_failures.7d")
        transient = next(m for m in res.metrics if m.name == "servicing.windows_update_transient.7d")
        assert wu.value == 0
        assert wu.status == MetricStatus.HEALTHY
        assert transient.value == 6
        assert transient.status == MetricStatus.HEALTHY
        assert "offline" in transient.reason.lower() or "network" in transient.reason.lower()
        for _raw, expected_hex in offline_check_codes:
            assert expected_hex in transient.reason
        assert not any(
            a.severity in (AlertSeverity.WARNING, AlertSeverity.CRITICAL) for a in res.alerts
        )

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
                res.to_dict(),
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "power_stability",
                    "status": "ok",
                    "metrics": [
                        {"name": "stability.whea_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.unexpected_shutdowns.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.gpu_driver_resets.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.audio_failures.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        analysis = analyze_snapshot(snap, now_utc=now)
        assert analysis.stability.status == "stable"
        assert analysis.stability.penalty_points == 0
        verdict, _cls, _summary = compute_verdict(snap, analysis)
        assert verdict == "All Good"
        assert should_notify(analysis) is False

    def test_event_25_non_network_error_and_event_20_failures_distinguish_wording(self) -> None:
        from datetime import datetime, timezone

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)

        # Case A: Non-network Event ID 25 still triggers actionable warning and does NOT say "installation failure"
        ev25_non_net = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 25,
                "TimeUtc": "2026-12-26T14:00:00Z",
                "ErrorCode": "0x80070005",
                "Title": "",
            }
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(ev25_non_net, None), ([], None)]),
        ):
            res_25 = os_servicing.collect_os_servicing(now_utc=now)

        wu_25 = next(m for m in res_25.metrics if m.name == "servicing.windows_update_failures.7d")
        alert_25 = next(a for a in res_25.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert wu_25.value == 1
        assert wu_25.status == MetricStatus.WARNING
        assert alert_25.severity == AlertSeverity.WARNING
        assert "installation failure" not in alert_25.summary.lower()
        assert "check" in alert_25.summary.lower()
        assert "IDs=25" in alert_25.evidence

        # Case B: Real Event ID 20 failure says "installation failure"
        ev20_real = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 20,
                "TimeUtc": "2026-12-26T15:00:00Z",
                "ErrorCode": "0x800F0922",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            }
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(ev20_real, None), ([], None)]),
        ):
            res_20 = os_servicing.collect_os_servicing(now_utc=now)

        alert_20 = next(a for a in res_20.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert "installation failure" in alert_20.summary.lower()
        assert "IDs=20" in alert_20.evidence

        # Case C: Event ID 20 with 0x8024402C (install failure, NOT Event 25 check) still warns
        ev20_net = [
            {
                "Provider": "Microsoft-Windows-WindowsUpdateClient",
                "LogName": "System",
                "Id": 20,
                "TimeUtc": "2026-12-26T16:00:00Z",
                "ErrorCode": "0x8024402C",
                "Title": "2026-12 Cumulative Update (KB5045594)",
            }
        ]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(ev20_net, None), ([], None)]),
        ):
            res_20_net = os_servicing.collect_os_servicing(now_utc=now)

        wu_20_net = next(m for m in res_20_net.metrics if m.name == "servicing.windows_update_failures.7d")
        assert wu_20_net.value == 1
        assert wu_20_net.status == MetricStatus.WARNING

        # Case D: Mixed Event ID 20 + non-network Event ID 25 mentions both install and check
        mixed_20_25 = [*ev20_real, *ev25_non_net]
        with (
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json", side_effect=[(mixed_20_25, None), ([], None)]),
        ):
            res_mixed = os_servicing.collect_os_servicing(now_utc=now)

        alert_mixed = next(a for a in res_mixed.alerts if a.alert_id == "servicing.windows_update_failures_7d")
        assert "install" in alert_mixed.summary.lower()
        assert "check" in alert_mixed.summary.lower()
        assert "IDs=20,25" in alert_mixed.evidence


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

    def test_task_action_resolves_extensionless_absolute_executable_and_hashes_missing_dedup_key(
        self, tmp_path: Path
    ) -> None:
        wscript = tmp_path / "System32" / "wscript.exe"
        wscript.parent.mkdir(parents=True)
        wscript.write_bytes(b"MZ")

        extless_action = {
            "CimClassName": "MSFT_TaskExecAction",
            "Execute": str(tmp_path / "System32" / "wscript"),
            "Arguments": "job.vbs",
        }
        cat, detail = security_tasks.classify_task_action(
            extless_action,
            env={"PATHEXT": ".COM;.EXE;.BAT;.CMD"},
        )
        assert cat == "executable_verified"
        assert detail.lower().endswith("wscript.exe")

        # Missing task dedup_key changes when a different missing task appears
        tasks_a = [
            {
                "TaskName": "OrphanA",
                "TaskPath": "\\",
                "Actions": [{"CimClassName": "MSFT_TaskExecAction", "Execute": str(tmp_path / "gone_a.exe")}],
            }
        ]
        tasks_b = [
            *tasks_a,
            {
                "TaskName": "OrphanB",
                "TaskPath": "\\",
                "Actions": [{"CimClassName": "MSFT_TaskExecAction", "Execute": str(tmp_path / "gone_b.exe")}],
            },
        ]
        with patch("src.collectors.security_tasks.run_powershell_json", return_value=(tasks_a, None)):
            _, alerts_a, _ = security_tasks._collect_scheduled_tasks(env={})
        with patch("src.collectors.security_tasks.run_powershell_json", return_value=(tasks_b, None)):
            _, alerts_b, _ = security_tasks._collect_scheduled_tasks(env={})
        assert alerts_a[0].dedup_key != alerts_b[0].dedup_key
        assert alerts_a[0].dedup_key.startswith("security.task_executable_missing:")

    def test_defender_rtp_disabled_with_active_third_party_av_downgrades_from_critical(self) -> None:
        with (
            patch(
                "src.collectors.security_tasks.run_powershell_json",
                return_value=(EVT_FIXTURES["defender_rtp_disabled_tamper_unknown"], None),
            ),
            patch(
                "src.collectors.security_tasks._detect_third_party_antivirus",
                return_value="Bitdefender Antivirus",
            ),
        ):
            metrics, alerts, _errors = security_tasks._collect_defender()

        rtp = next(m for m in metrics if m.name == "security.defender.realtime_protection")
        assert rtp.value is False
        assert rtp.status == MetricStatus.HEALTHY
        assert "Bitdefender Antivirus" in rtp.reason
        rtp_alert = next(a for a in alerts if a.alert_id == "security.defender_rtp_disabled")
        assert rtp_alert.severity == AlertSeverity.INFO
        assert rtp_alert.category == AlertCategory.CONFIG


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
