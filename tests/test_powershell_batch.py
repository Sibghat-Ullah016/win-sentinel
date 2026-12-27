from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from src.collectors.powershell_batch import (
    BatchQueryResult,
    PowerShellBatchContext,
    build_batch_script,
    get_default_batch_queries,
    resolve_powershell_exe,
    run_powershell_batch,
)


class TestPowerShellBatchParsingAndIsolation:
    def test_parses_multi_query_json_envelope_with_status_data_error_and_timings(self) -> None:
        envelope = {
            "memory_logon_tasks": {
                "ok": True,
                "data": [{"TaskName": "Updater", "Author": "Contoso", "Execute": "updater.exe"}],
                "error": None,
                "duration_ms": 142,
            },
            "security_defender": {
                "ok": True,
                "data": {"RealTimeProtectionEnabled": True, "IsTamperProtected": True},
                "error": None,
                "duration_ms": 88,
            },
        }
        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps(envelope).encode("utf-8"),
            stderr=b"",
        )

        with patch("src.collectors.powershell_batch.subprocess.run", return_value=completed):
            ctx = run_powershell_batch({"memory_logon_tasks": "1", "security_defender": "2"})

        assert ctx is not None
        assert ctx.batch_error is None
        assert ctx.has("memory_logon_tasks") is True
        assert ctx.has("security_defender") is True
        assert ctx.has("nonexistent_key") is False
        assert ctx.is_ok("memory_logon_tasks") is True
        assert ctx.error("memory_logon_tasks") is None
        assert ctx.get("memory_logon_tasks", expect_list=True) == [
            {"TaskName": "Updater", "Author": "Contoso", "Execute": "updater.exe"}
        ]
        assert ctx.get("security_defender") == {
            "RealTimeProtectionEnabled": True,
            "IsTamperProtected": True,
        }
        assert ctx.timings == {"memory_logon_tasks": 142, "security_defender": 88}

    def test_per_query_fault_isolation_preserves_sibling_results(self) -> None:
        envelope = {
            "hardware_bios": {
                "ok": True,
                "data": {"SMBIOSBIOSVersion": "V1.0", "Manufacturer": "AMI"},
                "error": None,
                "duration_ms": 35,
            },
            "hardware_thermal": {
                "ok": False,
                "data": None,
                "error": "NotImplemented: Not supported",
                "duration_ms": 19,
            },
            "os_cbs_events": {
                "ok": True,
                "data": [],
                "error": None,
                "duration_ms": 64,
            },
        }
        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps(envelope).encode("utf-8"),
            stderr=b"",
        )

        with patch("src.collectors.powershell_batch.subprocess.run", return_value=completed):
            ctx = run_powershell_batch(
                {
                    "hardware_bios": "1",
                    "hardware_thermal": "2",
                    "os_cbs_events": "3",
                }
            )

        assert ctx is not None
        assert ctx.is_ok("hardware_bios") is True
        assert ctx.get("hardware_bios") == {"SMBIOSBIOSVersion": "V1.0", "Manufacturer": "AMI"}
        assert ctx.has("hardware_thermal") is True
        assert ctx.is_ok("hardware_thermal") is False
        assert ctx.get("hardware_thermal") is None
        assert ctx.error("hardware_thermal") == "NotImplemented: Not supported"
        assert ctx.is_ok("os_cbs_events") is True
        assert ctx.get("os_cbs_events", expect_list=True) == []
        assert ctx.timings == {
            "hardware_bios": 35,
            "hardware_thermal": 19,
            "os_cbs_events": 64,
        }


class TestPowerShell51EdgeCases:
    def test_unwraps_single_dict_to_list_and_handles_null_or_empty_results(self) -> None:
        ctx = PowerShellBatchContext(
            results={
                "single_item": BatchQueryResult(
                    ok=True,
                    data={"DeviceId": "0", "HealthStatus": "Healthy"},
                    error=None,
                    duration_ms=10,
                ),
                "null_list": BatchQueryResult(ok=True, data=None, error=None, duration_ms=5),
                "empty_list": BatchQueryResult(ok=True, data=[], error=None, duration_ms=4),
                "scalar_val": BatchQueryResult(ok=True, data={"Enabled": True}, error=None, duration_ms=7),
                "failed_list": BatchQueryResult(ok=False, data=None, error="PermissionDenied", duration_ms=3),
            }
        )

        # PS 5.1 ConvertTo-Json unwraps 1-element arrays into a single JSON object
        assert ctx.get("single_item", expect_list=True) == [
            {"DeviceId": "0", "HealthStatus": "Healthy"}
        ]
        # Null or empty results normalize cleanly to [] when caller expects a list
        assert ctx.get("null_list", expect_list=True) == []
        assert ctx.get("empty_list", expect_list=True) == []
        # Non-list callers preserve dict or None directly
        assert ctx.get("scalar_val", expect_list=False) == {"Enabled": True}
        assert ctx.get("null_list", expect_list=False) is None
        # Failed query returns None even with expect_list=True (caller inspects error())
        assert ctx.get("failed_list", expect_list=True) is None
        assert ctx.error("failed_list") == "PermissionDenied"

    def test_handles_utf8_characters_without_bom_and_nested_depth(self) -> None:
        nested_payload = {
            "deep_query": {
                "ok": True,
                "data": {
                    "level1": {
                        "level2": {
                            "level3": {
                                "level4": {
                                    "device": "Höchstleistung — 日本語 SSD",
                                    "paths": [r"\\?\Volume{abc}\EFI"],
                                }
                            }
                        }
                    }
                },
                "error": None,
                "duration_ms": 22,
            }
        }
        raw_utf8 = json.dumps(nested_payload, ensure_ascii=False).encode("utf-8")
        assert not raw_utf8.startswith(b"\xef\xbb\xbf")

        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=raw_utf8,
            stderr=b"",
        )
        with patch("src.collectors.powershell_batch.subprocess.run", return_value=completed):
            ctx = run_powershell_batch({"deep_query": "1"})

        assert ctx is not None
        data = ctx.get("deep_query")
        assert data["level1"]["level2"]["level3"]["level4"]["device"] == "Höchstleistung — 日本語 SSD"

    def test_batch_script_enforces_ps51_preferences_utf8_no_bom_isolation_and_depth_8(self) -> None:
        script = build_batch_script({"q_one": "Get-Date", "q_two": "Get-Process"})

        assert "$ProgressPreference = 'SilentlyContinue'" in script
        assert "$WarningPreference = 'SilentlyContinue'" in script
        assert "[System.Text.UTF8Encoding]::new($false)" in script
        assert "[Console]::OutputEncoding" in script
        assert "ConvertTo-Json -Depth 8 -Compress" in script
        assert "System.Diagnostics.Stopwatch" in script
        assert "try {" in script and "} catch {" in script
        assert "q_one" in script and "q_two" in script


class TestSubprocessSafetyAndFallback:
    def test_invokes_explicit_powershell_path_hardened_flags_and_shell_false(self) -> None:
        envelope = {"q1": {"ok": True, "data": {"v": 1}, "error": None, "duration_ms": 11}}
        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps(envelope).encode("utf-8"),
            stderr=b"",
        )

        with patch("src.collectors.powershell_batch.subprocess.run", return_value=completed) as mock_run:
            ctx = run_powershell_batch({"q1": "1"}, timeout=20)

        assert ctx is not None
        assert mock_run.call_count == 1
        argv = mock_run.call_args.args[0]
        kwargs = mock_run.call_args.kwargs
        assert isinstance(argv, list)
        assert Path(argv[0]).is_absolute()
        assert argv[0].lower().endswith(r"\windowspowershell\v1.0\powershell.exe")
        assert argv[1:4] == [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
        ]
        assert "-ExecutionPolicy" not in argv
        assert "Bypass" not in argv
        assert kwargs.get("shell", False) is False
        assert kwargs.get("timeout") == 20

    def test_resolve_powershell_exe_uses_systemroot_with_safe_fallback(self) -> None:
        with (
            patch("src.utils.ctypes.windll", create=True) as mock_windll,
            patch.dict("os.environ", {"SYSTEMROOT": r"D:\WinOS", "SystemRoot": r"D:\WinOS"}, clear=False),
        ):
            mock_windll.kernel32.GetSystemDirectoryW.side_effect = OSError("no win32")
            exe = resolve_powershell_exe()
            assert exe.lower() == r"d:\winos\system32\windowspowershell\v1.0\powershell.exe"

        with (
            patch("src.utils.ctypes.windll", create=True) as mock_windll_bad,
            patch.dict("os.environ", {"SYSTEMROOT": r"\\evil\share", "SystemRoot": ""}, clear=False),
        ):
            mock_windll_bad.kernel32.GetSystemDirectoryW.side_effect = OSError("no win32")
            exe = resolve_powershell_exe()
            assert exe.lower() == r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"

    def test_returns_none_gracefully_on_timeout_nonzero_exit_or_malformed_json(self) -> None:
        # 1. Timeout
        with patch(
            "src.collectors.powershell_batch.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["powershell.exe"], timeout=10),
        ):
            assert run_powershell_batch({"q1": "1"}, timeout=10) is None

        # 2. Non-zero exit code
        nonzero = subprocess.CompletedProcess(
            args=["powershell.exe"], returncode=1, stdout=b"", stderr=b"Fatal error"
        )
        with patch("src.collectors.powershell_batch.subprocess.run", return_value=nonzero):
            assert run_powershell_batch({"q1": "1"}) is None

        # 3. Malformed JSON
        bad_json = subprocess.CompletedProcess(
            args=["powershell.exe"], returncode=0, stdout=b"not-valid-json{", stderr=b""
        )
        with patch("src.collectors.powershell_batch.subprocess.run", return_value=bad_json):
            assert run_powershell_batch({"q1": "1"}) is None

        # 4. Non-dict JSON root (e.g. list or null)
        null_json = subprocess.CompletedProcess(
            args=["powershell.exe"], returncode=0, stdout=b"null", stderr=b""
        )
        with patch("src.collectors.powershell_batch.subprocess.run", return_value=null_json):
            assert run_powershell_batch({"q1": "1"}) is None

        # 5. Empty query map -> zero subprocess spawned, returns empty context
        with patch("src.collectors.powershell_batch.subprocess.run") as mock_empty:
            empty_ctx = run_powershell_batch({})
        mock_empty.assert_not_called()
        assert empty_ctx is not None
        assert empty_ctx.results == {}

    def test_default_batch_queries_are_strictly_readonly_and_respect_flags(self) -> None:
        all_queries = get_default_batch_queries(include_battery=True, include_admin_queries=True)
        non_admin_no_batt = get_default_batch_queries(include_battery=False, include_admin_queries=False)

        assert "hardware_reliability_counters" in all_queries
        assert "hardware_tpm" in all_queries
        assert "hardware_secure_boot" in all_queries
        assert "hardware_battery_static" in all_queries
        assert "hardware_battery_full" in all_queries

        assert "hardware_reliability_counters" not in non_admin_no_batt
        assert "hardware_tpm" not in non_admin_no_batt
        assert "hardware_secure_boot" not in non_admin_no_batt
        assert "hardware_battery_static" not in non_admin_no_batt
        assert "hardware_battery_full" not in non_admin_no_batt

        # Core queries remain present and strictly read-only (zero network / write cmdlets)
        for key in (
            "memory_logon_tasks",
            "storage_partition_efi",
            "hardware_physical_disks",
            "hardware_thermal",
            "hardware_cpu_perf",
            "hardware_bios",
            "hardware_drivers",
            "power_stability_events",
            "os_windows_update_events",
            "os_cbs_events",
            "security_defender",
            "security_antivirus_products",
            "security_scheduled_tasks",
        ):
            assert key in non_admin_no_batt
            body = non_admin_no_batt[key].lower()
            for forbidden in (
                "invoke-webrequest",
                "invoke-restmethod",
                "net.webclient",
                "start-bitstransfer",
                "set-item",
                "remove-item",
                "new-item",
            ):
                assert forbidden not in body


class TestCollectorBatchWiring:
    def test_memory_startup_uses_batch_context_without_subprocess_and_handles_batch_error(self) -> None:
        from collections import namedtuple
        from src.collectors import memory_startup
        from src.models import MetricStatus, ModuleStatus

        FakeVM = namedtuple("FakeVM", ["total", "available", "percent", "used", "free"])
        FakeSwap = namedtuple("FakeSwap", ["total", "used", "free", "percent", "sin", "sout"])
        gb = 1024**3
        vm = FakeVM(8 * gb, 4 * gb, 50.0, 4 * gb, 4 * gb)
        swap = FakeSwap(4 * gb, 1 * gb, 3 * gb, 25.0, 0, 0)

        # 1. ok=True single-dict payload (PS 5.1 unwrapping) -> zero subprocess spawned
        ctx_ok = PowerShellBatchContext(
            results={
                "memory_logon_tasks": BatchQueryResult(
                    ok=True,
                    data={
                        "TaskName": "UserToolLogon",
                        "TaskPath": "\\",
                        "Author": "Contoso",
                        "State": "Ready",
                        "Execute": r"C:\Program Files\Contoso\tool.exe",
                    },
                    duration_ms=42,
                )
            }
        )
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json") as mock_ps,
        ):
            res_ok = memory_startup.collect_memory_startup(batch_context=ctx_ok)

        mock_ps.assert_not_called()
        logon_m = next(m for m in res_ok.metrics if m.name == "startup.logon_tasks.count")
        ui_items = next(m for m in res_ok.metrics if m.name == "startup.user_installed.items")
        assert logon_m.value == 1
        assert logon_m.status == MetricStatus.HEALTHY
        assert "Task:UserToolLogon" in str(ui_items.value)

        # 2. ok=False -> records permission_denied without spawning a retry subprocess
        ctx_err = PowerShellBatchContext(
            results={
                "memory_logon_tasks": BatchQueryResult(
                    ok=False,
                    error="PermissionDenied: Access is denied.",
                    duration_ms=15,
                )
            }
        )
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json") as mock_ps_err,
        ):
            res_err = memory_startup.collect_memory_startup(batch_context=ctx_err)

        mock_ps_err.assert_not_called()
        assert res_err.status == ModuleStatus.PARTIAL
        logon_err_m = next(m for m in res_err.metrics if m.name == "startup.logon_tasks.count")
        assert logon_err_m.status == MetricStatus.PERMISSION_DENIED

        # 3. Missing key -> falls back transparently to standalone run_powershell_json
        empty_ctx = PowerShellBatchContext(results={})
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json", return_value=([], None)) as mock_ps_fb,
        ):
            memory_startup.collect_memory_startup(batch_context=empty_ctx)

        assert mock_ps_fb.call_count == 1

    def test_storage_hygiene_uses_batch_context_without_subprocess_and_handles_error(self) -> None:
        from src.collectors import storage_hygiene
        from src.models import Metric, MetricStatus

        ctx_ok = PowerShellBatchContext(
            results={
                "storage_partition_efi": BatchQueryResult(
                    ok=True,
                    data={
                        "Disks": [{"Number": 0, "PartitionStyle": "GPT", "IsSystem": True, "IsBoot": True}],
                        "EfiPartitions": [
                            {
                                "DiskNumber": 0,
                                "PartitionNumber": 1,
                                "Size": 100 * 1024 * 1024,
                                "DriveLetter": 0,
                                "AccessPaths": [r"\\?\Volume{11111111-2222-3333-4444-555555555555}\\"],
                            }
                        ],
                        "EfiError": None,
                    },
                    duration_ms=55,
                )
            }
        )
        with (
            patch("src.collectors.storage_hygiene._collect_volumes", return_value=([], [], [])),
            patch("src.collectors.storage_hygiene._collect_windows_old", return_value=([], [])),
            patch(
                "src.collectors.storage_hygiene._collect_storage_sense",
                return_value=Metric("storage.storage_sense.enabled", True, "bool", MetricStatus.HEALTHY, "winreg"),
            ),
            patch("src.collectors.storage_hygiene._collect_culprit_targets", return_value=[]),
            patch("src.collectors.storage_hygiene._get_volume_free_bytes", return_value=(64 * 1024 * 1024, 0)),
            patch("src.collectors.storage_hygiene.run_powershell_json") as mock_ps,
        ):
            res_ok = storage_hygiene.collect_storage_hygiene(batch_context=ctx_ok)

        mock_ps.assert_not_called()
        style = next(m for m in res_ok.metrics if m.name == "storage.system_disk.partition_style")
        efi = next(m for m in res_ok.metrics if m.name == "storage.efi_partition.free_mb")
        assert style.value == "GPT"
        assert efi.value == 64.0

        # ok=False -> no retry subprocess
        ctx_err = PowerShellBatchContext(
            results={
                "storage_partition_efi": BatchQueryResult(
                    ok=False,
                    error="PermissionDenied: Access denied",
                    duration_ms=10,
                )
            }
        )
        with (
            patch("src.collectors.storage_hygiene._collect_volumes", return_value=([], [], [])),
            patch("src.collectors.storage_hygiene._collect_windows_old", return_value=([], [])),
            patch(
                "src.collectors.storage_hygiene._collect_storage_sense",
                return_value=Metric("storage.storage_sense.enabled", True, "bool", MetricStatus.HEALTHY, "winreg"),
            ),
            patch("src.collectors.storage_hygiene._collect_culprit_targets", return_value=[]),
            patch("src.collectors.storage_hygiene.run_powershell_json") as mock_ps_err,
        ):
            res_err = storage_hygiene.collect_storage_hygiene(batch_context=ctx_err)

        mock_ps_err.assert_not_called()
        style_err = next(m for m in res_err.metrics if m.name == "storage.system_disk.partition_style")
        assert style_err.status == MetricStatus.PERMISSION_DENIED

    def test_hardware_smart_uses_batch_context_without_subprocess_and_isolates_query_errors(self) -> None:
        from collections import namedtuple
        from src.collectors import hardware_smart
        from src.models import MetricStatus

        FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])
        ctx = PowerShellBatchContext(
            results={
                "hardware_physical_disks": BatchQueryResult(
                    ok=True,
                    data={"DeviceId": "0", "FriendlyName": "NVMe SSD", "HealthStatus": "Healthy"},
                    duration_ms=40,
                ),
                "hardware_battery_static": BatchQueryResult(
                    ok=True,
                    data=[{"InstanceName": "ACPI\\PNP0C0A\\0", "DesignedCapacity": 50000}],
                    duration_ms=20,
                ),
                "hardware_battery_full": BatchQueryResult(
                    ok=True,
                    data=[{"InstanceName": "ACPI\\PNP0C0A\\0", "FullChargedCapacity": 45000}],
                    duration_ms=20,
                ),
                "hardware_thermal": BatchQueryResult(
                    ok=False,
                    error="NotImplemented: Not supported",
                    duration_ms=12,
                ),
                "hardware_cpu_perf": BatchQueryResult(
                    ok=True,
                    data={
                        "PercentProcessorPerformance": 90,
                        "PercentofMaximumFrequency": 80,
                        "PercentProcessorTime": 15,
                    },
                    duration_ms=25,
                ),
                "hardware_bios": BatchQueryResult(
                    ok=True,
                    data={"SMBIOSBIOSVersion": "V2.0", "Manufacturer": "AMI"},
                    duration_ms=18,
                ),
                "hardware_drivers": BatchQueryResult(
                    ok=True,
                    data=[
                        {"DeviceClass": "Display", "DeviceName": "AMD Radeon Graphics", "DriverVersion": "31.0.1.0"},
                        {"DeviceClass": "Net", "DeviceName": "Intel Wi-Fi 6 AX200", "DriverVersion": "23.40.0.4"},
                        {"DeviceClass": "MEDIA", "DeviceName": "Realtek Audio", "DriverVersion": "6.0.9500.1"},
                    ],
                    duration_ms=90,
                ),
            }
        )

        with (
            patch("src.collectors.hardware_smart.is_admin", return_value=False),
            patch(
                "src.collectors.hardware_smart.psutil.sensors_battery",
                return_value=FakeBattery(percent=80.0, secsleft=3600, power_plugged=True),
            ),
            patch("src.collectors.hardware_smart.run_powershell_json") as mock_ps,
            patch("src.collectors.hardware_smart._fetch_hardware_cim_batch") as mock_legacy_batch,
        ):
            res = hardware_smart.collect_hardware_smart(batch_context=ctx)

        mock_ps.assert_not_called()
        mock_legacy_batch.assert_not_called()
        by_name = {m.name: m for m in res.metrics}
        assert by_name["hardware.disk.0.health_status"].value == "Healthy"
        assert by_name["hardware.battery.health_percent"].value == 90.0
        assert by_name["hardware.thermal.max_celsius"].status == MetricStatus.UNSUPPORTED
        assert by_name["hardware.cpu.performance_percent"].value == 90
        assert by_name["hardware.bios.version"].value == "V2.0"
        assert by_name["hardware.driver.gpu.version"].value == "31.0.1.0"
        assert by_name["hardware.driver.wifi.version"].value == "23.40.0.4"
        assert by_name["hardware.driver.audio.version"].value == "6.0.9500.1"
        assert by_name["hardware.tpm.ready"].status == MetricStatus.PERMISSION_DENIED

    def test_power_stability_uses_batch_context_without_powershell_subprocess(self) -> None:
        from src.collectors import power_stability
        from src.models import MetricStatus

        ctx_ok = PowerShellBatchContext(
            results={
                "power_stability_events": BatchQueryResult(
                    ok=True,
                    data={
                        "Events": [
                            {
                                "Provider": "Microsoft-Windows-Kernel-Power",
                                "Id": 41,
                                "Level": 1,
                                "TimeUtc": "2026-12-27T10:00:00Z",
                            }
                        ],
                        "LastBootType": 0,
                    },
                    duration_ms=75,
                )
            }
        )
        with (
            patch("src.collectors.power_stability._collect_power_config", return_value=([], [], [])),
            patch("src.collectors.power_stability.run_powershell_json") as mock_ps,
        ):
            res_ok = power_stability.collect_power_stability(batch_context=ctx_ok)

        mock_ps.assert_not_called()
        by_name = {m.name: m for m in res_ok.metrics}
        assert by_name["power.last_boot.type"].value == "full_restart"
        assert by_name["stability.unexpected_shutdowns.7d"].value == 1
        assert by_name["stability.whea_errors.7d"].value == 0

        ctx_err = PowerShellBatchContext(
            results={
                "power_stability_events": BatchQueryResult(
                    ok=False,
                    error="UnauthorizedAccess: Attempted to perform an unauthorized operation.",
                    duration_ms=10,
                )
            }
        )
        with (
            patch("src.collectors.power_stability._collect_power_config", return_value=([], [], [])),
            patch("src.collectors.power_stability.run_powershell_json") as mock_ps_err,
        ):
            res_err = power_stability.collect_power_stability(batch_context=ctx_err)

        mock_ps_err.assert_not_called()
        whea = next(m for m in res_err.metrics if m.name == "stability.whea_errors.7d")
        assert whea.status == MetricStatus.PERMISSION_DENIED

    def test_os_servicing_uses_batch_context_preserving_win11_label_and_wu_transient_filtering(self) -> None:
        from datetime import datetime, timezone
        from src.collectors import os_servicing
        from src.models import MetricStatus

        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        ctx = PowerShellBatchContext(
            results={
                "os_windows_update_events": BatchQueryResult(
                    ok=True,
                    data=[
                        {
                            "Provider": "Microsoft-Windows-WindowsUpdateClient",
                            "Id": 20,
                            "TimeUtc": "2026-12-27T08:00:00Z",
                            "Title": "Store App Update",
                            "ErrorCode": "0x80073D02",
                        },
                        {
                            "Provider": "Microsoft-Windows-WindowsUpdateClient",
                            "Id": 20,
                            "TimeUtc": "2026-12-27T09:00:00Z",
                            "Title": "Concurrent Update",
                            "ErrorCode": "0x80240016",
                        },
                    ],
                    duration_ms=60,
                ),
                "os_cbs_events": BatchQueryResult(
                    ok=True,
                    data=[],
                    duration_ms=30,
                ),
            }
        )
        with (
            patch(
                "src.collectors.os_servicing._read_os_version_info",
                return_value=("Windows 11 Pro 26H2 (Build 26300.1)", MetricStatus.HEALTHY, ""),
            ),
            patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.os_servicing.run_powershell_json") as mock_ps,
        ):
            res = os_servicing.collect_os_servicing(now_utc=now, batch_context=ctx)

        mock_ps.assert_not_called()
        by_name = {m.name: m for m in res.metrics}
        assert by_name["servicing.os.version"].value == "Windows 11 Pro 26H2 (Build 26300.1)"
        assert by_name["servicing.windows_update_transient.7d"].value == 2
        assert by_name["servicing.windows_update_failures.7d"].value == 0
        assert by_name["servicing.windows_update_failures.7d"].status == MetricStatus.HEALTHY
        assert by_name["servicing.cbs_errors.7d"].value == 0

    def test_security_tasks_uses_batch_context_including_third_party_av_without_subprocess(self) -> None:
        from src.collectors import security_tasks
        from src.models import MetricStatus

        ctx = PowerShellBatchContext(
            results={
                "security_defender": BatchQueryResult(
                    ok=True,
                    data={"RealTimeProtectionEnabled": False, "IsTamperProtected": True},
                    duration_ms=35,
                ),
                "security_antivirus_products": BatchQueryResult(
                    ok=True,
                    data={"displayName": "Bitdefender Antivirus", "productState": 0x41000},
                    duration_ms=15,
                ),
                "security_scheduled_tasks": BatchQueryResult(
                    ok=True,
                    data=[
                        {
                            "TaskName": "VendorSync",
                            "TaskPath": "\\Vendor\\",
                            "Author": "Vendor",
                            "State": "Ready",
                            "Actions": [
                                {"CimClassName": "MSFT_TaskComHandlerAction", "ClassId": "{1234}"}
                            ],
                        }
                    ],
                    duration_ms=50,
                ),
            }
        )
        with patch("src.collectors.security_tasks.run_powershell_json") as mock_ps:
            res = security_tasks.collect_security_tasks(batch_context=ctx)

        mock_ps.assert_not_called()
        by_name = {m.name: m for m in res.metrics}
        assert by_name["security.defender.realtime_protection"].value is False
        assert by_name["security.defender.realtime_protection"].status == MetricStatus.HEALTHY
        assert "Bitdefender Antivirus" in by_name["security.defender.realtime_protection"].reason
        assert by_name["security.tasks.non_ms_audited"].value == 1
        assert by_name["security.tasks.non_executable_action"].value == 1


class TestMainBatchOrchestration:
    def _full_batch_envelope(self) -> dict:
        return {
            "memory_logon_tasks": {
                "ok": True,
                "data": [{"TaskName": "OneDrive", "TaskPath": "\\", "Author": "Microsoft", "State": "Ready", "Execute": "OneDrive.exe"}],
                "error": None,
                "duration_ms": 95,
            },
            "storage_partition_efi": {
                "ok": True,
                "data": {
                    "Disks": [{"Number": 0, "PartitionStyle": "GPT", "IsSystem": True, "IsBoot": True}],
                    "EfiPartitions": [
                        {
                            "DiskNumber": 0,
                            "PartitionNumber": 1,
                            "Size": 100 * 1024 * 1024,
                            "DriveLetter": 0,
                            "AccessPaths": [r"\\?\Volume{11111111-2222-3333-4444-555555555555}\\"],
                        }
                    ],
                    "EfiError": None,
                },
                "error": None,
                "duration_ms": 110,
            },
            "hardware_physical_disks": {
                "ok": True,
                "data": [{"DeviceId": "0", "FriendlyName": "NVMe SSD", "HealthStatus": "Healthy"}],
                "error": None,
                "duration_ms": 50,
            },
            "hardware_battery_static": {
                "ok": True,
                "data": [{"InstanceName": "ACPI\\PNP0C0A\\0", "DesignedCapacity": 50000}],
                "error": None,
                "duration_ms": 20,
            },
            "hardware_battery_full": {
                "ok": True,
                "data": [{"InstanceName": "ACPI\\PNP0C0A\\0", "FullChargedCapacity": 48000}],
                "error": None,
                "duration_ms": 18,
            },
            "hardware_thermal": {
                "ok": False,
                "data": None,
                "error": "NotImplemented: Not supported",
                "duration_ms": 12,
            },
            "hardware_cpu_perf": {
                "ok": True,
                "data": {
                    "PercentProcessorPerformance": 88,
                    "PercentofMaximumFrequency": 75,
                    "PercentProcessorTime": 10,
                },
                "error": None,
                "duration_ms": 25,
            },
            "hardware_bios": {
                "ok": True,
                "data": {"SMBIOSBIOSVersion": "V1.2", "Manufacturer": "AMI"},
                "error": None,
                "duration_ms": 15,
            },
            "hardware_drivers": {
                "ok": True,
                "data": [
                    {"DeviceClass": "Display", "DeviceName": "AMD Radeon Graphics", "DriverVersion": "31.0.1.0"},
                    {"DeviceClass": "Net", "DeviceName": "Realtek Wi-Fi 6", "DriverVersion": "2024.1.0.1"},
                    {"DeviceClass": "MEDIA", "DeviceName": "Realtek Audio", "DriverVersion": "6.0.1.1"},
                ],
                "error": None,
                "duration_ms": 130,
            },
            "power_stability_events": {
                "ok": True,
                "data": {"Events": [], "LastBootType": 0},
                "error": None,
                "duration_ms": 80,
            },
            "os_windows_update_events": {
                "ok": True,
                "data": [],
                "error": None,
                "duration_ms": 70,
            },
            "os_cbs_events": {
                "ok": True,
                "data": [],
                "error": None,
                "duration_ms": 40,
            },
            "security_defender": {
                "ok": True,
                "data": {"RealTimeProtectionEnabled": True, "IsTamperProtected": True},
                "error": None,
                "duration_ms": 35,
            },
            "security_antivirus_products": {
                "ok": True,
                "data": [],
                "error": None,
                "duration_ms": 14,
            },
            "security_scheduled_tasks": {
                "ok": True,
                "data": [],
                "error": None,
                "duration_ms": 22,
            },
        }

    def test_cli_run_invokes_powershell_subprocess_at_most_once_for_all_six_collectors(
        self, tmp_path: Path
    ) -> None:
        from collections import namedtuple
        from contextlib import ExitStack
        from src.main import main
        from src.models import Metric, MetricStatus

        FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])
        FakeVM = namedtuple("FakeVM", ["total", "available", "percent", "used", "free"])
        FakeSwap = namedtuple("FakeSwap", ["total", "used", "free", "percent", "sin", "sout"])
        gb = 1024**3
        envelope = self._full_batch_envelope()

        data_dir = tmp_path / "data"
        with ExitStack() as stack:
            mock_batch_ps = stack.enter_context(
                patch(
                    "src.collectors.powershell_batch._run_bounded_process",
                    return_value=(0, json.dumps(envelope).encode("utf-8"), b"", None),
                )
            )
            mock_standalone_ps = stack.enter_context(patch("src.collector_runner._run_bounded_process"))
            for p in (
                patch("src.main._is_running_as_admin", return_value=False),
                patch("src.collectors.hardware_smart.is_admin", return_value=False),
                patch("src.main.psutil.sensors_battery", return_value=FakeBattery(95.0, 3600, True)),
                patch("src.collectors.hardware_smart.psutil.sensors_battery", return_value=FakeBattery(95.0, 3600, True)),
                patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=FakeVM(8 * gb, 4 * gb, 50.0, 4 * gb, 4 * gb)),
                patch("src.collectors.memory_startup.psutil.swap_memory", return_value=FakeSwap(4 * gb, 1 * gb, 3 * gb, 25.0, 0, 0)),
                patch("src.collectors.memory_startup._read_run_key", return_value=([], MetricStatus.HEALTHY, "")),
                patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
                patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
                patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
                patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
                patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
                patch("src.collectors.storage_hygiene._collect_volumes", return_value=([Metric("storage.volume.c.free_gb", 80.0, "GB", MetricStatus.HEALTHY, "psutil")], [], [])),
                patch("src.collectors.storage_hygiene._collect_windows_old", return_value=([], [])),
                patch("src.collectors.storage_hygiene._collect_storage_sense", return_value=Metric("storage.storage_sense.enabled", True, "bool", MetricStatus.HEALTHY, "winreg")),
                patch("src.collectors.storage_hygiene._collect_culprit_targets", return_value=[]),
                patch("src.collectors.storage_hygiene._get_volume_free_bytes", return_value=(64 * 1024 * 1024, 0)),
                patch("src.collectors.power_stability._collect_power_config", return_value=([], [], [])),
                patch("src.collectors.os_servicing._read_os_version_info", return_value=("Windows 11 Pro 26H2 (Build 26300.1)", MetricStatus.HEALTHY, "")),
                patch("src.collectors.os_servicing._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
                patch("src.collectors.os_servicing._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            ):
                stack.enter_context(p)
            rc = main(["--run", "--force", "--data-dir", str(data_dir)])

        assert rc == 0
        # Exactly ONE batched PowerShell subprocess, ZERO standalone PowerShell subprocesses
        assert mock_batch_ps.call_count == 1
        mock_standalone_ps.assert_not_called()

        # Verify state.json and history snapshot recorded batch_timings cleanly without breaking schema
        state = json.loads((data_dir / "state.json").read_text(encoding="utf-8"))
        assert state["last_batch_timings"]["memory_logon_tasks"] == 95
        assert state["last_batch_timings"]["security_defender"] == 35

        hist_files = list((data_dir / "history").glob("snapshot_*.json"))
        assert len(hist_files) == 1
        snapshot = json.loads(hist_files[0].read_text(encoding="utf-8"))
        assert snapshot["schema_version"] == 1
        assert len(snapshot["collectors"]) == 6
        assert snapshot["batch_timings"]["storage_partition_efi"] == 110

    def test_run_collectors_skips_batch_for_custom_zero_arg_collectors(self) -> None:
        from src.main import run_collectors
        from src.models import CheckResult, ModuleStatus

        def custom_fn() -> CheckResult:
            return CheckResult(module="custom", status=ModuleStatus.OK)

        with patch("src.main.run_powershell_batch") as mock_batch:
            results = run_collectors([("custom", custom_fn)])

        mock_batch.assert_not_called()
        assert len(results) == 1
        assert results[0].status == ModuleStatus.OK


