from __future__ import annotations

import json
import subprocess
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from src.collector_runner import (
    is_access_denied_error,
    run_command_text,
    run_powershell_json,
    summarize_powershell_stderr,
)
from src.config import MAX_HISTORY_RUNS
from src.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    BlastRadius,
    CheckResult,
    Metric,
    MetricStatus,
    ModuleStatus,
    utc_now_iso,
)
from src.storage import (
    atomic_write_json,
    list_history_snapshots,
    load_baseline,
    load_state,
    read_json_safe,
    save_baseline,
    save_history_snapshot,
    save_state,
)


class TestModels:
    def test_str_enum_values_match_spec(self) -> None:
        assert [s.value for s in MetricStatus] == [
            "healthy",
            "warning",
            "critical",
            "unsupported",
            "unavailable",
            "permission_denied",
            "error",
        ]
        assert [s.value for s in ModuleStatus] == [
            "ok",
            "partial",
            "skipped_admin",
            "error",
        ]
        assert [c.value for c in AlertCategory] == ["health", "stability", "config"]
        assert [s.value for s in AlertSeverity] == ["info", "warning", "critical"]
        assert [b.value for b in BlastRadius] == [
            "safe",
            "needs_admin",
            "backup_first",
            "manual_review",
        ]

    def test_utc_now_iso_is_valid_utc_timestamp(self) -> None:
        ts = utc_now_iso()
        assert ts.endswith("Z")
        parsed = datetime.fromisoformat(ts)
        assert parsed.tzinfo is not None

    def test_check_result_serialization_and_defaults(self) -> None:
        metric = Metric(
            name="storage.volume.c.free_gb",
            value=42.5,
            unit="GB",
            status=MetricStatus.HEALTHY,
            source="psutil",
        )
        alert = Alert(
            alert_id="storage.c_low_space",
            category=AlertCategory.HEALTH,
            severity=AlertSeverity.WARNING,
            summary="Low free space on C:",
            evidence="18.2 GB free (< 25.0 GB threshold)",
            confidence="high",
            fix_hint="ms-settings:storagesense",
            blast_radius=BlastRadius.SAFE,
            dedup_key="storage.c_low_space",
        )
        result = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            duration_ms=125,
            requires_admin=False,
            metrics=[metric],
            alerts=[alert],
            errors=[],
        )

        payload = result.to_dict()
        assert payload["module"] == "storage_hygiene"
        assert payload["status"] == "ok"
        assert payload["schema_version"] == 1
        assert payload["duration_ms"] == 125
        assert payload["requires_admin"] is False
        assert payload["collected_at"].endswith("Z")
        assert payload["metrics"][0]["status"] == "healthy"
        assert payload["alerts"][0]["category"] == "health"
        assert payload["alerts"][0]["severity"] == "warning"
        assert payload["alerts"][0]["blast_radius"] == "safe"
        # Must be cleanly JSON-serializable
        round_tripped = json.loads(json.dumps(payload))
        assert round_tripped == payload

    def test_invalid_enum_or_confidence_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            Metric(
                name="test.metric",
                value=1,
                unit="count",
                status="not_a_status",  # type: ignore[arg-type]
                source="test",
            )
        with pytest.raises(ValueError):
            Alert(
                alert_id="test.alert",
                category=AlertCategory.CONFIG,
                severity=AlertSeverity.INFO,
                summary="s",
                evidence="e",
                confidence="certain",
                fix_hint="none",
                blast_radius=BlastRadius.SAFE,
                dedup_key="test.alert",
            )


class TestCollectorRunner:
    def test_uses_argument_list_without_shell(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=b'{"Number": 0, "PartitionStyle": "GPT"}',
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed) as mock_run:
            data, error = run_powershell_json("Get-Disk | ConvertTo-Json", expect_list=False)

        assert error is None
        assert data == {"Number": 0, "PartitionStyle": "GPT"}
        call_args, call_kwargs = mock_run.call_args
        cmd = call_args[0]
        assert isinstance(cmd, list)
        assert Path(cmd[0]).is_absolute()
        assert cmd[0].lower().endswith(r"\windowspowershell\v1.0\powershell.exe")
        assert cmd[1:4] == ["-NoProfile", "-NonInteractive", "-Command"]
        assert call_kwargs.get("shell", False) is False

    def test_normalizes_single_dict_to_list_when_expect_list_true(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=b'{"Number": 0, "PartitionStyle": "GPT"}',
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-Disk | ConvertTo-Json", expect_list=True)

        assert error is None
        assert data == [{"Number": 0, "PartitionStyle": "GPT"}]

    def test_preserves_json_array_when_expect_list_true(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=b'[{"Number": 0}, {"Number": 1}]',
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-Disk | ConvertTo-Json", expect_list=True)

        assert error is None
        assert data == [{"Number": 0}, {"Number": 1}]

    def test_handles_empty_and_null_output(self) -> None:
        empty_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"   \r\n", stderr=b"")
        null_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"null", stderr=b"")

        with patch("src.collector_runner.subprocess.run", return_value=empty_proc):
            assert run_powershell_json("cmd", expect_list=True) == ([], None)
            data, err = run_powershell_json("cmd", expect_list=False)
            assert data is None
            assert err == "empty_output"

        with patch("src.collector_runner.subprocess.run", return_value=null_proc):
            assert run_powershell_json("cmd", expect_list=True) == ([], None)

    def test_handles_timeout_without_crashing(self) -> None:
        with patch(
            "src.collector_runner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["powershell"], timeout=5),
        ):
            data, error = run_powershell_json("Start-Sleep 30", timeout=5)

        assert data is None
        assert error is not None
        assert error.startswith("timeout:")

    def test_handles_malformed_json_without_crashing(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"{not valid json",
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-Disk", expect_list=True)

        assert data is None
        assert error is not None
        assert error.startswith("invalid_json:")

    def test_enforces_output_size_cap(self) -> None:
        oversized = b"[" + (b'{"a":1},' * 200) + b'{"a":1}]'
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=oversized, stderr=b"")
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-Disk", expect_list=True, max_output_bytes=100)

        assert data is None
        assert error is not None
        assert error.startswith("output_exceeded_limit:")

    def test_reports_nonzero_exit_code_with_stderr(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=1,
            stdout=b"",
            stderr=b"Access is denied.",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-Disk")

        assert data is None
        assert error is not None
        assert "exit_code_1" in error
        assert "Access is denied." in error

    def test_sanitizes_verbose_powershell_stderr_clutter(self) -> None:
        verbose_stderr = (
            'Exception calling "ProcessRecord" with "1" argument(s): '
            '"Access to a CIM resource was not available to the client."\r\n'
            "At line:251 char:5\r\n"
            "+     $__cmdletization_objectModelWrapper.ProcessRecord($__cmdletizatio ...\r\n"
            "+     ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n"
            "    + CategoryInfo          : PermissionDenied: (MSFT_Disk:ROOT/Microsoft/...) [Get-Disk], CimException\r\n"
            "    + FullyQualifiedErrorId : Windows System Error 5,Get-Disk\r\n"
        )
        summary = summarize_powershell_stderr(verbose_stderr)
        assert "\n" not in summary
        assert "\r" not in summary
        assert "At line:" not in summary
        assert "CategoryInfo" not in summary
        assert "FullyQualifiedErrorId" not in summary
        assert "Access to a CIM resource was not available to the client." in summary
        assert is_access_denied_error(summary) is True
        assert is_access_denied_error("exit_code_1:Get-WinEvent : Attempted to perform an unauthorized operation.") is True
        assert is_access_denied_error("Unable to set proper privileges. Access was denied.") is True

    def test_run_command_text_uses_argument_list_and_caps_output(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powercfg", "/getactivescheme"],
            returncode=0,
            stdout=b"Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\r\n",
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed) as mock_run:
            text, err = run_command_text(["powercfg", "/getactivescheme"])

        assert err is None
        assert text is not None
        assert "381b4222-f694-41f0-9685-ff5bb260df2e" in text
        assert mock_run.call_args.kwargs.get("shell", False) is False

    def test_prepends_error_action_preference_stop(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=b'{"ok": true}',
            stderr=b"",
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed) as mock_run:
            data, error = run_powershell_json("Get-Disk | ConvertTo-Json", expect_list=False)

        assert error is None
        assert data == {"ok": True}
        ps_script = mock_run.call_args.args[0][4]
        assert "$ErrorActionPreference = 'Stop';" in ps_script

    def test_exit_zero_with_empty_stdout_and_stderr_returns_error_not_empty_list(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=b"",
            stderr=(
                b'New-CimSession : Access to a CIM resource was not available to the client.\r\n'
                b"    + CategoryInfo          : PermissionDenied: (:) [New-CimSession], CimException\r\n"
                b"    + FullyQualifiedErrorId : Windows System Error 5,New-CimSession\r\n"
            ),
        )
        with patch("src.collector_runner.subprocess.run", return_value=completed):
            data, error = run_powershell_json("Get-PhysicalDisk | ConvertTo-Json", expect_list=True)

        assert data is None
        assert error is not None
        assert error.startswith("stderr_error:")
        assert is_access_denied_error(error) is True

    def test_non_english_stderr_preserves_locale_invariant_error_tokens(self) -> None:
        german_denied = (
            "Der Zugriff auf eine CIM-Ressource war für den Client nicht verfügbar.\r\n"
            "At line:1 char:1\r\n"
            "+ Get-Disk\r\n"
            "    + CategoryInfo          : PermissionDenied: (MSFT_Disk:ROOT/...) [Get-Disk], CimException\r\n"
            "    + FullyQualifiedErrorId : Windows System Error 5,Get-Disk\r\n"
        )
        summary = summarize_powershell_stderr(german_denied)
        assert "CategoryInfo" not in summary
        assert "FullyQualifiedErrorId" not in summary
        assert is_access_denied_error(summary) is True

        german_unsupported = (
            "Ungültige Klasse\r\n"
            "    + CategoryInfo          : MetadataError: (root\\wmi:MSAcpi:String) [Get-CimInstance], CimException\r\n"
            "    + FullyQualifiedErrorId : HRESULT 0x80041010,InvalidClass,Get-CimInstance\r\n"
        )
        unsup_summary = summarize_powershell_stderr(german_unsupported)
        assert "invalidclass" in unsup_summary.lower()

    def test_run_command_text_decodes_windows_oem_codepage(self) -> None:
        # "Höchstleistung" encoded in Windows OEM CP850 (ö = 0x94, invalid UTF-8)
        oem_bytes = "Energiesparplan-GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Höchstleistung)\r\n".encode("cp850")
        completed = subprocess.CompletedProcess(
            args=["powercfg", "/getactivescheme"],
            returncode=0,
            stdout=oem_bytes,
            stderr=b"",
        )
        with (
            patch("src.collector_runner._get_windows_oem_encoding", return_value="cp850"),
            patch("src.collector_runner.subprocess.run", return_value=completed),
        ):
            text, err = run_command_text(["powercfg", "/getactivescheme"])

        assert err is None
        assert text is not None
        assert "Höchstleistung" in text
        assert "\ufffd" not in text

    def test_bounded_subprocess_terminates_when_stdout_exceeds_limit(self) -> None:
        import sys

        # Infinite stdout stream: must terminate promptly via output_exceeded_limit, NOT timeout
        argv = [
            sys.executable,
            "-c",
            "import sys\nwhile True:\n    sys.stdout.buffer.write(b'A' * 8192)\n    sys.stdout.buffer.flush()\n",
        ]
        text, err = run_command_text(argv, timeout=3, max_output_bytes=4096)

        assert text is None
        assert err is not None
        assert err.startswith("output_exceeded_limit:")

    def test_bounded_process_passes_create_no_window_on_windows(self) -> None:
        import io
        from unittest.mock import MagicMock

        fake_proc = MagicMock()
        fake_proc.stdout = io.BytesIO(b"ok")
        fake_proc.stderr = io.BytesIO(b"")
        fake_proc.poll.return_value = 0
        fake_proc.wait.return_value = 0
        fake_proc.returncode = 0

        with patch("src.collector_runner.subprocess.Popen", return_value=fake_proc) as mock_popen:
            text, err = run_command_text(["powercfg", "/getactivescheme"])

        assert err is None
        assert text == "ok"
        expected_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        assert mock_popen.call_args.kwargs.get("creationflags") == expected_flags


class TestSharedUtilsAndConfig:
    def test_config_scan_depth_and_report_retention_defaults(self) -> None:
        from src.config import MAX_REPORT_FILES, MAX_SCAN_DEPTH

        assert MAX_SCAN_DEPTH == 6
        assert MAX_REPORT_FILES == 12

    def test_utils_shared_helpers_index_parse_admin_and_reparse(self, tmp_path: Path) -> None:
        from datetime import timezone
        from src.utils import (
            index_snapshot_metrics,
            is_reparse_or_symlink,
            is_running_as_admin,
            parse_iso_utc,
        )

        snap = {
            "collectors": [
                {"metrics": [{"name": "a.b", "value": 1}, {"name": "c.d", "value": True}]},
                {"metrics": [{"name": 123, "value": "ignored"}]},
            ]
        }
        indexed = index_snapshot_metrics(snap)
        assert set(indexed.keys()) == {"a.b", "c.d"}
        assert indexed["a.b"]["value"] == 1

        parsed = parse_iso_utc("2026-12-24T15:34:10Z")
        assert parsed is not None
        assert parsed.tzinfo == timezone.utc
        assert parsed.hour == 15
        assert parse_iso_utc("not-a-timestamp") is None
        assert parse_iso_utc(None) is None

        assert isinstance(is_running_as_admin(), bool)

        normal_file = tmp_path / "plain.txt"
        normal_file.write_text("hello", encoding="utf-8")
        assert is_reparse_or_symlink(normal_file) is False
        assert is_reparse_or_symlink(tmp_path / "missing.txt") is False


class TestStorage:
    def test_atomic_write_json_utf8_no_bom_and_no_leftover_tmp(self, tmp_path: Path) -> None:
        target = tmp_path / "sample.json"
        atomic_write_json(target, {"schema_version": 1, "ok": True})

        raw = target.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")
        assert json.loads(raw.decode("utf-8")) == {"schema_version": 1, "ok": True}
        assert list(tmp_path.glob("*.tmp")) == []

    def test_corrupt_json_moved_to_corrupt_bak_and_returns_fallback(self, tmp_path: Path) -> None:
        corrupt_file = tmp_path / "baseline.json"
        corrupt_file.write_text("{corrupt json!!!", encoding="utf-8")

        loaded, recovery = read_json_safe(corrupt_file, default={"fallback": True})

        assert loaded == {"fallback": True}
        assert recovery is not None
        assert "corrupt_json_recovered" in recovery
        assert not corrupt_file.exists()
        backups = list(tmp_path.glob("*.corrupt.bak"))
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == "{corrupt json!!!"

    def test_baseline_save_creates_prev_backup_before_replacing(self, tmp_path: Path) -> None:
        first = {"schema_version": 1, "run": "first"}
        second = {"schema_version": 1, "run": "second"}

        path1, prev1 = save_baseline(first, data_dir=tmp_path)
        assert path1 == tmp_path / "baseline.json"
        assert prev1 is None

        path2, prev2 = save_baseline(second, data_dir=tmp_path)
        assert path2 == tmp_path / "baseline.json"
        assert prev2 == tmp_path / "baseline.prev.json"

        current, err = load_baseline(data_dir=tmp_path)
        assert err is None
        assert current == second
        assert json.loads((tmp_path / "baseline.prev.json").read_text(encoding="utf-8")) == first

    def test_state_load_and_save_recovers_corrupt_state(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        state_path.write_text("not-json", encoding="utf-8")

        state, recovery = load_state(data_dir=tmp_path)
        assert recovery is not None
        assert state["schema_version"] == 1
        assert len(list(tmp_path.glob("*.corrupt.bak"))) == 1

        save_state({"schema_version": 1, "last_run": "2026-12-24T00:00:00Z"}, data_dir=tmp_path)
        reloaded, err = load_state(data_dir=tmp_path)
        assert err is None
        assert reloaded["last_run"] == "2026-12-24T00:00:00Z"

    def test_rolling_history_retains_max_runs(self, tmp_path: Path) -> None:
        for i in range(MAX_HISTORY_RUNS + 3):
            save_history_snapshot({"schema_version": 1, "seq": i}, data_dir=tmp_path)

        files = list_history_snapshots(data_dir=tmp_path)
        assert len(files) == MAX_HISTORY_RUNS
        seqs = [json.loads(f.read_text(encoding="utf-8"))["seq"] for f in files]
        assert seqs == list(range(3, MAX_HISTORY_RUNS + 3))

    def test_read_json_safe_does_not_quarantine_on_transient_oserror_or_readonly(
        self, tmp_path: Path
    ) -> None:
        valid_file = tmp_path / "baseline.json"
        valid_file.write_text('{"schema_version": 1}', encoding="utf-8")

        with patch.object(Path, "read_text", side_effect=PermissionError("AV lock")):
            data, err = read_json_safe(valid_file, default=None)

        assert data is None
        assert err is not None
        assert "read_error" in err
        assert valid_file.exists()
        assert list(tmp_path.glob("*.corrupt.bak")) == []

        corrupt_file = tmp_path / "corrupt.json"
        corrupt_file.write_text("{broken", encoding="utf-8")
        ro_data, ro_err = read_json_safe(corrupt_file, default={"fallback": 1}, read_only=True)
        assert ro_data == {"fallback": 1}
        assert ro_err is not None
        assert corrupt_file.exists()
        assert list(tmp_path.glob("*.corrupt.bak")) == []

    def test_load_state_recovers_when_alerts_field_is_null(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        state_path.write_text('{"schema_version": 1, "alerts": null}', encoding="utf-8")

        state, recovery = load_state(data_dir=tmp_path)
        assert recovery is not None
        assert isinstance(state["alerts"], dict)
        assert state["alerts"] == {}
        assert len(list(tmp_path.glob("*.corrupt.bak"))) == 1


class TestCanonicalSystem32Executables:
    def test_system32_helpers_derive_canonical_paths_from_get_system_directory_w(self) -> None:
        from unittest.mock import MagicMock

        from src.utils import get_powercfg_exe, get_powershell_exe, get_windows_system32_dir

        fake_sys32 = r"D:\CustomWin\System32"

        def _fake_get_sys_dir(buf, size):
            buf.value = fake_sys32
            return len(fake_sys32)

        fake_kernel32 = MagicMock()
        fake_kernel32.GetSystemDirectoryW.side_effect = _fake_get_sys_dir

        with patch("src.utils.ctypes.windll", create=True) as mock_windll:
            mock_windll.kernel32 = fake_kernel32
            assert get_windows_system32_dir() == Path(fake_sys32)
            assert get_powershell_exe() == str(
                Path(fake_sys32) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            )
            assert get_powercfg_exe() == str(Path(fake_sys32) / "powercfg.exe")

        # Fallback rejects UNC/relative SystemRoot env overrides
        with (
            patch("src.utils.ctypes.windll", create=True) as mock_windll_fail,
            patch.dict("os.environ", {"SystemRoot": r"\\evil\share", "SYSTEMROOT": r"relative\win"}, clear=False),
        ):
            mock_windll_fail.kernel32.GetSystemDirectoryW.side_effect = OSError("unavailable")
            assert get_windows_system32_dir() == Path(r"C:\Windows\System32")

    def test_all_subprocess_callers_use_canonical_system32_paths_not_bare_names(self) -> None:
        from src.collectors.hardware_smart import _collect_battery_via_powercfg
        from src.collectors.power_stability import _collect_power_config
        from src.notifier import send_windows_toast
        from src.remediation import _read_current_pcie_aspm_ac, _set_pcie_aspm_ac
        from src.utils import get_powercfg_exe, get_powershell_exe

        expected_ps = get_powershell_exe()
        expected_pcfg = get_powercfg_exe()
        assert Path(expected_ps).is_absolute()
        assert Path(expected_pcfg).is_absolute()

        # 1. collector_runner.run_powershell_json
        completed_ps = subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"ok": true}', stderr=b"")
        with patch("src.collector_runner.subprocess.run", return_value=completed_ps) as mock_ps_run:
            run_powershell_json("Get-Date | ConvertTo-Json", expect_list=False)
        assert mock_ps_run.call_args.args[0][0] == expected_ps

        # 2. hardware_smart._collect_battery_via_powercfg
        with patch("src.collectors.hardware_smart.run_command_text", return_value=(None, "err")) as mock_hw:
            _collect_battery_via_powercfg()
        assert mock_hw.call_args.args[0][0] == expected_pcfg

        # 3. power_stability._collect_power_config (both powercfg calls)
        with (
            patch("src.collectors.power_stability.run_command_text", return_value=("", None)) as mock_pwr,
            patch("src.collectors.power_stability._read_fast_startup", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            _collect_power_config()
        assert mock_pwr.call_count == 2
        for call in mock_pwr.call_args_list:
            assert call.args[0][0] == expected_pcfg

        # 4. remediation._read_current_pcie_aspm_ac and _set_pcie_aspm_ac
        with patch("src.remediation.run_command_text", return_value=("", None)) as mock_rem:
            _read_current_pcie_aspm_ac()
            _set_pcie_aspm_ac("off")
        assert mock_rem.call_count == 3
        for call in mock_rem.call_args_list:
            assert call.args[0][0] == expected_pcfg

        # 5. notifier.send_windows_toast ignores hijacked SystemRoot env var
        issue_analysis = {
            "active_alerts": [{"severity": "critical", "summary": "Test issue"}],
            "config_drift": [],
            "new_startup_items": [],
        }
        completed_toast = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b"")
        with (
            patch.dict("os.environ", {"SystemRoot": r"\\evil\share", "SYSTEMROOT": r"\\evil\share"}, clear=False),
            patch("src.notifier.subprocess.run", return_value=completed_toast) as mock_toast,
        ):
            assert send_windows_toast(issue_analysis, "report.html") is True
        assert mock_toast.call_args.args[0][0] == expected_ps
