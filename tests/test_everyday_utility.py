from __future__ import annotations

import json
import os
import stat
import subprocess
import time
from collections import namedtuple
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil
import pytest

from src.analyzer import analyze_snapshot
from src.main import main
from src.models import CheckResult, Metric, MetricStatus, ModuleStatus

FakeVirtualMemory = namedtuple("FakeVirtualMemory", ["total", "available", "percent", "used", "free"])
FakeMemInfo = namedtuple("FakeMemInfo", ["rss", "vms"])
FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])
FakeDiskUsage = namedtuple("FakeDiskUsage", ["total", "used", "free", "percent"])

GB = 1024**3
MB = 1024**2


class _FakeProc:
    def __init__(
        self,
        pid: int,
        name: str,
        rss_mb: float,
        cpu_pct: float,
        *,
        raise_on_cpu: Exception | None = None,
        raise_on_info: Exception | None = None,
    ) -> None:
        self.pid = pid
        self._name = name
        self._rss = int(rss_mb * MB)
        self._cpu = cpu_pct
        self._raise_on_cpu = raise_on_cpu
        self._raise_on_info = raise_on_info
        self._primed = False
        self.info = {"pid": pid, "name": name, "memory_info": FakeMemInfo(self._rss, self._rss)}

    def cpu_percent(self, interval: float | None = None) -> float:
        if self._raise_on_cpu is not None:
            raise self._raise_on_cpu
        if not self._primed:
            self._primed = True
            return 0.0
        return self._cpu

    def memory_info(self) -> FakeMemInfo:
        if self._raise_on_info is not None:
            raise self._raise_on_info
        return FakeMemInfo(self._rss, self._rss)

    def name(self) -> str:
        if self._raise_on_info is not None:
            raise self._raise_on_info
        return self._name


class TestWhySlowMode:
    def test_aggregates_ram_and_cpu_handles_access_denied_and_unplugged_battery(self) -> None:
        from src.why_slow import collect_why_slow, format_why_slow_report

        procs = [
            _FakeProc(101, "msedge.exe", 600.0, 24.0),
            _FakeProc(102, "msedge.exe", 420.0, 16.0),
            _FakeProc(103, "python.exe", 300.0, 40.0),
            _FakeProc(104, "System", 50.0, 0.0, raise_on_cpu=psutil.AccessDenied(104)),
            _FakeProc(105, "gone.exe", 10.0, 0.0, raise_on_cpu=psutil.NoSuchProcess(105)),
        ]
        vm = FakeVirtualMemory(total=8 * GB, available=1 * GB, percent=87.5, used=7 * GB, free=1 * GB)
        unplugged = FakeBattery(percent=42.0, secsleft=5400, power_plugged=False)
        recent_events = [
            {"Provider": "amdkmdag", "Id": 4101, "Level": 3, "TimeUtc": "2026-12-24T15:00:00Z"},
            {"Provider": "stornvme", "Id": 129, "Level": 3, "TimeUtc": "2026-12-24T15:05:00Z"},
        ]

        with (
            patch("src.why_slow.psutil.virtual_memory", return_value=vm),
            patch("src.why_slow.psutil.process_iter", return_value=procs),
            patch("src.why_slow.psutil.cpu_count", return_value=4),
            patch("src.why_slow.psutil.sensors_battery", return_value=unplugged),
            patch("src.why_slow.time.sleep"),
            patch("src.why_slow.run_powershell_json", return_value=(recent_events, None)) as mock_ps,
        ):
            data = collect_why_slow(sample_seconds=0.8)

        # RAM aggregation combines both msedge.exe processes into 1020 MB (2 procs)
        top_ram = data["top_ram"]
        assert top_ram[0]["name"] == "msedge.exe"
        assert top_ram[0]["count"] == 2
        assert abs(top_ram[0]["mb"] - 1020.0) < 1.0

        # CPU sampling measures real post-priming CPU %, never raw 0.0%
        top_cpu = data["top_cpu"]
        assert any(p["cpu_percent"] > 0 for p in top_cpu)

        # 30-min event query must NEVER pass unverified vendor providers in FilterHashtable
        ps_cmd = mock_ps.call_args.args[0]
        assert "ProviderName=" not in ps_cmd
        assert "Level=@(1,2,3)" in ps_cmd
        assert "Where-Object" in ps_cmd
        assert len(data["recent_events"]) == 2

        # Unplugged battery drain section populated
        assert data["battery"] is not None
        assert data["battery"]["unplugged"] is True
        assert data["battery"]["percent"] == 42.0

        report = format_why_slow_report(data)
        lines = [line for line in report.splitlines() if line.strip()]
        assert 5 <= len(lines) <= 22
        assert "msedge.exe" in report
        assert "42%" in report or "42.0%" in report

    def test_desktop_no_battery_skips_battery_section_cleanly(self, capsys: pytest.CaptureFixture[str]) -> None:
        from src.why_slow import collect_why_slow, format_why_slow_report

        vm = FakeVirtualMemory(total=16 * GB, available=10 * GB, percent=37.5, used=6 * GB, free=10 * GB)
        procs = [_FakeProc(1, "explorer.exe", 120.0, 4.0)]

        with (
            patch("src.why_slow.psutil.virtual_memory", return_value=vm),
            patch("src.why_slow.psutil.process_iter", return_value=procs),
            patch("src.why_slow.psutil.cpu_count", return_value=8),
            patch("src.why_slow.psutil.sensors_battery", return_value=None),
            patch("src.why_slow.time.sleep"),
            patch("src.why_slow.run_powershell_json", return_value=([], None)),
        ):
            data = collect_why_slow(sample_seconds=0.1)
            report = format_why_slow_report(data)

        assert data["battery"] is None
        assert "Battery Drain" not in report

        with patch("src.main.collect_why_slow", return_value=data):
            rc = main(["--why-slow"])
        assert rc == 0
        assert "explorer.exe" in capsys.readouterr().out


class TestFixSafeMode:
    def _baseline_with_safe_settings(self) -> dict:
        return {
            "schema_version": 1,
            "collected_at": "2026-12-24T10:00:00Z",
            "mode": "init",
            "collectors": [
                {
                    "module": "power_stability",
                    "status": "ok",
                    "metrics": [
                        {"name": "power.fast_startup.enabled", "value": False, "unit": "bool", "status": "healthy", "source": "winreg", "reason": ""},
                        {"name": "power.pcie_aspm.ac", "value": "off", "unit": "mode", "status": "healthy", "source": "powercfg", "reason": ""},
                        # Non-allowlisted settings MUST NEVER be touched
                        {"name": "security.defender.realtime_protection", "value": True, "unit": "bool", "status": "healthy", "source": "cim", "reason": ""},
                        {"name": "storage.windows_old.present", "value": False, "unit": "bool", "status": "healthy", "source": "fs", "reason": ""},
                    ],
                },
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "metrics": [
                        {"name": "startup.edge.background_mode", "value": False, "unit": "bool", "status": "healthy", "source": "winreg:edge_policy", "reason": ""},
                    ],
                },
            ],
        }

    def test_allowlist_enforcement_and_already_matching_message(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.remediation import SAFE_FIX_ALLOWLIST, plan_safe_fixes

        assert SAFE_FIX_ALLOWLIST == frozenset(
            {
                "power.fast_startup.enabled",
                "power.pcie_aspm.ac",
                "startup.edge.background_mode",
            }
        )
        baseline = self._baseline_with_safe_settings()
        current_drifted = {
            "power.fast_startup.enabled": True,
            "power.pcie_aspm.ac": "maximum",
            "startup.edge.background_mode": True,
            "security.defender.realtime_protection": False,
            "storage.windows_old.present": True,
        }
        actions = plan_safe_fixes(baseline, current_values=current_drifted)
        assert {a.metric for a in actions} == SAFE_FIX_ALLOWLIST

        # Missing baseline guides user to --init
        rc_missing = main(["--fix-safe", "--data-dir", str(tmp_path)])
        assert rc_missing == 0
        assert "--init" in capsys.readouterr().out

        # Matching baseline prints "All safe settings already match..."
        (tmp_path / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        current_matching = {
            "power.fast_startup.enabled": False,
            "power.pcie_aspm.ac": "off",
            "startup.edge.background_mode": False,
        }
        with patch("src.remediation.read_current_safe_settings", return_value=current_matching):
            rc_match = main(["--fix-safe", "--data-dir", str(tmp_path)])
        assert rc_match == 0
        assert "All safe settings already match your baseline. Nothing to fix." in capsys.readouterr().out

    def test_fix_safe_dry_run_default_no_and_non_admin_guard_and_verification(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.remediation import apply_safe_fixes, plan_safe_fixes, run_fix_safe_cli

        baseline = self._baseline_with_safe_settings()
        (tmp_path / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        current_drifted = {
            "power.fast_startup.enabled": True,
            "power.pcie_aspm.ac": "maximum",
            "startup.edge.background_mode": True,
        }

        # 1. --fix-safe --dry-run never prompts and never mutates
        with (
            patch("src.remediation.read_current_safe_settings", return_value=current_drifted),
            patch("src.remediation.apply_safe_fixes") as mock_apply,
        ):
            rc_dry = main(["--fix-safe", "--dry-run", "--data-dir", str(tmp_path)])
        assert rc_dry == 0
        mock_apply.assert_not_called()
        out_dry = capsys.readouterr().out
        assert "Fast Startup" in out_dry

        # 2. Default-No on empty Enter, EOFError, and KeyboardInterrupt
        for fake_input in (lambda _p: "", MagicMock(side_effect=EOFError), MagicMock(side_effect=KeyboardInterrupt)):
            with (
                patch("src.remediation.read_current_safe_settings", return_value=current_drifted),
                patch("src.remediation.apply_safe_fixes") as mock_apply2,
            ):
                rc_no = run_fix_safe_cli(tmp_path, dry_run=False, input_fn=fake_input)
            assert rc_no == 0
            mock_apply2.assert_not_called()

        # 3. Non-admin guard skips admin-only Fast Startup cleanly while applying non-admin fixes & verifying
        actions = plan_safe_fixes(baseline, current_values=current_drifted)
        with (
            patch("src.remediation._set_pcie_aspm_ac", return_value=(True, "")),
            patch("src.remediation._set_edge_background_mode", return_value=(True, "")),
            patch(
                "src.remediation.read_current_safe_settings",
                return_value={
                    "power.fast_startup.enabled": True,
                    "power.pcie_aspm.ac": "off",
                    "startup.edge.background_mode": False,
                },
            ),
        ):
            outcomes = apply_safe_fixes(actions, is_admin=False)

        by_metric = {o.metric: o for o in outcomes}
        assert "admin" in by_metric["power.fast_startup.enabled"].status.lower()
        assert by_metric["power.pcie_aspm.ac"].status == "Restored"
        assert by_metric["startup.edge.background_mode"].status == "Restored"


class TestCleanPreviewMode:
    def test_strict_allowlist_rejects_personal_folders_symlinks_recent_files_and_locked_files(
        self, tmp_path: Path
    ) -> None:
        from src.remediation import (
            CacheTarget,
            delete_disposable_caches,
            get_disposable_cache_targets,
            run_clean_preview_cli,
            scan_disposable_caches,
        )

        # Verify default allowlist NEVER contains Downloads/Documents/Desktop/Pictures/Projects
        targets = get_disposable_cache_targets(
            env={
                "TEMP": str(tmp_path / "Temp"),
                "LOCALAPPDATA": str(tmp_path / "AppData" / "Local"),
                "APPDATA": str(tmp_path / "AppData" / "Roaming"),
                "USERPROFILE": str(tmp_path),
            }
        )
        all_paths = [str(p).lower() for t in targets for p in t.paths]
        for forbidden in ("downloads", "documents", "desktop", "pictures", "projects"):
            assert not any(forbidden in p for p in all_paths)

        # Prepare temp cache with: old file (deletable), fresh file (<10 min, protected),
        # symlink/junction directory pointing outside (MUST be skipped!), and locked file
        temp_root = tmp_path / "Temp"
        temp_root.mkdir()
        outside_secret = tmp_path / "Documents" / "important.txt"
        outside_secret.parent.mkdir()
        outside_secret.write_text("DO NOT DELETE", encoding="utf-8")

        old_file = temp_root / "stale.tmp"
        old_file.write_bytes(b"a" * 4096)
        old_mtime = time.time() - 3600
        os.utime(old_file, (old_mtime, old_mtime))

        fresh_file = temp_root / "active.tmp"
        fresh_file.write_bytes(b"b" * 2048)

        junction_dir = temp_root / "evil_junction"
        junction_dir.mkdir()
        (junction_dir / "trapped.tmp").write_bytes(b"c" * 9999)
        os.utime(junction_dir / "trapped.tmp", (old_mtime, old_mtime))

        real_scandir = os.scandir

        class _MockEntry:
            def __init__(self, inner: os.DirEntry[str]) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_symlink(self) -> bool:
                return self._inner.is_symlink()

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_file(follow_symlinks=follow_symlinks)

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                st = self._inner.stat(follow_symlinks=follow_symlinks)
                if Path(self.path) == junction_dir:
                    mock_st = MagicMock(wraps=st)
                    mock_st.st_mode = st.st_mode
                    mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                    return mock_st
                return st

        class _MockScandir:
            def __init__(self, path: os.PathLike[str] | str) -> None:
                self._ctx = real_scandir(path)

            def __enter__(self):
                return (_MockEntry(e) for e in self._ctx.__enter__())

            def __exit__(self, *args):
                return self._ctx.__exit__(*args)

        custom_targets = [CacheTarget(key="temp", label="User Temp (%TEMP%)", paths=(temp_root,), min_age_seconds=600)]
        with patch("src.remediation.os.scandir", side_effect=_MockScandir):
            results = scan_disposable_caches(custom_targets, now_ts=time.time())

        assert len(results) == 1
        r = results[0]
        assert old_file in r.candidates
        assert fresh_file not in r.candidates
        assert r.skipped_recent == 1
        assert r.skipped_reparse == 1
        assert all("evil_junction" not in str(c) for c in r.candidates)

        # --clean-preview --dry-run deletes nothing and never prompts
        with patch("src.remediation.scan_disposable_caches", return_value=results):
            rc_dry = run_clean_preview_cli(dry_run=True, input_fn=MagicMock(side_effect=AssertionError("must not prompt")))
        assert rc_dry == 0
        assert old_file.exists()

        # Default-No on Enter / EOF / Ctrl+C deletes nothing
        for fake_in in (lambda _p: "", MagicMock(side_effect=EOFError), MagicMock(side_effect=KeyboardInterrupt)):
            with patch("src.remediation.scan_disposable_caches", return_value=results):
                rc_no = run_clean_preview_cli(dry_run=False, input_fn=fake_in)
            assert rc_no == 0
            assert old_file.exists()

        # Locked file (PermissionError) is skipped gracefully during deletion
        locked_file = temp_root / "locked.tmp"
        locked_file.write_bytes(b"d" * 1024)
        os.utime(locked_file, (old_mtime, old_mtime))
        r.candidates.append(locked_file)

        real_unlink = Path.unlink

        def fake_unlink(self_path: Path, *args, **kwargs):
            if self_path == locked_file:
                raise PermissionError("in use")
            return real_unlink(self_path, *args, **kwargs)

        with patch.object(Path, "unlink", fake_unlink):
            summary = delete_disposable_caches(results)

        assert summary.deleted_files == 1
        assert summary.skipped_locked == 1
        assert not old_file.exists()
        assert fresh_file.exists()
        assert outside_secret.exists()


class TestPreflightMode:
    def test_preflight_safe_to_update_with_non_admin_efi_and_desktop_no_battery(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.preflight import format_preflight_report, run_preflight

        with (
            patch("src.preflight.psutil.disk_usage", return_value=FakeDiskUsage(256 * GB, 180 * GB, 76 * GB, 70.3)),
            patch(
                "src.preflight._collect_efi_free_mb",
                return_value=(
                    Metric("hardware.efi_partition.free_mb", None, "MB", MetricStatus.PERMISSION_DENIED, "win32", "Access denied"),
                    None,
                ),
            ),
            patch("src.preflight._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight.psutil.sensors_battery", return_value=None),
            patch(
                "src.preflight._collect_defender",
                return_value=(
                    [Metric("security.defender.realtime_protection", True, "bool", MetricStatus.HEALTHY, "cim")],
                    [],
                    [],
                ),
            ),
        ):
            report = run_preflight()

        assert report.verdict == "SAFE TO UPDATE"
        efi_row = next(r for r in report.checks if "EFI" in r.name)
        assert efi_row.status == "ADMIN"
        text = format_preflight_report(report)
        assert "[PASS]" in text
        assert "[ADMIN]" in text
        assert "SAFE TO UPDATE" in text

        with patch("src.main.run_preflight", return_value=report):
            rc = main(["--preflight"])
        assert rc == 0
        assert "SAFE TO UPDATE" in capsys.readouterr().out

    def test_preflight_fix_this_first_on_low_disk_low_battery_or_defender_off(self) -> None:
        from src.preflight import run_preflight

        with (
            patch("src.preflight.psutil.disk_usage", return_value=FakeDiskUsage(256 * GB, 240 * GB, 16 * GB, 93.8)),
            patch(
                "src.preflight._collect_efi_free_mb",
                return_value=(Metric("hardware.efi_partition.free_mb", 120.0, "MB", MetricStatus.HEALTHY, "win32"), None),
            ),
            patch("src.preflight._check_reg_key_exists", return_value=(True, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch(
                "src.preflight.psutil.sensors_battery",
                return_value=FakeBattery(percent=30.0, secsleft=1800, power_plugged=False),
            ),
            patch(
                "src.preflight._collect_defender",
                return_value=(
                    [Metric("security.defender.realtime_protection", False, "bool", MetricStatus.CRITICAL, "cim")],
                    [],
                    [],
                ),
            ),
        ):
            report = run_preflight()

        assert report.verdict == "FIX THIS FIRST"
        statuses = {c.key: c.status for c in report.checks}
        assert statuses["disk_c"] == "FAIL"
        assert statuses["pending_reboot"] == "WARN"
        assert statuses["power"] == "FAIL"
        assert statuses["defender"] == "FAIL"


class TestSmartToastNotifier:
    def test_silent_when_healthy_and_redacted_xml_escaped_on_issue_with_graceful_fallback(
        self,
    ) -> None:
        from src.notifier import build_toast_payload, send_windows_toast, should_notify

        healthy_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""}
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        healthy_analysis = analyze_snapshot(healthy_snap)
        assert should_notify(healthy_analysis) is False
        with patch("src.notifier.subprocess.run") as mock_run:
            assert send_windows_toast(healthy_analysis, "sentinel_report_2026-12-24_06-59-PM.html") is False
            mock_run.assert_not_called()

        # Issue with XSS/XML chars + PII must trigger toast, redact PII, and XML-escape
        issue_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "security_tasks",
                    "status": "ok",
                    "metrics": [],
                    "alerts": [
                        {
                            "alert_id": "security.defender_rtp_disabled",
                            "category": "health",
                            "severity": "critical",
                            "summary": 'Alert <bad> & "quoted" for alice_dev on WORKSTATION-99 at 192.168.1.42',
                            "evidence": "cim",
                            "confidence": "high",
                            "fix_hint": "Enable Defender",
                            "blast_radius": "needs_admin",
                            "dedup_key": "security.defender_rtp_disabled",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        issue_analysis = analyze_snapshot(issue_snap)
        assert should_notify(issue_analysis) is True
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            _title, _body, xml_payload = build_toast_payload(
                issue_analysis, "sentinel_report_2026-12-24_06-59-PM.html"
            )
        assert "alice_dev" not in xml_payload
        assert "WORKSTATION-99" not in xml_payload
        assert "192.168.1.42" not in xml_payload
        assert "<bad>" not in xml_payload
        assert "&lt;bad&gt;" in xml_payload
        assert "&amp;" in xml_payload

        # Failure in PowerShell WinRT must degrade silently without raising
        with patch("src.notifier.subprocess.run", side_effect=OSError("no desktop session")):
            assert send_windows_toast(issue_analysis, "report.html") is False


class TestPr2PowerShellScripts:
    @pytest.mark.parametrize(
        "script_name",
        ("register_task.ps1", "win_sentinel_menu.ps1", "create_shortcut.ps1"),
    )
    def test_scripts_parse_cleanly_and_utf8_no_bom(self, script_name: str) -> None:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / script_name
        assert script_path.exists(), f"scripts/{script_name} must exist"
        raw = script_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{script_name} must be UTF-8 without BOM"

        ps_cmd = (
            "$tokens = $null; $errors = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{script_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 1 } else { 'PARSE_OK' }"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        assert "PARSE_OK" in completed.stdout

    def test_register_task_and_create_shortcut_whatif_and_features(self) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        reg_script = scripts_dir / "register_task.ps1"
        shortcut_script = scripts_dir / "create_shortcut.ps1"
        menu_script = scripts_dir / "win_sentinel_menu.ps1"

        reg_text = reg_script.read_text(encoding="utf-8")
        assert "Highest" in reg_text
        assert "WindowsUpdateClient/Operational" in reg_text
        assert "EventID=19" in reg_text or "EventID = 19" in reg_text
        assert "EventID=41" in reg_text or "EventID = 41" in reg_text
        assert "--run --notify" in reg_text

        reg_whatif = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(reg_script),
                "-Register",
                "-WhatIf",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert reg_whatif.returncode == 0, reg_whatif.stderr or reg_whatif.stdout

        shortcut_whatif = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(shortcut_script),
                "-WhatIf",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert shortcut_whatif.returncode == 0, shortcut_whatif.stderr or shortcut_whatif.stdout

        menu_text = menu_script.read_text(encoding="utf-8")
        for flag in ("--run --open", "--why-slow", "--fix-safe", "--clean-preview", "--preflight"):
            assert flag in menu_text
