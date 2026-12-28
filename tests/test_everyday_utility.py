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
from src.models import Metric, MetricStatus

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

    def test_why_slow_detects_high_system_cpu_when_elevated_processes_denied(self) -> None:
        from collections import namedtuple
        from src.why_slow import collect_why_slow, format_why_slow_report

        FakeSwap = namedtuple("FakeSwap", ["total", "used", "free", "percent", "sin", "sout"])
        FakeDiskIO = namedtuple("FakeDiskIO", ["read_count", "write_count", "read_bytes", "write_bytes"])

        vm = FakeVirtualMemory(total=8 * GB, available=3 * GB, percent=62.5, used=5 * GB, free=3 * GB)
        swap = FakeSwap(total=4 * GB, used=int(1.6 * GB), free=int(2.4 * GB), percent=40.0, sin=0, sout=0)
        io1 = FakeDiskIO(100, 50, 100 * MB, 50 * MB)
        io2 = FakeDiskIO(120, 60, 108 * MB, 54 * MB)  # +12 MB over 0.8s = 15.0 MB/s

        procs = [
            _FakeProc(10, "MsMpEng.exe", 250.0, 0.0, raise_on_cpu=psutil.AccessDenied(10)),
            _FakeProc(20, "notepad.exe", 50.0, 16.0),  # 16 / 4 = 4.0% CPU
        ]

        with (
            patch("src.why_slow.psutil.virtual_memory", return_value=vm),
            patch("src.why_slow.psutil.swap_memory", return_value=swap),
            patch("src.why_slow.psutil.disk_io_counters", side_effect=[io1, io2]),
            patch("src.why_slow.psutil.cpu_percent", side_effect=[0.0, 88.0]),
            patch("src.why_slow.psutil.process_iter", return_value=procs),
            patch("src.why_slow.psutil.cpu_count", return_value=4),
            patch("src.why_slow.psutil.sensors_battery", return_value=None),
            patch("src.why_slow.time.sleep"),
            patch("src.why_slow.run_powershell_json", return_value=([], None)) as mock_ps,
        ):
            data = collect_why_slow(sample_seconds=0.8)

        assert mock_ps.call_args.kwargs.get("timeout") == 8
        assert data["system_cpu_percent"] == 88.0
        assert data["inaccessible_process_count"] == 1
        assert data["pagefile_percent"] == 40.0
        assert data["disk_io_mb_s"] == pytest.approx(15.0, abs=0.5)
        # RAM reading for MsMpEng.exe must be preserved even though cpu_percent raised AccessDenied
        ram_names = [item["name"] for item in data["top_ram"]]
        assert "MsMpEng.exe" in ram_names
        # Verdict must NEVER claim system looks responsive under 88% hidden elevated CPU load
        assert "responsive" not in data["verdict"].lower()
        assert "elevated" in data["verdict"].lower() or "system" in data["verdict"].lower()

        report = format_why_slow_report(data)
        assert "88.0%" in report or "88%" in report
        assert "MsMpEng.exe" in report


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

        # Missing baseline guides user to --init and returns non-zero exit code
        rc_missing = main(["--fix-safe", "--data-dir", str(tmp_path)])
        assert rc_missing == 1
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
        with patch("src.remediation._edge_policy_in_hkcu", return_value=True):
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

    def test_fix_safe_checks_schema_version_handles_edge_policy_warning_and_returns_nonzero_on_failure(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.remediation import apply_safe_fixes, plan_safe_fixes, run_fix_safe_cli

        # 1. Schema version mismatch -> refuses to plan fixes and CLI returns exit code 1
        bad_schema_baseline = self._baseline_with_safe_settings()
        bad_schema_baseline["schema_version"] = 99
        assert plan_safe_fixes(
            bad_schema_baseline,
            current_values={"power.pcie_aspm.ac": "maximum"},
        ) == []
        (tmp_path / "baseline.json").write_text(json.dumps(bad_schema_baseline), encoding="utf-8")
        rc_bad_schema = run_fix_safe_cli(tmp_path, dry_run=True)
        assert rc_bad_schema == 1
        assert "schema" in capsys.readouterr().out.lower()

        # 2. Edge Background Mode with NO existing policy key -> never silently creates HKCU policy key
        baseline = self._baseline_with_safe_settings()
        (tmp_path / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        with (
            patch("src.remediation._edge_policy_in_hklm", return_value=False),
            patch("src.remediation._edge_policy_in_hkcu", return_value=False),
        ):
            actions = plan_safe_fixes(
                baseline,
                current_values={
                    "power.fast_startup.enabled": False,
                    "power.pcie_aspm.ac": "maximum",
                    "startup.edge.background_mode": True,
                },
            )
            edge_act = next(a for a in actions if a.metric == "startup.edge.background_mode")
            assert edge_act.manual_only is True
            assert "edge://settings/system" in edge_act.warning
            assert "managed by your organization" in edge_act.warning.lower()

            # apply_safe_fixes must NOT call _set_edge_background_mode, and must detect powercfg Access Denied
            with (
                patch("src.remediation._set_edge_background_mode") as mock_edge_set,
                patch("src.remediation._set_pcie_aspm_ac", return_value=(False, "Access is denied.")),
                patch("src.remediation.read_current_safe_settings", return_value={"power.pcie_aspm.ac": "maximum"}),
            ):
                outcomes = apply_safe_fixes(actions, is_admin=False)
            mock_edge_set.assert_not_called()

        by_metric = {o.metric: o for o in outcomes}
        assert "edge://settings/system" in by_metric["startup.edge.background_mode"].detail
        assert by_metric["power.pcie_aspm.ac"].status == "Skipped (requires Administrator)"

        # 3. Attempted fix failure -> run_fix_safe_cli returns exit code 1
        with (
            patch(
                "src.remediation.read_current_safe_settings",
                return_value={
                    "power.fast_startup.enabled": False,
                    "power.pcie_aspm.ac": "maximum",
                    "startup.edge.background_mode": False,
                },
            ),
            patch("src.remediation._set_pcie_aspm_ac", return_value=(False, "powercfg failed unexpectedly")),
        ):
            rc_fail = run_fix_safe_cli(tmp_path, dry_run=False, input_fn=lambda _p: "y")
        assert rc_fail == 1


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

    def test_clean_preview_reaches_depth_5_pip_npm_respects_env_overrides_and_prunes_empty_dirs(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.remediation import (
            CacheTarget,
            delete_disposable_caches,
            get_disposable_cache_targets,
            run_clean_preview_cli,
            scan_disposable_caches,
        )

        custom_pip = tmp_path / "custom_pip_cache"
        custom_npm = tmp_path / "custom_npm_cache"
        env = {
            "USERPROFILE": str(tmp_path / "UserHome"),
            "LOCALAPPDATA": str(tmp_path / "UserHome" / "AppData" / "Local"),
            "APPDATA": str(tmp_path / "UserHome" / "AppData" / "Roaming"),
            "TEMP": str(tmp_path / "UserHome" / "AppData" / "Local" / "Temp"),
            "PIP_CACHE_DIR": str(custom_pip),
            "npm_config_cache": str(custom_npm),
        }
        targets = get_disposable_cache_targets(env=env)
        by_key = {t.key: t for t in targets}
        assert by_key["pip_cache"].paths == (custom_pip,)
        assert by_key["npm_cache"].paths == (custom_npm,)

        # Depth-5 nested cache files inside pip & npm caches MUST be reached and deleted
        pip_deep_dir = custom_pip / "http-v2" / "a" / "b" / "c" / "d"
        pip_deep_dir.mkdir(parents=True)
        pip_file = pip_deep_dir / "pkg.whl"
        pip_file.write_bytes(b"p" * 2048)

        npm_deep_dir = custom_npm / "_cacache" / "content-v2" / "sha512" / "ab" / "cd"
        npm_deep_dir.mkdir(parents=True)
        npm_file = npm_deep_dir / "blob"
        npm_file.write_bytes(b"n" * 1024)

        scan_res = scan_disposable_caches([by_key["pip_cache"], by_key["npm_cache"]])
        pip_res = next(r for r in scan_res if r.key == "pip_cache")
        npm_res = next(r for r in scan_res if r.key == "npm_cache")
        assert pip_file in pip_res.candidates
        assert npm_file in npm_res.candidates
        assert pip_res.hit_depth_cap is False
        assert pip_res.hit_file_cap is False

        # delete_disposable_caches must use os.lstat (never Path.stat) and prune empty subdirs bottom-up
        with patch.object(Path, "stat", side_effect=AssertionError("must use os.lstat, not Path.stat")):
            summary = delete_disposable_caches(scan_res)

        assert summary.deleted_files == 2
        assert not pip_file.exists()
        assert not npm_file.exists()
        # All emptied nested subdirs pruned, while cache roots themselves remain intact
        assert not (custom_pip / "http-v2").exists()
        assert custom_pip.exists()
        assert not (custom_npm / "_cacache").exists()
        assert custom_npm.exists()

        # Verify MAX_SCAN_FILES cap breaks BOTH loops, sets hit_file_cap, and prints truncation note
        cap_root = tmp_path / "cap_cache"
        for idx in range(4):
            d = cap_root / f"dir_{idx}"
            d.mkdir(parents=True)
            (d / f"f_{idx}.bin").write_bytes(b"x" * 100)

        cap_target = [CacheTarget(key="pip_cache", label="pip Cache", paths=(cap_root,))]
        with patch("src.remediation.MAX_SCAN_FILES", 2):
            capped_res = scan_disposable_caches(cap_target)
        assert len(capped_res[0].candidates) == 2
        assert capped_res[0].hit_file_cap is True

        with patch("src.remediation.scan_disposable_caches", return_value=capped_res):
            rc = run_clean_preview_cli(dry_run=True)
        assert rc == 0
        out = capsys.readouterr().out.lower()
        assert "capped" in out or "truncated" in out

    def test_clean_preview_does_not_false_skip_temp_subfolder_named_downloads(
        self, tmp_path: Path
    ) -> None:
        from src.remediation import CacheTarget, delete_disposable_caches, scan_disposable_caches

        user_home = tmp_path / "Users" / "alice"
        temp_root = user_home / "AppData" / "Local" / "Temp"
        nested_downloads = temp_root / "downloads"
        nested_downloads.mkdir(parents=True)
        temp_file = nested_downloads / "installer.tmp"
        temp_file.write_bytes(b"t" * 1024)
        old_mtime = time.time() - 3600
        os.utime(temp_file, (old_mtime, old_mtime))

        real_downloads = user_home / "Downloads"
        real_downloads.mkdir(parents=True)
        personal_file = real_downloads / "keep_me.pdf"
        personal_file.write_bytes(b"k" * 1024)
        os.utime(personal_file, (old_mtime, old_mtime))

        with patch.dict("os.environ", {"USERPROFILE": str(user_home)}, clear=False):
            results = scan_disposable_caches(
                [
                    CacheTarget(key="temp", label="User Temp", paths=(temp_root,), min_age_seconds=600),
                    CacheTarget(key="bad_personal", label="Forbidden", paths=(real_downloads,)),
                ],
                now_ts=time.time(),
            )
            temp_res = results[0]
            bad_res = results[1]
            assert temp_file in temp_res.candidates
            assert temp_res.skipped_forbidden == 0
            assert bad_res.candidates == []
            assert bad_res.skipped_forbidden == 1
            assert bad_res.skipped_reparse == 0

            summary = delete_disposable_caches([temp_res])
            assert summary.deleted_files == 1
            assert not temp_file.exists()
            assert personal_file.exists()

    def test_clean_preview_blocks_system_program_and_repo_roots_and_prints_resolved_paths(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.config import PROJECT_ROOT
        from src.remediation import (
            CacheTarget,
            get_disposable_cache_targets,
            run_clean_preview_cli,
            scan_disposable_caches,
        )

        fake_sysroot = tmp_path / "Windows"
        fake_pf = tmp_path / "Program Files"
        fake_pf86 = tmp_path / "Program Files (x86)"
        fake_pd = tmp_path / "ProgramData"
        for d in (fake_sysroot / "Temp", fake_pf / "Cache", fake_pf86 / "Cache", fake_pd / "Cache"):
            d.mkdir(parents=True)

        base_env = {
            "USERPROFILE": str(tmp_path / "Users" / "alice"),
            "LOCALAPPDATA": str(tmp_path / "Users" / "alice" / "AppData" / "Local"),
            "APPDATA": str(tmp_path / "Users" / "alice" / "AppData" / "Roaming"),
            "SystemRoot": str(fake_sysroot),
            "ProgramFiles": str(fake_pf),
            "ProgramFiles(x86)": str(fake_pf86),
            "ProgramData": str(fake_pd),
        }

        # 1. Env overrides targeting SystemRoot, ProgramFiles, ProgramFiles(x86), ProgramData, or PROJECT_ROOT are blocked
        for bad_target in (
            fake_sysroot / "Temp",
            fake_pf / "Cache",
            fake_pf86 / "Cache",
            fake_pd / "Cache",
            PROJECT_ROOT / "data",
        ):
            bad_env = dict(base_env)
            bad_env["TEMP"] = str(bad_target)
            bad_env["PIP_CACHE_DIR"] = str(bad_target)
            bad_env["npm_config_cache"] = str(bad_target)
            targets = {t.key: t for t in get_disposable_cache_targets(env=bad_env)}
            assert targets["temp"].paths == ()
            assert targets["pip_cache"].paths == ()
            assert targets["npm_cache"].paths == ()

        # 2. Direct scan_disposable_caches also blocks PROJECT_ROOT and SystemRoot paths
        with patch.dict("os.environ", base_env, clear=False):
            blocked_scan = scan_disposable_caches(
                [
                    CacheTarget(key="sys", label="SystemRoot", paths=(fake_sysroot / "Temp",)),
                    CacheTarget(key="repo", label="Repo", paths=(PROJECT_ROOT,)),
                ]
            )
        assert blocked_scan[0].candidates == []
        assert blocked_scan[0].skipped_forbidden == 1
        assert blocked_scan[1].candidates == []
        assert blocked_scan[1].skipped_forbidden == 1

        # 3. run_clean_preview_cli displays exact resolved root path(s) before [y/N] confirmation
        safe_cache = tmp_path / "safe_pip_cache"
        safe_cache.mkdir()
        stale_file = safe_cache / "pkg.whl"
        stale_file.write_bytes(b"z" * 1024)
        scan_res = scan_disposable_caches([CacheTarget(key="pip_cache", label="pip Cache", paths=(safe_cache,))])

        prompt_seen: list[str] = []

        def _capture_prompt(prompt: str) -> str:
            prompt_seen.append(prompt)
            return "n"

        with patch("src.remediation.scan_disposable_caches", return_value=scan_res):
            rc = run_clean_preview_cli(dry_run=False, input_fn=_capture_prompt)

        assert rc == 0
        assert prompt_seen, "Expected confirmation prompt"
        assert stale_file.exists()
        out = capsys.readouterr().out
        assert str(safe_cache.resolve(strict=False)) in out

    def test_clean_preview_rejects_reparse_ancestors_inverse_containment_and_appdata_roots(
        self, tmp_path: Path
    ) -> None:
        from src.remediation import (
            CacheTarget,
            _is_forbidden_personal_path,
            get_disposable_cache_targets,
            scan_disposable_caches,
        )

        fake_home = tmp_path / "Users" / "tester"
        fake_appdata = fake_home / "AppData"
        fake_local = fake_appdata / "Local"
        fake_roaming = fake_appdata / "Roaming"
        fake_temp = fake_local / "Temp"
        fake_temp.mkdir(parents=True)
        fake_roaming.mkdir(parents=True)

        fake_env = {
            "USERPROFILE": str(fake_home),
            "APPDATA": str(fake_roaming),
            "LOCALAPPDATA": str(fake_local),
            "TEMP": str(fake_temp),
            "SystemRoot": str(tmp_path / "Windows"),
            "ProgramFiles": str(tmp_path / "Program Files"),
            "ProgramData": str(tmp_path / "ProgramData"),
        }

        # 1. Inverse-containment: ancestors of USERPROFILE / protected roots must be blocked
        assert _is_forbidden_personal_path(tmp_path / "Users", env=fake_env) is True
        assert _is_forbidden_personal_path(tmp_path, env=fake_env) is True
        assert _is_forbidden_personal_path(Path(__file__).resolve().parent.parent.parent, env=fake_env) is True

        # 2. AppData / LocalAppData / Roaming roots themselves must be blocked,
        #    while valid disposable subdirs inside LocalAppData remain allowed
        assert _is_forbidden_personal_path(fake_appdata, env=fake_env) is True
        assert _is_forbidden_personal_path(fake_local, env=fake_env) is True
        assert _is_forbidden_personal_path(fake_roaming, env=fake_env) is True
        assert _is_forbidden_personal_path(fake_temp, env=fake_env) is False
        assert _is_forbidden_personal_path(fake_local / "pip" / "Cache", env=fake_env) is False

        # Poisoned TEMP pointing to LocalAppData root must be filtered out by get_disposable_cache_targets
        poisoned_env = dict(fake_env, TEMP=str(fake_local), TMP=str(tmp_path / "Users"))
        targets = {t.key: t for t in get_disposable_cache_targets(env=poisoned_env)}
        assert targets["temp"].paths == ()

        # 3. Ancestor reparse point on cache root must be rejected during scan_disposable_caches
        nested_parent = tmp_path / "safe_drive" / "junction_ancestor"
        nested_cache = nested_parent / "cache_dir"
        nested_cache.mkdir(parents=True)
        stale_file = nested_cache / "old.tmp"
        stale_file.write_bytes(b"x" * 128)
        os.utime(stale_file, (1_000_000_000, 1_000_000_000))

        target = CacheTarget(key="pip_cache", label="pip Cache", paths=(nested_cache,))
        with patch(
            "src.remediation._is_symlink_or_reparse_path",
            side_effect=lambda p: p == nested_parent,
        ):
            results = scan_disposable_caches([target], now_ts=1_700_000_000.0)

        assert len(results) == 1
        assert results[0].skipped_reparse >= 1
        assert results[0].candidates == []

    def test_fix_guides_use_python_module_invocation_not_nonexistent_console_script(self) -> None:
        from src.fix_guides import _EXACT_GUIDES

        for guide_id, guide in _EXACT_GUIDES.items():
            assert "win-sentinel --" not in guide.fix_hint, f"{guide_id} references nonexistent console script"
            assert "win-sentinel --" not in guide.explanation, f"{guide_id} explanation references nonexistent console script"
            if guide.playbook is not None:
                assert "win-sentinel --" not in guide.playbook.warning
                assert "win-sentinel --" not in guide.playbook.verify
                for step in guide.playbook.steps:
                    assert "win-sentinel --" not in step.instruction
                    assert "win-sentinel --" not in step.command

        assert "python -m src.main --why-slow" in _EXACT_GUIDES["memory.pagefile_pressure"].fix_hint
        assert "python -m src.main --why-slow" in _EXACT_GUIDES["hardware.thermal_high"].fix_hint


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

        assert report.verdict == "PROCEED WITH CAUTION"
        efi_row = next(r for r in report.checks if "EFI" in r.name)
        assert efi_row.status == "ADMIN"
        text = format_preflight_report(report)
        assert "[PASS]" in text
        assert "[ADMIN]" in text
        assert "PROCEED WITH CAUTION" in text
        assert "**" not in text

        with patch("src.main.run_preflight", return_value=report):
            rc = main(["--preflight"])
        assert rc == 0
        assert "PROCEED WITH CAUTION" in capsys.readouterr().out

    def test_preflight_never_passes_on_registry_permission_denied_and_returns_caution_or_exit_1(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.preflight import format_preflight_report, run_preflight

        base_patches = [
            patch("src.preflight.psutil.disk_usage", return_value=FakeDiskUsage(256 * GB, 180 * GB, 76 * GB, 70.3)),
            patch(
                "src.preflight._collect_efi_free_mb",
                return_value=(Metric("storage.efi_partition.free_mb", 120.0, "MB", MetricStatus.HEALTHY, "win32"), None),
            ),
            patch("src.preflight.psutil.sensors_battery", return_value=None),
            patch(
                "src.preflight._collect_defender",
                return_value=(
                    [Metric("security.defender.realtime_protection", True, "bool", MetricStatus.HEALTHY, "cim")],
                    [],
                    [],
                ),
            ),
        ]

        # 1. Pending reboot registry PERMISSION_DENIED -> [ADMIN] + PROCEED WITH CAUTION (never PASS)
        with (
            base_patches[0],
            base_patches[1],
            base_patches[2],
            base_patches[3],
            patch(
                "src.preflight._check_reg_key_exists",
                return_value=(None, MetricStatus.PERMISSION_DENIED, "Access denied"),
            ),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            rep_denied = run_preflight()

        reboot_row = next(c for c in rep_denied.checks if c.key == "pending_reboot")
        assert reboot_row.status == "ADMIN"
        assert rep_denied.verdict == "PROCEED WITH CAUTION"
        assert "**" not in format_preflight_report(rep_denied)

        # 2. Pending reboot registry UNAVAILABLE -> [WARN] + PROCEED WITH CAUTION
        with (
            base_patches[0],
            base_patches[1],
            base_patches[2],
            base_patches[3],
            patch(
                "src.preflight._check_reg_key_exists",
                return_value=(None, MetricStatus.UNAVAILABLE, "registry error"),
            ),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            rep_unavail = run_preflight()

        assert next(c for c in rep_unavail.checks if c.key == "pending_reboot").status == "WARN"
        assert rep_unavail.verdict == "PROCEED WITH CAUTION"

        # 3. Benign PendingFileRename-only (CBS=False, WU=False, PFR=True) -> [PASS] + SAFE TO UPDATE
        with (
            base_patches[0],
            base_patches[1],
            base_patches[2],
            base_patches[3],
            patch("src.preflight._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(True, MetricStatus.HEALTHY, "2 entries")),
        ):
            rep_pfr = run_preflight()

        pfr_row = next(c for c in rep_pfr.checks if c.key == "pending_reboot")
        assert pfr_row.status == "PASS"
        assert "pendingfilerename" in pfr_row.detail.lower()
        assert rep_pfr.verdict == "SAFE TO UPDATE"

        with patch("src.main.run_preflight", return_value=rep_pfr):
            assert main(["--preflight"]) == 0
        capsys.readouterr()

        # 4. Any [FAIL] -> FIX THIS FIRST and CLI exits with code 1
        with (
            patch("src.preflight.psutil.disk_usage", return_value=FakeDiskUsage(256 * GB, 245 * GB, 11 * GB, 95.7)),
            base_patches[1],
            base_patches[2],
            base_patches[3],
            patch("src.preflight._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
        ):
            rep_fail = run_preflight()

        assert rep_fail.verdict == "FIX THIS FIRST"
        with patch("src.main.run_preflight", return_value=rep_fail):
            rc_fail = main(["--preflight"])
        assert rc_fail == 1
        out_fail = capsys.readouterr().out
        assert "FIX THIS FIRST" in out_fail
        assert "**" not in out_fail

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

    def test_preflight_passes_for_active_third_party_av_and_fails_for_unprotected_defender_off(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.preflight import run_preflight

        healthy_base = [
            patch("src.preflight.psutil.disk_usage", return_value=FakeDiskUsage(256 * GB, 180 * GB, 76 * GB, 70.3)),
            patch(
                "src.preflight._collect_efi_free_mb",
                return_value=(Metric("storage.efi_partition.free_mb", 120.0, "MB", MetricStatus.HEALTHY, "win32"), None),
            ),
            patch("src.preflight._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight.psutil.sensors_battery", return_value=None),
        ]

        # 1. Active 3rd-party AV (value=False, status=HEALTHY) -> PASS and SAFE TO UPDATE (exit 0)
        av_metric = Metric(
            "security.defender.realtime_protection",
            False,
            "bool",
            MetricStatus.HEALTHY,
            "cim:Get-MpComputerStatus",
            "Windows Defender RTP disabled; managed by active third-party AV (Bitdefender)",
        )
        with (
            healthy_base[0],
            healthy_base[1],
            healthy_base[2],
            healthy_base[3],
            healthy_base[4],
            patch("src.preflight._collect_defender", return_value=([av_metric], [], [])),
        ):
            report_av = run_preflight()

        def_row = next(c for c in report_av.checks if c.key == "defender")
        assert def_row.status == "PASS"
        assert "third-party" in def_row.detail.lower() or "bitdefender" in def_row.detail.lower()
        assert report_av.verdict == "SAFE TO UPDATE"
        with patch("src.main.run_preflight", return_value=report_av):
            assert main(["--preflight"]) == 0
        capsys.readouterr()

        # 2. Active 3rd-party AV with empty reason still PASSes with clear 3rd-party detail
        av_metric_empty_reason = Metric(
            "security.defender.realtime_protection",
            False,
            "bool",
            MetricStatus.HEALTHY,
            "cim:Get-MpComputerStatus",
            "",
        )
        with (
            healthy_base[0],
            healthy_base[1],
            healthy_base[2],
            healthy_base[3],
            healthy_base[4],
            patch("src.preflight._collect_defender", return_value=([av_metric_empty_reason], [], [])),
        ):
            report_av_fallback = run_preflight()

        def_row_fallback = next(c for c in report_av_fallback.checks if c.key == "defender")
        assert def_row_fallback.status == "PASS"
        assert "third-party" in def_row_fallback.detail.lower() or "3rd-party" in def_row_fallback.detail.lower()

        # 3. Non-healthy Defender OFF (WARNING / CRITICAL) still FAILs with FIX THIS FIRST (exit 1)
        for bad_status in (MetricStatus.CRITICAL, MetricStatus.WARNING):
            off_metric = Metric(
                "security.defender.realtime_protection",
                False,
                "bool",
                bad_status,
                "cim:Get-MpComputerStatus",
                "Windows Defender Real-Time Protection is disabled",
            )
            with (
                healthy_base[0],
                healthy_base[1],
                healthy_base[2],
                healthy_base[3],
                healthy_base[4],
                patch("src.preflight._collect_defender", return_value=([off_metric], [], [])),
            ):
                report_fail = run_preflight()

            assert next(c for c in report_fail.checks if c.key == "defender").status == "FAIL"
            assert report_fail.verdict == "FIX THIS FIRST"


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

    def test_notifier_prioritizes_critical_alert_avoids_double_count_and_suppresses_unchanged_drift(
        self,
    ) -> None:
        from src.notifier import build_toast_payload, send_windows_toast, should_notify

        # 1. Critical alert must win headline over earlier info/warning alerts
        mixed_analysis = {
            "active_alerts": [
                {"alert_id": "power.uptime_over_7_days", "severity": "info", "summary": "Uptime is 9 days"},
                {"alert_id": "storage.c_low_space", "severity": "warning", "summary": "C: free space low"},
                {"alert_id": "security.defender_rtp_disabled", "severity": "critical", "summary": "Defender RTP is OFF"},
            ],
            "config_drift": [],
            "new_startup_items": [],
            "drift_suppressed_cooldown": False,
        }
        title, body, _xml = build_toast_payload(mixed_analysis, "sentinel_report_2026-12-24_06-59-PM.html")
        assert "Defender RTP is OFF" in body
        assert "Uptime is 9 days" not in body
        assert r"data\reports\sentinel_report_2026-12-24_06-59-PM.html" in body
        assert "3 item(s)" in title

        # 2. New startup bloat must NOT be double-counted across active_alerts + config_drift
        bloat_only = {
            "active_alerts": [
                {
                    "alert_id": "startup.new_bloat_added",
                    "severity": "info",
                    "summary": "New third-party startup item(s) detected: ShadyApp.exe",
                }
            ],
            "config_drift": [
                {
                    "metric": "startup.user_installed.items",
                    "label": "New Startup Bloat",
                    "summary": "New third-party startup item(s) added: ShadyApp.exe",
                }
            ],
            "new_startup_items": ["ShadyApp.exe"],
            "drift_suppressed_cooldown": False,
        }
        bloat_title, _bloat_body, _bloat_xml = build_toast_payload(bloat_only, "report.html")
        assert "1 item(s)" in bloat_title

        # 3. Unchanged drift under cooldown with zero new alerts & zero bloat must NOT notify
        unchanged_drift = {
            "active_alerts": [],
            "config_drift": [
                {
                    "metric": "power.fast_startup.enabled",
                    "label": "Fast Startup",
                    "summary": "Fast Startup changed from False to True",
                }
            ],
            "new_startup_items": [],
            "drift_suppressed_cooldown": True,
        }
        assert should_notify(unchanged_drift) is False
        with patch("src.notifier.subprocess.run") as mock_run:
            assert send_windows_toast(unchanged_drift, "report.html") is False
            mock_run.assert_not_called()

        # 4. send_windows_toast invokes full Windows PowerShell path + CREATE_NO_WINDOW
        completed_ok = MagicMock(returncode=0)
        with patch("src.notifier.subprocess.run", return_value=completed_ok) as mock_run:
            assert send_windows_toast(mixed_analysis, "report.html") is True
        cmd = mock_run.call_args.args[0]
        assert cmd[0].lower().endswith(r"windowspowershell\v1.0\powershell.exe")
        assert mock_run.call_args.kwargs.get("creationflags") == getattr(subprocess, "CREATE_NO_WINDOW", 0)

    def test_toast_payload_sets_protocol_activation_escaped_file_uri_and_handles_md_or_html(
        self, tmp_path: Path
    ) -> None:
        import xml.etree.ElementTree as ET

        from src.notifier import build_toast_payload

        issue_analysis = {
            "active_alerts": [
                {
                    "alert_id": "storage.c_low_space",
                    "severity": "warning",
                    "summary": "C: free space low",
                }
            ],
            "config_drift": [],
            "new_startup_items": [],
            "drift_suppressed_cooldown": False,
        }

        # 1. Path with spaces, #, &, and apostrophe produces valid XML with protocol launch + action
        tricky_dir = tmp_path / "My Reports & Logs" / "Run #1's"
        tricky_dir.mkdir(parents=True)
        html_report = tricky_dir / "sentinel_report 2026 & #1.html"
        html_report.write_text("<html>ok</html>", encoding="utf-8")

        _title, _body, xml_html = build_toast_payload(
            issue_analysis, html_report.name, report_path=html_report
        )
        root = ET.fromstring(xml_html)  # noqa: S314 — parses locally generated toast XML in unit test
        assert root.tag == "toast"
        assert root.attrib.get("activationType") == "protocol"
        launch_uri = root.attrib.get("launch", "")
        assert launch_uri.startswith("file:///")
        assert "%20" in launch_uri
        assert "%23" in launch_uri
        assert " " not in launch_uri
        assert launch_uri.endswith(".html")
        # Raw & must be XML-escaped in raw XML string
        assert "&amp;" in xml_html

        action_el = root.find("./actions/action")
        assert action_el is not None
        assert action_el.attrib.get("activationType") == "protocol"
        assert action_el.attrib.get("arguments") == launch_uri

        # 2. Markdown report_path produces protocol launch targeting the .md file
        md_report = tricky_dir / "sentinel_report_2026-12-27_06-00-PM.md"
        md_report.write_text("# report", encoding="utf-8")
        _t2, _b2, xml_md = build_toast_payload(
            issue_analysis, md_report.name, report_path=md_report
        )
        root_md = ET.fromstring(xml_md)  # noqa: S314 — parses locally generated toast XML in unit test
        assert root_md.attrib.get("activationType") == "protocol"
        assert root_md.attrib.get("launch", "").startswith("file:///")
        assert root_md.attrib.get("launch", "").endswith(".md")

        # 3. UNC path is refused (never emits SMB file://server/share launch URI)
        _t3, _b3, xml_unc = build_toast_payload(
            issue_analysis, "report.html", report_path=r"\\evil-server\share\report.html"
        )
        root_unc = ET.fromstring(xml_unc)  # noqa: S314 — parses locally generated toast XML in unit test
        assert "launch" not in root_unc.attrib

        # 4. Windows 11 WinRT XmlDocument.LoadXml accepts the generated XML payload
        import base64

        encoded = base64.b64encode(xml_html.encode("utf-8")).decode("ascii")
        ps_check = (
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
            f"$x = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{encoded}')); "
            "$doc = New-Object Windows.Data.Xml.Dom.XmlDocument; "
            "$doc.LoadXml($x); "
            "Write-Output ('WINRT_OK:' + $doc.DocumentElement.GetAttribute('activationType'))"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_check],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        assert "WINRT_OK:protocol" in proc.stdout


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
        assert "Microsoft-Windows-Servicing" in reg_text
        assert "EventID=2" in reg_text or "EventID = 2" in reg_text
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
        for flag in ("--run", "--open", "--why-slow", "--fix-safe", "--clean-preview", "--preflight"):
            assert flag in menu_text

    def test_register_task_uses_pythonw_and_avoids_defender_update_spam_trigger(self) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        reg_script = scripts_dir / "register_task.ps1"
        reg_text = reg_script.read_text(encoding="utf-8")

        # Must use pythonw.exe (with python.exe fallback) so scheduled runs never flash a console
        assert "pythonw.exe" in reg_text
        assert "python.exe" in reg_text

        # Must use Setup log Microsoft-Windows-Servicing EventID=2 with PT5M delay and IgnoreNew
        assert "Path='Setup'" in reg_text
        assert "Microsoft-Windows-Servicing" in reg_text
        assert "EventID=2" in reg_text
        assert "PT5M" in reg_text
        assert "-MultipleInstances IgnoreNew" in reg_text
        assert "WindowsUpdateClient/Operational" not in reg_text
        assert "EventID=19" not in reg_text

        # Must check Administrator elevation upfront for -RunLevel Highest
        assert "Administrator" in reg_text

        # -Register -WhatIf must still succeed cleanly even in a non-admin terminal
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
        assert "PT5M" in reg_whatif.stdout
        assert "EventID=2" in reg_whatif.stdout

    def test_menu_script_handles_null_input_force_flag_and_new_options(self) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        menu_script = scripts_dir / "win_sentinel_menu.ps1"
        menu_text = menu_script.read_text(encoding="utf-8")

        # Must pass --force on manual runs, group all 11 options cleanly, and keep CLI flags out of display labels
        assert "--force" in menu_text
        assert "--init" in menu_text
        assert "--bundle" in menu_text
        for group_heading in ("Health & Checks:", "Maintenance & Safety:", "Reports & Settings:"):
            assert group_heading in menu_text
        for label in (
            "[1] Quick Health Check",
            "[2] Full Hardware Check (Admin)",
            "[3] Why Is My Laptop Slow?",
            "[4] Check If a Fix Worked",
            "[5] Check Safe Cache to Clean",
            "[6] Pre-Update Safety Check",
            "[7] Restore Safe Settings",
            "[8] Save Current PC as Normal",
            "[9] Open Latest Report",
            "[10] Create Shareable Report",
            "[11] Settings",
            "[0] Exit",
        ):
            assert label in menu_text
        assert "data\\reports" in menu_text or "reports" in menu_text

        # Zero raw CLI flag clutter in Write-Host display text
        write_host_lines = [line for line in menu_text.splitlines() if "Write-Host" in line]
        for line in write_host_lines:
            for raw_flag in (
                "--run",
                "--bundle",
                "--init",
                "--why-slow",
                "--verify-fix",
                "--clean-preview",
                "--preflight",
                "--fix-safe",
                "--config",
                "UAC ->",
                "data\\reports\\*",
            ):
                assert raw_flag not in line, f"Raw CLI clutter {raw_flag!r} found in menu label: {line}"

        # Verify every main menu switch branch (1..11) maps to the exact expected CLI flag/action via PowerShell AST
        ps_switch_check = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_script}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { exit 2 }; "
            "$sw = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.SwitchStatementAst] -and $n.Condition.Extent.Text -eq '$choice' }, $true) | Select-Object -First 1; "
            "if ($null -eq $sw) { Write-Error 'Main switch ($choice) not found'; exit 3 }; "
            "foreach ($c in $sw.Clauses) { "
            "  $k = $c.Item1.Extent.Text.Trim('\"', \"'\"); "
            "  $body = ($c.Item2.Extent.Text -replace '[\\r\\n]+', ' '); "
            "  Write-Output ('BRANCH:' + $k + '=' + $body) "
            "}"
        )
        sw_proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_switch_check],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert sw_proc.returncode == 0, sw_proc.stderr or sw_proc.stdout
        branches: dict[str, str] = {}
        for out_line in sw_proc.stdout.splitlines():
            if out_line.startswith("BRANCH:") and "=" in out_line:
                key, body = out_line[len("BRANCH:") :].split("=", 1)
                branches[key] = body

        expected_branch_tokens = {
            "1": ('"--run"', '"--force"'),
            "2": ("Invoke-SentinelElevated", '"--run"', '"--force"'),
            "3": ('"--why-slow"',),
            "4": ('"--verify-fix"',),
            "5": ('"--clean-preview"',),
            "6": ('"--preflight"',),
            "7": ('"--fix-safe"',),
            "8": ('"--init"',),
            "9": ("Open-LatestHtmlReport",),
            "10": ('"--bundle"',),
            "11": ("Show-SettingsMenu",),
        }
        for opt_num, tokens in expected_branch_tokens.items():
            assert opt_num in branches, f"Missing switch branch {opt_num!r}"
            for tok in tokens:
                assert tok in branches[opt_num], f"Branch {opt_num!r} missing {tok!r}: {branches[opt_num]}"

        # Must handle null/EOF choice safely under Set-StrictMode without throwing on .Trim()
        eof_run = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(menu_script),
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert eof_run.returncode == 0, eof_run.stderr or eof_run.stdout
        assert "null-valued expression" not in (eof_run.stderr or "").lower()

    def test_register_task_defaults_limited_enforces_highest_acl_and_reparse_guards_and_quotes_python_exe(
        self,
    ) -> None:
        import re

        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        reg_script = scripts_dir / "register_task.ps1"
        reg_text = reg_script.read_text(encoding="utf-8")

        # 1. Default -RunLevel must be "Limited"
        assert re.search(r'\[string\]\$RunLevel\s*=\s*"Limited"', reg_text) is not None

        # 2. Must check ReparsePoint + Get-Acl + privileged SIDs for -RunLevel Highest
        assert "ReparsePoint" in reg_text
        assert "Get-Acl" in reg_text
        assert "S-1-5-18" in reg_text
        assert "S-1-5-32-544" in reg_text

        # 3. Must safely quote PythonExe in New-ScheduledTaskAction -Execute
        assert re.search(r"-Execute\s+\$PythonExe\b", reg_text) is None
        assert re.search(r"-Execute\s+\$QuotedPythonExe\b", reg_text) is not None

        # 4. Default -Register -WhatIf must succeed cleanly with RunLevel Limited
        limited_whatif = subprocess.run(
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
        assert limited_whatif.returncode == 0, limited_whatif.stderr or limited_whatif.stdout
        assert "Run Level         : Limited" in limited_whatif.stdout

        # 5. -Register -RunLevel Highest -WhatIf must reject a user-writable workspace
        highest_whatif = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(reg_script),
                "-Register",
                "-RunLevel",
                "Highest",
                "-WhatIf",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        combined = (highest_whatif.stdout + "\n" + highest_whatif.stderr).lower()
        assert highest_whatif.returncode != 0
        assert "limited" in combined
        assert "writable" in combined or "acl" in combined or "reparse" in combined
        # Read-only ACEs (e.g. BUILTIN\Users ReadAndExecute) must NOT be falsely flagged as writable
        assert "readandexecute" not in combined

    def test_menu_script_hardens_elevated_open_reparse_guard_and_removes_encoded_command_bypass(
        self,
    ) -> None:
        import re

        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        menu_script = scripts_dir / "win_sentinel_menu.ps1"
        menu_text = menu_script.read_text(encoding="utf-8")

        # 1. Elevated invocations must NEVER pass --open (avoid spawning browser as Administrator)
        elevated_calls = re.findall(r"Invoke-SentinelElevated\b[^\r\n]*", menu_text)
        assert elevated_calls, "Expected at least one Invoke-SentinelElevated call"
        for call_line in elevated_calls:
            assert "--open" not in call_line, f"Elevated call must not pass --open: {call_line}"

        # 2. Report launcher checks ReparsePoint before Start-Process
        assert "ReparsePoint" in menu_text
        assert "Open-LatestHtmlReport" in menu_text

        # 3. Unnecessary -ExecutionPolicy Bypass removed from -EncodedCommand Start-Process
        for line in menu_text.splitlines():
            if "-EncodedCommand" in line:
                assert "Bypass" not in line, f"Unnecessary -ExecutionPolicy Bypass with -EncodedCommand: {line}"

    def test_register_task_cmdlet_parameters_exist_via_get_command_and_settings_default_disallow_battery(
        self,
    ) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        reg_script = scripts_dir / "register_task.ps1"
        reg_text = reg_script.read_text(encoding="utf-8")

        # 1. Every named parameter passed to any ScheduledTask cmdlet in register_task.ps1
        #    must exist in live Get-Command metadata (prevents ParameterBindingException)
        ps_validate_cmd = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{reg_script}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { Write-Error 'Parse failed'; exit 2 }; "
            "$cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true); "
            "$bad = New-Object System.Collections.Generic.List[string]; "
            "$checked = 0; "
            "foreach ($c in $cmds) { "
            "  $name = $c.GetCommandName(); "
            "  if ($name -notmatch '^(New|Register|Get|Unregister)-ScheduledTask') { continue }; "
            "  $cmdInfo = Get-Command -Name $name -ErrorAction Stop; "
            "  foreach ($el in $c.CommandElements) { "
            "    if ($el -is [System.Management.Automation.Language.CommandParameterAst]) { "
            "      $checked++; "
            "      if (-not $cmdInfo.Parameters.ContainsKey($el.ParameterName)) { "
            "        $bad.Add(\"$name -$($el.ParameterName)\"); "
            "      } "
            "    } "
            "  } "
            "}; "
            "if ($checked -eq 0) { Write-Error 'No ScheduledTask parameters inspected'; exit 3 }; "
            "if ($bad.Count -gt 0) { Write-Output ('INVALID_PARAMS:' + ($bad -join ', ')); exit 1 }; "
            "$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) "
            "-MultipleInstances IgnoreNew -DontStopIfGoingOnBatteries; "
            "Write-Output ('OK checked=' + $checked + ' DisallowStartIfOnBatteries=' + $s.DisallowStartIfOnBatteries "
            "+ ' StopIfGoingOnBatteries=' + $s.StopIfGoingOnBatteries + ' MultipleInstances=' + $s.MultipleInstances)"
        )
        validate_proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_validate_cmd],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert validate_proc.returncode == 0, validate_proc.stdout or validate_proc.stderr
        assert "DisallowStartIfOnBatteries=True" in validate_proc.stdout
        assert "StopIfGoingOnBatteries=False" in validate_proc.stdout
        assert "MultipleInstances=IgnoreNew" in validate_proc.stdout

        # 2. Read-only task objects must be constructed BEFORE $PSCmdlet.ShouldProcess so -WhatIf validates them
        should_process_idx = reg_text.index("$PSCmdlet.ShouldProcess($TaskName, \"Register")
        for ctor in (
            "New-ScheduledTaskAction",
            "New-ScheduledTaskTrigger",
            "New-EventTriggerCim -SubscriptionXml",
            "New-ScheduledTaskSettingsSet",
            "New-ScheduledTaskPrincipal",
        ):
            assert reg_text.index(ctor) < should_process_idx, (
                f"{ctor} must be constructed before ShouldProcess so -WhatIf validates its parameters"
            )
        assert reg_text.index("Register-ScheduledTask") > should_process_idx

        # 3. Live -Register -WhatIf constructs the settings object and reports DisallowStartIfOnBatteries=True
        whatif_proc = subprocess.run(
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
            timeout=20,
            check=False,
        )
        assert whatif_proc.returncode == 0, whatif_proc.stderr or whatif_proc.stdout
        assert "DisallowStartIfOnBatteries=True" in whatif_proc.stdout
        assert "StopIfGoingOnBatteries=False" in whatif_proc.stdout

    def test_register_task_elevated_hardening_checks_owner_ancestors_children_and_pyvenv_home(
        self, tmp_path: Path
    ) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        reg_script = scripts_dir / "register_task.ps1"
        raw = reg_script.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "register_task.ps1 must be UTF-8 without BOM"
        assert b"\r\n" in raw, "register_task.ps1 must use CRLF line endings"
        assert b"\n" not in raw.replace(b"\r\n", b""), "register_task.ps1 must not contain bare LF"

        reg_text = raw.decode("utf-8")

        # 1. Static contract: checks NTFS owner, ancestor reparse points, child runtime paths, and pyvenv.cfg home
        assert "pyvenv.cfg" in reg_text
        assert "GetOwner(" in reg_text or ".Owner" in reg_text
        assert r".venv\Scripts" in reg_text or '".venv", "Scripts"' in reg_text or 'Join-Path $venvDir "Scripts"' in reg_text
        assert "site-packages" in reg_text
        assert "Test-HasReparseAncestor" in reg_text or "Split-Path -Parent" in reg_text

        # 2. Behavioral PowerShell test: extract helper functions from register_task.ps1 and test pyvenv.cfg home & owner rejection
        fake_repo = tmp_path / "repo"
        (fake_repo / ".venv" / "Scripts").mkdir(parents=True)
        (fake_repo / ".venv" / "Lib" / "site-packages").mkdir(parents=True)
        (fake_repo / "src").mkdir(parents=True)
        (fake_repo / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")
        fake_py = fake_repo / ".venv" / "Scripts" / "pythonw.exe"
        fake_py.write_bytes(b"")

        # Case A: Missing pyvenv.cfg must be rejected immediately
        ps_missing_cfg = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{reg_script}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { Write-Error 'Parse failed'; exit 2 }; "
            "$funcs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false); "
            "foreach ($f in $funcs) { Invoke-Expression $f.Extent.Text }; "
            f"try {{ Assert-ElevatedWorkspaceHardened -RepoRootPath '{fake_repo}' -PythonExePath '{fake_py}'; Write-Output 'UNEXPECTED_PASS'; exit 1 }} "
            "catch { Write-Output ('REJECTED:' + $_.Exception.Message); exit 0 }"
        )
        proc_a = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_missing_cfg],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert proc_a.returncode == 0, proc_a.stdout or proc_a.stderr
        assert "REJECTED:" in proc_a.stdout
        assert "pyvenv.cfg" in proc_a.stdout.lower()

        # Case B: pyvenv.cfg with a user-writable home directory must report both owner and base Python home findings
        fake_base_py = tmp_path / "user_base_python"
        fake_base_py.mkdir()
        (fake_repo / ".venv" / "pyvenv.cfg").write_text(f"home = {fake_base_py}\n", encoding="utf-8")

        proc_b = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_missing_cfg],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert proc_b.returncode == 0, proc_b.stdout or proc_b.stderr
        assert "REJECTED:" in proc_b.stdout
        assert "owner" in proc_b.stdout.lower()


class TestStartBatLauncher:
    def test_start_bat_exists_encoding_and_safety_contract(self) -> None:
        launcher = Path(__file__).resolve().parent.parent / "start.bat"
        assert launcher.exists(), "start.bat must exist in repository root"

        raw = launcher.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "start.bat must be UTF-8 without BOM"
        assert b"\r\n" in raw, "start.bat must use CRLF line endings"
        assert b"\n" not in raw.replace(b"\r\n", b""), "start.bat must not contain bare LF line endings"

        text = raw.decode("utf-8")
        non_empty_lines = [line.strip() for line in text.splitlines() if line.strip()]
        assert non_empty_lines[:4] == [
            "@echo off",
            "setlocal EnableExtensions",
            'set "NoDefaultCurrentDirectoryInExePath=1"',
            'cd /d "%~dp0"',
        ]
        assert non_empty_lines[4].lower().startswith("if errorlevel 1 goto ")

        assert r'"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"' in text
        assert r'"%SystemRoot%\py.exe"' in text
        assert r'.\.venv\Scripts\python.exe -c "import psutil"' in text
        assert "-NoProfile" in text
        assert "-ExecutionPolicy Bypass" in text
        assert r'-File "%~dp0scripts\win_sentinel_menu.ps1"' in text
        assert r".venv\Scripts\python.exe" in text
        assert r"data\baseline.json" in text
        assert r".\.venv\Scripts\python.exe -m src.main --init" in text
        assert "py -3" in text
        assert "python " in text or "python.exe" in text
        assert "requirements.txt" in text
        assert "python.org" in text

        lower = text.lower()
        for forbidden in (
            "iex",
            "invoke-expression",
            "runas",
            "invoke-webrequest",
            "invoke-restmethod",
            "downloadstring",
            "downloadfile",
            "bitsadmin",
            "certutil",
        ):
            assert forbidden not in lower, f"start.bat must not contain forbidden token {forbidden!r}"

    def test_start_bat_launches_menu_and_reports_missing_python_cleanly(self, tmp_path: Path) -> None:
        import sys
        import psutil

        launcher = Path(__file__).resolve().parent.parent / "start.bat"
        assert launcher.exists(), "start.bat must exist in repository root"
        launcher_bytes = launcher.read_bytes()

        # 1. Existing .venv (with psutil available) and baseline -> launches scripts\win_sentinel_menu.ps1 even in path with spaces
        ready_dir = tmp_path / "win sentinel test"
        ready_dir.mkdir(parents=True)
        venv_proc = subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", str(ready_dir / ".venv")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert venv_proc.returncode == 0, venv_proc.stderr or venv_proc.stdout
        site_packages = ready_dir / ".venv" / "Lib" / "site-packages"
        site_packages.mkdir(parents=True, exist_ok=True)
        psutil_parent = str(Path(psutil.__file__).resolve().parent.parent)
        (site_packages / "test_psutil.pth").write_text(psutil_parent + "\n", encoding="utf-8")

        (ready_dir / "data").mkdir(parents=True)
        (ready_dir / "data" / "baseline.json").write_text("{}", encoding="utf-8")
        (ready_dir / "scripts").mkdir(parents=True)
        (ready_dir / "scripts" / "win_sentinel_menu.ps1").write_text(
            'Write-Output "MENU_LAUNCHED"\r\n', encoding="utf-8"
        )
        ready_bat = ready_dir / "start.bat"
        ready_bat.write_bytes(launcher_bytes)

        launch_proc = subprocess.run(
            ["cmd.exe", "/c", str(ready_bat)],
            cwd=str(ready_dir),
            input="",
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert launch_proc.returncode == 0, launch_proc.stderr or launch_proc.stdout
        assert "MENU_LAUNCHED" in launch_proc.stdout

        # 2. Partial .venv (python.exe exists, psutil missing) -> retries pip install instead of skipping to --init
        partial_dir = tmp_path / "partial_venv"
        partial_dir.mkdir()
        partial_venv_proc = subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", str(partial_dir / ".venv")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert partial_venv_proc.returncode == 0, partial_venv_proc.stderr or partial_venv_proc.stdout
        (partial_dir / "requirements.txt").write_text("psutil==7.2.2\n", encoding="utf-8")
        partial_bat = partial_dir / "start.bat"
        partial_bat.write_bytes(launcher_bytes)

        partial_proc = subprocess.run(
            ["cmd.exe", "/c", str(partial_bat)],
            cwd=str(partial_dir),
            input="\n",
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert partial_proc.returncode == 1
        partial_combined = partial_proc.stdout + "\n" + partial_proc.stderr
        assert "requirements.txt" in partial_combined
        assert "Failed to install required packages" in partial_combined
        assert "Creating your initial system baseline" not in partial_combined

        # 3. Missing .venv and no Python on PATH (and no %SystemRoot%\py.exe) -> prints friendly python.org guidance, pauses, exits 1
        no_py_dir = tmp_path / "missing_python"
        no_py_dir.mkdir()
        no_py_bat = no_py_dir / "start.bat"
        no_py_bat.write_bytes(launcher_bytes)
        empty_path_dir = tmp_path / "empty_path"
        empty_path_dir.mkdir()

        minimal_env = {
            "SystemRoot": str(empty_path_dir),
            "COMSPEC": os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe"),
            "PATH": str(empty_path_dir),
        }
        missing_proc = subprocess.run(
            ["cmd.exe", "/c", str(no_py_bat)],
            cwd=str(no_py_dir),
            env=minimal_env,
            input="\n",
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert missing_proc.returncode == 1
        combined = missing_proc.stdout + "\n" + missing_proc.stderr
        assert "3.11" in combined
        assert "python.org" in combined.lower()
        assert "add python to path" in combined.lower()


class TestReadmeDocumentation:
    def test_readme_dual_audience_quickstart_and_v130_accuracy(self) -> None:
        readme_path = Path(__file__).resolve().parent.parent / "README.md"
        assert readme_path.exists(), "README.md must exist in repository root"

        raw = readme_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "README.md must be UTF-8 without BOM"
        text = raw.decode("utf-8")

        # No stale placeholder URL; includes real ZIP download and git clone URLs
        assert "<your-repo-url>" not in text
        assert "https://github.com/Sibghat-Ullah016/win-sentinel/archive/refs/heads/main.zip" in text
        assert "https://github.com/Sibghat-Ullah016/win-sentinel.git" in text

        # Everyday Quick Start documents start.bat and ZIP extraction
        assert "start.bat" in text
        assert "Extract All" in text
        assert "Python 3.11+" in text

        # Layered bottom section uses collapsible <details> blocks
        assert text.count("<details>") >= 5
        assert text.count("<summary>") >= 5

        # Preserves verified v1.6.0 CLI commands and flags
        for flag in (
            "win-sentinel 1.6.0",
            "--version",
            "--dry-run",
            "--portable-audit",
            "--init",
            "--run",
            "--verify-fix",
            "--checkpoint",
            "--compare-checkpoint",
            "--list-checkpoints",
            "--config",
            "--bundle",
            "--why-slow",
            "--preflight",
            "--fix-safe",
            "--clean-preview",
            "--data-dir",
            "--json",
        ):
            assert flag in text, f"README.md missing v1.6.0 CLI reference {flag!r}"
        assert "## Technical Reference (`v1.6.0`)" in text

        # Preserves exact CSP, privacy boundaries, automation, sample playbook, and dev links
        for fact in (
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; base-uri 'none'; form-action 'none';",
            "script-src 'sha256-...'",
            "data/reports/*.html",
            "data/reports/*.md",
            "%SystemRoot%",
            "%ProgramFiles%",
            "%ProgramData%",
            "register_task.ps1",
            "-RunLevel Limited",
            "-RunLevel Highest",
            "-Unregister",
            "create_shortcut.ps1",
            "storage.windows_old_present",
            "requirements-dev.txt",
            r".\.venv\Scripts\pytest.exe -q",
            r".\.venv\Scripts\ruff.exe check src tests",
            "docs/PRD_AND_TECH_SPEC.md",
        ):
            assert fact in text, f"README.md missing v1.5.0 accuracy detail {fact!r}"
