from __future__ import annotations

import inspect
import json
import os
import re
import stat
import subprocess
import tomllib
import zipfile
from collections import namedtuple
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.analyzer import analyze_snapshot
from src.main import main
from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
from src.reporter import render_html_report, render_markdown_report

FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])


class TestPyprojectCliEntrypoint:
    def test_pyproject_declares_setuptools_build_and_win_sentinel_script(self) -> None:
        pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

        build_sys = data.get("build-system", {})
        assert build_sys.get("build-backend") == "setuptools.build_meta"
        assert any(req.startswith("setuptools") for req in build_sys.get("requires", []))

        project = data.get("project", {})
        assert project.get("name") == "win-sentinel"
        assert project.get("scripts", {}).get("win-sentinel") == "src.main:main"
        assert "dynamic" in project and "version" in project["dynamic"]

        setuptools_cfg = data.get("tool", {}).get("setuptools", {})
        assert setuptools_cfg.get("dynamic", {}).get("version", {}).get("attr") == "src.__version__"
        find_cfg = setuptools_cfg.get("packages", {}).get("find", {})
        assert any(pat.startswith("src") for pat in find_cfg.get("include", []))

    def test_main_has_clean_optional_argv_entrypoint(self, capsys: pytest.CaptureFixture[str]) -> None:
        sig = inspect.signature(main)
        argv_param = sig.parameters.get("argv")
        assert argv_param is not None
        assert argv_param.default is None

        with pytest.raises(SystemExit) as exc_info:
            main(["--version"])
        assert exc_info.value.code == 0
        assert "win-sentinel" in capsys.readouterr().out


class TestHardenedUserConfig:
    def test_load_returns_defaults_without_creating_files(self, tmp_path: Path) -> None:
        from src.config import DEFAULT_USER_CONFIG, load_user_config

        data_dir = tmp_path / "fresh_data"
        cfg, warnings = load_user_config(data_dir=data_dir)

        assert warnings == []
        assert cfg == DEFAULT_USER_CONFIG
        assert cfg.report_format == "both"
        assert cfg.auto_open is True
        assert cfg.theme == "auto"
        assert cfg.battery_deferral_pct == 20
        assert cfg.retention_count == 30
        assert cfg.redact_markdown is True
        assert not data_dir.exists()

    def test_save_and_reload_roundtrip_atomic_utf8_no_bom(self, tmp_path: Path) -> None:
        from src.config import UserConfig, load_user_config, save_user_config

        data_dir = tmp_path / "data"
        custom = UserConfig(
            report_format="html",
            auto_open=False,
            theme="dark",
            battery_deferral_pct=35,
            retention_count=60,
            redact_markdown=False,
        )
        saved_path = save_user_config(custom, data_dir=data_dir)

        assert saved_path == data_dir / "config.json"
        raw_bytes = saved_path.read_bytes()
        assert not raw_bytes.startswith(b"\xef\xbb\xbf")
        assert list(data_dir.glob("*.tmp")) == []

        loaded, warnings = load_user_config(data_dir=data_dir)
        assert warnings == []
        assert loaded == custom

    def test_clamps_integer_ranges_and_rejects_unknown_or_invalid_types(self, tmp_path: Path) -> None:
        from src.config import load_user_config, set_user_config_value

        data_dir = tmp_path / "data"

        # Clamping via set_user_config_value
        cfg_low, _path, _note = set_user_config_value("battery_deferral_pct", "1", data_dir=data_dir)
        assert cfg_low.battery_deferral_pct == 5
        cfg_high, _path, _note = set_user_config_value("battery_deferral_pct", "99", data_dir=data_dir)
        assert cfg_high.battery_deferral_pct == 80
        cfg_ret_low, _path, _note = set_user_config_value("retention_count", "0", data_dir=data_dir)
        assert cfg_ret_low.retention_count == 5
        cfg_ret_high, _path, _note = set_user_config_value("retention_count", "999", data_dir=data_dir)
        assert cfg_ret_high.retention_count == 365

        # Reject unknown key and invalid types/choices cleanly
        with pytest.raises(ValueError, match="Unknown config key"):
            set_user_config_value("unknown_option", "true", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("report_format", "pdf", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("theme", "solarized", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("auto_open", "maybe", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("redact_markdown", "2", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("battery_deferral_pct", "12.5", data_dir=data_dir)
        with pytest.raises(ValueError):
            set_user_config_value("retention_count", True, data_dir=data_dir)

        # Corrupt JSON falls back to defaults with warning
        (data_dir / "config.json").write_text("{not valid json", encoding="utf-8")
        cfg_corrupt, warnings_corrupt = load_user_config(data_dir=data_dir)
        assert cfg_corrupt.report_format == "both"
        assert cfg_corrupt.redact_markdown is True
        assert len(warnings_corrupt) >= 1

        # Unknown keys, bool-as-int, and bad types in file fall back cleanly with warnings
        (data_dir / "config.json").write_text(
            json.dumps(
                {
                    "report_format": "pdf",
                    "auto_open": "yes",
                    "theme": 123,
                    "battery_deferral_pct": True,
                    "retention_count": 500,
                    "redact_markdown": "false",
                    "evil_extra_key": "injected",
                }
            ),
            encoding="utf-8",
        )
        cfg_mixed, warnings_mixed = load_user_config(data_dir=data_dir)
        assert cfg_mixed.report_format == "both"
        assert cfg_mixed.auto_open is True
        assert cfg_mixed.theme == "auto"
        assert cfg_mixed.battery_deferral_pct == 20
        assert cfg_mixed.retention_count == 365
        assert cfg_mixed.redact_markdown is True
        assert any("evil_extra_key" in w for w in warnings_mixed)
        assert len(warnings_mixed) >= 5

    def test_corrupt_config_emits_warning_uses_defaults_and_preserves_file_on_disk(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.config import DEFAULT_USER_CONFIG, load_user_config

        data_dir = tmp_path / "corrupt_preserve"
        data_dir.mkdir()
        config_path = data_dir / "config.json"
        corrupt_raw = b"{not-valid-json: [1, 2, "
        config_path.write_bytes(corrupt_raw)

        # 1. Direct loader returns defaults + warning and never overwrites file
        cfg, warnings = load_user_config(data_dir=data_dir)
        assert cfg == DEFAULT_USER_CONFIG
        assert len(warnings) >= 1
        assert config_path.read_bytes() == corrupt_raw

        # 2. --config show prints warning to stderr, defaults to stdout, preserves file
        rc_show = main(["--config", "show", "--json", "--data-dir", str(data_dir)])
        assert rc_show == 0
        captured = capsys.readouterr()
        assert "warning:" in captured.err.lower()
        assert json.loads(captured.out) == DEFAULT_USER_CONFIG.to_dict()
        assert config_path.read_bytes() == corrupt_raw

        # 3. --run falls back to defaults in memory, notes warning in report, preserves file
        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[Metric("storage.volume.c.free_gb", 80.0, "GB", MetricStatus.HEALTHY, "psutil")],
        )
        with patch("src.main.run_collectors", return_value=[fake_res]):
            rc_run = main(["--run", "--force", "--data-dir", str(data_dir)])
        assert rc_run == 0
        assert config_path.read_bytes() == corrupt_raw
        assert len(list((data_dir / "reports").glob("*.html"))) == 1
        assert len(list((data_dir / "reports").glob("*.md"))) == 1

    def test_rejects_symlinks_and_reparse_points_on_config_and_parent(self, tmp_path: Path) -> None:
        from src.config import DEFAULT_USER_CONFIG, load_user_config, reset_user_config, save_user_config

        data_dir = tmp_path / "data"
        data_dir.mkdir()
        config_path = data_dir / "config.json"

        # 1. Symlink config.json rejected on load, save, and reset
        real_is_symlink = Path.is_symlink

        def _fake_is_symlink(self_path: Path) -> bool:
            if self_path == config_path:
                return True
            return real_is_symlink(self_path)

        with patch.object(Path, "is_symlink", _fake_is_symlink):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                load_user_config(data_dir=data_dir)
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                save_user_config(DEFAULT_USER_CONFIG, data_dir=data_dir)
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                reset_user_config(data_dir=data_dir)

        # 2. Junction/reparse-point parent dir rejected on load and save
        junction_dir = tmp_path / "junction_data"
        junction_dir.mkdir()
        real_lstat = os.lstat
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

        def _fake_lstat(p, *args, **kwargs):
            st = real_lstat(p, *args, **kwargs)
            if Path(p) == junction_dir:
                mock_st = MagicMock(wraps=st)
                mock_st.st_mode = st.st_mode
                mock_st.st_file_attributes = reparse_flag
                return mock_st
            return st

        with patch("src.utils.os.lstat", side_effect=_fake_lstat):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                load_user_config(data_dir=junction_dir)
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                save_user_config(DEFAULT_USER_CONFIG, data_dir=junction_dir)


class TestConfigCli:
    def test_config_show_set_reset_and_json_output(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"

        # 1. --config show --json prints defaults cleanly
        rc_show = main(["--config", "show", "--json", "--data-dir", str(data_dir)])
        assert rc_show == 0
        shown = json.loads(capsys.readouterr().out)
        assert shown == {
            "report_format": "both",
            "auto_open": True,
            "theme": "auto",
            "battery_deferral_pct": 20,
            "retention_count": 30,
            "redact_markdown": True,
        }

        # 2. --config set updates and persists
        rc_set = main(["--config", "set", "theme=dark", "--data-dir", str(data_dir)])
        assert rc_set == 0
        assert "dark" in capsys.readouterr().out

        rc_set2 = main(["--config", "set", "report_format=html", "--data-dir", str(data_dir)])
        assert rc_set2 == 0
        _ = capsys.readouterr()

        rc_show_text = main(["--config", "show", "--data-dir", str(data_dir)])
        assert rc_show_text == 0
        text_out = capsys.readouterr().out
        assert "theme" in text_out and "dark" in text_out
        assert "report_format" in text_out and "html" in text_out

        # 3. Invalid --config set returns non-zero and prints error to stderr
        rc_bad = main(["--config", "set", "theme=neon", "--data-dir", str(data_dir)])
        assert rc_bad != 0
        assert "theme" in capsys.readouterr().err.lower()

        rc_unknown = main(["--config", "set", "bogus=1", "--data-dir", str(data_dir)])
        assert rc_unknown != 0
        assert "unknown" in capsys.readouterr().err.lower()

        # 4. --config reset restores defaults
        rc_reset = main(["--config", "reset", "--json", "--data-dir", str(data_dir)])
        assert rc_reset == 0
        reset_payload = json.loads(capsys.readouterr().out)
        assert reset_payload["theme"] == "auto"
        assert reset_payload["report_format"] == "both"


class TestConfigWiringRunAndReporter:
    def _sample_sensitive_result(self) -> CheckResult:
        return CheckResult(
            module="security_tasks",
            status=ModuleStatus.OK,
            metrics=[
                Metric(
                    name="hardware.driver.wifi.version",
                    value="23.40.0.4",
                    unit="version",
                    status=MetricStatus.HEALTHY,
                    source="cim:Win32_PnPSignedDriver",
                    reason=r"Host WORKSTATION-99 at C:\Users\alice_dev\Downloads",
                ),
                Metric(
                    name="security.tasks.sample",
                    value="ok",
                    unit="status",
                    status=MetricStatus.HEALTHY,
                    source="cim:Get-ScheduledTask",
                    reason="Task host=WORKSTATION-99 IP 192.168.1.42 MAC AA:BB:CC:DD:EE:FF SerialNumber=SN123456789",
                ),
            ],
        )

    def test_report_format_html_only_and_md_only_generate_zero_unwanted_files(
        self, tmp_path: Path
    ) -> None:
        fake_res = self._sample_sensitive_result()

        # 1. report_format=html -> generates ONLY .html (zero .md files)
        html_data = tmp_path / "html_only"
        assert main(["--config", "set", "report_format=html", "--data-dir", str(html_data)]) == 0
        with patch("src.main.run_collectors", return_value=[fake_res]):
            assert main(["--run", "--force", "--data-dir", str(html_data)]) == 0
        assert len(list((html_data / "reports").glob("*.html"))) == 1
        assert len(list((html_data / "reports").glob("*.md"))) == 0

        # 2. report_format=md -> generates ONLY .md (zero .html files) and --open doesn't crash
        md_data = tmp_path / "md_only"
        assert main(["--config", "set", "report_format=md", "--data-dir", str(md_data)]) == 0
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open,
        ):
            assert main(["--run", "--force", "--open", "--data-dir", str(md_data)]) == 0
        assert len(list((md_data / "reports").glob("*.md"))) == 1
        assert len(list((md_data / "reports").glob("*.html"))) == 0
        mock_open.assert_not_called()

    def test_explicit_open_flag_overrides_auto_open_false_while_bare_commands_do_not_open(
        self, tmp_path: Path
    ) -> None:
        fake_res = self._sample_sensitive_result()
        data_dir = tmp_path / "open_override"

        assert main(["--config", "set", "auto_open=false", "--data-dir", str(data_dir)]) == 0

        # 1. Bare --run without --open respects auto_open=false (no browser launch)
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_bare_run,
        ):
            assert main(["--run", "--force", "--data-dir", str(data_dir)]) == 0
        mock_open_bare_run.assert_not_called()

        # 2. Explicit --run --open overrides auto_open=false and opens the HTML report
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_run,
        ):
            assert main(["--run", "--force", "--open", "--data-dir", str(data_dir)]) == 0
        mock_open_run.assert_called_once()
        assert mock_open_run.call_args.args[0].endswith(".html")

        # 3. Bare --verify-fix without --open respects auto_open=false (no browser launch)
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_bare_vf,
        ):
            assert main(["--verify-fix", "--data-dir", str(data_dir)]) == 0
        mock_open_bare_vf.assert_not_called()

        # 4. Explicit --verify-fix --open overrides auto_open=false and opens the HTML report
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_vf,
        ):
            assert main(["--verify-fix", "--open", "--data-dir", str(data_dir)]) == 0
        mock_open_vf.assert_called_once()
        assert mock_open_vf.call_args.args[0].endswith(".html")

        # 5. With auto_open=true, bare --run without --open stays headless-safe, while --open launches browser
        assert main(["--config", "set", "auto_open=true", "--data-dir", str(data_dir)]) == 0
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_bare_true,
        ):
            assert main(["--run", "--force", "--data-dir", str(data_dir)]) == 0
        mock_open_bare_true.assert_not_called()

        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open_on,
        ):
            assert main(["--run", "--force", "--open", "--data-dir", str(data_dir)]) == 0
        mock_open_on.assert_called_once()
        assert mock_open_on.call_args.args[0].endswith(".html")

    def test_total_scan_duration_includes_batch_time_in_snapshot_html_and_markdown(
        self, tmp_path: Path
    ) -> None:
        from src.collectors.powershell_batch import BatchQueryResult, PowerShellBatchContext
        from src.storage import list_history_snapshots

        data_dir = tmp_path / "scan_duration"
        fake_batch = PowerShellBatchContext(
            results={
                "os_windows_update_events": BatchQueryResult(ok=True, data=[], duration_ms=1800),
                "hardware_drivers": BatchQueryResult(ok=True, data=[], duration_ms=2400),
            },
            batch_duration_ms=4250,
        )

        def _fake_collector(batch_context: PowerShellBatchContext | None = None) -> CheckResult:
            assert batch_context is fake_batch
            return CheckResult(
                module="os_servicing",
                status=ModuleStatus.OK,
                duration_ms=650,
                metrics=[
                    Metric("servicing.os.version", "Windows 11 Home 24H2", "version", MetricStatus.HEALTHY, "winreg")
                ],
            )

        with (
            patch("src.main._default_collectors", return_value=[("os_servicing", _fake_collector)]),
            patch("src.main._execute_powershell_batch", return_value=fake_batch),
        ):
            rc = main(["--run", "--force", "--data-dir", str(data_dir)])

        assert rc == 0
        hist_files = list_history_snapshots(data_dir=data_dir)
        assert len(hist_files) == 1
        snap = json.loads(hist_files[0].read_text(encoding="utf-8"))

        # Total scan duration includes batch_duration_ms (4250) + collector (650) >= 4900 ms
        assert snap.get("scan_duration_ms", 0) >= 4900
        assert snap.get("batch_duration_ms") == 4250
        assert snap.get("batch_timings") == {
            "os_windows_update_events": 1800,
            "hardware_drivers": 2400,
        }

        html_text = next((data_dir / "reports").glob("*.html")).read_text(encoding="utf-8")
        md_text = next((data_dir / "reports").glob("*.md")).read_text(encoding="utf-8")
        assert "Scan: <code>650 ms</code>" not in html_text
        assert "4.90 s" in html_text or "4.9" in html_text
        assert "Scan:" in md_text
        assert "4.90 s" in md_text or "4.9" in md_text

        # Direct renderer check with explicit scan_duration_ms=5432
        direct_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "scan_duration_ms": 5432,
            "batch_duration_ms": 4500,
            "batch_timings": {"hardware_drivers": 2400},
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 932,
                    "metrics": [],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        direct_html = render_html_report(direct_snap, analysis=analyze_snapshot(direct_snap))
        direct_md = render_markdown_report(direct_snap, analysis=analyze_snapshot(direct_snap))
        assert "Scan: <code>5.43 s</code>" in direct_html
        assert "`5.43 s`" in direct_md

    def test_notify_passes_configured_report_path_for_html_and_md_formats(
        self, tmp_path: Path
    ) -> None:
        fake_res = self._sample_sensitive_result()

        # 1. report_format=html -> toast receives .html report_path
        html_data = tmp_path / "notify_html"
        assert main(["--config", "set", "report_format=html", "--data-dir", str(html_data)]) == 0
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.send_windows_toast") as mock_toast_html,
        ):
            assert main(["--run", "--force", "--notify", "--data-dir", str(html_data)]) == 0
        mock_toast_html.assert_called_once()
        passed_html = mock_toast_html.call_args.kwargs.get("report_path")
        assert passed_html is not None
        assert Path(passed_html).suffix == ".html"
        assert Path(passed_html).exists()

        # 2. report_format=md -> toast receives .md report_path
        md_data = tmp_path / "notify_md"
        assert main(["--config", "set", "report_format=md", "--data-dir", str(md_data)]) == 0
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.send_windows_toast") as mock_toast_md,
        ):
            assert main(["--run", "--force", "--notify", "--data-dir", str(md_data)]) == 0
        mock_toast_md.assert_called_once()
        passed_md = mock_toast_md.call_args.kwargs.get("report_path")
        assert passed_md is not None
        assert Path(passed_md).suffix == ".md"
        assert Path(passed_md).exists()

    def test_theme_wired_into_html_report(self, tmp_path: Path) -> None:
        fake_res = self._sample_sensitive_result()
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [fake_res.to_dict()],
        }
        analysis = analyze_snapshot(snap)

        dark_html = render_html_report(snap, analysis=analysis, theme="dark")
        light_html = render_html_report(snap, analysis=analysis, theme="light")
        auto_html = render_html_report(snap, analysis=analysis, theme="auto")

        assert 'data-theme="dark"' in dark_html
        assert ':root[data-theme="dark"]' in dark_html
        assert 'data-theme="light"' in light_html
        assert ':root:not([data-theme="light"])' in light_html
        assert 'data-theme="auto"' in auto_html

        # End-to-end via config.json + --run
        data_dir = tmp_path / "themed"
        assert main(["--config", "set", "theme=dark", "--data-dir", str(data_dir)]) == 0
        with patch("src.main.run_collectors", return_value=[fake_res]):
            assert main(["--run", "--force", "--data-dir", str(data_dir)]) == 0
        report_html = next((data_dir / "reports").glob("*.html")).read_text(encoding="utf-8")
        assert 'data-theme="dark"' in report_html

    def test_retention_count_and_battery_deferral_wired_into_run(self, tmp_path: Path) -> None:
        fake_res = self._sample_sensitive_result()
        data_dir = tmp_path / "ret_data"
        reports_dir = data_dir / "reports"
        reports_dir.mkdir(parents=True)

        assert main(["--config", "set", "retention_count=5", "--data-dir", str(data_dir)]) == 0
        assert main(["--config", "set", "battery_deferral_pct=50", "--data-dir", str(data_dir)]) == 0

        # Battery at 35% unplugged defers when threshold is 50%
        mid_batt = FakeBattery(percent=35.0, secsleft=3600, power_plugged=False)
        with (
            patch("src.main.psutil.sensors_battery", return_value=mid_batt),
            patch("src.main.run_collectors") as mock_run,
        ):
            assert main(["--run", "--data-dir", str(data_dir)]) == 0
        mock_run.assert_not_called()

        # Pre-seed 7 older report pairs; running with retention_count=5 prunes down to 5 total groups
        for idx in range(7):
            stem = f"sentinel_report_2025-01-0{idx + 1}_01-00-AM"
            for ext in (".html", ".md"):
                p = reports_dir / f"{stem}{ext}"
                p.write_text(f"old {idx}", encoding="utf-8")
                ts = 1_700_000_000 + idx * 3600
                os.utime(p, (ts, ts))

        with patch("src.main.run_collectors", return_value=[fake_res]):
            assert main(["--run", "--force", "--data-dir", str(data_dir)]) == 0

        assert len(list(reports_dir.glob("*.html"))) == 5
        assert len(list(reports_dir.glob("*.md"))) == 5

    def test_markdown_redaction_default_on_opt_out_and_bundle_always_redacted(
        self, tmp_path: Path
    ) -> None:
        fake_res = self._sample_sensitive_result()
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [fake_res.to_dict()],
        }
        analysis = analyze_snapshot(snap)

        # Direct renderer default: redacted (parity with HTML) while preserving driver version
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            md_default = render_markdown_report(snap, analysis=analysis)
            md_unredacted = render_markdown_report(snap, analysis=analysis, redact=False)

        assert "alice_dev" not in md_default
        assert "WORKSTATION-99" not in md_default
        assert "192.168.1.42" not in md_default
        assert "SN123456789" not in md_default
        assert "23.40.0.4" in md_default

        assert "alice_dev" in md_unredacted
        assert "WORKSTATION-99" in md_unredacted
        assert "192.168.1.42" in md_unredacted

        # End-to-end: redact_markdown=false affects local .md, NEVER --bundle
        data_dir = tmp_path / "privacy_data"
        assert main(["--config", "set", "redact_markdown=false", "--data-dir", str(data_dir)]) == 0
        with (
            patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}),
            patch("src.main.run_collectors", return_value=[fake_res]),
        ):
            assert main(["--run", "--force", "--data-dir", str(data_dir)]) == 0

        local_md = next((data_dir / "reports").glob("*.md")).read_text(encoding="utf-8")
        local_html = next((data_dir / "reports").glob("*.html")).read_text(encoding="utf-8")
        assert "alice_dev" in local_md
        assert "WORKSTATION-99" in local_md
        assert "alice_dev" not in local_html
        assert "WORKSTATION-99" not in local_html

        bundle_zip = tmp_path / "strict_bundle.zip"
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            assert main(["--bundle", "--data-dir", str(data_dir), "--out", str(bundle_zip)]) == 0

        with zipfile.ZipFile(bundle_zip, "r") as zf:
            for member in ("manifest.json", "snapshot.json", "report.md", "report.html"):
                blob = zf.read(member).decode("utf-8")
                assert "alice_dev" not in blob, f"Bundle {member} leaked username!"
                assert "WORKSTATION-99" not in blob, f"Bundle {member} leaked hostname!"
                assert "192.168.1.42" not in blob, f"Bundle {member} leaked IP!"
                assert "SN123456789" not in blob, f"Bundle {member} leaked serial!"


class TestMenuSettingsIntegration:
    def test_menu_has_settings_option_delegating_to_cli_without_json_duplication(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        raw = menu_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "win_sentinel_menu.ps1 must be UTF-8 without BOM"
        assert b"\r\n" in raw, "win_sentinel_menu.ps1 must use CRLF"
        assert b"\n" not in raw.replace(b"\r\n", b""), "win_sentinel_menu.ps1 must not contain bare LF"

        text = raw.decode("utf-8")
        assert "win-sentinel - Settings" in text
        for setting_label in (
            "[1] Report File Type          (Web Page / Text / Both)",
            "[2] Open Report Automatically (On / Off)",
            "[3] Color Theme               (Auto / Dark / Light)",
            "[4] Skip Auto-Scan Under %    (5% - 80% battery)",
            "[5] Keep Last N Reports       (5 - 365)",
            "[6] Hide Private Info in Text (On / Off)",
            "[7] Reset All Settings to Default",
            "[0] Back to Main Menu",
        ):
            assert setting_label in text
        assert '"--config", "show"' in text
        assert '"--config", "set"' in text
        assert '"--config", "reset"' in text
        # No duplicated JSON config parsing/writing logic in PowerShell settings helpers
        assert "ConvertTo-Json" not in text
        config_start = text.index("function Get-SentinelConfig")
        config_end = text.index("function ", config_start + 1)
        settings_start = text.index("function Show-SettingsMenu")
        settings_end = text.find("function ", settings_start + 1)
        if settings_end == -1:
            settings_end = len(text)
        assert "ConvertFrom-Json" not in text[config_start:config_end]
        assert "ConvertFrom-Json" not in text[settings_start:settings_end]

        ps_cmd = (
            "$tokens = $null; $errors = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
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

    def test_menu_respects_auto_open_and_opens_md_report_when_report_format_is_md(
        self, tmp_path: Path
    ) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        menu_text = menu_path.read_text(encoding="utf-8")

        # Menu reads effective config via CLI helper (no ConvertFrom-Json in Get-SentinelConfig) and gates auto-open
        assert "Get-SentinelConfig" in menu_text
        assert "auto_open" in menu_text
        assert "ConvertTo-Json" not in menu_text
        config_start = menu_text.index("function Get-SentinelConfig")
        config_end = menu_text.index("function ", config_start + 1)
        assert "ConvertFrom-Json" not in menu_text[config_start:config_end]

        # Load function definitions from win_sentinel_menu.ps1 into PowerShell and mock Start-Process
        fake_repo = tmp_path / "repo"
        reports_dir = fake_repo / "data" / "reports"
        reports_dir.mkdir(parents=True)
        stale_html = reports_dir / "sentinel_report_2025-01-01_01-00-AM.html"
        fresh_md = reports_dir / "sentinel_report_2026-12-27_06-00-PM.md"
        stale_html.write_text("<html>stale</html>", encoding="utf-8")
        fresh_md.write_text("# fresh markdown", encoding="utf-8")
        os.utime(stale_html, (1_700_000_000, 1_700_000_000))
        os.utime(fresh_md, (1_800_000_000, 1_800_000_000))

        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$script:Launched = New-Object System.Collections.Generic.List[string]; "
            "function Start-Process { param([string]$FilePath) $script:Launched.Add($FilePath) }; "
            f"Open-LatestHtmlReport -RepoRootPath '{fake_repo}' -ReportFormat 'md'; "
            "Write-Output ('OPENED_MD=' + ($script:Launched -join '|')); "
            "$script:Launched.Clear(); "
            f"Open-LatestHtmlReport -RepoRootPath '{fake_repo}' -ReportFormat 'html'; "
            "Write-Output ('OPENED_HTML=' + ($script:Launched -join '|'));"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        assert f"OPENED_MD={fresh_md}" in completed.stdout
        assert f"OPENED_HTML={stale_html}" in completed.stdout

    def test_menu_settings_friendly_input_mapping_and_plain_english_labels(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$checks = @("
            "  ('FMT_HTML=' + (Format-ReportFormatLabel -Value 'html')),"
            "  ('FMT_MD=' + (Format-ReportFormatLabel -Value 'md')),"
            "  ('FMT_BOTH=' + (Format-ReportFormatLabel -Value 'both')),"
            "  ('ON=' + (Format-OnOffLabel -Value $true)),"
            "  ('OFF=' + (Format-OnOffLabel -Value $false)),"
            "  ('TH_DARK=' + (Format-ThemeLabel -Value 'dark')),"
            "  ('IN_WEB=' + (ConvertTo-ReportFormatValue -RawInput 'Web')),"
            "  ('IN_WEBPAGE=' + (ConvertTo-ReportFormatValue -RawInput 'WebPage')),"
            "  ('IN_HTML=' + (ConvertTo-ReportFormatValue -RawInput 'html')),"
            "  ('IN_1=' + (ConvertTo-ReportFormatValue -RawInput '1')),"
            "  ('IN_TEXT=' + (ConvertTo-ReportFormatValue -RawInput 'Text')),"
            "  ('IN_MD=' + (ConvertTo-ReportFormatValue -RawInput 'MD')),"
            "  ('IN_2=' + (ConvertTo-ReportFormatValue -RawInput '2')),"
            "  ('IN_BOTH=' + (ConvertTo-ReportFormatValue -RawInput 'BOTH')),"
            "  ('IN_3=' + (ConvertTo-ReportFormatValue -RawInput '3')),"
            "  ('IN_BAD_FMT=' + [string]($null -eq (ConvertTo-ReportFormatValue -RawInput 'pdf'))),"
            "  ('B_ON=' + (ConvertTo-BoolConfigValue -RawInput 'On')),"
            "  ('B_Y=' + (ConvertTo-BoolConfigValue -RawInput 'y')),"
            "  ('B_YES=' + (ConvertTo-BoolConfigValue -RawInput 'YES')),"
            "  ('B_TRUE=' + (ConvertTo-BoolConfigValue -RawInput 'true')),"
            "  ('B_1=' + (ConvertTo-BoolConfigValue -RawInput '1')),"
            "  ('B_OFF=' + (ConvertTo-BoolConfigValue -RawInput 'Off')),"
            "  ('B_N=' + (ConvertTo-BoolConfigValue -RawInput 'n')),"
            "  ('B_NO=' + (ConvertTo-BoolConfigValue -RawInput 'No')),"
            "  ('B_FALSE=' + (ConvertTo-BoolConfigValue -RawInput 'FALSE')),"
            "  ('B_0=' + (ConvertTo-BoolConfigValue -RawInput '0')),"
            "  ('B_BAD=' + [string]($null -eq (ConvertTo-BoolConfigValue -RawInput 'maybe'))),"
            "  ('T_AUTO=' + (ConvertTo-ThemeValue -RawInput 'Auto')),"
            "  ('T_1=' + (ConvertTo-ThemeValue -RawInput '1')),"
            "  ('T_DARK=' + (ConvertTo-ThemeValue -RawInput 'DARK')),"
            "  ('T_2=' + (ConvertTo-ThemeValue -RawInput '2')),"
            "  ('T_LIGHT=' + (ConvertTo-ThemeValue -RawInput 'light')),"
            "  ('T_3=' + (ConvertTo-ThemeValue -RawInput '3')),"
            "  ('T_BAD=' + [string]($null -eq (ConvertTo-ThemeValue -RawInput 'neon')))"
            "); "
            "$checks | ForEach-Object { Write-Output $_ }"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = set(completed.stdout.splitlines())
        for expected in (
            "FMT_HTML=Web Page",
            "FMT_MD=Text",
            "FMT_BOTH=Both",
            "ON=On",
            "OFF=Off",
            "TH_DARK=Dark",
            "IN_WEB=html",
            "IN_WEBPAGE=html",
            "IN_HTML=html",
            "IN_1=html",
            "IN_TEXT=md",
            "IN_MD=md",
            "IN_2=md",
            "IN_BOTH=both",
            "IN_3=both",
            "IN_BAD_FMT=True",
            "B_ON=true",
            "B_Y=true",
            "B_YES=true",
            "B_TRUE=true",
            "B_1=true",
            "B_OFF=false",
            "B_N=false",
            "B_NO=false",
            "B_FALSE=false",
            "B_0=false",
            "B_BAD=True",
            "T_AUTO=auto",
            "T_1=auto",
            "T_DARK=dark",
            "T_2=dark",
            "T_LIGHT=light",
            "T_3=light",
            "T_BAD=True",
        ):
            assert expected in lines, f"Expected {expected!r} in output:\n{completed.stdout}"

    def test_menu_elevated_launcher_neutralizes_unicode_smart_quote_breakout(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$q2018 = [char]0x2018; $q2019 = [char]0x2019; $q201A = [char]0x201A; $q201B = [char]0x201B; "
            "$RepoRoot = 'C:\\Users\\O' + $q2019 + '; Write-Output INJECTED_ROOT; #' + $q2018 + '\\win-sentinel'; "
            "$PythonExe = 'C:\\Users\\O' + $q201A + '; Write-Output INJECTED_PY; #\\python.exe'; "
            "$script:CapturedEncoded = $null; "
            "function Start-Process { "
            "  param([string]$FilePath, [string[]]$ArgumentList, [string]$WorkingDirectory, [string]$Verb, [switch]$Wait, [switch]$PassThru) "
            "  $idx = [Array]::IndexOf($ArgumentList, '-EncodedCommand'); "
            "  if ($idx -ge 0 -and ($idx + 1) -lt $ArgumentList.Length) { $script:CapturedEncoded = $ArgumentList[$idx + 1] }; "
            "  return [pscustomobject]@{ ExitCode = 0 } "
            "}; "
            "$evilArg = '--run' + $q201B + '; Write-Output INJECTED_ARG; #'; "
            "$ok = Invoke-SentinelElevated -Arguments @($evilArg, '--force'); "
            "if (-not $ok -or [string]::IsNullOrEmpty($script:CapturedEncoded)) { exit 3 }; "
            "$decoded = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($script:CapturedEncoded)); "
            "$innerTokens = $null; $innerErrors = $null; "
            "$innerAst = [System.Management.Automation.Language.Parser]::ParseInput($decoded, [ref]$innerTokens, [ref]$innerErrors); "
            "Write-Output ('PARSE_ERRORS=' + $innerErrors.Count); "
            "$cmds = $innerAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true); "
            "$cmdNames = @($cmds | ForEach-Object { $_.GetCommandName() }); "
            "Write-Output ('HAS_WRITE_OUTPUT=' + ($cmdNames -contains 'Write-Output')); "
            "$strLiterals = @($innerAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value }); "
            "Write-Output ('ROOT_ROUNDTRIP=' + ($strLiterals -contains $RepoRoot)); "
            "Write-Output ('PY_ROUNDTRIP=' + ($strLiterals -contains $PythonExe)); "
            "Write-Output ('ARG_ROUNDTRIP=' + ($strLiterals -contains $evilArg));"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = set(completed.stdout.splitlines())
        assert "PARSE_ERRORS=0" in lines, completed.stdout
        assert "HAS_WRITE_OUTPUT=False" in lines, completed.stdout
        assert "ROOT_ROUNDTRIP=True" in lines, completed.stdout
        assert "PY_ROUNDTRIP=True" in lines, completed.stdout
        assert "ARG_ROUNDTRIP=True" in lines, completed.stdout

    def test_menu_settings_numeric_inputs_reject_non_numeric_injection_before_python(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "function Get-SentinelConfig { return @{ report_format='both'; auto_open=$true; theme='auto'; battery_deferral_pct=20; retention_count=30; redact_markdown=$true } }; "
            "$script:Invoked = New-Object System.Collections.Generic.List[string]; "
            "function Invoke-Sentinel { param([string[]]$Arguments) $script:Invoked.Add(($Arguments -join ' ')) }; "
            "$script:HostOut = New-Object System.Collections.Generic.List[string]; "
            "function Write-Host { param([object]$Object = '', [ConsoleColor]$ForegroundColor, [switch]$NoNewline) $script:HostOut.Add([string]$Object) }; "
            "$script:Inputs = [System.Collections.Queue]::new(@("
            "  '4', '50\" --config reset',"
            "  '4', '-10',"
            "  '4', '35%',"
            "  '5', '50\\\" --data-dir C:\\Temp --config reset',"
            "  '5', '60',"
            "  '0'"
            ")); "
            "function Read-MenuInput { param([string]$Prompt) if ($script:Inputs.Count -gt 0) { return $script:Inputs.Dequeue() } return $null }; "
            "Show-SettingsMenu; "
            "Write-Output ('INVOKED_COUNT=' + $script:Invoked.Count); "
            "foreach ($call in $script:Invoked) { Write-Output ('CALL=' + $call) }; "
            "$rejectedMsgs = @($script:HostOut | Where-Object { $_ -match 'Invalid|whole number|number' }); "
            "Write-Output ('REJECTED_MSG_COUNT=' + $rejectedMsgs.Count);"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = completed.stdout.splitlines()
        assert "INVOKED_COUNT=2" in lines, completed.stdout
        assert "CALL=--config set battery_deferral_pct=35" in lines, completed.stdout
        assert "CALL=--config set retention_count=60" in lines, completed.stdout
        assert not any("--config reset" in line or "--data-dir" in line for line in lines), completed.stdout
        rejected_line = next((line for line in lines if line.startswith("REJECTED_MSG_COUNT=")), "REJECTED_MSG_COUNT=0")
        assert int(rejected_line.split("=", 1)[1]) >= 3, completed.stdout

    def test_menu_named_checkpoints_validation_and_options(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        raw = menu_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "win_sentinel_menu.ps1 must be UTF-8 without BOM"
        assert b"\r\n" in raw, "win_sentinel_menu.ps1 must use CRLF"
        assert b"\n" not in raw.replace(b"\r\n", b""), "win_sentinel_menu.ps1 must not contain bare LF"

        text = raw.decode("utf-8")
        assert "[12] Save Named Checkpoint" in text
        assert "[13] Compare Against Checkpoint" in text
        assert "Test-ValidCheckpointName" in text
        assert '"--checkpoint"' in text
        assert '"--compare-checkpoint"' in text
        assert '"--list-checkpoints"' in text
        assert '"--json"' in text
        assert "ConvertFrom-Json" in text
        assert "ConvertTo-Json" not in text

        # Zero raw CLI flags in Write-Host display text
        for line in text.splitlines():
            if "Write-Host" in line:
                for raw_flag in ("--checkpoint", "--compare-checkpoint", "--list-checkpoints", "--json"):
                    assert raw_flag not in line, f"Raw CLI flag {raw_flag!r} found in menu display: {line}"

        # Test Test-ValidCheckpointName via PowerShell AST loader
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$good = @('pre_update', 'before-driver', 'A', ('a' * 48)); "
            "$bad = @('', '../evil', 'a/b', 'a\\b', '-dash', '_under', 'has space', 'a;calc', ('a' * 49)); "
            "foreach ($g in $good) { if (-not (Test-ValidCheckpointName -Name $g)) { Write-Output ('BAD_REJECT=' + $g); exit 1 } }; "
            "foreach ($b in $bad) { if (Test-ValidCheckpointName -Name $b) { Write-Output ('BAD_ACCEPT=' + $b); exit 1 } }; "
            "Write-Output 'CP_VALIDATE_OK'"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        assert "CP_VALIDATE_OK" in completed.stdout

    def test_menu_save_checkpoint_blank_generates_timestamp_and_validates_custom_names(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$script:Calls = New-Object System.Collections.Generic.List[string]; "
            "$script:Logs = New-Object System.Collections.Generic.List[string]; "
            "$script:Inputs = New-Object System.Collections.Generic.Queue[object]; "
            "function Write-Host { param([object]$Object, [string]$ForegroundColor, [switch]$NoNewline) $script:Logs.Add([string]$Object) }; "
            "function Read-MenuInput { param([string]$Prompt) if ($script:Inputs.Count -gt 0) { return $script:Inputs.Dequeue() } return $null }; "
            "function Invoke-Sentinel { param([string[]]$Arguments) $script:Calls.Add(($Arguments -join ' ')) }; "
            "$script:Inputs.Enqueue(''); Invoke-SaveCheckpointMenu; "
            "$script:Inputs.Enqueue('   '); Invoke-SaveCheckpointMenu; "
            "$script:Inputs.Enqueue('pre_update'); Invoke-SaveCheckpointMenu; "
            "$script:Inputs.Enqueue('../evil'); Invoke-SaveCheckpointMenu; "
            "$script:Inputs.Enqueue($null); Invoke-SaveCheckpointMenu; "
            "$script:Calls | ForEach-Object { Write-Output ('CALL=' + $_) }; "
            "$script:Logs | ForEach-Object { Write-Output ('LOG=' + $_) }"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        calls = [line.removeprefix("CALL=") for line in lines if line.startswith("CALL=")]
        logs = [line.removeprefix("LOG=") for line in lines if line.startswith("LOG=")]
        assert len(calls) == 3, completed.stdout
        assert re.fullmatch(r"--checkpoint cp_\d{8}_\d{6}", calls[0]), calls[0]
        assert re.fullmatch(r"--checkpoint cp_\d{8}_\d{6}", calls[1]), calls[1]
        assert calls[2] == "--checkpoint pre_update", calls[2]
        assert any("Invalid checkpoint name '../evil'" in line for line in logs), logs
        assert any("Checkpoint save cancelled." in line for line in logs), logs

    def test_menu_compare_checkpoint_numbered_picker_sorting_and_single_item_ps51(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$script:Calls = New-Object System.Collections.Generic.List[string]; "
            "$script:Logs = New-Object System.Collections.Generic.List[string]; "
            "$script:Inputs = New-Object System.Collections.Generic.Queue[object]; "
            "$script:Prompts = 0; "
            "$script:MockJson = ''; "
            "function Write-Host { param([object]$Object, [string]$ForegroundColor, [switch]$NoNewline) $script:Logs.Add([string]$Object) }; "
            "function Read-MenuInput { param([string]$Prompt) $script:Prompts++; if ($script:Inputs.Count -gt 0) { return $script:Inputs.Dequeue() } return $null }; "
            "function Get-SentinelConfig { return @{ auto_open = $true; report_format = 'both' } }; "
            "function Invoke-Sentinel { param([string[]]$Arguments) $script:Calls.Add(($Arguments -join ' ')) }; "
            "function Invoke-SentinelListCheckpointsJson { return @{ ExitCode = 0; Output = @($script:MockJson) } }; "
            # Case 1: Empty list
            "$script:MockJson = '{\"checkpoints\": []}'; "
            "Invoke-CompareCheckpointMenu; "
            "$emptyPrompts = $script:Prompts; "
            # Case 2: Single item (PS 5.1 @(...) trap check)
            "$script:MockJson = '{\"checkpoints\": [{\"name\": \"only_cp\", \"saved_at\": \"2026-12-28T10:00:00Z\", \"valid\": true}]}'; "
            "$script:Inputs.Enqueue(''); "
            "Invoke-CompareCheckpointMenu; "
            # Case 3: Multiple items given oldest-first -> must sort newest-first
            "$script:MockJson = '{\"checkpoints\": [{\"name\": \"old_cp\", \"saved_at\": \"2026-12-01T08:00:00Z\", \"valid\": true}, {\"name\": \"new_cp\", \"saved_at\": \"2026-12-28T11:00:00Z\", \"valid\": true}]}'; "
            "$script:Inputs.Enqueue(''); "
            "Invoke-CompareCheckpointMenu; "
            "$script:Inputs.Enqueue('2'); "
            "Invoke-CompareCheckpointMenu; "
            "Write-Output ('EMPTY_PROMPTS=' + $emptyPrompts); "
            "$script:Calls | ForEach-Object { Write-Output ('CALL=' + $_) }; "
            "$script:Logs | ForEach-Object { Write-Output ('LOG=' + $_) }"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        assert "EMPTY_PROMPTS=0" in lines, completed.stdout
        calls = [line.removeprefix("CALL=") for line in lines if line.startswith("CALL=")]
        logs = [line.removeprefix("LOG=") for line in lines if line.startswith("LOG=")]
        assert "No saved checkpoints yet. Use option [12] first." in logs, logs
        assert any("[1]" in line and "only_cp" in line for line in logs), logs
        assert calls == [
            "--compare-checkpoint only_cp --open",
            "--compare-checkpoint new_cp --open",
            "--compare-checkpoint old_cp --open",
        ], completed.stdout
        # Verify explicit newest-first numbering in the last listing
        new_lines = [i for i, line in enumerate(logs) if "[1]" in line and "new_cp" in line]
        old_lines = [i for i, line in enumerate(logs) if "[2]" in line and "old_cp" in line]
        assert new_lines and old_lines and new_lines[-1] < old_lines[-1], logs

    def test_menu_compare_checkpoint_handles_invalid_selection_bad_names_and_json_errors(self) -> None:
        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        ps_harness = (
            "$tokens = $null; $errors = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{menu_path}', [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 2 }; "
            "$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true); "
            "foreach ($fn in $fns) { Invoke-Expression $fn.Extent.Text }; "
            "$script:Calls = New-Object System.Collections.Generic.List[string]; "
            "$script:Logs = New-Object System.Collections.Generic.List[string]; "
            "$script:Inputs = New-Object System.Collections.Generic.Queue[object]; "
            "$script:MockRc = 0; "
            "$script:MockOut = @(); "
            "function Write-Host { param([object]$Object, [string]$ForegroundColor, [switch]$NoNewline) $script:Logs.Add([string]$Object) }; "
            "function Read-MenuInput { param([string]$Prompt) if ($script:Inputs.Count -gt 0) { return $script:Inputs.Dequeue() } return $null }; "
            "function Get-SentinelConfig { return @{ auto_open = $true; report_format = 'both' } }; "
            "function Invoke-Sentinel { param([string[]]$Arguments) $script:Calls.Add(($Arguments -join ' ')) }; "
            "function Invoke-SentinelListCheckpointsJson { return @{ ExitCode = $script:MockRc; Output = $script:MockOut } }; "
            # Invalid selections
            "$script:MockRc = 0; "
            "$script:MockOut = @('{\"checkpoints\": [{\"name\": \"good_cp\", \"saved_at\": \"2026-12-28T10:00:00Z\", \"valid\": true}]}'); "
            "foreach ($badPick in @('0', '9', 'abc', '99999999999999999999')) { $script:Inputs.Enqueue($badPick); Invoke-CompareCheckpointMenu }; "
            # Malicious checkpoint name in JSON
            "$script:MockOut = @('{\"checkpoints\": [{\"name\": \"../evil\", \"saved_at\": \"2026-12-28T10:00:00Z\", \"valid\": true}]}'); "
            "$script:Inputs.Enqueue(''); Invoke-CompareCheckpointMenu; "
            # Non-zero exit code
            "$script:MockRc = 1; $script:MockOut = @(); Invoke-CompareCheckpointMenu; "
            # Malformed JSON
            "$script:MockRc = 0; $script:MockOut = @('{not-json'); Invoke-CompareCheckpointMenu; "
            # Empty output
            "$script:MockOut = @(''); Invoke-CompareCheckpointMenu; "
            # Missing checkpoints property
            "$script:MockOut = @('{}'); Invoke-CompareCheckpointMenu; "
            # Null checkpoints property
            "$script:MockOut = @('{\"checkpoints\": null}'); Invoke-CompareCheckpointMenu; "
            "Write-Output ('CALL_COUNT=' + $script:Calls.Count); "
            "$script:Logs | ForEach-Object { Write-Output ('LOG=' + $_) }"
        )
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_harness],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr or completed.stdout
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        assert "CALL_COUNT=0" in lines, completed.stdout
        logs = [line.removeprefix("LOG=") for line in lines if line.startswith("LOG=")]
        assert sum("Invalid selection" in line for line in logs) == 4, logs
        assert any("Invalid checkpoint name '../evil'" in line for line in logs), logs
        assert any("Could not load saved checkpoints." in line for line in logs), logs
        assert any("Could not parse saved checkpoints list." in line for line in logs), logs
        assert any("Saved checkpoints output was empty." in line for line in logs), logs
        assert sum("Saved checkpoints response was malformed." in line for line in logs) == 2, logs



