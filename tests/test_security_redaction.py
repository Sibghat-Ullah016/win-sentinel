from __future__ import annotations

import json
import subprocess
import zipfile
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

import pytest

from src.analyzer import analyze_snapshot
from src.main import main
from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
from src.reporter import (
    BUNDLE_ALLOWLIST,
    export_redacted_bundle,
    redact_payload,
    redact_text,
    render_html_report,
    render_markdown_report,
)

FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])


def _sample_xss_and_sensitive_snapshot() -> dict:
    return {
        "schema_version": 1,
        "collected_at": "2026-12-24T12:00:00Z",
        "mode": "portable_audit",
        "collectors": [
            {
                "module": "security_tasks",
                "status": "ok",
                "collected_at": "2026-12-24T12:00:00Z",
                "duration_ms": 15,
                "requires_admin": False,
                "schema_version": 1,
                "metrics": [
                    {
                        "name": "hardware.driver.wifi.version",
                        "value": "23.40.0.4",
                        "unit": "version",
                        "status": "healthy",
                        "source": "cim:Win32_PnPSignedDriver",
                        "reason": "Host WORKSTATION-99 at C:\\Users\\alice_dev\\Downloads",
                    },
                    {
                        "name": "security.tasks.sample",
                        "value": "<script>alert(1)</script>",
                        "unit": "status",
                        "status": "warning",
                        "source": "cim:Get-ScheduledTask",
                        "reason": 'Task <img src=x onerror=alert(1)> "quoted" IP 192.168.1.42 MAC AA:BB:CC:DD:EE:FF SerialNumber=SN123456789',
                    },
                ],
                "alerts": [
                    {
                        "alert_id": "security.task_executable_missing",
                        "category": "config",
                        "severity": "warning",
                        "summary": "Task <script>alert(2)</script> missing for alice_dev on WORKSTATION-99",
                        "evidence": (
                            "C:\\Users\\alice_dev\\AppData\\tool.exe --token=supersecret123 "
                            "host=WORKSTATION-99 ip=10.20.30.40 mac=00-11-22-33-44-55 Serial=WD-WMC123456"
                        ),
                        "confidence": "high",
                        "fix_hint": 'Inspect "<img src=x onerror=alert(3)>" in taskschd.msc',
                        "blast_radius": "manual_review",
                        "dedup_key": "security.task_executable_missing",
                    }
                ],
                "errors": ["Error on WORKSTATION-99: <script>alert(4)</script>"],
            }
        ],
    }


class TestHtmlXssProtection:
    def test_html_report_escapes_all_untrusted_inputs_and_enforces_strict_csp(self) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        analysis = analyze_snapshot(snapshot)
        html_out = render_html_report(snapshot, notes=["Note <script>evil()</script>"], analysis=analysis)

        assert (
            '<meta http-equiv="Content-Security-Policy" '
            "content=\"default-src 'none'; style-src 'unsafe-inline';\">"
        ) in html_out
        # Zero raw script tags or unescaped HTML injection payloads
        assert "<script>" not in html_out.lower()
        assert "</script>" not in html_out.lower()
        assert "<img src=x" not in html_out.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
        assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
        assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_out
        assert "&lt;script&gt;evil()&lt;/script&gt;" in html_out
        # Zero external CDN or remote asset references
        assert "http://" not in html_out.lower()
        assert "https://" not in html_out.lower()

    def test_executive_html_report_has_redaction_hero_verdict_kpis_and_collapsed_details(
        self,
    ) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        snapshot["is_admin"] = False
        snapshot["collectors"][0]["metrics"].append(
            {
                "name": "hardware.disk.0.wear_percent",
                "value": None,
                "unit": "%",
                "status": "permission_denied",
                "source": "cim:Get-StorageReliabilityCounter",
                "reason": "Access denied for alice_dev on WORKSTATION-99",
            }
        )
        analysis = analyze_snapshot(snapshot)
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            html_out = render_html_report(snapshot, analysis=analysis)

        # Security: zero <script>, full redaction directly inside HTML output
        assert "<script" not in html_out.lower()
        assert "alice_dev" not in html_out
        assert "WORKSTATION-99" not in html_out
        assert "192.168.1.42" not in html_out
        assert "10.20.30.40" not in html_out
        assert "SN123456789" not in html_out
        assert "supersecret123" not in html_out
        # Driver version stays readable
        assert "23.40.0.4" in html_out

        # Executive 5-second layout elements
        assert "Standard Mode" in html_out
        assert "Needs Attention" in html_out or "Action Required" in html_out
        assert "At-a-Glance Health" in html_out or "kpi-grid" in html_out
        assert "Disk Free" in html_out
        assert "Battery Health" in html_out
        assert "Startup Apps" in html_out
        assert "<details" in html_out
        assert "table-wrap" in html_out
        # Single calm elevation banner when permission_denied exists in Standard Mode
        assert "SSD Wear" in html_out and "Secure Boot" in html_out

        # Healthy empty-state card renders "All Good"
        healthy_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T13:59:00Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "duration_ms": 250,
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""}
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "power_stability",
                    "status": "ok",
                    "duration_ms": 100,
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
        healthy_html = render_html_report(healthy_snap, analysis=analyze_snapshot(healthy_snap))
        assert "All Good" in healthy_html
        assert "Admin Mode" in healthy_html


class TestRedactionEngine:
    def test_redacts_paths_usernames_hostnames_network_serials_and_secrets(self) -> None:
        raw = (
            "User C:\\Users\\alice_dev\\Downloads on WORKSTATION-99 "
            "IPv4 192.168.1.42 IPv6 fe80::1ff:fe23:4567:890a MAC AA:BB:CC:DD:EE:FF "
            "SerialNumber=SN987654321 cmd --token=mysecretvalue Bearer eyJhbGciOiJIUzI1NiJ9 "
            "at 2026-12-24T12:00:00Z"
        )
        redacted = redact_text(raw, username="alice_dev", computer_name="WORKSTATION-99")

        assert "alice_dev" not in redacted
        assert "WORKSTATION-99" not in redacted
        assert "192.168.1.42" not in redacted
        assert "fe80::1ff:fe23:4567:890a" not in redacted
        assert "AA:BB:CC:DD:EE:FF" not in redacted
        assert "SN987654321" not in redacted
        assert "mysecretvalue" not in redacted
        assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
        assert "C:\\Users\\<USER>\\Downloads" in redacted
        # UTC ISO timestamp must remain intact
        assert "2026-12-24T12:00:00Z" in redacted

    def test_redact_payload_preserves_driver_versions_while_redacting_sensitive_fields(self) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        redacted = redact_payload(snapshot, username="alice_dev", computer_name="WORKSTATION-99")

        dumped = json.dumps(redacted)
        assert "alice_dev" not in dumped
        assert "WORKSTATION-99" not in dumped
        assert "192.168.1.42" not in dumped
        assert "10.20.30.40" not in dumped
        assert "AA:BB:CC:DD:EE:FF" not in dumped
        assert "00-11-22-33-44-55" not in dumped
        assert "SN123456789" not in dumped
        assert "WD-WMC123456" not in dumped
        assert "supersecret123" not in dumped
        # Driver version must not be mangled into <REDACTED_IP>
        wifi_metric = redacted["collectors"][0]["metrics"][0]
        assert wifi_metric["value"] == "23.40.0.4"

    def test_redacts_spaced_and_short_usernames_ipv6_edge_cases_quoted_serials_and_env_secrets(
        self,
    ) -> None:
        raw = (
            r"Path1 C:\Users\John Doe\Downloads Path2 C:\Users\Jane Smith\AppData\Local "
            "IPv6 ::1 and ::ffff:10.0.0.1 and 2001:db8:: "
            'SerialNumber="SN123456789" '
            "cmd --api_key=abc12345 API_KEY=xyz98765 "
            "host WORKSTATION-99.corp.local"
        )
        redacted = redact_text(
            raw,
            username="John Doe",
            computer_name="WORKSTATION-99",
            extra_tokens=("WORKSTATION-99.corp.local", "CORP"),
        )
        assert "John" not in redacted
        assert "Doe" not in redacted
        assert "Jane" not in redacted
        assert "Smith" not in redacted
        assert r"C:\Users\<USER>\Downloads" in redacted
        assert r"C:\Users\<USER>\AppData\Local" in redacted
        assert "::1" not in redacted
        assert "2001:db8::" not in redacted
        assert "10.0.0.1" not in redacted
        assert "SN123456789" not in redacted
        assert "abc12345" not in redacted
        assert "xyz98765" not in redacted
        assert "corp.local" not in redacted

        short_redacted = redact_text("User li ran task", username="li", computer_name="PC")
        assert " li " not in short_redacted
        assert "<USER>" in short_redacted

    def test_redact_payload_preserves_version_strings_in_drift_observations(self) -> None:
        analysis_dict = {
            "config_drift": [
                {
                    "metric": "hardware.driver.wifi.version",
                    "label": "Wi-Fi Driver Version",
                    "baseline_value": "23.40.0.4",
                    "current_value": "23.50.0.1",
                    "summary": "Wi-Fi Driver Version changed from '23.40.0.4' to '23.50.0.1'",
                }
            ]
        }
        redacted = redact_payload(analysis_dict, username="alice_dev", computer_name="WORKSTATION-99")
        drift = redacted["config_drift"][0]
        assert drift["baseline_value"] == "23.40.0.4"
        assert drift["current_value"] == "23.50.0.1"
        assert "23.40.0.4" in drift["summary"]
        assert "23.50.0.1" in drift["summary"]


class TestRedactedZipBundle:
    def test_export_bundle_contains_only_allowlisted_redacted_files_and_valid_manifest(
        self, tmp_path: Path
    ) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        analysis = analyze_snapshot(snapshot)
        out_zip = tmp_path / "bundles" / "audit_bundle.zip"

        result_path = export_redacted_bundle(
            snapshot,
            analysis,
            out_zip,
            username="alice_dev",
            computer_name="WORKSTATION-99",
        )

        assert result_path == out_zip
        assert out_zip.exists()
        assert list(out_zip.parent.glob("*.tmp")) == []

        with zipfile.ZipFile(out_zip, "r") as zf:
            names = set(zf.namelist())
            assert names == set(BUNDLE_ALLOWLIST)

            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert manifest["schema_version"] == 1
            assert manifest["redacted"] is True
            assert set(manifest["files"]) == set(BUNDLE_ALLOWLIST)

            for entry_name in BUNDLE_ALLOWLIST:
                content = zf.read(entry_name).decode("utf-8")
                assert "alice_dev" not in content
                assert "WORKSTATION-99" not in content
                assert "192.168.1.42" not in content
                assert "10.20.30.40" not in content
                assert "supersecret123" not in content
                assert "SN123456789" not in content

            html_content = zf.read("report.html").decode("utf-8")
            assert "<script>" not in html_content.lower()

    def test_export_bundle_rejects_path_traversal_and_size_overflow(self, tmp_path: Path) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        analysis = analyze_snapshot(snapshot)

        with pytest.raises(ValueError, match="traversal"):
            export_redacted_bundle(snapshot, analysis, Path("../escape.zip"))

        with pytest.raises(ValueError, match="size"):
            export_redacted_bundle(
                snapshot,
                analysis,
                tmp_path / "tiny.zip",
                max_bundle_bytes=100,
            )


class TestCliPhase4Features:
    def test_run_defers_when_unplugged_low_battery_unless_forced(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        low_batt = FakeBattery(percent=14.0, secsleft=1200, power_plugged=False)

        with (
            patch("src.main.psutil.sensors_battery", return_value=low_batt),
            patch("src.main.run_collectors") as mock_run,
        ):
            rc = main(["--run", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_run.assert_not_called()
        assert not data_dir.exists()
        out = capsys.readouterr().out
        assert "deferred" in out.lower()
        assert "20%" in out

        # With --force, --run executes and writes both MD and HTML reports
        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[Metric("storage.volume.c.free_gb", 50.0, "GB", MetricStatus.HEALTHY, "psutil")],
        )
        with (
            patch("src.main.psutil.sensors_battery", return_value=low_batt),
            patch("src.main.run_collectors", return_value=[fake_res]),
        ):
            rc_forced = main(["--run", "--force", "--data-dir", str(data_dir)])

        assert rc_forced == 0
        assert len(list((data_dir / "reports").glob("sentinel_report_*.md"))) == 1
        assert len(list((data_dir / "reports").glob("sentinel_report_*.html"))) == 1

    def test_report_filenames_use_local_12h_format_with_collision_suffix(
        self, tmp_path: Path
    ) -> None:
        from datetime import datetime, timedelta, timezone
        from src.main import _next_report_paths

        fixed_local = datetime(2026, 12, 24, 18, 59, 42, tzinfo=timezone(timedelta(hours=5)))
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()

        md1, html1 = _next_report_paths(reports_dir, now_local=fixed_local)
        assert md1.name == "sentinel_report_2026-12-24_06-59-PM.md"
        assert html1.name == "sentinel_report_2026-12-24_06-59-PM.html"

        md1.write_text("first", encoding="utf-8")
        html1.write_text("first", encoding="utf-8")

        # Same minute collision appends seconds (_ss)
        md2, html2 = _next_report_paths(reports_dir, now_local=fixed_local)
        assert md2.name == "sentinel_report_2026-12-24_06-59-PM_42.md"
        assert html2.name == "sentinel_report_2026-12-24_06-59-PM_42.html"

        md2.write_text("second", encoding="utf-8")
        html2.write_text("second", encoding="utf-8")

        # Same exact second collision appends _02
        md3, html3 = _next_report_paths(reports_dir, now_local=fixed_local)
        assert md3.name == "sentinel_report_2026-12-24_06-59-PM_42_02.md"
        assert html3.name == "sentinel_report_2026-12-24_06-59-PM_42_02.html"

    def test_markdown_and_html_display_12h_local_time_with_utc_reference_and_baseline_ts(
        self,
    ) -> None:
        from datetime import timedelta, timezone
        from src.reporter import format_display_timestamp

        pkt = timezone(timedelta(hours=5))
        formatted = format_display_timestamp("2026-12-24T13:59:00Z", tz=pkt)
        assert "24 Dec 2026, 06:59 PM" in formatted
        assert "UTC+05:00" in formatted
        assert "(2026-12-24T13:59:00Z)" in formatted

        snapshot = _sample_xss_and_sensitive_snapshot()
        snapshot["collected_at"] = "2026-12-24T13:59:00Z"
        baseline = _sample_xss_and_sensitive_snapshot()
        baseline["collected_at"] = "2026-12-17T08:30:00Z"
        analysis = analyze_snapshot(snapshot, baseline=baseline)

        with patch("src.reporter._local_tzinfo", return_value=pkt):
            md = render_markdown_report(snapshot, analysis=analysis)
            html_out = render_html_report(snapshot, analysis=analysis)

        assert "24 Dec 2026, 06:59 PM UTC+05:00 (2026-12-24T13:59:00Z)" in md
        assert "17 Dec 2026, 01:30 PM UTC+05:00 (2026-12-17T08:30:00Z)" in md
        assert "24 Dec 2026, 06:59 PM UTC+05:00" in html_out
        assert "2026-12-24T13:59:00Z" in html_out
        assert "17 Dec 2026, 01:30 PM UTC+05:00 (2026-12-17T08:30:00Z)" in html_out

    def test_cli_run_prints_concise_5_line_summary_and_honors_open_flag(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[Metric("storage.volume.c.free_gb", 80.0, "GB", MetricStatus.HEALTHY, "psutil")],
        )

        # Without --open, browser must never be opened and output is concise
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open,
        ):
            rc = main(["--run", "--force", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_open.assert_not_called()
        out_lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
        assert len(out_lines) <= 6
        assert any(".html" in line for line in out_lines)

        # With --open, browser opens the generated HTML report URI
        with (
            patch("src.main.run_collectors", return_value=[fake_res]),
            patch("src.main.webbrowser.open") as mock_open2,
        ):
            rc2 = main(["--run", "--force", "--open", "--data-dir", str(data_dir)])

        assert rc2 == 0
        mock_open2.assert_called_once()
        opened_target = mock_open2.call_args.args[0]
        assert opened_target.endswith(".html")

    def test_bundle_cli_exports_zip_without_modifying_baseline_or_state(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        baseline = {"schema_version": 1, "marker": "preserve-me"}
        (data_dir / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        out_zip = tmp_path / "custom_bundle.zip"

        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[Metric("storage.volume.c.free_gb", 50.0, "GB", MetricStatus.HEALTHY, "psutil")],
        )

        with patch("src.main.run_collectors", return_value=[fake_res]):
            rc = main(["--bundle", "--data-dir", str(data_dir), "--out", str(out_zip)])

        assert rc == 0
        assert out_zip.exists()
        assert json.loads((data_dir / "baseline.json").read_text(encoding="utf-8")) == baseline
        assert not (data_dir / "state.json").exists()
        assert str(out_zip) in capsys.readouterr().out

    def test_bundle_cli_never_mutates_corrupt_baseline_or_history(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        (data_dir / "history").mkdir(parents=True)
        corrupt_baseline = data_dir / "baseline.json"
        corrupt_baseline.write_text("{corrupt", encoding="utf-8")
        corrupt_hist = data_dir / "history" / "snapshot_20261224T000000_000000Z_00.json"
        corrupt_hist.write_text("{corrupt", encoding="utf-8")
        out_zip = tmp_path / "bundle_ro.zip"

        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[Metric("storage.volume.c.free_gb", 50.0, "GB", MetricStatus.HEALTHY, "psutil")],
        )
        with patch("src.main.run_collectors", return_value=[fake_res]):
            rc = main(["--bundle", "--data-dir", str(data_dir), "--out", str(out_zip)])

        assert rc == 0
        assert corrupt_baseline.exists()
        assert corrupt_hist.exists()
        assert list(data_dir.glob("*.corrupt.bak")) == []
        assert list((data_dir / "history").glob("*.corrupt.bak")) == []

    def test_markdown_renderer_escapes_pipes_and_newlines_in_metric_values(self) -> None:
        snapshot = _sample_xss_and_sensitive_snapshot()
        snapshot["collectors"][0]["metrics"][0]["value"] = "Plan A | Line1\nLine2"
        md = render_markdown_report(snapshot, analysis=analyze_snapshot(snapshot))
        assert "# win-sentinel Audit Report" in md
        rows = [line for line in md.splitlines() if "`hardware.driver.wifi.version`" in line]
        assert len(rows) == 1
        assert "Plan A \\| Line1 Line2" in rows[0]


class TestSchedulerScriptSyntax:
    def test_register_task_ps1_parses_cleanly_in_powershell(self) -> None:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "register_task.ps1"
        assert script_path.exists(), "scripts/register_task.ps1 must exist"
        raw = script_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), "register_task.ps1 must be UTF-8 without BOM"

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

    def test_register_task_ps1_rejects_wildcard_task_name_and_invalid_time(self) -> None:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "register_task.ps1"

        wildcard_proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-Unregister",
                "-TaskName",
                "*",
                "-WhatIf",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert wildcard_proc.returncode != 0

        bad_time_proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-Register",
                "-Time",
                "99:99",
                "-WhatIf",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert bad_time_proc.returncode != 0

        script_text = script_path.read_text(encoding="utf-8")
        assert "WindowsIdentity]::GetCurrent().Name" in script_text
        assert "InvariantCulture" in script_text
