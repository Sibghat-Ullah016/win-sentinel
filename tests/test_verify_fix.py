from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest


def _make_snapshot(
    collected_at: str,
    *,
    metrics: list[dict[str, Any]] | None = None,
    alerts: list[dict[str, Any]] | None = None,
    module: str = "storage_hygiene",
    collector_status: str = "ok",
    extra_collectors: list[dict[str, Any]] | None = None,
    mode: str = "run",
    schema_version: int = 1,
) -> dict[str, Any]:
    collectors: list[dict[str, Any]] = [
        {
            "module": module,
            "status": collector_status,
            "collected_at": collected_at,
            "duration_ms": 100,
            "requires_admin": False,
            "schema_version": schema_version,
            "metrics": list(metrics or []),
            "alerts": list(alerts or []),
            "errors": [],
        }
    ]
    if extra_collectors:
        collectors.extend(extra_collectors)
    return {
        "schema_version": schema_version,
        "collected_at": collected_at,
        "mode": mode,
        "is_admin": False,
        "collectors": collectors,
    }


def _metric(
    name: str,
    value: Any,
    status: str,
    *,
    unit: str = "",
    source: str = "test",
    reason: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "value": value,
        "unit": unit,
        "status": status,
        "source": source,
        "reason": reason,
    }


def _alert(
    alert_id: str,
    severity: str,
    summary: str = "",
    *,
    category: str = "health",
    evidence: str = "",
    dedup_key: str | None = None,
    resolved: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "alert_id": alert_id,
        "category": category,
        "severity": severity,
        "summary": summary or f"{alert_id} is {severity}",
        "evidence": evidence or f"test:{alert_id}",
        "confidence": "high",
        "fix_hint": "Manual review",
        "blast_radius": "safe",
        "dedup_key": dedup_key or alert_id,
    }
    if resolved:
        payload["resolved"] = True
    return payload


class TestCompareSnapshotsForFix:
    def test_no_previous_snapshot_returns_clean_guidance_without_crash(self) -> None:
        from src.verify_fix import compare_snapshots_for_fix, format_fix_verification_text

        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            metrics=[
                _metric("hardware.disk.0.health_status", "Healthy", "healthy", unit="status"),
                _metric("storage.efi_partition.free_mb", 48.0, "healthy", unit="MB"),
            ],
        )

        result = compare_snapshots_for_fix(None, curr)

        assert result["status"] == "no_previous_snapshot"
        assert result["previous_timestamp"] is None
        assert result["current_timestamp"] == "2026-12-27T14:00:00Z"
        assert result["previous_verdict"] is None
        assert isinstance(result["current_verdict"], str) and result["current_verdict"]
        assert result["resolved"] == []
        assert result["improved"] == []
        assert result["persistent"] == []
        assert result["new_or_regressed"] == []
        assert result["inconclusive"] == []
        assert result["counts"] == {
            "resolved": 0,
            "improved": 0,
            "persistent": 0,
            "new_or_regressed": 0,
            "inconclusive": 0,
        }
        assert "--verify-fix" in result["message"]

        rendered = format_fix_verification_text(result)
        assert "no previous snapshot" in rendered.lower() or "baseline" in rendered.lower()
        assert "--verify-fix" in rendered

    def test_resolved_requires_active_healthy_metric_in_current_snapshot(self) -> None:
        from src.verify_fix import compare_snapshots_for_fix, format_fix_verification_text

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            metrics=[
                _metric("hardware.disk.0.health_status", "Healthy", "healthy", unit="status"),
                _metric(
                    "storage.efi_partition.free_mb",
                    12.5,
                    "critical",
                    unit="MB",
                    reason="EFI System Partition critically low (12.5 MB free)",
                ),
            ],
            alerts=[
                _alert("storage.efi_low_space", "critical", "EFI System Partition free space is low (12.5 MB free)"),
            ],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            metrics=[
                _metric("hardware.disk.0.health_status", "Healthy", "healthy", unit="status"),
                _metric("storage.efi_partition.free_mb", 42.0, "healthy", unit="MB"),
            ],
            alerts=[],
        )

        result = compare_snapshots_for_fix(prev, curr)

        assert result["status"] == "verified_fixed"
        assert result["previous_timestamp"] == "2026-12-27T13:00:00Z"
        assert result["current_timestamp"] == "2026-12-27T14:00:00Z"
        assert result["previous_verdict"] == "Action Required"
        assert result["counts"] == {
            "resolved": 1,
            "improved": 0,
            "persistent": 0,
            "new_or_regressed": 0,
            "inconclusive": 0,
        }
        assert len(result["resolved"]) == 1
        item = result["resolved"][0]
        assert set(item.keys()) == {
            "metric_key",
            "label",
            "previous_severity",
            "current_severity",
            "previous_value",
            "current_value",
            "detail",
        }
        assert item["metric_key"] == "storage.efi_partition.free_mb"
        assert item["previous_severity"] == "critical"
        assert item["current_severity"] == "healthy"
        assert "12.5" in str(item["previous_value"])
        assert "42.0" in str(item["current_value"])

        text = format_fix_verification_text(result)
        assert "Resolved" in text
        assert "storage.efi_partition.free_mb" in text

    @pytest.mark.parametrize(
        "curr_metrics,expected_curr_sev",
        [
            ([], "missing"),
            ([_metric("hardware.disk.0.wear_percent", None, "unavailable", unit="%", reason="CIM timeout")], "unavailable"),
            ([_metric("hardware.disk.0.wear_percent", None, "permission_denied", unit="%", reason="Admin required")], "permission_denied"),
            ([_metric("hardware.disk.0.wear_percent", None, "error", unit="%", reason="Query failed")], "error"),
            ([_metric("hardware.disk.0.wear_percent", None, "unsupported", unit="%", reason="Not exposed")], "unsupported"),
            ([_metric("hardware.disk.0.wear_percent", None, "unknown", unit="%", reason="Unknown state")], "unknown"),
            ([_metric("hardware.disk.0.wear_percent", None, "healthy", unit="%", reason="Null value")], "unknown"),
        ],
    )
    def test_anti_false_positive_missing_or_unavailable_metric_is_inconclusive_never_resolved(
        self,
        curr_metrics: list[dict[str, Any]],
        expected_curr_sev: str,
    ) -> None:
        from src.verify_fix import compare_snapshots_for_fix

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            module="hardware_smart",
            metrics=[
                _metric(
                    "hardware.disk.0.wear_percent",
                    92,
                    "critical",
                    unit="%",
                    reason="SSD wear at 92%",
                ),
            ],
            alerts=[_alert("hardware.disk_0_wear_high", "critical", "Disk 0 wear at 92%")],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            module="hardware_smart",
            metrics=curr_metrics,
            alerts=[],
        )

        result = compare_snapshots_for_fix(prev, curr)

        assert result["status"] == "inconclusive"
        assert result["resolved"] == [], "Missing/unavailable/error metric must NEVER be classified as resolved!"
        assert len(result["inconclusive"]) == 1
        item = result["inconclusive"][0]
        assert item["metric_key"] == "hardware.disk.0.wear_percent"
        assert item["previous_severity"] == "critical"
        assert item["current_severity"] == expected_curr_sev
        assert item["current_value"] is None
        assert item["detail"]

    def test_improved_persistent_and_new_or_regressed_transitions(self) -> None:
        from src.verify_fix import compare_snapshots_for_fix

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            metrics=[
                # Improved: critical -> warning
                _metric("storage.efi_partition.free_mb", 10.0, "critical", unit="MB", reason="Critically low"),
                # Persistent: warning -> warning
                _metric("hardware.battery.health_percent", 72.0, "warning", unit="%", reason="Battery degraded"),
                # Regressed (escalated): warning -> critical
                _metric("memory.ram.used_percent", 89.0, "warning", unit="%", reason="High RAM"),
                # Healthy in prev -> will become new warning in curr
                _metric("security.defender.tamper_protection", True, "healthy", unit="bool"),
            ],
            alerts=[
                _alert("storage.efi_low_space", "critical"),
                _alert("hardware.battery_degraded", "warning"),
                _alert("memory.ram_pressure", "warning"),
            ],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            metrics=[
                _metric("storage.efi_partition.free_mb", 22.0, "warning", unit="MB", reason="Still below 35 MB"),
                _metric("hardware.battery.health_percent", 72.0, "warning", unit="%", reason="Battery degraded"),
                _metric("memory.ram.used_percent", 96.5, "critical", unit="%", reason="Critical RAM"),
                _metric("security.defender.tamper_protection", False, "warning", unit="bool", reason="Tamper disabled"),
            ],
            alerts=[
                _alert("storage.efi_low_space", "warning"),
                _alert("hardware.battery_degraded", "warning"),
                _alert("memory.ram_pressure", "critical"),
                _alert("security.defender_tamper_disabled", "warning"),
            ],
        )

        result = compare_snapshots_for_fix(prev, curr)

        assert result["status"] == "regressed"
        assert result["counts"] == {
            "resolved": 0,
            "improved": 1,
            "persistent": 1,
            "new_or_regressed": 2,
            "inconclusive": 0,
        }

        assert [i["metric_key"] for i in result["improved"]] == ["storage.efi_partition.free_mb"]
        assert result["improved"][0]["previous_severity"] == "critical"
        assert result["improved"][0]["current_severity"] == "warning"

        assert [i["metric_key"] for i in result["persistent"]] == ["hardware.battery.health_percent"]
        assert result["persistent"][0]["previous_severity"] == "warning"
        assert result["persistent"][0]["current_severity"] == "warning"

        # Deterministic ordering in new_or_regressed: critical first, then warning
        assert [i["metric_key"] for i in result["new_or_regressed"]] == [
            "memory.ram.used_percent",
            "security.defender.tamper_protection",
        ]
        assert result["new_or_regressed"][0]["previous_severity"] == "warning"
        assert result["new_or_regressed"][0]["current_severity"] == "critical"
        assert result["new_or_regressed"][1]["previous_severity"] == "healthy"
        assert result["new_or_regressed"][1]["current_severity"] == "warning"

    def test_deterministic_ordering_by_severity_then_metric_key_and_volume_dedup(self) -> None:
        from src.verify_fix import compare_snapshots_for_fix

        # Deliberately unsorted metrics + paired volume free_gb/free_percent
        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            metrics=[
                _metric("storage.volume.c.free_percent", 8.0, "warning", unit="%", reason="Low C:"),
                _metric("storage.volume.c.free_gb", 18.0, "warning", unit="GB", reason="Low C:"),
                _metric("z.custom.warning_metric", 10, "warning", unit="count", reason="Z warn"),
                _metric("a.custom.warning_metric", 5, "warning", unit="count", reason="A warn"),
                _metric("z.custom.critical_metric", 99, "critical", unit="count", reason="Z crit"),
                _metric("b.custom.critical_metric", 95, "critical", unit="count", reason="B crit"),
            ],
            alerts=[
                _alert("storage.c_low_space", "warning", "Low free space on volume C:"),
            ],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            metrics=[
                _metric("storage.volume.c.free_percent", 22.0, "healthy", unit="%"),
                _metric("storage.volume.c.free_gb", 55.0, "healthy", unit="GB"),
                _metric("z.custom.warning_metric", 0, "healthy", unit="count"),
                _metric("a.custom.warning_metric", 0, "healthy", unit="count"),
                _metric("z.custom.critical_metric", 0, "healthy", unit="count"),
                _metric("b.custom.critical_metric", 0, "healthy", unit="count"),
            ],
            alerts=[],
        )

        result = compare_snapshots_for_fix(prev, curr)

        assert result["status"] == "verified_fixed"
        # Volume C: free_gb + free_percent deduplicated into single storage.volume.c.free_gb item,
        # ordered by previous severity (critical before warning), then metric_key alphabetically
        assert [i["metric_key"] for i in result["resolved"]] == [
            "b.custom.critical_metric",
            "z.custom.critical_metric",
            "a.custom.warning_metric",
            "storage.volume.c.free_gb",
            "z.custom.warning_metric",
        ]
        vol_item = next(i for i in result["resolved"] if i["metric_key"] == "storage.volume.c.free_gb")
        assert "18.0 GB" in str(vol_item["previous_value"])
        assert "8.0%" in str(vol_item["previous_value"])
        assert "55.0 GB" in str(vol_item["current_value"])
        assert "22.0%" in str(vol_item["current_value"])

    def test_ignores_info_only_alerts_and_reports_no_issues_when_both_clean(self) -> None:
        from src.verify_fix import compare_snapshots_for_fix

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            module="power_stability",
            metrics=[_metric("power.uptime.days", 9.5, "healthy", unit="days")],
            alerts=[_alert("power.uptime_over_7_days", "info", "Uptime > 7 days", category="config")],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            module="power_stability",
            metrics=[_metric("power.uptime.days", 0.2, "healthy", unit="days")],
            alerts=[],
        )

        result = compare_snapshots_for_fix(prev, curr)

        assert result["status"] == "no_issues"
        assert result["counts"] == {
            "resolved": 0,
            "improved": 0,
            "persistent": 0,
            "new_or_regressed": 0,
            "inconclusive": 0,
        }

    def test_partially_fixed_and_unchanged_issues_statuses_and_pure_non_mutating(self) -> None:
        from copy import deepcopy
        from src.verify_fix import compare_snapshots_for_fix

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            metrics=[
                _metric("storage.efi_partition.free_mb", 12.0, "critical", unit="MB"),
                _metric("hardware.battery.health_percent", 70.0, "warning", unit="%"),
            ],
        )
        curr_partial = _make_snapshot(
            "2026-12-27T14:00:00Z",
            metrics=[
                _metric("storage.efi_partition.free_mb", 45.0, "healthy", unit="MB"),
                _metric("hardware.battery.health_percent", 70.0, "warning", unit="%"),
            ],
        )
        curr_unchanged = _make_snapshot(
            "2026-12-27T14:05:00Z",
            metrics=[
                _metric("storage.efi_partition.free_mb", 12.0, "critical", unit="MB"),
                _metric("hardware.battery.health_percent", 70.0, "warning", unit="%"),
            ],
        )

        prev_copy = deepcopy(prev)
        curr_copy = deepcopy(curr_partial)

        res_partial = compare_snapshots_for_fix(prev, curr_partial)
        assert res_partial["status"] == "partially_fixed"
        assert res_partial["counts"]["resolved"] == 1
        assert res_partial["counts"]["persistent"] == 1
        # Pure function: never mutates inputs
        assert prev == prev_copy
        assert curr_partial == curr_copy

        res_unchanged = compare_snapshots_for_fix(prev, curr_unchanged)
        assert res_unchanged["status"] == "unchanged_issues"
        assert res_unchanged["counts"]["persistent"] == 2


class TestVerifyFixCliReporterAndMenu:
    def test_cli_verify_fix_first_run_empty_history_exits_zero_and_records_snapshot(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from unittest.mock import patch

        from src.main import main
        from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
        from src.storage import list_history_snapshots

        data_dir = tmp_path / "first_run"
        fake_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[
                Metric("storage.efi_partition.free_mb", 42.0, "MB", MetricStatus.HEALTHY, "test"),
            ],
        )

        with patch("src.main.run_collectors", return_value=[fake_res]) as mock_run:
            rc = main(["--verify-fix", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_run.assert_called_once()
        out = capsys.readouterr().out
        assert "--verify-fix" in out
        assert "no previous snapshot" in out.lower() or "baseline" in out.lower()
        assert len(list_history_snapshots(data_dir=data_dir)) == 1
        assert len(list((data_dir / "reports").glob("*.md"))) == 1
        assert len(list((data_dir / "reports").glob("*.html"))) == 1

    def test_cli_verify_fix_loads_prior_before_saving_no_self_diff_and_uses_batch_runner(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from unittest.mock import patch

        from src.collectors.powershell_batch import PowerShellBatchContext
        from src.main import main
        from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
        from src.storage import list_history_snapshots, save_history_snapshot

        data_dir = tmp_path / "prior_history"
        prior_snap = _make_snapshot(
            "2026-12-27T13:00:00Z",
            metrics=[
                _metric(
                    "storage.efi_partition.free_mb",
                    12.0,
                    "critical",
                    unit="MB",
                    reason="EFI low",
                ),
            ],
            alerts=[_alert("storage.efi_low_space", "critical", "EFI critically low")],
        )
        save_history_snapshot(prior_snap, data_dir=data_dir)

        fixed_res = CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            metrics=[
                Metric("storage.efi_partition.free_mb", 48.0, "MB", MetricStatus.HEALTHY, "test"),
            ],
            alerts=[],
        )

        def _fake_collector(batch_context: PowerShellBatchContext | None = None) -> CheckResult:
            assert batch_context is not None, "--verify-fix must run through Slice 2 shared PowerShellBatchContext"
            return fixed_res

        fake_batch = PowerShellBatchContext(results={}, batch_duration_ms=120)
        with (
            patch("src.main._default_collectors", return_value=[("storage_hygiene", _fake_collector)]),
            patch("src.main._execute_powershell_batch", return_value=fake_batch) as mock_batch,
        ):
            rc = main(["--verify-fix", "--json", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_batch.assert_called_once()
        payload = json.loads(capsys.readouterr().out)
        fv = payload["fix_verification"]
        assert fv["status"] == "verified_fixed"
        assert fv["previous_timestamp"] == "2026-12-27T13:00:00Z"
        assert fv["current_timestamp"] != fv["previous_timestamp"]
        assert fv["counts"]["resolved"] == 1
        assert fv["resolved"][0]["metric_key"] == "storage.efi_partition.free_mb"
        # New snapshot persisted after comparison
        assert len(list_history_snapshots(data_dir=data_dir)) == 2

    def test_cli_verify_fix_json_applies_redaction_parity_and_no_stray_stdout(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from unittest.mock import patch

        from src.main import main
        from src.models import Alert, AlertCategory, AlertSeverity, BlastRadius, CheckResult, Metric, MetricStatus, ModuleStatus
        from src.storage import save_history_snapshot

        data_dir = tmp_path / "redact_json"
        prior_snap = _make_snapshot(
            "2026-12-27T13:00:00Z",
            module="security_tasks",
            metrics=[
                _metric(
                    "security.tasks.executable_missing",
                    1,
                    "warning",
                    unit="count",
                    reason=r"Missing C:\Users\alice_dev\AppData\Local\ghost.exe on WORKSTATION-99",
                ),
            ],
            alerts=[
                _alert(
                    "security.task_executable_missing",
                    "warning",
                    r"Missing C:\Users\alice_dev\AppData\Local\ghost.exe on WORKSTATION-99",
                    category="config",
                )
            ],
        )
        save_history_snapshot(prior_snap, data_dir=data_dir)

        still_missing = CheckResult(
            module="security_tasks",
            status=ModuleStatus.OK,
            metrics=[
                Metric(
                    "security.tasks.executable_missing",
                    1,
                    "count",
                    MetricStatus.WARNING,
                    "cim:Get-ScheduledTask",
                    r"Missing C:\Users\alice_dev\AppData\Local\ghost.exe on WORKSTATION-99",
                ),
            ],
            alerts=[
                Alert(
                    alert_id="security.task_executable_missing",
                    category=AlertCategory.CONFIG,
                    severity=AlertSeverity.WARNING,
                    summary=r"Missing C:\Users\alice_dev\AppData\Local\ghost.exe on WORKSTATION-99",
                    evidence=r"C:\Users\alice_dev\AppData\Local\ghost.exe host=WORKSTATION-99",
                    confidence="high",
                    fix_hint="Inspect in Task Scheduler",
                    blast_radius=BlastRadius.MANUAL_REVIEW,
                    dedup_key="security.task_executable_missing:abc",
                )
            ],
        )

        with (
            patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}),
            patch("src.main.run_collectors", return_value=[still_missing]),
        ):
            rc = main(["--verify-fix", "--json", "--data-dir", str(data_dir)])

        assert rc == 0
        raw_stdout = capsys.readouterr().out
        parsed = json.loads(raw_stdout)
        assert "fix_verification" in parsed
        assert parsed["fix_verification"]["status"] == "unchanged_issues"
        assert "alice_dev" not in raw_stdout
        assert "WORKSTATION-99" not in raw_stdout

    def test_cli_verify_fix_respects_config_report_format_auto_open_retention_and_redact_markdown(
        self, tmp_path: Path
    ) -> None:
        import os
        from unittest.mock import patch

        from src.main import main
        from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
        from src.storage import save_history_snapshot

        data_dir = tmp_path / "cfg_verify"
        reports_dir = data_dir / "reports"
        reports_dir.mkdir(parents=True)

        assert main(["--config", "set", "report_format=md", "--data-dir", str(data_dir)]) == 0
        assert main(["--config", "set", "auto_open=false", "--data-dir", str(data_dir)]) == 0
        assert main(["--config", "set", "retention_count=5", "--data-dir", str(data_dir)]) == 0
        assert main(["--config", "set", "redact_markdown=false", "--data-dir", str(data_dir)]) == 0

        # Pre-seed 6 older markdown reports so retention_count=5 prunes down to 5
        for idx in range(6):
            p = reports_dir / f"sentinel_report_2025-01-0{idx + 1}_01-00-AM.md"
            p.write_text(f"old {idx}", encoding="utf-8")
            ts = 1_700_000_000 + idx * 3600
            os.utime(p, (ts, ts))

        prior_snap = _make_snapshot(
            "2026-12-27T13:00:00Z",
            module="security_tasks",
            metrics=[
                _metric(
                    "security.tasks.executable_missing",
                    1,
                    "warning",
                    unit="count",
                    reason=r"Missing C:\Users\alice_dev\ghost.exe on WORKSTATION-99",
                ),
            ],
        )
        save_history_snapshot(prior_snap, data_dir=data_dir)

        curr_res = CheckResult(
            module="security_tasks",
            status=ModuleStatus.OK,
            metrics=[
                Metric(
                    "security.tasks.executable_missing",
                    1,
                    "count",
                    MetricStatus.WARNING,
                    "cim:Get-ScheduledTask",
                    r"Missing C:\Users\alice_dev\ghost.exe on WORKSTATION-99",
                ),
            ],
        )

        with (
            patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}),
            patch("src.main.run_collectors", return_value=[curr_res]),
            patch("src.main.webbrowser.open") as mock_open,
        ):
            rc = main(["--verify-fix", "--open", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_open.assert_not_called()
        md_files = sorted(reports_dir.glob("*.md"), key=lambda p: p.stat().st_mtime)
        assert len(md_files) == 5
        assert len(list(reports_dir.glob("*.html"))) == 0
        newest_md = md_files[-1].read_text(encoding="utf-8")
        assert "## Fix Verification" in newest_md
        assert "alice_dev" in newest_md

    def test_reporter_markdown_renders_fix_verification_and_respects_redaction(self) -> None:
        from unittest.mock import patch

        from src.analyzer import analyze_snapshot
        from src.reporter import render_markdown_report
        from src.verify_fix import compare_snapshots_for_fix

        prev = _make_snapshot(
            "2026-12-27T13:00:00Z",
            module="security_tasks",
            metrics=[
                _metric(
                    "security.tasks.executable_missing",
                    1,
                    "warning",
                    unit="count",
                    reason=r"Missing C:\Users\alice_dev\ghost.exe on WORKSTATION-99",
                ),
            ],
        )
        curr = _make_snapshot(
            "2026-12-27T14:00:00Z",
            module="security_tasks",
            metrics=[
                _metric(
                    "security.tasks.executable_missing",
                    1,
                    "warning",
                    unit="count",
                    reason=r"Missing C:\Users\alice_dev\ghost.exe on WORKSTATION-99",
                ),
            ],
        )
        analysis = analyze_snapshot(curr)
        fv = compare_snapshots_for_fix(prev, curr, current_analysis=analysis)

        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            md_redacted = render_markdown_report(curr, analysis=analysis, fix_verification=fv, redact=True)
            md_raw = render_markdown_report(curr, analysis=analysis, fix_verification=fv, redact=False)
            md_without = render_markdown_report(curr, analysis=analysis)

        assert "## Fix Verification" in md_redacted
        assert "security.tasks.executable_missing" in md_redacted
        assert "alice_dev" not in md_redacted
        assert "WORKSTATION-99" not in md_redacted

        assert "## Fix Verification" in md_raw
        assert "alice_dev" in md_raw
        assert "## Fix Verification" not in md_without

    def test_menu_ps1_exposes_verify_fix_option_respects_config_and_parses_cleanly(self) -> None:
        import subprocess

        menu_path = Path(__file__).resolve().parent.parent / "scripts" / "win_sentinel_menu.ps1"
        raw = menu_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")
        assert b"\r\n" in raw
        assert b"\n" not in raw.replace(b"\r\n", b"")

        text = raw.decode("utf-8")
        assert "--verify-fix" in text
        assert "Verify" in text
        assert "ConvertFrom-Json" not in text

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

