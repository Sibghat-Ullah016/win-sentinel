from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from src.analyzer import analyze_snapshot
from src.checkpoints import (
    compare_with_checkpoint,
    list_checkpoints,
    load_checkpoint,
    save_checkpoint,
    validate_checkpoint_name,
)
from src.main import main
from src.models import CheckResult, Metric, MetricStatus, ModuleStatus
from src.reporter import render_html_report, render_markdown_report


def _sample_snapshot(
    collected_at: str,
    *,
    fast_startup: bool = False,
    wifi_count: int = 0,
    wifi_status: str = "healthy",
    suspicious_count: int = 0,
    suspicious_status: str = "healthy",
    extra_alerts: list[dict] | None = None,
    extra_reason: str = "",
) -> dict:
    alerts = list(extra_alerts or [])
    return {
        "schema_version": 1,
        "collected_at": collected_at,
        "mode": "checkpoint",
        "is_admin": False,
        "collectors": [
            {
                "module": "hardware_smart",
                "status": "ok",
                "duration_ms": 10,
                "metrics": [
                    {
                        "name": "hardware.disk.0.health_status",
                        "value": "Healthy",
                        "unit": "status",
                        "status": "healthy",
                        "source": "cim",
                        "reason": extra_reason,
                    }
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "power_stability",
                "status": "ok",
                "duration_ms": 10,
                "metrics": [
                    {
                        "name": "power.fast_startup.enabled",
                        "value": fast_startup,
                        "unit": "bool",
                        "status": "healthy",
                        "source": "winreg",
                        "reason": "",
                    },
                    {"name": "stability.whea_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    {"name": "stability.unexpected_shutdowns.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    {"name": "stability.gpu_driver_resets.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    {"name": "stability.audio_failures.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    {
                        "name": "stability.wifi_disconnects.7d",
                        "value": wifi_count,
                        "unit": "events",
                        "status": wifi_status,
                        "source": "eventlog:WLAN-AutoConfig",
                        "reason": "",
                    },
                ],
                "alerts": alerts,
                "errors": [],
            },
            {
                "module": "memory_startup",
                "status": "ok",
                "duration_ms": 10,
                "metrics": [
                    {
                        "name": "startup.suspicious.count",
                        "value": suspicious_count,
                        "unit": "count",
                        "status": suspicious_status,
                        "source": "aggregated",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            },
        ],
    }


def _fake_check_results(*, fast_startup: bool = False, wifi_count: int = 0) -> list[CheckResult]:
    wifi_st = MetricStatus.WARNING if wifi_count >= 15 else MetricStatus.HEALTHY
    return [
        CheckResult(
            module="power_stability",
            status=ModuleStatus.OK,
            duration_ms=10,
            metrics=[
                Metric("power.fast_startup.enabled", fast_startup, "bool", MetricStatus.HEALTHY, "winreg"),
                Metric("stability.whea_errors.7d", 0, "events", MetricStatus.HEALTHY, "eventlog"),
                Metric("stability.unexpected_shutdowns.7d", 0, "events", MetricStatus.HEALTHY, "eventlog"),
                Metric("stability.gpu_driver_resets.7d", 0, "events", MetricStatus.HEALTHY, "eventlog"),
                Metric("stability.audio_failures.7d", 0, "events", MetricStatus.HEALTHY, "eventlog"),
                Metric("stability.wifi_disconnects.7d", wifi_count, "events", wifi_st, "eventlog:WLAN-AutoConfig"),
            ],
            alerts=[],
            errors=[],
        )
    ]


class TestCheckpointValidationAndStorage:
    @pytest.mark.parametrize("name", ["pre_update", "before-driver", "A", "x" * 48, "win11_24h2-patch"])
    def test_accepts_valid_checkpoint_names(self, name: str) -> None:
        assert validate_checkpoint_name(name) == name

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            " ",
            "../escape",
            "..\\escape",
            "a/b",
            "a\\b",
            "-leading",
            "_leading",
            "has space",
            "bad;calc",
            "bad.json",
            "x" * 49,
        ],
    )
    def test_rejects_invalid_or_traversal_checkpoint_names(self, bad_name: str) -> None:
        with pytest.raises(ValueError):
            validate_checkpoint_name(bad_name)

    def test_save_load_list_atomic_no_bom_and_rejects_symlink(self, tmp_path: Path) -> None:
        data_dir = tmp_path / "data"
        snap = _sample_snapshot("2026-12-27T10:00:00Z", fast_startup=False)
        saved_path = save_checkpoint("pre_update", snap, data_dir=data_dir)
        assert saved_path == data_dir / "checkpoints" / "pre_update.json"
        raw = saved_path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")

        loaded, err = load_checkpoint("pre_update", data_dir=data_dir)
        assert err is None
        assert loaded is not None
        assert loaded["checkpoint_name"] == "pre_update"

        # Non-matching file and corrupt file handled safely by list_checkpoints
        (data_dir / "checkpoints" / "bad name.json").write_text("{}", encoding="utf-8")
        (data_dir / "checkpoints" / "corrupt.json").write_text("{broken", encoding="utf-8")
        entries = list_checkpoints(data_dir=data_dir)
        names = [e["name"] for e in entries]
        assert "pre_update" in names
        assert "bad name" not in names
        corrupt_entry = next(e for e in entries if e["name"] == "corrupt")
        assert corrupt_entry["valid"] is False

        # Symlink/reparse rejection via validate_safe_write_path
        with patch("src.checkpoints.validate_safe_write_path", side_effect=ValueError("Symlink rejected")):
            with pytest.raises(ValueError):
                save_checkpoint("sym_test", snap, data_dir=data_dir)

    def test_compare_with_checkpoint_reuses_verify_fix_and_drift(self) -> None:
        prev_alert = {
            "alert_id": "stability.wifi_instability_7d",
            "category": "stability",
            "severity": "warning",
            "summary": "Wi-Fi instability",
            "evidence": "count=16",
            "confidence": "medium",
            "fix_hint": "Check Wi-Fi",
            "blast_radius": "safe",
            "dedup_key": "stability.wifi_instability_7d",
        }
        curr_alert = {
            "alert_id": "startup.suspicious_entries",
            "category": "config",
            "severity": "warning",
            "summary": "Suspicious startup entry",
            "evidence": "Task:Evil",
            "confidence": "medium",
            "fix_hint": "Inspect Task Scheduler",
            "blast_radius": "manual_review",
            "dedup_key": "startup.suspicious_entries:1234",
        }
        cp_snap = _sample_snapshot(
            "2026-12-20T10:00:00Z",
            fast_startup=False,
            wifi_count=16,
            wifi_status="warning",
            extra_alerts=[prev_alert],
        )
        curr_snap = _sample_snapshot(
            "2026-12-27T10:00:00Z",
            fast_startup=True,
            wifi_count=2,
            wifi_status="healthy",
            suspicious_count=1,
            suspicious_status="warning",
            extra_alerts=[curr_alert],
        )
        diff = compare_with_checkpoint("pre_driver", cp_snap, curr_snap)
        assert diff["checkpoint_name"] == "pre_driver"
        assert diff["counts"]["improvements"] == 1
        assert diff["counts"]["regressions"] == 1
        assert diff["counts"]["config_changes"] >= 1
        assert any(c["metric"] == "power.fast_startup.enabled" for c in diff["config_changes"])


class TestCheckpointCliAndReports:
    def test_cli_save_list_compare_json_and_validation_errors(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"

        # Reject invalid names before running collectors
        with patch("src.main.run_collectors") as mock_rc:
            assert main(["--checkpoint", "../evil", "--data-dir", str(data_dir)]) != 0
            assert main(["--compare-checkpoint", "bad name", "--data-dir", str(data_dir)]) != 0
            assert main(["--compare-checkpoint", "missing_cp", "--data-dir", str(data_dir)]) != 0
        mock_rc.assert_not_called()

        # Incompatible --dry-run rejected
        with pytest.raises(SystemExit) as exc_info:
            main(["--checkpoint", "good", "--dry-run", "--data-dir", str(data_dir)])
        assert exc_info.value.code == 2

        # Save checkpoint with --json
        with patch("src.main.run_collectors", return_value=_fake_check_results(fast_startup=False)):
            rc = main(["--checkpoint", "before_patch", "--json", "--data-dir", str(data_dir)])
        assert rc == 0
        saved_json = json.loads(capsys.readouterr().out)
        assert saved_json["checkpoint_name"] == "before_patch"
        assert (data_dir / "checkpoints" / "before_patch.json").is_file()

        # List checkpoints with --json
        assert main(["--list-checkpoints", "--json", "--data-dir", str(data_dir)]) == 0
        listed = json.loads(capsys.readouterr().out)
        assert listed["checkpoints"][0]["name"] == "before_patch"

        # Compare checkpoint with --json (and accept --open validation without browser launch)
        with (
            patch("src.main.run_collectors", return_value=_fake_check_results(fast_startup=True)),
            patch("src.main.webbrowser.open"),
        ):
            rc_cmp = main(
                ["--compare-checkpoint", "before_patch", "--json", "--open", "--data-dir", str(data_dir)]
            )
        assert rc_cmp == 0
        cmp_out = json.loads(capsys.readouterr().out)
        assert cmp_out["checkpoint_comparison"]["checkpoint_name"] == "before_patch"
        assert cmp_out["checkpoint_comparison"]["counts"]["config_changes"] >= 1

    def test_html_and_markdown_banner_preserves_csp_and_redacts_pii(self) -> None:
        cp_snap = _sample_snapshot("2026-12-20T10:00:00Z", fast_startup=False)
        curr_snap = _sample_snapshot(
            "2026-12-27T10:00:00Z",
            fast_startup=True,
            extra_reason=r"Host WORKSTATION-99 user C:\Users\alice_dev\x ip=192.168.1.42 S-1-5-21-1111111111-2222222222-3333333333-1001",
        )
        diff = compare_with_checkpoint("pre_driver", cp_snap, curr_snap)
        diff["headline"] = (
            "Compared <script>alert(1)</script> for alice_dev on WORKSTATION-99 "
            "ip=192.168.1.42 S-1-5-21-1111111111-2222222222-3333333333-1001"
        )
        analysis = analyze_snapshot(curr_snap)

        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            html_out = render_html_report(
                curr_snap,
                notes=["Checkpoint ip=10.20.30.40 S-1-5-21-1111111111-2222222222-3333333333-1001"],
                analysis=analysis,
                checkpoint_comparison=diff,
            )
            md_out = render_markdown_report(
                curr_snap,
                notes=["Checkpoint ip=10.20.30.40 S-1-5-21-1111111111-2222222222-3333333333-1001"],
                analysis=analysis,
                checkpoint_comparison=diff,
            )

        assert "Checkpoint Comparison" in html_out
        assert "pre_driver" in html_out
        assert "## Checkpoint Comparison" in md_out
        assert "pre_driver" in md_out

        # Strict PII/SID/IPv4 redaction across HTML and Markdown; HTML escapes script tags
        for leaked in (
            "alice_dev",
            "WORKSTATION-99",
            "192.168.1.42",
            "10.20.30.40",
            "S-1-5-21-1111111111-2222222222-3333333333-1001",
        ):
            assert leaked not in html_out, f"HTML leaked {leaked!r}"
            assert leaked not in md_out, f"Markdown leaked {leaked!r}"
        assert "<script>alert(1)</script>" not in html_out
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

        # Strict single SHA-256 hashed <script> CSP, zero inline on*= handlers
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert len(scripts) == 1
        expected_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
        assert f"script-src 'sha256-{expected_hash}'" in html_out
        body_no_script = re.sub(r"<script.*?</script>", "", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert not re.search(r"<[^>]+?\bon[a-z]+\s*=", body_no_script, flags=re.IGNORECASE)
