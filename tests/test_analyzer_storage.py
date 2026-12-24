from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from src.analyzer import analyze_snapshot
from src.fix_guides import get_fix_guide
from src.main import main
from src.models import (
    Alert,
    AlertCategory,
    AlertSeverity,
    BlastRadius,
    CheckResult,
    Metric,
    MetricStatus,
    ModuleStatus,
)


def _make_snapshot(
    *,
    collected_at: str = "2026-12-24T12:00:00Z",
    schema_version: int = 1,
    disk_status: str = "healthy",
    disk_value: object = "Healthy",
    battery_health: tuple[object, str] = (88.0, "healthy"),
    c_free_gb: tuple[object, str] = (75.0, "healthy"),
    ram_pct: tuple[object, str] = (50.0, "healthy"),
    fast_startup: tuple[object, str] = (False, "healthy"),
    edge_bg: tuple[object, str] = (False, "healthy"),
    hkcu_run_count: tuple[object, str] = (2, "healthy"),
    bios_ver: tuple[object, str] = ("F.24", "healthy"),
    whea: tuple[object, str] = (0, "healthy"),
    kp41: tuple[object, str] = (0, "healthy"),
    gpu_resets: tuple[object, str] = (0, "healthy"),
    audio_fail: tuple[object, str] = (0, "healthy"),
    defender_rtp: tuple[object, str] = (True, "healthy"),
    alerts: list[dict] | None = None,
) -> dict:
    return {
        "schema_version": schema_version,
        "collected_at": collected_at,
        "mode": "run",
        "collectors": [
            {
                "module": "memory_startup",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "memory.ram.used_percent",
                        "value": ram_pct[0],
                        "unit": "%",
                        "status": ram_pct[1],
                        "source": "psutil",
                        "reason": "",
                    },
                    {
                        "name": "startup.hkcu_run.count",
                        "value": hkcu_run_count[0],
                        "unit": "count",
                        "status": hkcu_run_count[1],
                        "source": "winreg",
                        "reason": "",
                    },
                    {
                        "name": "startup.edge.background_mode",
                        "value": edge_bg[0],
                        "unit": "bool",
                        "status": edge_bg[1],
                        "source": "filesystem",
                        "reason": "",
                    },
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "storage_hygiene",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "storage.volume.c.free_gb",
                        "value": c_free_gb[0],
                        "unit": "GB",
                        "status": c_free_gb[1],
                        "source": "psutil",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "hardware_smart",
                "status": "ok" if disk_status == "healthy" else "partial",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "hardware.disk.0.health_status",
                        "value": disk_value,
                        "unit": "status",
                        "status": disk_status,
                        "source": "cim:Get-PhysicalDisk",
                        "reason": "",
                    },
                    {
                        "name": "hardware.battery.health_percent",
                        "value": battery_health[0],
                        "unit": "%",
                        "status": battery_health[1],
                        "source": "wmi:root\\wmi",
                        "reason": "",
                    },
                    {
                        "name": "hardware.bios.version",
                        "value": bios_ver[0],
                        "unit": "version",
                        "status": bios_ver[1],
                        "source": "cim:Win32_BIOS",
                        "reason": "",
                    },
                ],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "power_stability",
                "status": "ok" if whea[1] in ("healthy", "warning", "critical") else "partial",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "power.fast_startup.enabled",
                        "value": fast_startup[0],
                        "unit": "bool",
                        "status": fast_startup[1],
                        "source": "winreg",
                        "reason": "",
                    },
                    {
                        "name": "stability.whea_errors.7d",
                        "value": whea[0],
                        "unit": "events",
                        "status": whea[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.unexpected_shutdowns.7d",
                        "value": kp41[0],
                        "unit": "events",
                        "status": kp41[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.gpu_driver_resets.7d",
                        "value": gpu_resets[0],
                        "unit": "events",
                        "status": gpu_resets[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                    {
                        "name": "stability.audio_failures.7d",
                        "value": audio_fail[0],
                        "unit": "events",
                        "status": audio_fail[1],
                        "source": "eventlog:System",
                        "reason": "",
                    },
                ],
                "alerts": alerts or [],
                "errors": [],
            },
            {
                "module": "os_servicing",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [],
                "alerts": [],
                "errors": [],
            },
            {
                "module": "security_tasks",
                "status": "ok",
                "collected_at": collected_at,
                "duration_ms": 10,
                "requires_admin": False,
                "schema_version": schema_version,
                "metrics": [
                    {
                        "name": "security.defender.realtime_protection",
                        "value": defender_rtp[0],
                        "unit": "bool",
                        "status": defender_rtp[1],
                        "source": "cim:Get-MpComputerStatus",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            },
        ],
    }


class TestFixGuides:
    def test_exact_dynamic_and_fallback_fix_guides_have_blast_radius(self) -> None:
        exact = get_fix_guide("security.defender_rtp_disabled")
        assert "ms-settings:windowsdefender" in exact.fix_hint
        assert exact.blast_radius == BlastRadius.NEEDS_ADMIN

        dynamic_disk = get_fix_guide("hardware.disk_0_wear_high")
        assert dynamic_disk.blast_radius == BlastRadius.BACKUP_FIRST

        dynamic_vol = get_fix_guide("storage.c_low_space")
        assert "ms-settings:storagesense" in dynamic_vol.fix_hint
        assert dynamic_vol.blast_radius == BlastRadius.SAFE

        fallback = get_fix_guide("unknown.custom_alert", category=AlertCategory.STABILITY)
        assert fallback.blast_radius == BlastRadius.MANUAL_REVIEW
        assert fallback.fix_hint


class TestSeparatedAssessments:
    def test_healthy_and_stable_when_all_core_signals_verified_clean(self) -> None:
        snap = _make_snapshot()
        report = analyze_snapshot(snap)

        assert report.health.status == "healthy"
        assert report.stability.status == "stable"
        assert report.coverage.collectors_completed == 6
        assert report.coverage.collectors_total == 6
        assert report.coverage.metrics_available == report.coverage.metrics_total

    def test_insufficient_data_when_hardware_or_event_logs_inaccessible(self) -> None:
        snap = _make_snapshot(
            disk_status="permission_denied",
            disk_value=None,
            battery_health=(None, "permission_denied"),
            whea=(None, "permission_denied"),
            kp41=(None, "permission_denied"),
            gpu_resets=(None, "permission_denied"),
            audio_fail=(None, "permission_denied"),
        )
        report = analyze_snapshot(snap)

        assert report.health.status == "insufficient_data"
        assert report.stability.status == "insufficient_data"
        assert len(report.coverage.unavailable_domains) >= 2

    def test_stability_penalties_are_capped_and_separate_from_health(self) -> None:
        # Many crashes & driver resets, but disk & battery health remain healthy
        snap = _make_snapshot(
            whea=(10, "critical"),
            kp41=(5, "critical"),
            gpu_resets=(8, "critical"),
            audio_fail=(6, "critical"),
        )
        report = analyze_snapshot(snap)

        assert report.health.status == "healthy"
        assert report.stability.status == "unstable"
        # Capped at 30 (WHEA) + 30 (KP41) + 20 (GPU) + 15 (Audio) = 95
        assert report.stability.penalty_points == 95
        assert any("not proof of overheating" in r.lower() for r in report.stability.reasons)

    def test_config_drift_does_not_mark_health_unhealthy(self) -> None:
        baseline = _make_snapshot(
            fast_startup=(False, "healthy"),
            edge_bg=(False, "healthy"),
            bios_ver=("F.24", "healthy"),
        )
        current = _make_snapshot(
            fast_startup=(True, "healthy"),
            edge_bg=(True, "healthy"),
            bios_ver=("F.25", "healthy"),
        )

        report = analyze_snapshot(current, baseline=baseline)

        assert report.health.status == "healthy"
        assert report.stability.status == "stable"
        assert report.baseline_status == "compared"
        drifted = {d.metric for d in report.config_drift}
        assert drifted == {
            "power.fast_startup.enabled",
            "startup.edge.background_mode",
            "hardware.bios.version",
        }


class TestBaselineSafetyAndTrends:
    def test_missing_or_unavailable_metrics_never_reported_as_zero_or_drift(self) -> None:
        baseline = _make_snapshot(
            fast_startup=(True, "healthy"),
            hkcu_run_count=(3, "healthy"),
            defender_rtp=(True, "healthy"),
        )
        current = _make_snapshot(
            fast_startup=(None, "unavailable"),
            hkcu_run_count=(None, "permission_denied"),
            defender_rtp=(None, "permission_denied"),
        )

        report = analyze_snapshot(current, baseline=baseline)

        assert report.baseline_status == "compared"
        assert report.config_drift == []

    def test_schema_version_mismatch_skips_baseline_diff_cleanly(self) -> None:
        baseline = _make_snapshot(schema_version=99, fast_startup=(False, "healthy"))
        current = _make_snapshot(schema_version=1, fast_startup=(True, "healthy"))

        report = analyze_snapshot(current, baseline=baseline)

        assert report.baseline_status == "schema_mismatch"
        assert report.config_drift == []
        assert "schema" in report.baseline_note.lower()

    def test_four_run_rolling_trends_phrase_observations_transparently(self) -> None:
        h1 = _make_snapshot(
            collected_at="2026-12-01T10:00:00Z",
            c_free_gb=(90.0, "healthy"),
            ram_pct=(45.0, "healthy"),
            hkcu_run_count=(2, "healthy"),
        )
        h2 = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            c_free_gb=(85.0, "healthy"),
            ram_pct=(52.0, "healthy"),
            hkcu_run_count=(3, "healthy"),
        )
        h3 = _make_snapshot(
            collected_at="2026-12-15T10:00:00Z",
            c_free_gb=(80.0, "healthy"),
            ram_pct=(58.0, "healthy"),
            hkcu_run_count=(3, "healthy"),
        )
        current = _make_snapshot(
            collected_at="2026-12-22T10:00:00Z",
            c_free_gb=(74.5, "healthy"),
            ram_pct=(65.0, "healthy"),
            hkcu_run_count=(5, "healthy"),
        )

        report = analyze_snapshot(current, history=[h1, h2, h3])

        by_metric = {t.metric: t for t in report.trends}
        assert "storage.volume.c.free_gb" in by_metric
        assert by_metric["storage.volume.c.free_gb"].direction == "decreased"
        assert by_metric["storage.volume.c.free_gb"].snapshots_compared == 4
        assert "observed change across last 4 snapshots" in by_metric["storage.volume.c.free_gb"].summary

        assert "memory.ram.used_percent" in by_metric
        assert by_metric["memory.ram.used_percent"].direction == "increased"
        assert "startup.total_count" in by_metric
        assert by_metric["startup.total_count"].delta == 3.0

    def test_trends_skip_unavailable_earliest_snapshot_and_handle_max_history_one(self) -> None:
        h1_unavail = _make_snapshot(
            collected_at="2026-12-01T10:00:00Z",
            battery_health=(None, "permission_denied"),
            c_free_gb=(None, "permission_denied"),
        )
        h2 = _make_snapshot(
            collected_at="2026-12-08T10:00:00Z",
            battery_health=(90.0, "healthy"),
            c_free_gb=(80.0, "healthy"),
        )
        current = _make_snapshot(
            collected_at="2026-12-15T10:00:00Z",
            battery_health=(85.0, "healthy"),
            c_free_gb=(74.0, "healthy"),
        )

        report = analyze_snapshot(current, history=[h1_unavail, h2])
        by_metric = {t.metric: t for t in report.trends}
        assert "hardware.battery.health_percent" in by_metric
        assert by_metric["hardware.battery.health_percent"].delta == -5.0
        assert "storage.volume.c.free_gb" in by_metric
        assert by_metric["storage.volume.c.free_gb"].delta == -6.0

        with patch("src.analyzer.MAX_HISTORY_RUNS", 1):
            single_report = analyze_snapshot(current, history=[h1_unavail, h2])
        assert single_report.trends == []

    def test_new_bloat_watchdog_detects_added_startup_items_and_skips_init_and_first_run(self) -> None:
        def _with_startup_items(snap: dict, items: str, mode: str = "run") -> dict:
            snap["mode"] = mode
            snap["collectors"][0]["metrics"].append(
                {
                    "name": "startup.user_installed.items",
                    "value": items,
                    "unit": "list",
                    "status": "healthy",
                    "source": "aggregated",
                    "reason": "",
                }
            )
            return snap

        base = _with_startup_items(_make_snapshot(), "Obsidian; KDE Connect.lnk")
        curr = _with_startup_items(
            _make_snapshot(),
            r"Obsidian; KDE Connect.lnk; C:\Users\alice_dev\AppData\ShadyUpdater.exe",
        )

        # First run (no baseline, no history) -> NO false new bloat alert
        first_rep = analyze_snapshot(curr)
        assert first_rep.new_startup_items == []
        assert not any(a["alert_id"] == "startup.new_bloat_added" for a in first_rep.active_alerts)

        # --init mode -> NO false new bloat alert even if baseline provided
        init_snap = _with_startup_items(_make_snapshot(), "Obsidian; NewApp", mode="init")
        init_rep = analyze_snapshot(init_snap, baseline=base)
        assert init_rep.new_startup_items == []

        # Subsequent --run -> detects exact newly added item, redacted
        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            run_rep = analyze_snapshot(curr, baseline=base)

        assert len(run_rep.new_startup_items) == 1
        assert "ShadyUpdater.exe" in run_rep.new_startup_items[0]
        assert "alice_dev" not in run_rep.new_startup_items[0]
        assert any(d.metric == "startup.user_installed.items" for d in run_rep.config_drift)
        bloat_alert = next(a for a in run_rep.active_alerts if a["alert_id"] == "startup.new_bloat_added")
        assert bloat_alert["severity"] == "info"
        assert "ShadyUpdater.exe" in bloat_alert["summary"]

    def test_resolved_windows_update_alert_routed_to_resolved_and_does_not_penalize_stability(
        self,
    ) -> None:
        snap = _make_snapshot()
        snap["collectors"][4]["metrics"].append(
            {
                "name": "servicing.windows_update_failures.7d",
                "value": 1,
                "unit": "events",
                "status": "healthy",
                "source": "eventlog:WindowsUpdateClient",
                "reason": "Resolved by later Event ID 19 at 2026-12-23T14:30:00Z",
            }
        )
        snap["collectors"][4]["alerts"].append(
            {
                "alert_id": "servicing.windows_update_resolved",
                "category": "config",
                "severity": "info",
                "summary": "Windows Update failure(s) resolved by later successful install",
                "evidence": "Latest Event ID 19 (2026-12-23T14:30:00Z) > failure (2026-12-22T09:00:00Z)",
                "confidence": "high",
                "fix_hint": "No action needed.",
                "blast_radius": "safe",
                "dedup_key": "servicing.windows_update_resolved",
            }
        )
        report = analyze_snapshot(snap)
        assert report.stability.status == "stable"
        assert report.stability.penalty_points == 0
        assert not any(a["alert_id"] == "servicing.windows_update_resolved" for a in report.active_alerts)
        assert any(a["alert_id"] == "servicing.windows_update_resolved" for a in report.resolved_alerts)


class TestAlertCooldownAndEscalation:
    def test_suppresses_unchanged_repeat_within_7_days_but_surfaces_escalation(self) -> None:
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        three_days_ago = (now - timedelta(days=3)).isoformat(timespec="seconds").replace("+00:00", "Z")

        repeat_alert = {
            "alert_id": "stability.gpu_driver_resets_7d",
            "category": "stability",
            "severity": "warning",
            "summary": "2 GPU resets",
            "evidence": "eventlog:System",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "manual_review",
            "dedup_key": "stability.gpu_driver_resets_7d",
        }
        escalated_alert = {
            "alert_id": "stability.unexpected_shutdowns_7d",
            "category": "stability",
            "severity": "critical",
            "summary": "4 unexpected shutdowns",
            "evidence": "eventlog:System",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "manual_review",
            "dedup_key": "stability.unexpected_shutdowns_7d",
        }

        prior_state = {
            "schema_version": 1,
            "alerts": {
                "stability.gpu_driver_resets_7d": {
                    "last_seen_at": three_days_ago,
                    "last_surfaced_at": three_days_ago,
                    "last_severity": "warning",
                },
                "stability.unexpected_shutdowns_7d": {
                    "last_seen_at": three_days_ago,
                    "last_surfaced_at": three_days_ago,
                    "last_severity": "warning",
                },
            },
        }

        snap = _make_snapshot(
            collected_at=now.isoformat(timespec="seconds").replace("+00:00", "Z"),
            alerts=[repeat_alert, escalated_alert],
        )
        report = analyze_snapshot(snap, state=prior_state, now_utc=now)

        assert len(report.suppressed_cooldown_alerts) == 1
        assert report.suppressed_cooldown_alerts[0]["dedup_key"] == "stability.gpu_driver_resets_7d"
        assert report.suppressed_cooldown_alerts[0]["suppressed_cooldown"] is True

        assert len(report.active_alerts) == 1
        assert report.active_alerts[0]["dedup_key"] == "stability.unexpected_shutdowns_7d"
        assert report.active_alerts[0]["escalated_from"] == "warning"
        assert "eventvwr.msc" in report.active_alerts[0]["fix_hint"]

        # Verify cooldown state updated surfaced timestamp only for the escalated alert
        alerts_state = report.updated_state["alerts"]
        assert alerts_state["stability.gpu_driver_resets_7d"]["last_surfaced_at"] == three_days_ago
        assert alerts_state["stability.unexpected_shutdowns_7d"]["last_severity"] == "critical"

    def test_cooldown_handles_null_alerts_schema_mismatch_clock_skew_pruning_and_deescalation(self) -> None:
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        now_iso = now.isoformat(timespec="seconds").replace("+00:00", "Z")
        future_iso = (now + timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")

        warn_alert = {
            "alert_id": "storage.c_low_space",
            "category": "health",
            "severity": "warning",
            "summary": "Low space",
            "evidence": "psutil",
            "confidence": "high",
            "fix_hint": "",
            "blast_radius": "safe",
            "dedup_key": "storage.c_low_space",
        }
        crit_alert = dict(warn_alert, severity="critical")

        # 1. state with alerts: None must not crash
        snap_warn = _make_snapshot(collected_at=now_iso, alerts=[warn_alert])
        rep_null = analyze_snapshot(snap_warn, state={"schema_version": 1, "alerts": None}, now_utc=now)
        assert len(rep_null.active_alerts) == 1

        # 2. Incompatible state schema_version must ignore stale cooldown entries
        stale_schema_state = {
            "schema_version": 99,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "warning",
                }
            },
        }
        rep_schema = analyze_snapshot(snap_warn, state=stale_schema_state, now_utc=now)
        assert len(rep_schema.active_alerts) == 1
        assert rep_schema.suppressed_cooldown_alerts == []

        # 3. Negative clock skew (last_surfaced_at in future) must NOT suppress alerts
        future_state = {
            "schema_version": 1,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": future_iso,
                    "last_surfaced_at": future_iso,
                    "last_severity": "warning",
                }
            },
        }
        rep_skew = analyze_snapshot(snap_warn, state=future_state, now_utc=now)
        assert len(rep_skew.active_alerts) == 1
        assert rep_skew.suppressed_cooldown_alerts == []

        # 4. Resolved alerts are pruned from updated_state
        snap_clean = _make_snapshot(collected_at=now_iso, alerts=[])
        prior_crit_state = {
            "schema_version": 1,
            "alerts": {
                "storage.c_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "critical",
                }
            },
        }
        rep_resolved = analyze_snapshot(snap_clean, state=prior_crit_state, now_utc=now)
        assert "storage.c_low_space" not in rep_resolved.updated_state["alerts"]

        # 5. De-escalation (critical -> warning) updates last_severity so re-escalation to critical surfaces
        rep_deesc = analyze_snapshot(snap_warn, state=prior_crit_state, now_utc=now)
        assert len(rep_deesc.suppressed_cooldown_alerts) == 1
        assert rep_deesc.updated_state["alerts"]["storage.c_low_space"]["last_severity"] == "warning"

        snap_reesc = _make_snapshot(
            collected_at=(now + timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            alerts=[crit_alert],
        )
        rep_reesc = analyze_snapshot(
            snap_reesc, state=rep_deesc.updated_state, now_utc=now + timedelta(days=1)
        )
        assert len(rep_reesc.active_alerts) == 1
        assert rep_reesc.active_alerts[0]["escalated_from"] == "warning"


class TestCliInitAndRunLifecycle:
    def test_init_backs_up_prior_baseline_and_warns_on_critical_alert(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        existing = {"schema_version": 1, "marker": "previous-baseline"}
        (data_dir / "baseline.json").write_text(json.dumps(existing), encoding="utf-8")

        critical_result = CheckResult(
            module="security_tasks",
            status=ModuleStatus.OK,
            metrics=[
                Metric(
                    "security.defender.realtime_protection",
                    False,
                    "bool",
                    MetricStatus.CRITICAL,
                    "cim:Get-MpComputerStatus",
                )
            ],
            alerts=[
                Alert(
                    alert_id="security.defender_rtp_disabled",
                    category=AlertCategory.HEALTH,
                    severity=AlertSeverity.CRITICAL,
                    summary="Defender RTP disabled",
                    evidence="RealTimeProtectionEnabled=False",
                    confidence="high",
                    fix_hint="ms-settings:windowsdefender",
                    blast_radius=BlastRadius.NEEDS_ADMIN,
                    dedup_key="security.defender_rtp_disabled",
                )
            ],
        )

        with patch("src.main.run_collectors", return_value=[critical_result]):
            rc = main(["--init", "--data-dir", str(data_dir)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "critical" in out.lower()
        assert (data_dir / "baseline.prev.json").exists()
        assert json.loads((data_dir / "baseline.prev.json").read_text(encoding="utf-8")) == existing
        assert json.loads((data_dir / "baseline.json").read_text(encoding="utf-8"))["mode"] == "init"

    def test_run_updates_history_and_state_without_mutating_baseline(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        baseline_snap = _make_snapshot(fast_startup=(False, "healthy"))
        (data_dir / "baseline.json").write_text(json.dumps(baseline_snap), encoding="utf-8")

        current_snap = _make_snapshot(fast_startup=(True, "healthy"))
        fake_results = [
            CheckResult(
                module=c["module"],
                status=ModuleStatus(c["status"]),
                collected_at=c["collected_at"],
                duration_ms=c["duration_ms"],
                metrics=[
                    Metric(
                        name=m["name"],
                        value=m["value"],
                        unit=m["unit"],
                        status=MetricStatus(m["status"]),
                        source=m["source"],
                        reason=m["reason"],
                    )
                    for m in c["metrics"]
                ],
                alerts=[],
                errors=[],
            )
            for c in current_snap["collectors"]
        ]

        with patch("src.main.run_collectors", return_value=fake_results):
            rc = main(["--run", "--data-dir", str(data_dir)])

        assert rc == 0
        out = capsys.readouterr().out
        assert "Health Assessment" in out
        assert "Stability Assessment" in out
        assert "Configuration Drift" in out
        assert "Fast Startup" in out
        # Baseline MUST remain untouched
        assert json.loads((data_dir / "baseline.json").read_text(encoding="utf-8")) == baseline_snap
        assert (data_dir / "state.json").exists()
        assert len(list((data_dir / "history").glob("snapshot_*.json"))) == 1
