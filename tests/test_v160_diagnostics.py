from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from src.analyzer import analyze_snapshot
from src.collectors import memory_startup, power_stability, storage_hygiene
from src.collectors.powershell_batch import (
    BatchQueryResult,
    PowerShellBatchContext,
    get_default_batch_queries,
)
from src.fix_guides import get_fix_guide
from src.models import AlertCategory, AlertSeverity, MetricStatus
from src.win_nav import ALLOWLISTED_SETTINGS_URIS, SETTINGS_NAV_REGISTRY, get_settings_nav


class TestBsodEventCorrelator:
    def test_batch_query_includes_bsod_and_wifi_inside_existing_power_stability_key(self) -> None:
        queries = get_default_batch_queries(
            include_battery=False,
            include_admin_queries=False,
            collectors=["power_stability"],
        )
        assert list(queries.keys()) == ["power_stability_events"]
        body = queries["power_stability_events"]
        for token in (
            "1001",
            "41",
            "6008",
            "19",
            "7045",
            "Microsoft-Windows-WLAN-AutoConfig/Operational",
            "8002",
            "8003",
            "11002",
            "ReasonCode",
            "CrashEvents",
            "RecentUpdates",
            "RecentServices",
            "WifiEvents",
            "WifiError",
        ):
            assert token in body, f"Missing {token!r} in power_stability_events batch query"
        assert "11004" not in body, "Informational Event ID 11004 must be excluded from WLAN query"

        # Strictly read-only, capped, no network/write cmdlets
        lowered = body.lower()
        assert "select-object -first" in lowered
        for forbidden in (
            "invoke-webrequest",
            "invoke-restmethod",
            "net.webclient",
            "start-bitstransfer",
            "set-item",
            "remove-item",
            "new-item",
            "ssid",
            "profilename",
            "macaddress",
        ):
            assert forbidden not in lowered

    def test_correlates_bsod_with_updates_and_drivers_within_48h_prior_only(self) -> None:
        crash_time = datetime(2026, 12, 26, 14, 0, 0, tzinfo=timezone.utc)
        iso = lambda dt: dt.isoformat().replace("+00:00", "Z")  # noqa: E731

        crash_events = [
            {
                "Provider": "Microsoft-Windows-WER-SystemErrorReporting",
                "Id": 1001,
                "TimeUtc": iso(crash_time),
                "BugcheckCode": "0x0000009f",
                "Detail": "DRIVER_POWER_STATE_FAILURE (0x0000009f)",
            },
            {
                "Provider": "Microsoft-Windows-Kernel-Power",
                "Id": 41,
                "TimeUtc": iso(crash_time),
                "BugcheckCode": 159,
                "Detail": "",
            },
            {
                "Provider": "EventLog",
                "Id": 6008,
                "TimeUtc": iso(crash_time + timedelta(seconds=10)),
                "BugcheckCode": "",
                "Detail": "Previous system shutdown was unexpected",
            },
        ]
        recent_updates = [
            # Within 48h prior -> MUST correlate
            {"TimeUtc": iso(crash_time - timedelta(hours=12)), "Title": "KB5049999 Cumulative Update"},
            # > 48h prior -> MUST NOT correlate
            {"TimeUtc": iso(crash_time - timedelta(hours=60)), "Title": "KB5040001 Old Update"},
            # AFTER crash -> MUST NOT correlate
            {"TimeUtc": iso(crash_time + timedelta(hours=2)), "Title": "KB5050002 Later Update"},
        ]
        recent_services = [
            # Within 48h prior -> MUST correlate (path username redacted)
            {
                "TimeUtc": iso(crash_time - timedelta(hours=3)),
                "ServiceName": "AcmeFilterDrv",
                "ImagePath": r"C:\Users\alice_dev\AppData\Local\Temp\acme_drv.sys",
                "ServiceType": "kernel mode driver",
            },
            # > 48h prior -> MUST NOT correlate
            {
                "TimeUtc": iso(crash_time - timedelta(hours=50)),
                "ServiceName": "OldDrv",
                "ImagePath": r"C:\Windows\System32\drivers\old.sys",
                "ServiceType": "kernel mode driver",
            },
        ]

        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            corr = power_stability.correlate_bsod_events(
                crash_events,
                recent_updates,
                recent_services,
                window_hours=48,
            )

        assert corr["bsod_count"] == 1
        assert corr["unexpected_6008_count"] == 1
        assert corr["correlated_changes_count"] == 2
        hint_text = " ".join(corr["hints"])
        assert "KB5049999" in hint_text
        assert "AcmeFilterDrv" in hint_text
        assert "KB5040001" not in hint_text
        assert "KB5050002" not in hint_text
        assert "OldDrv" not in hint_text
        assert "alice_dev" not in hint_text
        assert "not 100% certain" in corr["uncertainty_note"].lower()
        assert ".dmp" in corr["uncertainty_note"].lower()

        # Verify collector metrics & alert via batch_context (no extra PS subprocess)
        payload = {
            "Events": [],
            "LastBootType": 0,
            "CrashEvents": crash_events,
            "RecentUpdates": recent_updates,
            "RecentServices": recent_services,
            "WifiEvents": [],
            "WifiError": None,
        }
        ctx = PowerShellBatchContext(
            results={
                "power_stability_events": BatchQueryResult(ok=True, data=payload, duration_ms=55)
            }
        )
        with (
            patch("src.collectors.power_stability._collect_power_config", return_value=([], [], [])),
            patch("src.collectors.power_stability.run_powershell_json") as mock_ps,
            patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}),
        ):
            res = power_stability.collect_power_stability(batch_context=ctx)

        mock_ps.assert_not_called()
        by_name = {m.name: m for m in res.metrics}
        assert by_name["stability.bsod_bugchecks.7d"].value == 1
        assert by_name["stability.bsod_bugchecks.7d"].status == MetricStatus.WARNING
        assert by_name["stability.unexpected_shutdown_6008.7d"].value == 1
        assert by_name["stability.crash_correlated_changes.7d"].value == 2

        alert = next(a for a in res.alerts if a.alert_id == "stability.bsod_crash_correlation")
        assert alert.category == AlertCategory.STABILITY
        assert alert.severity == AlertSeverity.WARNING
        assert "alice_dev" not in alert.evidence
        assert "alice_dev" not in alert.summary
        assert "0x0000009f" in alert.evidence.lower()
        assert "not 100% certain" in alert.evidence.lower() or "possible" in alert.evidence.lower()

    def test_bsod_correlation_redacts_sids_and_usernames_in_detail_text(self) -> None:
        crash_events = [
            {
                "Provider": "Microsoft-Windows-WER-SystemErrorReporting",
                "Id": 1001,
                "TimeUtc": "2026-12-26T10:00:00Z",
                "BugcheckCode": "0x00000050",
                "Detail": r"C:\Users\alice_dev\bug.dmp S-1-5-21-1111111111-2222222222-3333333333-1001",
            }
        ]
        with patch.dict("os.environ", {"USERNAME": "alice_dev"}):
            corr = power_stability.correlate_bsod_events(crash_events, [], [])
        combined = " ".join(corr["bugchecks"] + corr["hints"])
        assert "alice_dev" not in combined
        assert "S-1-5-21-1111111111-2222222222-3333333333-1001" not in combined
        assert "<REDACTED_SID>" in combined

    def test_bsod_analyzer_penalty_and_legacy_snapshot_compatibility(self) -> None:
        # Legacy snapshot without new BSOD/Wi-Fi metrics remains "stable"
        legacy_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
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
                }
            ],
        }
        assert analyze_snapshot(legacy_snap).stability.status == "stable"

        # Snapshot with BSOD bugchecks and warning Wi-Fi instability adds bounded penalty
        snap_with_issues = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "power_stability",
                    "status": "ok",
                    "metrics": [
                        {"name": "stability.whea_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.unexpected_shutdowns.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.gpu_driver_resets.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.audio_failures.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.bsod_bugchecks.7d", "value": 1, "unit": "events", "status": "warning", "source": "eventlog", "reason": "1 bugcheck"},
                        {"name": "stability.wifi_disconnects.7d", "value": 6, "unit": "events", "status": "warning", "source": "eventlog", "reason": "6 drops"},
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        report = analyze_snapshot(snap_with_issues)
        assert report.stability.status == "watch"
        assert report.stability.penalty_points == 20  # 15 BSOD + 5 Wi-Fi

    def test_bsod_fix_guide_present(self) -> None:
        guide = get_fix_guide("stability.bsod_crash_correlation", category=AlertCategory.STABILITY)
        assert guide.alert_id == "stability.bsod_crash_correlation"
        assert "eventvwr.msc" in guide.fix_hint
        assert "Win + R" in guide.fix_hint
        assert guide.playbook is not None


class TestWifiInstabilityCorrelator:
    def test_ms_settings_network_wifi_is_allowlisted(self) -> None:
        assert "ms-settings:network-wifi" in ALLOWLISTED_SETTINGS_URIS
        assert "ms-settings:network-wifi" in SETTINGS_NAV_REGISTRY
        target = get_settings_nav("ms-settings:network-wifi")
        assert target is not None
        assert target.label == "Open Wi-Fi Settings"
        assert target.menu_path == "Settings -> Network & internet -> Wi-Fi"
        assert target.run_command == "ms-settings:network-wifi"

    def test_below_noise_threshold_and_benign_reasons_emit_no_alert(self) -> None:
        payload = {
            "Events": [],
            "CrashEvents": [],
            "RecentUpdates": [],
            "RecentServices": [],
            "WifiEvents": [
                # Event 11004 must be completely ignored
                {"Id": 11004, "TimeUtc": "2026-12-26T07:00:00Z", "ReasonCode": "0x00000000", "ReasonText": "Wireless security stopped."},
                # Benign 8003 reasons
                {"Id": 8003, "TimeUtc": "2026-12-26T08:00:00Z", "ReasonCode": "0x00000000", "ReasonText": "The network is disconnected by the user."},
                {"Id": 8003, "TimeUtc": "2026-12-26T08:15:00Z", "ReasonCode": "0x00020001", "ReasonText": "The client wants to establish a new connection."},
                {"Id": 8003, "TimeUtc": "2026-12-26T08:30:00Z", "ReasonCode": "0x00020002", "ReasonText": "The network is disconnected due to a temporary-disconnect request."},
                # Benign 8002 reason
                {"Id": 8002, "TimeUtc": "2026-12-26T09:00:00Z", "ReasonCode": "0x00028001", "ReasonText": "No connectable Access Point was visible."},
                # Only 2 genuinely non-benign events remain
                {"Id": 8002, "TimeUtc": "2026-12-26T10:00:00Z", "ReasonCode": "0x00028003", "ReasonText": "Driver disconnected"},
                {"Id": 11002, "TimeUtc": "2026-12-26T11:00:00Z", "ReasonCode": "0x00010002", "ReasonText": "Auth failed"},
            ],
            "WifiError": None,
        }
        metrics, alerts = power_stability._collect_wifi_instability(payload)
        metric = next(m for m in metrics if m.name == "stability.wifi_disconnects.7d")
        assert metric.value == 2
        assert metric.status == MetricStatus.HEALTHY
        assert alerts == []

        # 14 hard failures -> still HEALTHY (threshold is >= 15)
        hard_14 = [
            {"Id": 8002, "TimeUtc": f"2026-12-26T{i:02d}:00:00Z", "ReasonCode": "0x00028003", "ReasonText": "Drop"}
            for i in range(14)
        ]
        m14, a14 = power_stability._collect_wifi_instability({"WifiEvents": hard_14, "WifiError": None})
        assert next(m for m in m14 if m.name == "stability.wifi_disconnects.7d").status == MetricStatus.HEALTHY
        assert a14 == []

        # 39 total non-benign 8003 events -> still HEALTHY (threshold is >= 40)
        tot_39 = [
            {"Id": 8003, "TimeUtc": "2026-12-26T12:00:00Z", "ReasonCode": "0x00028009", "ReasonText": "Signal lost"}
            for _ in range(39)
        ]
        m39, a39 = power_stability._collect_wifi_instability({"WifiEvents": tot_39, "WifiError": None})
        assert next(m for m in m39 if m.name == "stability.wifi_disconnects.7d").status == MetricStatus.HEALTHY
        assert a39 == []

    def test_above_threshold_emits_warning_capped_alert_with_reason_codes_and_nav(self) -> None:
        # 15 hard failures (8002 + 11002) -> WARNING
        wifi_events = [
            {"Id": 8002, "TimeUtc": f"2026-12-26T{i:02d}:00:00Z", "ReasonCode": "0x00028003", "ReasonText": "Driver disconnected"}
            for i in range(8)
        ] + [
            {"Id": 11002, "TimeUtc": f"2026-12-26T{i:02d}:30:00Z", "ReasonCode": "0x00010002", "ReasonText": "Auth timeout"}
            for i in range(7)
        ]
        metrics, alerts = power_stability._collect_wifi_instability({"WifiEvents": wifi_events, "WifiError": None})
        metric = next(m for m in metrics if m.name == "stability.wifi_disconnects.7d")
        assert metric.value == 15
        assert metric.status == MetricStatus.WARNING
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.alert_id == "stability.wifi_instability_7d"
        assert alert.severity == AlertSeverity.WARNING
        assert "ms-settings:network-wifi" in alert.fix_hint
        assert "Settings -> Network & internet -> Wi-Fi" in alert.fix_hint
        assert "Win + R" in alert.fix_hint
        assert "0x00010002" in alert.evidence
        assert "0x00028003" in alert.evidence

        # 40 total non-benign 8003 events -> WARNING
        tot_40 = [
            {"Id": 8003, "TimeUtc": "2026-12-26T12:00:00Z", "ReasonCode": "0x00028009", "ReasonText": "Signal lost"}
            for _ in range(40)
        ]
        m40, a40 = power_stability._collect_wifi_instability({"WifiEvents": tot_40, "WifiError": None})
        assert next(m for m in m40 if m.name == "stability.wifi_disconnects.7d").status == MetricStatus.WARNING
        assert a40[0].severity == AlertSeverity.WARNING

        # Severity MUST stay capped at WARNING even with 100 hard failures (never CRITICAL)
        many_events = [
            {"Id": 8002, "TimeUtc": "2026-12-26T12:00:00Z", "ReasonCode": "0x00028003", "ReasonText": "Drop"}
            for _ in range(100)
        ]
        c_metrics, c_alerts = power_stability._collect_wifi_instability({"WifiEvents": many_events, "WifiError": None})
        c_metric = next(m for m in c_metrics if m.name == "stability.wifi_disconnects.7d")
        assert c_metric.status == MetricStatus.WARNING
        assert c_alerts[0].severity == AlertSeverity.WARNING

    def test_analyzer_caps_wifi_penalty_at_5_even_if_critical_status(self) -> None:
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "power_stability",
                    "status": "ok",
                    "metrics": [
                        {"name": "stability.whea_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.unexpected_shutdowns.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.gpu_driver_resets.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.audio_failures.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                        {"name": "stability.wifi_disconnects.7d", "value": 100, "unit": "events", "status": "critical", "source": "eventlog", "reason": "100 drops"},
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        report = analyze_snapshot(snap)
        assert report.stability.penalty_points == 5

    def test_wifi_log_unavailable_reports_unavailable_without_error(self) -> None:
        metrics, alerts = power_stability._collect_wifi_instability({"WifiEvents": [], "WifiError": "log_unavailable"})
        metric = next(m for m in metrics if m.name == "stability.wifi_disconnects.7d")
        assert metric.value is None
        assert metric.status == MetricStatus.UNAVAILABLE
        assert alerts == []

    def test_wifi_fix_guide_present(self) -> None:
        guide = get_fix_guide("stability.wifi_instability_7d", category=AlertCategory.STABILITY)
        assert guide.alert_id == "stability.wifi_instability_7d"
        assert "ms-settings:network-wifi" in guide.fix_hint
        assert "Win + R" in guide.fix_hint
        assert guide.playbook is not None


class TestHiddenSpaceHogs:
    def test_allowlist_paths_only_and_hiberfil_uses_single_lstat(self, tmp_path: Path) -> None:
        import stat
        from unittest.mock import MagicMock

        drive_root = tmp_path / "sysdrive"
        sw_dist = drive_root / "Windows" / "SoftwareDistribution" / "Download"
        minidump = drive_root / "Windows" / "Minidump"
        amd_dir = drive_root / "AMD"
        user_temp = tmp_path / "Users" / "alice_dev" / "AppData" / "Local" / "Temp"
        docs_dir = tmp_path / "Users" / "alice_dev" / "Documents"
        hiberfil = drive_root / "hiberfil.sys"

        for d in (sw_dist, minidump, amd_dir, user_temp, docs_dir):
            d.mkdir(parents=True)
        (sw_dist / "wu.cab").write_bytes(b"a" * (2 * 1024 * 1024))
        (minidump / "010126.dmp").write_bytes(b"b" * (1 * 1024 * 1024))
        (amd_dir / "installer.exe").write_bytes(b"c" * (3 * 1024 * 1024))
        (user_temp / "tmp.bin").write_bytes(b"d" * (4 * 1024 * 1024))
        (docs_dir / "secret.bin").write_bytes(b"z" * (50 * 1024 * 1024))
        hiberfil.write_bytes(b"h" * (5 * 1024 * 1024))

        scandirs: list[str] = []
        real_scandir = os.scandir

        def spy_scandir(p):
            scandirs.append(str(p).lower())
            return real_scandir(p)

        # Verify vendor dir constant matches exact spec
        assert storage_hygiene.HIDDEN_HOG_VENDOR_DIRS == ("AMD", "NVIDIA", "Intel", "Dell", "HP", "SWSetup")

        with (
            patch("src.collectors.storage_hygiene.os.scandir", side_effect=spy_scandir),
            patch.dict(
                "os.environ",
                {"USERNAME": "alice_dev", "TEMP": str(user_temp), "TMP": str(user_temp)},
                clear=False,
            ),
        ):
            metrics, alerts = storage_hygiene._collect_hidden_space_hogs(
                system_drive=str(drive_root),
            )

        # hiberfil.sys and Documents must NEVER be scandir'd
        assert not any("hiberfil.sys" in s for s in scandirs)
        assert not any("documents" in s for s in scandirs)

        by_name = {m.name: m for m in metrics}
        assert by_name["storage.hidden_hogs.total_gb"].status == MetricStatus.HEALTHY
        assert by_name["storage.hidden_hogs.reclaimable_gb"].status == MetricStatus.HEALTHY
        breakdown = str(by_name["storage.hidden_hogs.breakdown"].value)
        assert "Windows Update Cache" in breakdown
        assert "Minidump Crash Dumps" in breakdown
        assert "AMD" in breakdown
        assert "User %TEMP%" in breakdown
        assert "hiberfil.sys" in breakdown
        # Raw username must never leak into breakdown
        assert "alice_dev" not in breakdown
        # Normal-sized hiberfil + small caches -> no noisy alert
        assert alerts == []

        # Reparse/symlink hiberfil.sys must be skipped cleanly
        fake_st = MagicMock()
        fake_st.st_mode = stat.S_IFREG
        fake_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        with (
            patch("src.collectors.storage_hygiene.os.lstat", return_value=fake_st),
            patch("src.collectors.storage_hygiene._has_reparse_ancestor", return_value=False),
        ):
            sz, note = storage_hygiene._stat_single_file_safe(hiberfil)
        assert sz is None
        assert note == "reparse"

        # PermissionError / FileNotFoundError handled cleanly
        with patch("src.collectors.storage_hygiene.os.lstat", side_effect=PermissionError("denied")):
            assert storage_hygiene._stat_single_file_safe(hiberfil) == (None, "permission_denied")
        with patch("src.collectors.storage_hygiene.os.lstat", side_effect=FileNotFoundError()):
            assert storage_hygiene._stat_single_file_safe(hiberfil) == (None, "absent")

    def test_scan_directory_bounded_enforces_time_budget_cap(self, tmp_path: Path) -> None:
        root = tmp_path / "slow"
        root.mkdir()
        (root / "a.bin").write_bytes(b"1" * 100)
        # Already-expired monotonic deadline must trigger hit_time_cap immediately
        stats = storage_hygiene.scan_directory_bounded(root, deadline=0.0)
        assert stats.hit_time_cap is True
        assert stats.total_bytes == 0
        assert "time budget capped" in storage_hygiene._format_scan_notes(stats)

    def test_notable_bloat_emits_alert_with_storagesense_and_cleanmgr_guidance(self, tmp_path: Path) -> None:
        gb = 1024**3
        fake_root = tmp_path / "sysdrive"
        (fake_root / "Windows" / "SoftwareDistribution" / "Download").mkdir(parents=True)
        (fake_root / "AMD").mkdir(parents=True)

        fake_stats = storage_hygiene.ScanStats(exists=True, total_bytes=int(2.5 * gb), file_count=10)
        with (
            patch("src.collectors.storage_hygiene.scan_directory_bounded", return_value=fake_stats),
            patch("src.collectors.storage_hygiene._stat_single_file_safe", return_value=(int(3.0 * gb), "")),
        ):
            metrics, alerts = storage_hygiene._collect_hidden_space_hogs(
                system_drive=str(fake_root),
                windows_old_bytes=0,
                temp_bytes=0,
            )

        by_name = {m.name: m for m in metrics}
        assert by_name["storage.hidden_hogs.reclaimable_gb"].value == 5.0
        assert by_name["storage.hidden_hogs.reclaimable_gb"].status == MetricStatus.WARNING
        assert by_name["storage.hidden_hogs.total_gb"].value == 8.0
        assert "GB" in str(by_name["storage.hidden_hogs.breakdown"].value)

        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.alert_id == "storage.hidden_space_hogs"
        assert alert.severity == AlertSeverity.WARNING
        assert "ms-settings:storagesense" in alert.fix_hint
        assert "Win + R" in alert.fix_hint
        assert "cleanmgr" in alert.fix_hint.lower()

        guide = get_fix_guide("storage.hidden_space_hogs", category=AlertCategory.CONFIG)
        assert guide.alert_id == "storage.hidden_space_hogs"
        assert guide.playbook is not None
        assert any(step.command == "cleanmgr" for step in guide.playbook.steps)

    def test_large_hiberfil_alone_emits_info_not_warning(self, tmp_path: Path) -> None:
        gb = 1024**3
        fake_root = tmp_path / "sysdrive"
        fake_root.mkdir()
        with patch("src.collectors.storage_hygiene._stat_single_file_safe", return_value=(int(6.0 * gb), "")):
            metrics, alerts = storage_hygiene._collect_hidden_space_hogs(
                system_drive=str(fake_root),
                windows_old_bytes=0,
                temp_bytes=0,
            )
        by_name = {m.name: m for m in metrics}
        assert by_name["storage.hidden_hogs.reclaimable_gb"].status == MetricStatus.HEALTHY
        assert len(alerts) == 1
        assert alerts[0].severity == AlertSeverity.INFO


class TestSuspiciousStartupWatchdog:
    def test_batch_queries_include_arguments_and_capped_signature_check(self) -> None:
        queries = get_default_batch_queries(
            include_battery=False,
            include_admin_queries=False,
            collectors=["memory_startup"],
        )
        assert "memory_logon_tasks" in queries
        assert "Arguments" in queries["memory_logon_tasks"]
        assert "memory_startup_signatures" in queries
        sig_body = queries["memory_startup_signatures"]
        assert "Get-AuthenticodeSignature" in sig_body
        assert "Select-Object -First 20" in sig_body
        assert "windowsapps" in sig_body.lower()
        lowered = sig_body.lower()
        for forbidden in (
            "invoke-webrequest",
            "invoke-restmethod",
            "net.webclient",
            "start-bitstransfer",
            "set-item",
            "remove-item",
            "new-item",
        ):
            assert forbidden not in lowered

    def test_detects_high_risk_paths_and_lolbins_without_false_positives(self) -> None:
        # High-risk user-writable paths
        assert memory_startup._detect_high_risk_path(
            r"C:\Users\alice\AppData\Local\Temp\dropper.exe", r"C:\Users\alice\AppData\Local\Temp\dropper.exe", ""
        )
        assert memory_startup._detect_high_risk_path(
            r"C:\Users\Public\helper.exe", r"C:\Users\Public\helper.exe", ""
        )
        assert memory_startup._detect_high_risk_path(
            r"C:\Users\alice\Downloads\setup.exe", r"C:\Users\alice\Downloads\setup.exe", ""
        )
        assert memory_startup._detect_high_risk_path(
            r"powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"-File %TEMP%\x.ps1"
        )
        assert not memory_startup._detect_high_risk_path(
            r"C:\Program Files\Obsidian\Obsidian.exe", r"C:\Program Files\Obsidian\Obsidian.exe", ""
        )

        # LOLBin launchers
        assert memory_startup._detect_lolbin_launcher(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-enc abc")
        assert memory_startup._detect_lolbin_launcher("wscript.exe", "run.vbs")
        assert memory_startup._detect_lolbin_launcher("cscript.exe", "run.js")
        assert memory_startup._detect_lolbin_launcher("mshta.exe", "payload.hta")
        assert memory_startup._detect_lolbin_launcher("cmd.exe", "/c whoami")
        # Built-in \Microsoft\Windows\ task skipped
        assert not memory_startup._detect_lolbin_launcher("powershell.exe", "-File foo.ps1", is_ms_windows_task=True)
        # Benign cmd without /c and substring false positives
        assert not memory_startup._detect_lolbin_launcher(r"C:\Program Files\MyCmdTool\mycmd.exe", "--tray")
        assert not memory_startup._detect_lolbin_launcher("cmd.exe", "--version")

    def test_signature_check_caps_at_20_and_uses_batch_context_without_subprocess(self) -> None:
        paths = [rf"C:\Program Files\App{i}\app{i}.exe" for i in range(25)]
        batch_rows = [
            {"Path": paths[i], "Status": "NotSigned" if i == 0 else "Valid", "Signer": ""}
            for i in range(25)
        ]
        ctx = PowerShellBatchContext(
            results={
                "memory_startup_signatures": BatchQueryResult(ok=True, data=batch_rows, duration_ms=100)
            }
        )
        with patch("src.collectors.memory_startup.run_powershell_json") as mock_ps:
            sig_map, checked_count = memory_startup._collect_authenticode_signatures(paths, batch_context=ctx)

        mock_ps.assert_not_called()
        assert checked_count == 20
        assert len(sig_map) == 20
        assert sig_map[paths[0].lower()][0] == "NotSigned"

    def test_watchdog_flags_unsigned_temp_lolbin_with_redaction_and_source_aware_routing(self) -> None:
        from collections import namedtuple

        FakeVM = namedtuple("FakeVM", ["total", "available", "percent", "used", "free"])
        FakeSwap = namedtuple("FakeSwap", ["total", "used", "free", "percent", "sin", "sout"])
        gb = 1024**3
        vm = FakeVM(8 * gb, 4 * gb, 50.0, 4 * gb, 4 * gb)
        swap = FakeSwap(4 * gb, 1 * gb, 3 * gb, 25.0, 0, 0)

        unsigned_exe = r"C:\Program Files\WeirdVendor\updater.exe"
        ms_exe = r"C:\Program Files\Microsoft\Helper\helper.exe"
        temp_exe = r"C:\Users\alice_dev\AppData\Local\Temp\evil_helper.exe"

        # Case 1: Mixed (Registry/folder + Task) -> both ms-settings:startupapps and taskschd.msc
        ctx_mixed = PowerShellBatchContext(
            results={
                "memory_logon_tasks": BatchQueryResult(
                    ok=True,
                    data=[
                        {
                            "TaskName": "StealthTask_S-1-5-21-123456789-987654321-111111111-1001",
                            "TaskPath": "\\",
                            "Author": "Unknown",
                            "State": "Ready",
                            "Execute": "powershell.exe",
                            "Arguments": r"-WindowStyle Hidden -File C:\Users\Public\run.ps1",
                        }
                    ],
                    duration_ms=20,
                ),
                "memory_startup_signatures": BatchQueryResult(
                    ok=True,
                    data=[
                        {"Path": unsigned_exe, "Status": "NotSigned", "Signer": ""},
                        {"Path": ms_exe, "Status": "NotSigned", "Signer": ""},
                        {"Path": temp_exe, "Status": "Valid", "Signer": "SomeSigner"},
                    ],
                    duration_ms=30,
                ),
            }
        )
        with (
            patch("src.collectors.memory_startup.psutil.virtual_memory", return_value=vm),
            patch("src.collectors.memory_startup.psutil.swap_memory", return_value=swap),
            patch(
                "src.collectors.memory_startup._read_run_key",
                side_effect=[
                    (
                        [
                            ("WeirdUpdater", unsigned_exe),
                            ("MicrosoftHelper", ms_exe),
                            ("TempDrop", temp_exe),
                        ],
                        MetricStatus.HEALTHY,
                        "",
                    ),
                    ([], MetricStatus.HEALTHY, ""),
                    ([], MetricStatus.HEALTHY, ""),
                ],
            ),
            patch("src.collectors.memory_startup._read_startup_approved_disabled", return_value=set()),
            patch("src.collectors.memory_startup._read_startup_folder", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_uwp_startup_tasks", return_value=([], MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup._collect_edge_settings", return_value=[]),
            patch("src.collectors.memory_startup._read_onedrive_startup_approved", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.collectors.memory_startup.run_powershell_json") as mock_ps,
            patch.dict("os.environ", {"USERNAME": "alice_dev"}),
        ):
            res = memory_startup.collect_memory_startup(batch_context=ctx_mixed)

        mock_ps.assert_not_called()
        by_name = {m.name: m for m in res.metrics}
        assert by_name["startup.signatures_checked.count"].value == 3
        assert by_name["startup.suspicious.count"].value == 3  # WeirdUpdater (unsigned), TempDrop (temp path), StealthTask (LOLBin+Public)
        assert by_name["startup.suspicious.count"].status == MetricStatus.WARNING

        susp_items = str(by_name["startup.suspicious.items"].value)
        assert "MicrosoftHelper" not in susp_items  # Microsoft bucket skipped for unsigned check
        assert "WeirdUpdater" in susp_items
        assert "TempDrop" in susp_items
        assert "alice_dev" not in susp_items
        assert "S-1-5-21-123456789-987654321-111111111-1001" not in susp_items
        assert "<REDACTED_SID>" in susp_items

        alert = next(a for a in res.alerts if a.alert_id == "startup.suspicious_entries")
        assert alert.severity == AlertSeverity.WARNING
        assert "alice_dev" not in alert.evidence
        assert "S-1-5-21-123456789-987654321-111111111-1001" not in alert.evidence
        assert "ms-settings:startupapps" in alert.fix_hint
        assert "taskschd.msc" in alert.fix_hint

        # Case 2: Source-aware guidance (Task-only vs App-only)
        from src.fix_guides import build_suspicious_startup_guidance

        t_hint, t_pb = build_suspicious_startup_guidance(["Task:StealthTask"])
        assert "taskschd.msc" in t_hint
        assert "ms-settings:startupapps" not in t_hint
        assert t_pb.steps

        a_hint, a_pb = build_suspicious_startup_guidance(["TempDrop"])
        assert "ms-settings:startupapps" in a_hint
        assert "taskschd.msc" not in a_hint
        assert a_pb.steps

        # Case 3: Analyzer enriches startup.suspicious_entries with source-aware playbook & tracks drift
        base_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-20T12:00:00Z",
            "mode": "init",
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "metrics": [
                        {"name": "startup.suspicious.count", "value": 0, "unit": "count", "status": "healthy", "source": "aggregated", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        curr_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "metrics": [
                        {"name": "startup.suspicious.count", "value": 1, "unit": "count", "status": "warning", "source": "aggregated", "reason": "1 flagged"},
                        {"name": "startup.suspicious.items", "value": "Task:StealthTask [lolbin_launcher]", "unit": "list", "status": "warning", "source": "aggregated", "reason": ""},
                    ],
                    "alerts": [
                        {
                            "alert_id": "startup.suspicious_entries",
                            "category": "config",
                            "severity": "warning",
                            "summary": "1 suspicious startup entry detected",
                            "evidence": "Task:StealthTask [lolbin_launcher]",
                            "confidence": "medium",
                            "fix_hint": "",
                            "blast_radius": "manual_review",
                            "dedup_key": "startup.suspicious_entries:deadbeef",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        report = analyze_snapshot(curr_snap, baseline=base_snap)
        assert any(d.metric == "startup.suspicious.count" for d in report.config_drift)
        enriched = next(a for a in report.active_alerts if a["alert_id"] == "startup.suspicious_entries")
        assert "taskschd.msc" in enriched["fix_hint"]
        assert "ms-settings:startupapps" not in enriched["fix_hint"]
        assert enriched["fix_playbook"]["steps"]


