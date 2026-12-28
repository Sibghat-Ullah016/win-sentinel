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
        import base64
        import hashlib
        import re

        snapshot = _sample_xss_and_sensitive_snapshot()
        analysis = analyze_snapshot(snapshot)
        html_out = render_html_report(snapshot, notes=["Note <script>evil()</script>"], analysis=analysis)

        # Single static trusted <script> block matching exact SHA-256 CSP hash
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert len(scripts) == 1
        expected_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
        assert (
            '<meta http-equiv="Content-Security-Policy" '
            f"content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{expected_hash}'; "
            "base-uri 'none'; form-action 'none';\">"
        ) in html_out
        assert "script-src 'unsafe-inline'" not in html_out
        # Zero unescaped HTML/XSS injection payloads or inline on*= event handlers
        assert "<script>alert(" not in html_out.lower()
        assert "<script>evil()" not in html_out.lower()
        assert "<img src=x" not in html_out.lower()
        body_no_script = re.sub(r"<script.*?</script>", "", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert not re.search(r"<[^>]+?\bon[a-z]+\s*=", body_no_script, flags=re.IGNORECASE)
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
        assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
        assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_out
        assert "&lt;script&gt;evil()&lt;/script&gt;" in html_out
        # Zero external CDN or remote asset references
        assert "http://" not in html_out.lower()
        assert "https://" not in html_out.lower()

    def test_html_csp_enforces_base_uri_and_form_action_none_with_and_without_copy_script(self) -> None:
        import base64
        import hashlib
        import re

        # 1. Without playbook copy buttons (still includes Hero toolbar SHA-256 hashed script)
        no_copy_snap = _sample_xss_and_sensitive_snapshot()
        no_copy_html = render_html_report(no_copy_snap, analysis=analyze_snapshot(no_copy_snap))
        no_copy_scripts = re.findall(r"<script>(.*?)</script>", no_copy_html, flags=re.DOTALL)
        assert len(no_copy_scripts) == 1
        no_copy_hash = base64.b64encode(
            hashlib.sha256(no_copy_scripts[0].encode("utf-8")).digest()
        ).decode("ascii")
        assert (
            '<meta http-equiv="Content-Security-Policy" '
            f"content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{no_copy_hash}'; "
            "base-uri 'none'; form-action 'none';\">"
        ) in no_copy_html
        assert "script-src 'unsafe-inline'" not in no_copy_html

        # 2. With playbook copy buttons
        copy_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-26T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 100,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 3,
                            "unit": "events",
                            "status": "warning",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "3 failures",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "3 Windows Update failures in last 7 days",
                            "evidence": "eventlog:WindowsUpdateClient count=3",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        copy_html = render_html_report(copy_snap, analysis=analyze_snapshot(copy_snap))
        script_match = re.search(r"<script>(.*?)</script>", copy_html, flags=re.DOTALL)
        assert script_match is not None
        expected_hash = base64.b64encode(
            hashlib.sha256(script_match.group(1).encode("utf-8")).digest()
        ).decode("ascii")
        assert (
            '<meta http-equiv="Content-Security-Policy" '
            f"content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{expected_hash}'; "
            "base-uri 'none'; form-action 'none';\">"
        ) in copy_html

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

        # Security: only the single static CSP-hashed <script> block, zero XSS, full redaction
        import re

        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert len(scripts) == 1
        assert "<script>alert(" not in html_out.lower()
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

    def test_html_never_shows_green_healthy_box_when_critical_alert_in_cooldown(self) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 120,
                    "metrics": [
                        {
                            "name": "storage.efi_partition.free_mb",
                            "value": 10.0,
                            "unit": "MB",
                            "status": "critical",
                            "source": "win32:GetDiskFreeSpaceExW",
                            "reason": "EFI System Partition critically low (10.0 MB free)",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "storage.efi_low_space",
                            "category": "health",
                            "severity": "critical",
                            "summary": "EFI System Partition free space is low (10.0 MB free)",
                            "evidence": "win32: EFI critically low",
                            "confidence": "high",
                            "fix_hint": "Inspect EFI boot files",
                            "blast_radius": "manual_review",
                            "dedup_key": "storage.efi_low_space",
                        }
                    ],
                    "errors": [],
                },
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "duration_ms": 80,
                    "metrics": [
                        {
                            "name": "hardware.disk.0.health_status",
                            "value": "Healthy",
                            "unit": "status",
                            "status": "healthy",
                            "source": "cim",
                            "reason": "",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "storage.efi_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "critical",
                }
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        assert analysis.active_alerts == []
        assert len(analysis.suppressed_cooldown_alerts) == 1

        html_out = render_html_report(snap, analysis=analysis)
        assert "Action Required" in html_out
        assert "Everything looks healthy" not in html_out
        assert 'class="empty-state"' not in html_out
        assert "Diagnostic Summary" in html_out
        assert "collectors" in html_out.lower()

    def test_html_formats_units_pluralization_code_notes_chevrons_and_dynamic_admin_banner(
        self,
    ) -> None:
        base_snap = {
            "schema_version": 1,
            "collected_at": "2026-12-20T12:00:00Z",
            "mode": "init",
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [
                        {
                            "name": "startup.user_installed.count",
                            "value": 0,
                            "unit": "count",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": "",
                        },
                        {
                            "name": "startup.user_installed.items",
                            "value": "",
                            "unit": "list",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": "",
                        },
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [
                        {
                            "name": "startup.user_installed.count",
                            "value": 1,
                            "unit": "count",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": "",
                        },
                        {
                            "name": "startup.user_installed.items",
                            "value": "KDE Connect.lnk",
                            "unit": "list",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": "",
                        },
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 40,
                    "metrics": [
                        {
                            "name": "storage.efi_partition.free_mb",
                            "value": 80.0,
                            "unit": "MB",
                            "status": "healthy",
                            "source": "win32",
                            "reason": "",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "hardware_smart",
                    "status": "partial",
                    "duration_ms": 60,
                    "metrics": [
                        {
                            "name": "hardware.disk.0.health_status",
                            "value": "Healthy",
                            "unit": "status",
                            "status": "healthy",
                            "source": "cim",
                            "reason": "",
                        },
                        {
                            "name": "hardware.tpm.ready",
                            "value": None,
                            "unit": "bool",
                            "status": "permission_denied",
                            "source": "cim:Get-Tpm",
                            "reason": "Administrator privileges required",
                        },
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 30,
                    "metrics": [
                        {
                            "name": "servicing.windows_update.resolved_at",
                            "value": "2026-12-24T11:20:59Z",
                            "unit": "timestamp",
                            "status": "healthy",
                            "source": "eventlog",
                            "reason": "",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_resolved",
                            "category": "config",
                            "severity": "info",
                            "summary": "Windows Update failure resolved",
                            "evidence": "Resolved at 2026-12-24T11:20:59Z",
                            "confidence": "high",
                            "fix_hint": "No action needed.",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_resolved",
                        }
                    ],
                    "errors": [],
                },
            ],
        }
        analysis = analyze_snapshot(snap, baseline=base_snap)
        html_out = render_html_report(
            snap,
            notes=["Saved snapshot to `snapshot_1.json` and `<script>x</script>`"],
            analysis=analysis,
        )
        md_out = render_markdown_report(snap, analysis=analysis)

        # Units omitted for list, count, timestamp
        assert "KDE Connect.lnk list" not in html_out
        assert "KDE Connect.lnk list" not in md_out
        assert "1 count" not in html_out
        assert "1 count" not in md_out
        assert "timestamp</td>" not in html_out

        # Pluralization: "1 app" (never "1 apps")
        assert ">1 app<" in html_out
        assert "1 apps" not in html_out

        # Inline backticks rendered as <code> AFTER html.escape
        assert "<code>snapshot_1.json</code>" in html_out
        assert "<code>&lt;script&gt;x&lt;/script&gt;</code>" in html_out
        assert "<script>x</script>" not in html_out

        # Pure-CSS disclosure chevrons + @media print
        assert "\\25B8" in html_out and "\\25BE" in html_out
        assert "@media print" in html_out

        # Dynamic Standard Mode Notice banner: lists TPM Status, does NOT falsely claim EFI Free MB
        banner_start = html_out.index("Standard Mode Notice:")
        banner_end = html_out.index("</div>", banner_start)
        banner_html = html_out[banner_start:banner_end]
        assert "TPM Status" in banner_html
        assert "EFI Free MB" not in banner_html

        # Action Needed must NOT render duplicate New Startup Bloat sections (already in Active Alerts)
        assert "<h3>New Startup Bloat Detected</h3>" not in html_out
        assert "startup.user_installed.items" not in html_out.split("At-a-Glance Health")[0]

        # Markdown parity: Resolved Alerts section included
        assert "## Resolved Alerts" in md_out
        assert "servicing.windows_update_resolved" in md_out

    def test_kpi_ssd_tile_reflects_unhealthy_second_disk(self) -> None:
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [
                        {"name": "storage.volume.c.free_gb", "value": 80.0, "unit": "GB", "status": "healthy", "source": "psutil", "reason": ""},
                        {"name": "storage.volume.c.free_percent", "value": 45.0, "unit": "%", "status": "healthy", "source": "psutil", "reason": ""},
                        {"name": "storage.volume.d.free_gb", "value": 6.0, "unit": "GB", "status": "critical", "source": "psutil", "reason": "D: low"},
                        {"name": "storage.volume.d.free_percent", "value": 3.0, "unit": "%", "status": "critical", "source": "psutil", "reason": "D: low"},
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "duration_ms": 100,
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""},
                        {"name": "hardware.disk.0.temperature_c", "value": 38, "unit": "C", "status": "healthy", "source": "cim", "reason": ""},
                        {"name": "hardware.disk.1.health_status", "value": "Unhealthy", "unit": "status", "status": "critical", "source": "cim", "reason": "Disk 1 failing"},
                        {"name": "hardware.disk.1.temperature_c", "value": 71, "unit": "C", "status": "critical", "source": "cim", "reason": "Disk 1 hot"},
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        html_out = render_html_report(snap, analysis=analyze_snapshot(snap))
        kpi_section = html_out.split('aria-label="At-a-Glance Health"')[1].split("Diagnostic Summary")[0]
        # SSD Health tile must show Unhealthy + badge-crit (not green Healthy from Disk 0)
        assert "Unhealthy" in kpi_section
        assert "71 °C" in kpi_section
        assert '<div class="kpi-label">SSD Health &amp; Temp</div><div class="kpi-value"><span class="badge badge-crit">' in kpi_section
        # Disk Free tile highlights worst volume D: in the critical badge rather than miscoloring healthy C:
        assert '<div class="kpi-label">Disk Free</div><div class="kpi-value"><span class="badge badge-crit">D: 6.0 GB' in kpi_section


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

    def test_redaction_does_not_mangle_common_words_like_admin_or_user_or_driver_versions(
        self,
    ) -> None:
        prose = (
            "Admin Mode: User checked HP laptop with AMD GPU at "
            r"C:\Users\admin\Downloads and host=HP and ip=192.168.1.42"
        )
        redacted = redact_text(prose, username="admin", computer_name="HP")
        # Common words in prose must NOT be mangled
        assert "Admin Mode: User checked HP laptop with AMD GPU" in redacted
        # Path and explicit identity fields and IP MUST still be redacted
        assert r"C:\Users\<USER>\Downloads" in redacted
        assert "host=<HOST>" in redacted
        assert "192.168.1.42" not in redacted

        # Driver versions in Metric.reason and Alert.evidence must be preserved in local redact_payload
        payload = {
            "collectors": [
                {
                    "module": "hardware_smart",
                    "metrics": [
                        {
                            "name": "hardware.driver.gpu.version",
                            "value": "31.0.120.4",
                            "unit": "version",
                            "status": "healthy",
                            "source": "cim:Win32_PnPSignedDriver",
                            "reason": r"AMD driver 31.0.120.4 loaded for C:\Users\alice_dev\AppData",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "stability.gpu_driver_resets_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "GPU driver 31.0.120.4 reset twice",
                            "evidence": "amdkmdag driver version 31.0.120.4 reset on WORKSTATION-99",
                            "fix_hint": "Update driver",
                            "blast_radius": "manual_review",
                            "dedup_key": "stability.gpu_driver_resets_7d",
                        },
                        {
                            "alert_id": "security.task_executable_missing",
                            "category": "config",
                            "severity": "warning",
                            "summary": "Missing task",
                            "evidence": "host=WORKSTATION-99 ip=10.20.30.40",
                            "fix_hint": "Check task",
                            "blast_radius": "manual_review",
                            "dedup_key": "security.task_executable_missing",
                        },
                    ],
                }
            ]
        }
        red = redact_payload(payload, username="alice_dev", computer_name="WORKSTATION-99")
        m = red["collectors"][0]["metrics"][0]
        assert "31.0.120.4" in m["reason"]
        assert "alice_dev" not in m["reason"]
        gpu_alert = red["collectors"][0]["alerts"][0]
        assert "31.0.120.4" in gpu_alert["evidence"]
        assert "WORKSTATION-99" not in gpu_alert["evidence"]
        # Non-driver alert still strictly redacts IPv4
        task_alert = red["collectors"][0]["alerts"][1]
        assert "10.20.30.40" not in task_alert["evidence"]
        assert "<REDACTED_IP>" in task_alert["evidence"]

    def test_body_utc_timestamps_converted_to_local_12h_in_html_and_markdown(self) -> None:
        from datetime import datetime, timedelta, timezone

        pkt = timezone(timedelta(hours=5))
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-24T12:00:00Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 1,
                            "unit": "events",
                            "status": "warning",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "Latest failure at 2026-12-24T11:20:59Z",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "1 Windows Update failure in last 7 days",
                            "evidence": "WindowsUpdateClient last_failure=2026-12-24T11:20:59Z",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        },
                        {
                            "alert_id": "stability.gpu_driver_resets_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "2 GPU resets",
                            "evidence": "Display 4101 at 2026-12-23T06:15:00Z",
                            "confidence": "high",
                            "fix_hint": "Check Event Viewer",
                            "blast_radius": "manual_review",
                            "dedup_key": "stability.gpu_driver_resets_7d",
                        },
                    ],
                    "errors": [],
                }
            ],
        }
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "stability.gpu_driver_resets_7d": {
                    "last_seen_at": "2026-12-22T09:05:00Z",
                    "last_surfaced_at": "2026-12-22T09:05:00Z",
                    "last_severity": "warning",
                }
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        with patch("src.reporter._local_tzinfo", return_value=pkt):
            md_out = render_markdown_report(snap, analysis=analysis)
            html_out = render_html_report(snap, analysis=analysis)

        # 11:20:59Z + 5h = 04:20 PM; 09:05:00Z + 5h = 02:05 PM; 06:15:00Z + 5h = 11:15 AM
        for rendered in (md_out, html_out):
            assert "24 Dec 2026, 04:20 PM" in rendered
            assert "22 Dec 2026, 02:05 PM" in rendered
            assert "23 Dec 2026, 11:15 AM" in rendered
        # Persisted snapshot JSON stays untouched UTC ISO-8601
        assert snap["collectors"][0]["alerts"][0]["evidence"] == "WindowsUpdateClient last_failure=2026-12-24T11:20:59Z"

    def test_redacts_windows_sids_including_concatenated_task_names_across_outputs(
        self, tmp_path: Path
    ) -> None:
        import html as html_mod
        import re

        sid_upper = "S-1-5-21-1234567890-2345678901-3456789012-1001"
        sid_lower = "s-1-5-21-987654321-123456789-555555555-500"
        task_name = f"Task:BraveSoftwareUpdateTaskUser{sid_upper}UA"

        redacted_task = redact_text(task_name)
        assert sid_upper not in redacted_task
        assert redacted_task == "Task:BraveSoftwareUpdateTaskUser<REDACTED_SID>UA"

        redacted_lower = redact_text(f"Account {sid_lower} triggered task")
        assert sid_lower not in redacted_lower
        assert "<REDACTED_SID>" in redacted_lower

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "duration_ms": 40,
                    "metrics": [
                        {
                            "name": "startup.user_installed.items",
                            "value": task_name,
                            "unit": "list",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": f"Matched {task_name}",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "startup.new_bloat_added",
                            "category": "config",
                            "severity": "warning",
                            "summary": f"New startup item detected: {task_name}",
                            "evidence": f"ScheduledTask={task_name}",
                            "confidence": "high",
                            "fix_hint": "Review Task Scheduler",
                            "blast_radius": "manual_review",
                            "dedup_key": "startup.new_bloat_added",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(snap, analysis=analysis)
        md_out = render_markdown_report(snap, analysis=analysis)

        assert sid_upper not in html_out
        assert "&lt;REDACTED_SID&gt;" in html_out
        assert sid_upper not in md_out
        assert "<REDACTED_SID>" in md_out

        summary_match = re.search(
            r'<pre id="redacted-summary-data"[^>]*>(.*?)</pre>',
            html_out,
            flags=re.DOTALL,
        )
        assert summary_match is not None
        summary_text = html_mod.unescape(summary_match.group(1))
        assert sid_upper not in summary_text
        assert "<REDACTED_SID>" in summary_text

        bundle_zip = tmp_path / "sid_bundle.zip"
        export_redacted_bundle(snap, analysis, bundle_zip)
        with zipfile.ZipFile(bundle_zip, "r") as zf:
            for member in BUNDLE_ALLOWLIST:
                blob = zf.read(member).decode("utf-8")
                assert sid_upper not in blob, f"Bundle {member} leaked Windows SID"

    def test_redacts_ipv4_in_report_notes_and_copy_summary_while_preserving_driver_versions(
        self,
    ) -> None:
        import html as html_mod
        import re

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "hardware_smart",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [
                        {
                            "name": "hardware.driver.wifi.version",
                            "value": "23.40.0.4",
                            "unit": "version",
                            "status": "healthy",
                            "source": "cim:Win32_PnPSignedDriver",
                            "reason": "Wi-Fi driver 23.40.0.4 installed",
                        },
                        {
                            "name": "hardware.driver.gpu.version",
                            "value": "31.0.120.4",
                            "unit": "version",
                            "status": "healthy",
                            "source": "cim:Win32_PnPSignedDriver",
                            "reason": "GPU driver 31.0.120.4 installed",
                        },
                    ],
                    "alerts": [
                        {
                            "alert_id": "stability.gpu_driver_resets_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "GPU driver reset reported on host 192.168.50.10",
                            "evidence": "amdkmdag driver version 31.0.120.4 reset",
                            "confidence": "high",
                            "fix_hint": "Update GPU driver",
                            "blast_radius": "manual_review",
                            "dedup_key": "stability.gpu_driver_resets_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        analysis = analyze_snapshot(snap)
        notes = ["Backup failed on 192.168.1.42 and fallback 10.0.0.5"]

        html_out = render_html_report(snap, notes=notes, analysis=analysis)
        md_out = render_markdown_report(snap, notes=notes, analysis=analysis)

        # Notes strictly redact IPv4 in both HTML and Markdown even with default strict_ipv4=False
        assert "192.168.1.42" not in html_out
        assert "10.0.0.5" not in html_out
        assert "192.168.1.42" not in md_out
        assert "10.0.0.5" not in md_out
        assert "&lt;REDACTED_IP&gt;" in html_out
        assert "<REDACTED_IP>" in md_out

        # Copy Redacted Summary (#redacted-summary-data) strictly redacts IPv4 even on driver alerts
        summary_match = re.search(
            r'<pre id="redacted-summary-data"[^>]*>(.*?)</pre>',
            html_out,
            flags=re.DOTALL,
        )
        assert summary_match is not None
        summary_text = html_mod.unescape(summary_match.group(1))
        assert "192.168.50.10" not in summary_text
        assert "<REDACTED_IP>" in summary_text

        # Driver version metrics stay intact in report bodies
        assert "23.40.0.4" in html_out
        assert "31.0.120.4" in html_out
        assert "23.40.0.4" in md_out
        assert "31.0.120.4" in md_out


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

            import base64
            import hashlib
            import re

            html_content = zf.read("report.html").decode("utf-8")
            scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_content, flags=re.DOTALL | re.IGNORECASE)
            assert len(scripts) == 1
            expected_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
            assert f"script-src 'sha256-{expected_hash}';" in html_content
            assert "<script>alert(" not in html_content.lower()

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

    @pytest.mark.parametrize("adv_host", ["Surface", "card"])
    def test_export_bundle_adversarial_username_and_hostname_preserve_html_css_js_and_csp_hash(
        self, tmp_path: Path, adv_host: str
    ) -> None:
        import base64
        import hashlib
        import re

        adv_user = "copy"
        snapshot = {
            "schema_version": 1,
            "collected_at": "2026-12-26T10:00:00Z",
            "mode": "bundle",
            "is_admin": False,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 150,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 4,
                            "unit": "events",
                            "status": "warning",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": rf"Update failure for C:\Users\{adv_user}\AppData on {adv_host}",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": f"4 Windows Update failures for user={adv_user} on host={adv_host}",
                            "evidence": rf"Path C:\Users\{adv_user}\Logs on {adv_host} ip=192.168.10.25",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        analysis = analyze_snapshot(snapshot)
        out_zip = tmp_path / f"bundle_{adv_host}.zip"

        export_redacted_bundle(
            snapshot,
            analysis,
            out_zip,
            username=adv_user,
            computer_name=adv_host,
        )

        with zipfile.ZipFile(out_zip, "r") as zf:
            html_out = zf.read("report.html").decode("utf-8")

        # 1. Data fields are redacted AND HTML-escaped (&lt;USER&gt; / &lt;HOST&gt;), with zero raw tags
        assert "&lt;USER&gt;" in html_out
        assert "&lt;HOST&gt;" in html_out
        assert "<USER>" not in html_out
        assert "<HOST>" not in html_out
        assert "192.168.10.25" not in html_out
        assert rf"C:\Users\{adv_user}" not in html_out

        # 2. CSS variables/classes and HTML structure remain completely intact
        style_match = re.search(r"<style>(.*?)</style>", html_out, flags=re.DOTALL)
        assert style_match is not None
        css = style_match.group(1)
        assert "--surface:" in css
        assert ".card" in css
        assert ".copy-btn" in css
        assert 'class="card' in html_out
        assert 'class="copy-btn"' in html_out

        # 3. Inline copy script and its exact CSP sha256 hash remain byte-for-byte intact
        script_match = re.search(r"<script>(.*?)</script>", html_out, flags=re.DOTALL)
        assert script_match is not None
        script_body = script_match.group(1)
        assert 'closest(".copy-btn")' in script_body
        expected_hash = base64.b64encode(
            hashlib.sha256(script_body.encode("utf-8")).digest()
        ).decode("ascii")
        assert (
            '<meta http-equiv="Content-Security-Policy" '
            f"content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{expected_hash}'; "
            "base-uri 'none'; form-action 'none';\">"
        ) in html_out

    def test_validate_bundle_output_path_rejects_dangling_symlink_and_relative_cwd_symlink_ancestor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from src.reporter import _validate_bundle_output_path

        # 1. Dangling symlink at target path (exists() is False, is_symlink() is True)
        dangling_target = tmp_path / "dangling_bundle.zip"
        assert not dangling_target.exists()
        real_is_symlink = Path.is_symlink

        def _fake_is_symlink(self_path: Path) -> bool:
            if self_path == dangling_target:
                return True
            return real_is_symlink(self_path)

        with patch.object(Path, "is_symlink", _fake_is_symlink):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected as bundle output target"):
                _validate_bundle_output_path(dangling_target)

        # 2. Relative output path with symlink/junction ancestor ABOVE Path.cwd()
        sym_ancestor = tmp_path / "sym_ancestor"
        workspace_dir = sym_ancestor / "workspace"
        workspace_dir.mkdir(parents=True)
        monkeypatch.chdir(workspace_dir)

        rel_target = Path("bundles") / "audit.zip"
        with patch(
            "src.reporter._is_reparse_or_symlink",
            side_effect=lambda p: p == sym_ancestor,
        ):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected in bundle output parent"):
                _validate_bundle_output_path(rel_target)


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

    def test_cli_help_formats_without_value_error_and_displays_temp_cache(self) -> None:
        from src.main import build_parser

        help_text = build_parser().format_help()
        assert "--clean-preview" in help_text
        assert "%TEMP%" in help_text

    def test_cli_version_and_dry_run_use_single_source_of_truth(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import src
        from src.main import format_dry_run

        assert getattr(src, "__version__", None) == "1.6.0"

        with pytest.raises(SystemExit) as exc_info:
            main(["--version"])
        assert exc_info.value.code == 0
        assert capsys.readouterr().out.strip() == "win-sentinel 1.6.0"

        dry_plan = format_dry_run(tmp_path)
        assert "1.6.0" in dry_plan

    def test_run_json_low_battery_deferral_emits_structured_json(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        low_batt = FakeBattery(percent=14.0, secsleft=1200, power_plugged=False)

        with (
            patch("src.main.psutil.sensors_battery", return_value=low_batt),
            patch("src.main.run_collectors") as mock_run,
        ):
            rc = main(["--run", "--json", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_run.assert_not_called()
        assert not data_dir.exists()
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "deferred"
        assert payload["deferred"] is True
        assert "20%" in payload["reason"]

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

    def test_markdown_renders_structured_playbooks_for_four_alerts_and_preserves_plain_hints(
        self,
    ) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [],
                    "alerts": [
                        {
                            "alert_id": "storage.efi_low_space",
                            "category": "health",
                            "severity": "critical",
                            "summary": "EFI System Partition free space is low (12.1 MB free)",
                            "evidence": "win32: 12.1 MB free",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "manual_review",
                            "dedup_key": "storage.efi_low_space",
                        },
                        {
                            "alert_id": "storage.windows_old_present",
                            "category": "config",
                            "severity": "info",
                            "summary": "Windows.old detected",
                            "evidence": r"filesystem:C:\Windows.old",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "backup_first",
                            "dedup_key": "storage.windows_old_present",
                        },
                    ],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 50,
                    "metrics": [],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "Windows Update failures in 7d",
                            "evidence": "WindowsUpdateClient IDs=20,25",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        },
                        {
                            "alert_id": "servicing.pending_reboot_indicators",
                            "category": "config",
                            "severity": "info",
                            "summary": "Pending reboot indicators present",
                            "evidence": "CBS, WindowsUpdate",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.pending_reboot_indicators",
                        },
                        {
                            "alert_id": "stability.gpu_driver_resets_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "GPU driver reset detected",
                            "evidence": "Display 4101",
                            "confidence": "high",
                            "fix_hint": "Inspect Display / Event ID 4101 timestamps in Event Viewer (eventvwr.msc).",
                            "blast_radius": "manual_review",
                            "dedup_key": "stability.gpu_driver_resets_7d",
                        },
                    ],
                    "errors": [],
                },
            ],
        }
        # Put windows_old_present and pending_reboot_indicators in cooldown so both Active and Suppressed sections are tested
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "storage.windows_old_present": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "info",
                },
                "servicing.pending_reboot_indicators": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "info",
                },
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        md = render_markdown_report(snap, analysis=analysis)

        # Structured playbook labels appear in both Active and Suppressed sections
        assert "**Requires Admin:** Yes" in md
        assert "**Requires Admin:** No" in md
        assert "**Fix Steps:**" in md
        assert "**Warning:**" in md
        assert "**Verify:**" in md

        # Fenced code blocks for cmd (EFI) and powershell (WU)
        assert "```cmd" in md
        assert "mountvol Y: /s" in md
        assert r"dir Y:\EFI" in md
        assert r"dir Y:\EFI\Microsoft\Boot\Fonts" in md
        assert "mountvol Y: /d" in md
        assert "```powershell" in md
        assert "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational'; Id=19,20,25} -MaxEvents 15 | Format-List TimeCreated, Id, Message" in md

        # Suppressed alerts also render structured playbooks (Windows.old + pending reboot)
        suppressed_section = md.split("## Suppressed Cooldown Alerts (7-Day Window)")[1].split("## Technical Diagnostics")[0]
        assert "cleanmgr" in suppressed_section
        assert "Fast Startup" in suppressed_section
        assert "**Requires Admin:** Yes" in suppressed_section
        assert "**Requires Admin:** No" in suppressed_section
        assert "servicing.pending_reboot.indicator_count" in suppressed_section

        # Plain alert without structured playbook MUST keep existing Manual fix hint unchanged
        assert "  - Manual fix hint: Inspect Display / Event ID 4101 timestamps in Event Viewer (eventvwr.msc)." in md


class TestReportUiUxOverhaul:
    def test_html_renders_structured_playbooks_with_copy_buttons_and_escaping(self) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 1500,
                    "metrics": [
                        {
                            "name": "storage.efi_partition.free_mb",
                            "value": 12.1,
                            "unit": "MB",
                            "status": "critical",
                            "source": "win32:GetDiskFreeSpaceExW",
                            "reason": "EFI critically low",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "storage.efi_low_space",
                            "category": "health",
                            "severity": "critical",
                            "summary": "EFI System Partition free space is low (12.1 MB free)",
                            "evidence": "win32: 12.1 MB free",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "manual_review",
                            "dedup_key": "storage.efi_low_space",
                        },
                        {
                            "alert_id": "storage.windows_old_present",
                            "category": "config",
                            "severity": "info",
                            "summary": "Windows.old detected",
                            "evidence": r"filesystem:C:\Windows.old",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "backup_first",
                            "dedup_key": "storage.windows_old_present",
                        },
                        {
                            "alert_id": "custom.xss_playbook",
                            "category": "config",
                            "severity": "warning",
                            "summary": "Custom playbook XSS test",
                            "evidence": "test evidence",
                            "confidence": "high",
                            "fix_hint": "fallback hint",
                            "blast_radius": "safe",
                            "dedup_key": "custom.xss_playbook",
                            "fix_playbook": {
                                "requires_admin": False,
                                "warning": "Beware <script>alert(9)</script> injection",
                                "steps": [
                                    {
                                        "instruction": "Run <img src=x onerror=alert(9)> safely",
                                        "command": "echo \"<script>alert(9)</script>\"",
                                        "language": "cmd",
                                    }
                                ],
                                "verify": "Confirm <script>alert(9)</script> is escaped",
                            },
                        },
                    ],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 600,
                    "metrics": [],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "Windows Update failures in 7d",
                            "evidence": "WindowsUpdateClient IDs=20,25",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        },
                        {
                            "alert_id": "stability.gpu_driver_resets_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": "GPU driver reset detected",
                            "evidence": "Display 4101",
                            "confidence": "high",
                            "fix_hint": "Inspect Display / Event ID 4101 in Event Viewer (`eventvwr.msc`).",
                            "blast_radius": "manual_review",
                            "dedup_key": "stability.gpu_driver_resets_7d",
                        },
                    ],
                    "errors": [],
                },
            ],
        }
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "storage.windows_old_present": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "info",
                },
                "servicing.windows_update_failures_7d": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "warning",
                },
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        html_out = render_html_report(snap, analysis=analysis)

        # Structured playbook action cards rendered in BOTH Active and Suppressed sections
        assert "Requires Admin: Yes" in html_out
        assert "Requires Admin: No" in html_out
        assert 'class="callout callout-warn"' in html_out
        assert 'class="callout callout-verify"' in html_out
        assert "<ol " in html_out or "<ol>" in html_out
        assert "<pre><code>mountvol Y: /s</code></pre>" in html_out
        assert "Get-WinEvent -FilterHashtable" in html_out
        assert 'class="copy-btn"' in html_out
        assert "Copied!" in html_out

        # Offline-first strict CSP with SHA-256 script hash (zero unsafe-inline script-src, zero CDNs)
        assert "script-src 'sha256-" in html_out
        assert "script-src 'unsafe-inline'" not in html_out
        assert "http://" not in html_out.lower()
        assert "https://" not in html_out.lower()

        # Playbook XSS payloads strictly escaped
        assert "<script>alert(9)</script>" not in html_out
        assert "<img src=x onerror=alert(9)>" not in html_out
        assert "&lt;script&gt;alert(9)&lt;/script&gt;" in html_out
        assert "&lt;img src=x onerror=alert(9)&gt;" in html_out

        # Plain alert without structured playbook preserves fix_hint cleanly
        assert "Inspect Display / Event ID 4101 in Event Viewer (<code>eventvwr.msc</code>)." in html_out

        # Redundant Context overlapping windows_old_present warning is omitted
        assert "Removing Windows.old reclaims disk space but disables rolling back" not in html_out

    def test_healthy_collectors_collapsed_and_issue_collectors_expanded_in_html_and_markdown(
        self,
    ) -> None:
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "duration_ms": 3400,
                    "metrics": [
                        {"name": "memory.ram.total_gb", "value": 8.0, "unit": "GB", "status": "healthy", "source": "psutil", "reason": ""},
                        {"name": "memory.ram.used_percent", "value": 55.0, "unit": "%", "status": "healthy", "source": "psutil", "reason": ""},
                        {"name": "startup.user_installed.count", "value": 1, "unit": "count", "status": "healthy", "source": "aggregated", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 1200,
                    "metrics": [
                        {"name": "storage.volume.c.free_gb", "value": 75.0, "unit": "GB", "status": "healthy", "source": "psutil", "reason": ""},
                        {"name": "storage.efi_partition.free_mb", "value": 12.1, "unit": "MB", "status": "critical", "source": "win32", "reason": "EFI low"},
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "hardware_smart",
                    "status": "partial",
                    "duration_ms": 2100,
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""},
                        {"name": "hardware.tpm.ready", "value": None, "unit": "bool", "status": "permission_denied", "source": "cim:Get-Tpm", "reason": "Admin required"},
                        {"name": "hardware.thermal.max_celsius", "value": None, "unit": "C", "status": "unsupported", "source": "wmi", "reason": "Not supported"},
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 500,
                    "metrics": [
                        {"name": "servicing.windows_update_failures.7d", "value": 2, "unit": "events", "status": "warning", "source": "eventlog", "reason": "2 failures"},
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(snap, analysis=analysis)
        md_out = render_markdown_report(snap, analysis=analysis)

        # HTML: healthy-only collectors (memory_startup, hardware_smart) are collapsed; critical/warning collectors are expanded (open)
        tech_html = html_out.split("Full Technical Diagnostics")[1]
        assert '<details class="card accordion" data-collector="memory_startup">' in tech_html
        assert '<details class="card accordion" data-collector="hardware_smart">' in tech_html
        assert '<details class="card accordion accordion-issue" data-collector="storage_hygiene" open>' in tech_html
        assert '<details class="card accordion accordion-issue" data-collector="os_servicing" open>' in tech_html
        assert "3 healthy metrics" in tech_html
        assert "3.4s" in tech_html

        # Markdown: healthy-only collectors wrapped in collapsed <details><summary>...</summary>
        assert "<details>" in md_out
        assert "memory_startup" in md_out
        assert "3 healthy metrics" in md_out
        assert "3.4s" in md_out
        mem_idx = md_out.index("memory_startup")
        assert "<details>" in md_out[max(0, mem_idx - 80) : mem_idx]
        # Issue collectors remain expanded (not wrapped in <details> immediately before them)
        stor_idx = md_out.index("storage_hygiene")
        assert "<summary>" not in md_out[max(0, stor_idx - 40) : stor_idx]

    def test_top_alert_section_flags_unresolved_critical_cooldown_alerts_and_expands_html_suppressed(
        self,
    ) -> None:
        from datetime import datetime, timedelta, timezone

        now = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)
        two_days_ago = (now - timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 100,
                    "metrics": [
                        {
                            "name": "storage.efi_partition.free_mb",
                            "value": 12.1,
                            "unit": "MB",
                            "status": "critical",
                            "source": "win32",
                            "reason": "EFI critically low",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "storage.efi_low_space",
                            "category": "health",
                            "severity": "critical",
                            "summary": "EFI System Partition free space is low (12.1 MB free)",
                            "evidence": "win32: 12.1 MB free",
                            "confidence": "high",
                            "fix_hint": "Inspect EFI",
                            "blast_radius": "manual_review",
                            "dedup_key": "storage.efi_low_space",
                        },
                        {
                            "alert_id": "storage.windows_old_present",
                            "category": "config",
                            "severity": "info",
                            "summary": "Windows.old detected",
                            "evidence": "C:\\Windows.old",
                            "confidence": "high",
                            "fix_hint": "Clean Windows.old",
                            "blast_radius": "backup_first",
                            "dedup_key": "storage.windows_old_present",
                        },
                    ],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 100,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 13,
                            "unit": "events",
                            "status": "critical",
                            "source": "eventlog",
                            "reason": "13 failures",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "critical",
                            "summary": "13 Windows Update failures in last 7 days",
                            "evidence": "WindowsUpdateClient IDs=20,25",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                },
            ],
        }
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "storage.efi_low_space": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "critical",
                },
                "servicing.windows_update_failures_7d": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "critical",
                },
                "storage.windows_old_present": {
                    "last_seen_at": two_days_ago,
                    "last_surfaced_at": two_days_ago,
                    "last_severity": "info",
                },
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        assert analysis.active_alerts == []
        assert len(analysis.suppressed_cooldown_alerts) == 3

        md_out = render_markdown_report(snap, analysis=analysis)
        html_out = render_html_report(snap, analysis=analysis)

        # Markdown Active Alerts must not mislead with plain "_No active alerts triggered._"
        active_md = md_out.split("## Active Alerts & Manual Fix Guides")[1].split("## Suppressed Cooldown Alerts")[0]
        assert "_No active alerts triggered._" not in active_md
        assert "2 unresolved critical alert(s)" in active_md
        assert "7-day cooldown" in active_md

        # HTML flags unresolved critical cooldown alerts AND keeps Suppressed section expanded (open) by default
        assert "2 unresolved critical alert(s)" in html_out
        assert 'id="cooldown-alerts"' in html_out
        cooldown_tag_start = html_out.index('<details id="cooldown-alerts"')
        cooldown_tag_end = html_out.index(">", cooldown_tag_start)
        assert " open" in html_out[cooldown_tag_start:cooldown_tag_end]

        # Executive Summary cards at top (Health, Stability, Coverage, Drift)
        assert 'aria-label="Executive Summary"' in html_out
        exec_section = html_out.split('aria-label="Executive Summary"')[1].split("Action Needed")[0]
        for heading in ("Health", "Stability", "Coverage", "Drift"):
            assert heading in exec_section

    def test_expected_permission_denied_and_unsupported_not_labeled_collection_errors_and_shows_admin_tip(
        self,
    ) -> None:
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "hardware_smart",
                    "status": "partial",
                    "duration_ms": 1500,
                    "metrics": [
                        {"name": "hardware.disk.0.health_status", "value": "Healthy", "unit": "status", "status": "healthy", "source": "cim", "reason": ""},
                        {"name": "hardware.disk.0.wear_percent", "value": None, "unit": "%", "status": "permission_denied", "source": "cim:Get-StorageReliabilityCounter", "reason": "PermissionDenied"},
                        {"name": "hardware.disk.0.uncorrected_errors", "value": None, "unit": "count", "status": "permission_denied", "source": "cim:Get-StorageReliabilityCounter", "reason": "PermissionDenied"},
                        {"name": "hardware.tpm.ready", "value": None, "unit": "bool", "status": "permission_denied", "source": "cim:Get-Tpm", "reason": "Administrator privilege required"},
                        {"name": "hardware.secure_boot.enabled", "value": None, "unit": "bool", "status": "permission_denied", "source": "powershell:Confirm-SecureBootUEFI", "reason": "Access was denied"},
                        {"name": "hardware.thermal.max_celsius", "value": None, "unit": "C", "status": "unsupported", "source": "wmi", "reason": "Not supported"},
                    ],
                    "alerts": [],
                    "errors": [
                        "Get-StorageReliabilityCounter (disk 0) failed: PermissionDenied: Access to a CIM resource was not available to the client.",
                        "Thermal query failed: NotImplemented: Not supported",
                    ],
                },
                {
                    "module": "os_servicing",
                    "status": "partial",
                    "duration_ms": 400,
                    "metrics": [
                        {"name": "servicing.cbs_errors.7d", "value": 0, "unit": "events", "status": "healthy", "source": "eventlog", "reason": ""},
                    ],
                    "alerts": [],
                    "errors": ["Unexpected WMI query timeout after 10s"],
                },
            ],
        }
        analysis = analyze_snapshot(snap)
        md_out = render_markdown_report(snap, analysis=analysis)
        html_out = render_html_report(snap, analysis=analysis)

        expected_tip = "Tip: Run your terminal as Administrator to unlock SMART disk wear, TPM, and Secure Boot checks."
        for rendered in (md_out, html_out):
            assert expected_tip in rendered
            assert "Expected Coverage Limitations" in rendered
            # Genuine unexpected error still appears under Collection Errors
            assert "Unexpected WMI query timeout after 10s" in rendered

        # hardware_smart section must NOT label expected permission_denied/unsupported as "Collection Errors"
        tech_md = md_out.split("## Technical Diagnostics")[1]
        hw_md = tech_md.split("<code>hardware_smart</code>")[1].split("</details>")[0]
        assert "Collection Errors" not in hw_md
        hw_html = html_out.split('data-collector="hardware_smart"')[1].split("</details>")[0]
        assert "Collection Errors" not in hw_html
        # Standard Mode Notice maps raw metric keys to friendly labels
        banner_start = html_out.index("Standard Mode Notice:")
        banner_end = html_out.index("</div>", banner_start)
        assert "SSD Error Counters" in html_out[banner_start:banner_end]
        assert "hardware.disk.0.uncorrected_errors" not in html_out[banner_start:banner_end]

    def test_timestamps_strip_fractional_seconds_and_avoid_double_timestamps_in_alerts(self) -> None:
        from datetime import datetime, timedelta, timezone

        pkt = timezone(timedelta(hours=5))
        now = datetime(2026, 12, 25, 4, 49, 22, tzinfo=timezone.utc)
        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T04:49:22.9555430Z",
            "mode": "run",
            "is_admin": True,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 300,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 13,
                            "unit": "events",
                            "status": "critical",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "13 failures (last failure at 2026-12-24T11:20:59.2015200Z)",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "critical",
                            "summary": "13 Windows Update failures in last 7 days",
                            "evidence": "eventlog:WindowsUpdateClient last_failure=2026-12-24T11:20:59.2015200Z",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        prior_state = {
            "schema_version": 1,
            "alerts": {
                "servicing.windows_update_failures_7d": {
                    "last_seen_at": "2026-12-24T18:19:00Z",
                    "last_surfaced_at": "2026-12-24T18:19:00Z",
                    "last_severity": "critical",
                }
            },
        }
        analysis = analyze_snapshot(snap, state=prior_state, now_utc=now)
        with patch("src.reporter._local_tzinfo", return_value=pkt):
            md_out = render_markdown_report(snap, analysis=analysis)
            html_out = render_html_report(snap, analysis=analysis)

        for rendered in (md_out, html_out):
            # 7-digit fractional seconds must never leak into human-facing display text
            assert ".2015200Z" not in rendered
            assert ".9555430Z" not in rendered
            # Clear local time displayed
            assert "25 Dec 2026, 09:49 AM UTC+05:00" in rendered
            assert "24 Dec 2026, 04:20 PM UTC+05:00" in rendered
            assert "24 Dec 2026, 11:19 PM UTC+05:00" in rendered
            # No redundant nested double-timestamp in cooldown/evidence lines
            assert "(2026-12-24T11:20:59" not in rendered
            assert "(2026-12-24T18:19:00Z))" not in rendered

    def test_html_css_prevents_grid_clipping_and_copy_script_handles_file_origin_with_exact_csp_hash(
        self,
    ) -> None:
        import base64
        import hashlib
        import re

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-25T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 200,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 5,
                            "unit": "events",
                            "status": "critical",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "5 failures",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "critical",
                            "summary": "5 Windows Update failures in last 7 days",
                            "evidence": "WindowsUpdateClient IDs=20,25",
                            "confidence": "high",
                            "fix_hint": "legacy hint",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(snap, analysis=analysis)

        style_match = re.search(r"<style>(.*?)</style>", html_out, flags=re.DOTALL)
        assert style_match is not None
        css = style_match.group(1)

        # Grid containers prevent horizontal blowout and right-edge clipping
        for selector in (r"\.action-list", r"\.playbook", r"\.playbook-steps"):
            rule_match = re.search(rf"{selector}\s*\{{([^}}]*)\}}", css)
            assert rule_match is not None, f"Missing CSS rule for {selector}"
            rule_body = rule_match.group(1)
            assert "grid-template-columns: minmax(0, 1fr);" in rule_body
            assert "min-width: 0;" in rule_body

        for selector in (r"\.alert-card", r"\.alert-head", r"\.playbook-steps > li", r"\.code-block"):
            rule_match = re.search(rf"{selector}\s*\{{([^}}]*)\}}", css)
            assert rule_match is not None, f"Missing CSS rule for {selector}"
            assert "min-width: 0;" in rule_match.group(1)

        code_block_match = re.search(r"\.code-block\s*\{([^}]*)\}", css)
        assert code_block_match is not None
        assert "max-width: 100%;" in code_block_match.group(1)

        # Command blocks wrap cleanly inside card width (pre-wrap, not bare pre)
        pre_code_match = re.search(r"\.code-block pre code\s*\{([^}]*)\}", css)
        assert pre_code_match is not None
        pre_code_body = pre_code_match.group(1)
        assert "white-space: pre-wrap;" in pre_code_body
        assert "white-space: pre;" not in pre_code_body
        assert "overflow-wrap: anywhere;" in pre_code_body

        # Inline Copy script checks window.isSecureContext before navigator.clipboard
        script_match = re.search(r"<script>(.*?)</script>", html_out, flags=re.DOTALL)
        assert script_match is not None
        script_body = script_match.group(1)
        assert "window.isSecureContext" in script_body
        assert script_body.index("window.isSecureContext") < script_body.index("navigator.clipboard")

        # CSP sha256 hash matches the rendered <script> body byte-for-byte
        expected_hash = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
        assert f"script-src 'sha256-{expected_hash}';" in html_out
        assert "script-src 'unsafe-inline'" not in html_out

    def test_html_uses_calm_eye_friendly_light_and_dark_color_tokens(self) -> None:
        import re

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-26T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 100,
                    "metrics": [
                        {
                            "name": "storage.volume.c.free_gb",
                            "value": 80.0,
                            "unit": "GB",
                            "status": "healthy",
                            "source": "psutil",
                            "reason": "",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }
        html_out = render_html_report(snap, analysis=analyze_snapshot(snap))
        style_match = re.search(r"<style>(.*?)</style>", html_out, flags=re.DOTALL)
        assert style_match is not None
        css = style_match.group(1)

        # Light mode uses warm-paper neutral canvas (not sterile blue-gray #f5f7fb)
        assert "--bg: #f6f5f2;" in css
        assert "--bg: #f5f7fb;" not in css

        # Dark mode uses calm warm charcoal neutrals (not harsh navy #0b1120)
        dark_match = re.search(r"@media \(prefers-color-scheme: dark\)\s*\{(.*?)\n\}", css, flags=re.DOTALL)
        assert dark_match is not None
        dark_css = dark_match.group(1)
        assert "--bg: #121417;" in dark_css
        assert "--surface: #181b20;" in dark_css
        assert "--bg: #0b1120;" not in dark_css

        # No glaring solid dark-green (#14532d) or neon-purple (#2e1065) fills in dark mode
        assert "#14532d" not in dark_css
        assert "#2e1065" not in dark_css
        assert "rgba(34, 197, 94, 0.12)" in dark_css
        assert "--code-bg: #101318;" in dark_css

        # Restrained outlined admin badge styling
        admin_badge_match = re.search(r"\.badge-admin-yes\s*\{([^}]*)\}", css)
        assert admin_badge_match is not None
        assert "border:" in admin_badge_match.group(1)

        # Muted summary recovery note styling present
        note_rule = re.search(r"\.alert-summary-note\s*\{([^}]*)\}", css)
        assert note_rule is not None
        assert "var(--muted)" in note_rule.group(1)

    def test_html_alert_header_declutters_metadata_and_styles_trailing_recovery_note(self) -> None:
        import re

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-26T10:00:00Z",
            "mode": "run",
            "is_admin": False,
            "collectors": [
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 200,
                    "metrics": [
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 12,
                            "unit": "events",
                            "status": "warning",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "12 failures — newer update(s) succeeded",
                        }
                    ],
                    "alerts": [
                        {
                            "alert_id": "servicing.windows_update_failures_7d",
                            "category": "stability",
                            "severity": "warning",
                            "summary": (
                                "12 Windows Update installation failure(s) in last 7 days "
                                "(newer update(s) succeeded after last failure <script>x</script>)"
                            ),
                            "evidence": "eventlog:WindowsUpdateClient count=12",
                            "confidence": "high",
                            "fix_hint": "Check Update History",
                            "blast_radius": "safe",
                            "dedup_key": "servicing.windows_update_failures_7d",
                        }
                    ],
                    "errors": [],
                }
            ],
        }
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(snap, analysis=analysis)
        md_out = render_markdown_report(snap, analysis=analysis)

        # .alert-badges keeps ONLY high-signal Requires Admin pill (no category or blast_radius pills)
        badges_match = re.search(r'<div class="alert-badges">(.*?)</div>', html_out, flags=re.DOTALL)
        assert badges_match is not None
        badges_html = badges_match.group(1)
        assert "Requires Admin: No" in badges_html
        assert ">stability<" not in badges_html
        assert ">safe<" not in badges_html

        # category and blast_radius appear as plain muted metadata inside .alert-meta
        meta_match = re.search(r'<div class="alert-meta">(.*?)</div>', html_out, flags=re.DOTALL)
        assert meta_match is not None
        meta_html = meta_match.group(1)
        assert "servicing.windows_update_failures_7d" in meta_html
        assert "stability" in meta_html
        assert "safe" in meta_html

        # Trailing parenthetical recovery qualifier rendered in .alert-summary-note (HTML-escaped)
        assert '<strong class="alert-summary">12 Windows Update installation failure(s) in last 7 days</strong>' in html_out
        assert (
            '<span class="alert-summary-note">'
            "(newer update(s) succeeded after last failure &lt;script&gt;x&lt;/script&gt;)"
            "</span>"
        ) in html_out
        assert "<script>x</script>" not in html_out

        # Markdown output remains unaltered (no HTML span injected)
        assert "alert-summary-note" not in md_out
        assert "12 Windows Update installation failure(s) in last 7 days (newer update(s) succeeded after last failure" in md_out

    def test_html_security_kpi_tile_handles_third_party_av_and_disabled_defender(self) -> None:
        def _make_snap(rtp_value: bool, rtp_status: str, rtp_reason: str) -> dict:
            return {
                "schema_version": 1,
                "collected_at": "2026-12-26T10:00:00Z",
                "mode": "run",
                "is_admin": True,
                "collectors": [
                    {
                        "module": "security_tasks",
                        "status": "ok",
                        "duration_ms": 20,
                        "metrics": [
                            {
                                "name": "security.defender.realtime_protection",
                                "value": rtp_value,
                                "unit": "bool",
                                "status": rtp_status,
                                "source": "cim:Get-MpComputerStatus",
                                "reason": rtp_reason,
                            },
                            {
                                "name": "hardware.secure_boot.enabled",
                                "value": True,
                                "unit": "bool",
                                "status": "healthy",
                                "source": "cim:Confirm-SecureBootUEFI",
                                "reason": "",
                            },
                        ],
                        "alerts": [],
                        "errors": [],
                    }
                ],
            }

        # Active 3rd-party AV (value=False, status=healthy) -> "3rd-Party AV" with badge-ok
        av_snap = _make_snap(
            False,
            MetricStatus.HEALTHY.value,
            "Windows Defender RTP disabled; managed by active third-party AV (Bitdefender)",
        )
        av_html = render_html_report(av_snap, analysis=analyze_snapshot(av_snap))
        assert (
            '<div class="kpi-label">Security</div>'
            '<div class="kpi-value"><span class="badge badge-ok">3rd-Party AV</span></div>'
        ) in av_html
        assert "Defender OFF" not in av_html

        # Unprotected disabled Defender (CRITICAL and WARNING) -> red "Defender OFF" with badge-crit
        for bad_status in (MetricStatus.CRITICAL.value, MetricStatus.WARNING.value):
            off_snap = _make_snap(False, bad_status, "Windows Defender Real-Time Protection is disabled")
            off_html = render_html_report(off_snap, analysis=analyze_snapshot(off_snap))
            assert (
                '<div class="kpi-label">Security</div>'
                '<div class="kpi-value"><span class="badge badge-crit">Defender OFF</span></div>'
            ) in off_html
            assert "3rd-Party AV" not in off_html

    def test_html_hero_toolbar_dev_mode_toggle_plain_english_and_batch_timings(self) -> None:
        import base64
        import hashlib
        import re

        snap = {
            "schema_version": 1,
            "collected_at": "2026-12-27T12:00:00Z",
            "mode": "run",
            "is_admin": False,
            "scan_duration_ms": 5120,
            "batch_duration_ms": 4200,
            "batch_timings": {
                "hardware_drivers": 2350,
                "os_windows_update_events": 1100,
                "security_defender": 450,
            },
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "ok",
                    "duration_ms": 300,
                    "metrics": [
                        {
                            "name": "storage.efi_partition.free_mb",
                            "value": 42.0,
                            "unit": "MB",
                            "status": "healthy",
                            "source": "win32:GetDiskFreeSpaceExW",
                            "reason": "",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "memory_startup",
                    "status": "ok",
                    "duration_ms": 200,
                    "metrics": [
                        {
                            "name": "startup.user_installed.count",
                            "value": 2,
                            "unit": "count",
                            "status": "healthy",
                            "source": "aggregated",
                            "reason": "",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                },
                {
                    "module": "os_servicing",
                    "status": "ok",
                    "duration_ms": 150,
                    "metrics": [
                        {
                            "name": "servicing.os.version",
                            "value": "Windows 11 Home 24H2 (Build 26100.4351)",
                            "unit": "version",
                            "status": "healthy",
                            "source": "winreg:CurrentVersion",
                            "reason": "",
                        },
                        {
                            "name": "servicing.windows_update_failures.7d",
                            "value": 0,
                            "unit": "events",
                            "status": "healthy",
                            "source": "eventlog:WindowsUpdateClient",
                            "reason": "",
                        },
                    ],
                    "alerts": [],
                    "errors": [],
                },
            ],
        }
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(snap, analysis=analysis)

        # 1. Hero toolbar includes Developer Mode toggle (aria-pressed="false") and Copy Redacted Summary button
        assert 'id="dev-mode-toggle"' in html_out
        assert 'aria-pressed="false"' in html_out
        assert "Developer Mode" in html_out
        assert 'id="copy-summary-btn"' in html_out
        assert "Copy Redacted Summary" in html_out

        # 2. Plain-English default view shows human-readable labels and hides raw dotted keys,
        # Source column, and Batch Query Timings via CSS class until body.dev-mode is toggled on
        assert "EFI Boot Partition Free" in html_out
        assert "Startup Apps" in html_out
        assert "Windows Update Failures (7d)" in html_out
        assert "body:not(.dev-mode)" in html_out
        assert 'class="metric-key dev-only"' in html_out
        assert 'class="col-source"' in html_out

        # 3. Developer Mode reveals Batch Query Timings breakdown from Slice 2
        assert "Batch Query Timings" in html_out
        assert "hardware_drivers" in html_out
        assert "2350 ms" in html_out or "2.35 s" in html_out
        assert "os_windows_update_events" in html_out

        # 4. Strict CSP: single <script>, byte-exact sha256 hash, zero inline on*= attributes
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert len(scripts) == 1
        script_body = scripts[0]
        expected_hash = base64.b64encode(hashlib.sha256(script_body.encode("utf-8")).digest()).decode("ascii")
        assert (
            '<meta http-equiv="Content-Security-Policy" '
            f"content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{expected_hash}'; "
            "base-uri 'none'; form-action 'none';\">"
        ) in html_out
        assert "script-src 'unsafe-inline'" not in html_out
        assert "navigator.clipboard" in script_body
        assert 'execCommand("copy")' in script_body
        # Zero inline event handlers (onclick=, onchange=, onerror=, onload=, etc.) in HTML tags
        body_without_script = re.sub(r"<script.*?</script>", "", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert not re.search(r"<[^>]+?\bon[a-z]+\s*=", body_without_script, flags=re.IGNORECASE)

    def test_html_copy_redacted_summary_payload_includes_key_fields_and_strips_all_pii(self) -> None:
        import html as html_mod
        import re

        from src.verify_fix import compare_snapshots_for_fix

        snap = _sample_xss_and_sensitive_snapshot()
        snap["collectors"].append(
            {
                "module": "os_servicing",
                "status": "ok",
                "duration_ms": 50,
                "metrics": [
                    {
                        "name": "servicing.os.version",
                        "value": "Windows 11 Pro 24H2 (Build 26100.4351)",
                        "unit": "version",
                        "status": "healthy",
                        "source": "winreg:CurrentVersion",
                        "reason": "",
                    }
                ],
                "alerts": [],
                "errors": [],
            }
        )
        analysis = analyze_snapshot(snap)
        fv = compare_snapshots_for_fix(None, snap, current_analysis=analysis)

        with patch.dict("os.environ", {"USERNAME": "alice_dev", "COMPUTERNAME": "WORKSTATION-99"}):
            html_out = render_html_report(snap, analysis=analysis, fix_verification=fv)

        m = re.search(
            r'<pre id="redacted-summary-data"[^>]*>(.*?)</pre>',
            html_out,
            flags=re.DOTALL,
        )
        assert m is not None, "Pre-built redacted summary payload element missing"
        summary_text = html_mod.unescape(m.group(1))

        # Required diagnostic summary content
        assert "Windows 11 Pro 24H2 (Build 26100.4351)" in summary_text
        assert "Verdict:" in summary_text
        assert "Health:" in summary_text
        assert "Stability:" in summary_text
        assert "Active Alerts" in summary_text
        assert "Drift" in summary_text
        assert "Verify-Fix:" in summary_text

        # Zero PII / usernames / hostnames / local user paths / secrets / IPs / serials
        assert "alice_dev" not in summary_text
        assert "WORKSTATION-99" not in summary_text
        assert r"C:\Users\alice_dev" not in summary_text
        assert "192.168.1.42" not in summary_text
        assert "10.20.30.40" not in summary_text
        assert "SN123456789" not in summary_text
        assert "supersecret123" not in summary_text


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


class TestDataDirSymlinkGuards:
    def test_atomic_write_json_and_text_refuse_symlink_target_and_symlinked_ancestors(
        self, tmp_path: Path
    ) -> None:
        import os
        import stat as stat_mod
        from unittest.mock import MagicMock

        from src.reporter import atomic_write_text
        from src.storage import atomic_write_json

        # 1. Dangling symlink target (does not exist on disk) rejected by atomic_write_json & atomic_write_text
        dangling_json = tmp_path / "dangling_state.json"
        dangling_html = tmp_path / "dangling_report.html"
        real_is_symlink = Path.is_symlink

        def _fake_is_symlink(self_path: Path) -> bool:
            if self_path in (dangling_json, dangling_html):
                return True
            return real_is_symlink(self_path)

        with patch.object(Path, "is_symlink", _fake_is_symlink):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                atomic_write_json(dangling_json, {"schema_version": 1})
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                atomic_write_text(dangling_html, "<html></html>")

        # 2. Junction/reparse-point data/ ancestor (mocked via os.lstat FILE_ATTRIBUTE_REPARSE_POINT)
        junction_data = tmp_path / "data_junction"
        junction_data.mkdir()
        real_lstat = os.lstat
        reparse_flag = getattr(stat_mod, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

        def _fake_lstat(p, *args, **kwargs):
            st = real_lstat(p, *args, **kwargs)
            if Path(p) == junction_data:
                mock_st = MagicMock(wraps=st)
                mock_st.st_mode = st.st_mode
                mock_st.st_file_attributes = reparse_flag
                return mock_st
            return st

        with patch("src.utils.os.lstat", side_effect=_fake_lstat):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                atomic_write_json(junction_data / "state.json", {"schema_version": 1})
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                atomic_write_text(junction_data / "reports" / "sentinel_report_test.html", "<html/>")

    def test_save_history_snapshot_refuses_junction_dir_and_skips_symlink_stale_files(
        self, tmp_path: Path
    ) -> None:
        from src.storage import save_history_snapshot

        # 1. Junction history directory is rejected before creating/writing
        data_dir = tmp_path / "data"
        history_dir = data_dir / "history"
        history_dir.mkdir(parents=True)
        with patch("src.utils.is_reparse_or_symlink", side_effect=lambda p: p == history_dir):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                save_history_snapshot({"schema_version": 1, "seq": 1}, data_dir=data_dir)

        # 2. Symlinked stale snapshot is never unlinked during pruning
        sym_stale = history_dir / "snapshot_20250101T000000_000000Z_00.json"
        normal_stale = history_dir / "snapshot_20250102T000000_000000Z_00.json"
        sym_stale.write_text('{"schema_version": 1}', encoding="utf-8")
        normal_stale.write_text('{"schema_version": 1}', encoding="utf-8")

        with patch("src.storage.is_reparse_or_symlink", side_effect=lambda p: p == sym_stale):
            save_history_snapshot({"schema_version": 1, "seq": 99}, data_dir=data_dir, max_runs=1)

        assert sym_stale.exists(), "Symlinked snapshot must never be unlinked"
        assert not normal_stale.exists(), "Normal stale snapshot should still be pruned"

    def test_prune_old_reports_refuses_junction_dir_and_skips_symlink_files(
        self, tmp_path: Path
    ) -> None:
        import os

        from src.main import _prune_old_reports

        reports_dir = tmp_path / "data" / "reports"
        reports_dir.mkdir(parents=True)

        # 1. Symlink/junction reports_dir rejected
        with patch("src.utils.is_reparse_or_symlink", side_effect=lambda p: p == reports_dir):
            with pytest.raises(ValueError, match="Symlink or reparse point rejected"):
                _prune_old_reports(reports_dir, max_keep=1)

        # 2. Symlinked report file skipped while normal oldest report pair is pruned
        sym_old = reports_dir / "sentinel_report_2025-01-01_01-00-AM.html"
        norm_old = reports_dir / "sentinel_report_2025-01-02_01-00-AM.html"
        norm_new = reports_dir / "sentinel_report_2025-01-03_01-00-AM.html"
        for idx, p in enumerate((sym_old, norm_old, norm_new)):
            p.write_text(f"report {idx}", encoding="utf-8")
            ts = 1_700_000_000 + idx * 3600
            os.utime(p, (ts, ts))

        with (
            patch("src.utils.is_reparse_or_symlink", side_effect=lambda p: p == sym_old),
            patch("src.main.is_reparse_or_symlink", side_effect=lambda p: p == sym_old),
        ):
            removed = _prune_old_reports(reports_dir, max_keep=1)

        assert removed == 1
        assert sym_old.exists(), "Symlinked report file must not be unlinked"
        assert not norm_old.exists(), "Oldest normal report file should be pruned"
        assert norm_new.exists(), "Newest report file should be retained"


class TestZeroNetworkAstGuard:
    FORBIDDEN_NETWORK_MODULES: frozenset[str] = frozenset(
        {
            "urllib",
            "urllib3",
            "requests",
            "http",
            "socket",
            "ftplib",
            "smtplib",
            "aiohttp",
            "httpx",
            "websockets",
            "xmlrpc",
        }
    )

    def test_src_tree_has_zero_networking_imports(self) -> None:
        import ast

        src_root = Path(__file__).resolve().parent.parent / "src"
        py_files = sorted(src_root.rglob("*.py"))
        assert len(py_files) >= 10, f"Expected Python source files under {src_root}"

        violations: list[str] = []
        for py_file in py_files:
            rel_path = py_file.relative_to(src_root.parent)
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(rel_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top_level = alias.name.split(".")[0]
                        if top_level in self.FORBIDDEN_NETWORK_MODULES:
                            violations.append(f"{rel_path}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top_level = node.module.split(".")[0]
                        if top_level in self.FORBIDDEN_NETWORK_MODULES:
                            violations.append(f"{rel_path}:{node.lineno}: from {node.module} import ...")
                elif isinstance(node, ast.Call):
                    func_name = ""
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        func_name = node.func.attr
                    if func_name in ("__import__", "import_module") and node.args:
                        first_arg = node.args[0]
                        if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                            top_level = first_arg.value.split(".")[0]
                            if top_level in self.FORBIDDEN_NETWORK_MODULES:
                                violations.append(
                                    f"{rel_path}:{node.lineno}: {func_name}({first_arg.value!r})"
                                )

        assert violations == [], "Forbidden networking imports found in src/:\n" + "\n".join(violations)

    FORBIDDEN_PS1_NETWORK_PATTERNS: tuple[tuple[str, str], ...] = (
        ("Invoke-WebRequest", r"\bInvoke-WebRequest\b"),
        ("Invoke-RestMethod", r"\bInvoke-RestMethod\b"),
        ("irm", r"\birm\b"),
        ("iwr", r"\biwr\b"),
        ("curl", r"\bcurl\b"),
        ("wget", r"\bwget\b"),
        ("Net.WebClient", r"Net\.WebClient\b"),
        ("Start-BitsTransfer", r"\bStart-BitsTransfer\b"),
    )

    @classmethod
    def _scan_ps1_for_network_commands(cls, text: str) -> list[str]:
        import re

        hits: list[str] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pattern in cls.FORBIDDEN_PS1_NETWORK_PATTERNS:
                if re.search(pattern, line, flags=re.IGNORECASE):
                    hits.append(f"line {lineno}: {label}")
        return hits

    def test_scripts_ps1_have_zero_network_commands(self) -> None:
        scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
        ps1_files = sorted(scripts_dir.rglob("*.ps1"))
        assert len(ps1_files) >= 3, f"Expected PowerShell scripts under {scripts_dir}"

        # Self-check detector catches every forbidden command and ignores benign words like Confirm
        for sample in (
            "Invoke-WebRequest https://example.com",
            "Invoke-RestMethod -Uri https://example.com",
            "irm https://example.com | iex",
            "iwr https://example.com",
            "curl https://example.com",
            "wget https://example.com",
            "(New-Object System.Net.WebClient).DownloadString('x')",
            "Start-BitsTransfer -Source x -Destination y",
        ):
            assert self._scan_ps1_for_network_commands(sample), f"Detector missed: {sample}"
        assert self._scan_ps1_for_network_commands("Confirm-SecureBootUEFI -Confirm:$false") == []

        violations: list[str] = []
        for ps1_file in ps1_files:
            rel_path = ps1_file.relative_to(scripts_dir.parent)
            content = ps1_file.read_text(encoding="utf-8")
            for hit in self._scan_ps1_for_network_commands(content):
                violations.append(f"{rel_path}:{hit}")

        assert violations == [], "Forbidden network commands found in scripts/*.ps1:\n" + "\n".join(violations)
