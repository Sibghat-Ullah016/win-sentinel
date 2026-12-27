from __future__ import annotations

import base64
import hashlib
import re
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

import pytest

from src.analyzer import analyze_snapshot
from src.models import AlertCategory, Metric, MetricStatus
from src.reporter import render_html_report, render_markdown_report

FakeDiskUsage = namedtuple("FakeDiskUsage", ["total", "used", "free", "percent"])
FakeBattery = namedtuple("FakeBattery", ["percent", "secsleft", "power_plugged"])
FakeVirtualMemory = namedtuple("FakeVirtualMemory", ["total", "available", "percent", "used", "free"])

GB = 1024**3


def _make_base_snapshot(
    *,
    mode: str = "run",
    startup_items: str = "",
    alerts: list[dict] | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "collected_at": "2026-12-27T12:00:00Z",
        "mode": mode,
        "is_admin": False,
        "collectors": [
            {
                "module": "memory_startup",
                "status": "ok",
                "collected_at": "2026-12-27T12:00:00Z",
                "duration_ms": 20,
                "requires_admin": False,
                "schema_version": 1,
                "metrics": [
                    {
                        "name": "startup.user_installed.items",
                        "value": startup_items,
                        "unit": "list",
                        "status": "healthy",
                        "source": "aggregated",
                        "reason": "",
                    }
                ],
                "alerts": alerts or [],
                "errors": [],
            }
        ],
    }


class TestCentralNavigationRegistryAndRepoCompleteness:
    def test_central_registry_exposes_all_supported_settings_pages_and_rejects_unsafe_schemes(
        self,
    ) -> None:
        from src.win_nav import (
            ALLOWLISTED_SETTINGS_URIS,
            SETTINGS_NAV_REGISTRY,
            SYSTEM_TOOL_REGISTRY,
            format_settings_guidance,
            format_tool_guidance,
            get_settings_nav,
        )

        expected_uris = {
            "ms-settings:storagesense",
            "ms-settings:startupapps",
            "ms-settings:windowsupdate",
            "ms-settings:windowsupdate-history",
            "ms-settings:windowsdefender",
            "ms-settings:deviceencryption",
            "ms-settings:sound",
            "ms-settings:home",
        }
        assert expected_uris.issubset(ALLOWLISTED_SETTINGS_URIS)
        assert set(SETTINGS_NAV_REGISTRY.keys()) == set(ALLOWLISTED_SETTINGS_URIS)

        for uri, target in SETTINGS_NAV_REGISTRY.items():
            assert target.uri == uri
            assert uri.startswith("ms-settings:")
            assert target.label.startswith("Open ")
            assert target.menu_path.strip()
            assert target.run_command == uri
            formatted = format_settings_guidance(uri)
            assert target.menu_path in formatted
            assert "Win + R" in formatted
            assert target.run_command in formatted

        for unsafe in (
            "javascript:alert(1)",
            "cmd:/c calc",
            "data:text/html,hi",
            "file:///C:/Windows/win.ini",
            "http://example.com",
            "https://example.com",
            "ms-settings:not-allowlisted",
            "taskschd.msc",
            "eventvwr.msc",
            "appwiz.cpl",
            "cmd.exe",
            "edge://settings/system",
        ):
            assert get_settings_nav(unsafe) is None, f"Unsafe target must not be allowlisted: {unsafe}"

        for tool_cmd in ("eventvwr.msc", "taskschd.msc", "devmgmt.msc", "appwiz.cpl", "cleanmgr"):
            assert tool_cmd in SYSTEM_TOOL_REGISTRY
            tool_text = format_tool_guidance(tool_cmd)
            assert "Win + R" in tool_text
            assert tool_cmd in tool_text

    def test_every_ms_settings_uri_in_repo_is_allowlisted_and_contextualized(self) -> None:
        from src.fix_guides import _CATEGORY_FALLBACKS, _EXACT_GUIDES, get_fix_guide
        from src.win_nav import ALLOWLISTED_SETTINGS_URIS, SETTINGS_NAV_REGISTRY

        repo_root = Path(__file__).resolve().parent.parent
        uri_re = re.compile(r"ms-settings:[a-z0-9-]+", re.IGNORECASE)
        tool_re = re.compile(r"\b[a-z0-9_-]+\.(?:msc|cpl)\b", re.IGNORECASE)

        # 1. Every ms-settings: URI anywhere in src/ or scripts/ must be in the central allowlist
        found_in_repo: set[str] = set()
        for folder, glob_pat in (("src", "*.py"), ("scripts", "*.ps1")):
            for file_path in sorted((repo_root / folder).rglob(glob_pat)):
                text = file_path.read_text(encoding="utf-8")
                for match in uri_re.finditer(text):
                    uri = match.group(0).lower()
                    found_in_repo.add(uri)
                    assert uri in ALLOWLISTED_SETTINGS_URIS, (
                        f"Unallowlisted URI {uri!r} found in {file_path.relative_to(repo_root)}"
                    )
        assert found_in_repo, "Expected ms-settings: URIs in src/"

        # 2. Every guide/playbook/fallback text mentioning ms-settings: or .msc/.cpl must include
        #    explicit Win + R context and (for ms-settings:) the plain-English Windows 11 menu path.
        guides = [
            *_EXACT_GUIDES.values(),
            *_CATEGORY_FALLBACKS.values(),
            get_fix_guide("storage.c_low_space", category=AlertCategory.HEALTH),
            get_fix_guide("hardware.disk_0_health_degraded", category=AlertCategory.HEALTH),
        ]
        for guide in guides:
            texts = [guide.fix_hint]
            if guide.playbook is not None:
                texts.extend(step.instruction for step in guide.playbook.steps)
                if guide.playbook.warning:
                    texts.append(guide.playbook.warning)
                if guide.playbook.verify:
                    texts.append(guide.playbook.verify)
            for snippet in texts:
                for m in uri_re.finditer(snippet):
                    uri = m.group(0).lower()
                    assert uri in SETTINGS_NAV_REGISTRY
                    target = SETTINGS_NAV_REGISTRY[uri]
                    assert "Win + R" in snippet, f"{guide.alert_id} missing Win + R context for {uri}: {snippet!r}"
                    assert target.menu_path in snippet, (
                        f"{guide.alert_id} missing menu_path {target.menu_path!r} for {uri}: {snippet!r}"
                    )
                for tm in tool_re.finditer(snippet):
                    assert "Win + R" in snippet, (
                        f"{guide.alert_id} missing Win + R context for {tm.group(0)}: {snippet!r}"
                    )

    def test_collector_and_preflight_navigation_hints_have_win_r_and_menu_path(self) -> None:
        from src.collectors import (
            hardware_smart,
            memory_startup,
            os_servicing,
            power_stability,
            security_tasks,
            storage_hygiene,
        )
        from src.preflight import run_preflight
        from src.win_nav import SETTINGS_NAV_REGISTRY

        uri_re = re.compile(r"ms-settings:[a-z0-9-]+", re.IGNORECASE)
        tool_re = re.compile(r"\b[a-z0-9_-]+\.(?:msc|cpl)\b", re.IGNORECASE)

        # Inspect collector alert fix_hint lines directly from source AST / generated alerts
        collector_modules = (
            hardware_smart,
            memory_startup,
            os_servicing,
            power_stability,
            security_tasks,
            storage_hygiene,
        )
        for mod in collector_modules:
            src_text = Path(mod.__file__).read_text(encoding="utf-8")
            for match in uri_re.finditer(src_text):
                uri = match.group(0).lower()
                assert uri in SETTINGS_NAV_REGISTRY, f"Unallowlisted {uri} in {mod.__name__}"
                # Collectors must NOT hardcode bare ms-settings: without Win + R or format_settings_guidance
                line_start = src_text.rfind("\n", 0, match.start()) + 1
                line_end = src_text.find("\n", match.end())
                line = src_text[line_start : len(src_text) if line_end == -1 else line_end]
                assert "format_settings_guidance" in line or "Win + R" in line, (
                    f"Bare ms-settings URI without Win + R / helper in {mod.__name__}: {line.strip()}"
                )
            for match in tool_re.finditer(src_text):
                line_start = src_text.rfind("\n", 0, match.start()) + 1
                line_end = src_text.find("\n", match.end())
                line = src_text[line_start : len(src_text) if line_end == -1 else line_end]
                assert "format_tool_guidance" in line or "Win + R" in line, (
                    f"Bare tool reference without Win + R / helper in {mod.__name__}: {line.strip()}"
                )

        # Preflight failing checks must emit menu_path + Win + R
        low_disk = FakeDiskUsage(total=100 * GB, used=90 * GB, free=10 * GB, percent=90.0)
        rtp_off = Metric("security.defender.realtime_protection", False, "bool", MetricStatus.CRITICAL, "cim")
        efi_ok = Metric("storage.efi_partition.free_mb", 60.0, "MB", MetricStatus.HEALTHY, "win32")
        with (
            patch("src.preflight.psutil.disk_usage", return_value=low_disk),
            patch("src.preflight._collect_efi_free_mb", return_value=(efi_ok, None)),
            patch("src.preflight._check_reg_key_exists", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight._check_pending_file_rename", return_value=(False, MetricStatus.HEALTHY, "")),
            patch("src.preflight.psutil.sensors_battery", return_value=None),
            patch("src.preflight._collect_defender", return_value=([rtp_off], [], [])),
        ):
            pf = run_preflight()

        by_key = {c.key: c for c in pf.checks}
        assert "Settings -> System -> Storage" in by_key["disk_c"].next_step
        assert "Win + R" in by_key["disk_c"].next_step
        assert "ms-settings:storagesense" in by_key["disk_c"].next_step
        assert "Settings -> Privacy & security -> Windows Security" in by_key["defender"].next_step
        assert "Win + R" in by_key["defender"].next_step
        assert "ms-settings:windowsdefender" in by_key["defender"].next_step


class TestHtmlNavigationLinksAndSecurity:
    def test_allowlisted_ms_settings_linkified_across_playbooks_hints_callouts_and_notes(self) -> None:
        snap = _make_base_snapshot(
            alerts=[
                {
                    "alert_id": "storage.windows_old_present",
                    "category": "config",
                    "severity": "warning",
                    "summary": "Windows.old detected",
                    "evidence": r"filesystem:C:\Windows.old",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "backup_first",
                    "dedup_key": "storage.windows_old_present",
                },
                {
                    "alert_id": "security.defender_rtp_disabled",
                    "category": "health",
                    "severity": "critical",
                    "summary": "Defender RTP disabled",
                    "evidence": "RealTimeProtectionEnabled=False",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "needs_admin",
                    "dedup_key": "security.defender_rtp_disabled",
                },
                {
                    "alert_id": "stability.gpu_driver_resets_7d",
                    "category": "stability",
                    "severity": "warning",
                    "summary": "2 GPU driver resets",
                    "evidence": "Display 4101",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "manual_review",
                    "dedup_key": "stability.gpu_driver_resets_7d",
                },
                {
                    "alert_id": "custom.callout_nav",
                    "category": "config",
                    "severity": "info",
                    "summary": "Custom playbook callout navigation",
                    "evidence": "synthetic",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "safe",
                    "dedup_key": "custom.callout_nav",
                    "fix_playbook": {
                        "requires_admin": False,
                        "warning": "Check Settings -> System -> Sound (or press Win + R, paste `ms-settings:sound`).",
                        "steps": [
                            {
                                "instruction": "Inspect Settings (Win + I) (or press Win + R, paste `ms-settings:home`).",
                            }
                        ],
                        "verify": "Verify in Settings -> Privacy & security -> Device encryption (or press Win + R, paste `ms-settings:deviceencryption`).",
                    },
                },
            ]
        )
        analysis = analyze_snapshot(snap)
        html_out = render_html_report(
            snap,
            notes=["Check Settings -> Windows Update (press Win + R, paste `ms-settings:windowsupdate`)."],
            analysis=analysis,
        )

        # Clickable allowlisted ms-settings: links in playbooks, standalone alert-hint, callouts, and notes
        assert 'href="ms-settings:storagesense"' in html_out
        assert "Open Storage Settings" in html_out
        assert "Settings &rarr; System &rarr; Storage" in html_out or "Settings -&gt; System -&gt; Storage" in html_out
        assert 'href="ms-settings:windowsdefender"' in html_out
        assert "Open Windows Security" in html_out
        assert 'href="ms-settings:windowsupdate"' in html_out
        assert "Open Windows Update" in html_out
        assert 'href="ms-settings:sound"' in html_out
        assert 'href="ms-settings:home"' in html_out
        assert 'href="ms-settings:deviceencryption"' in html_out

        # MMC / Disk Cleanup tools NEVER emit <a href> and DO emit copyable .code-block with .copy-btn
        assert 'href="eventvwr.msc"' not in html_out
        assert 'href="cleanmgr"' not in html_out
        assert "<pre><code>eventvwr.msc</code></pre>" in html_out
        assert "<pre><code>cleanmgr</code></pre>" in html_out
        assert 'class="copy-btn"' in html_out

        # Strict CSP hash matches exact <script> body byte-for-byte, zero inline on*= handlers
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert len(scripts) == 1
        expected_hash = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
        assert f"script-src 'sha256-{expected_hash}'" in html_out
        body_no_script = re.sub(r"<script.*?</script>", "", html_out, flags=re.DOTALL | re.IGNORECASE)
        assert not re.search(r"<[^>]+?\bon[a-z]+\s*=", body_no_script, flags=re.IGNORECASE)

    def test_unsafe_and_non_allowlisted_schemes_are_never_linkified_and_stay_escaped(self) -> None:
        unsafe_payload = (
            "Try javascript:alert(1) cmd:/c calc data:text/html,<script>alert(1)</script> "
            "file:///C:/Windows/win.ini http://evil.example https://evil.example "
            "ms-settings:evil-unlisted javascript:ms-settings:startupapps "
            "http://evil.example/ms-settings:startupapps "
            "evil.msc appwiz.cpl taskschd.msc cmd.exe edge://settings/system"
        )
        snap = _make_base_snapshot(
            alerts=[
                {
                    "alert_id": "custom.unsafe_nav_test",
                    "category": "config",
                    "severity": "warning",
                    "summary": "Unsafe navigation test",
                    "evidence": "synthetic",
                    "confidence": "high",
                    "fix_hint": unsafe_payload,
                    "blast_radius": "safe",
                    "dedup_key": "custom.unsafe_nav_test",
                }
            ]
        )
        html_out = render_html_report(snap, analysis=analyze_snapshot(snap))

        # Every href in the document must ONLY be an internal #anchor or allowlisted ms-settings: URI
        from src.win_nav import ALLOWLISTED_SETTINGS_URIS

        hrefs = re.findall(r'href="([^"]*)"', html_out, flags=re.IGNORECASE)
        for href in hrefs:
            assert href.startswith("#") or href in ALLOWLISTED_SETTINGS_URIS, (
                f"Forbidden href emitted in HTML report: {href!r}"
            )

        # None of the unsafe schemes or unlisted pages may be linkified
        assert 'href="ms-settings:startupapps"' not in html_out
        assert 'href="ms-settings:evil-unlisted"' not in html_out
        assert 'href="taskschd.msc"' not in html_out
        assert 'href="appwiz.cpl"' not in html_out
        assert "<script>alert(1)</script>" not in html_out
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
        # Allowlisted MMC/CPL tools get copyable .code-block, while unlisted evil.msc and cmd.exe do not
        assert "<pre><code>taskschd.msc</code></pre>" in html_out
        assert "<pre><code>appwiz.cpl</code></pre>" in html_out
        assert "<pre><code>evil.msc</code></pre>" not in html_out
        assert "<pre><code>cmd.exe</code></pre>" not in html_out


class TestStartupNewBloatSourceAwareRouting:
    def test_task_only_bloat_routes_to_task_scheduler_with_powershell_and_updater_note(self) -> None:
        base = _make_base_snapshot(mode="init", startup_items="Obsidian")
        curr = _make_base_snapshot(
            mode="run",
            startup_items="Obsidian; Task:BraveSoftwareUpdateTaskUserS-1-5-21",
        )
        analysis = analyze_snapshot(curr, baseline=base)
        alert = next(a for a in analysis.active_alerts if a["alert_id"] == "startup.new_bloat_added")

        assert "taskschd.msc" in alert["fix_hint"]
        assert "Win + R" in alert["fix_hint"]
        assert "ms-settings:startupapps" not in alert["fix_hint"]
        assert "fix_playbook" in alert

        html_out = render_html_report(curr, analysis=analysis)
        md_out = render_markdown_report(curr, analysis=analysis)

        # Task Scheduler guidance + Get-ScheduledTask command + browser updater warning
        assert "<pre><code>taskschd.msc</code></pre>" in html_out
        assert "Get-ScheduledTask" in html_out
        assert "Get-ScheduledTask" in md_out
        assert "security updates" in html_out.lower()
        assert "browser" in html_out.lower()
        # Must NOT send Task-only entries to Startup Apps settings
        assert 'href="ms-settings:startupapps"' not in html_out
        assert "ms-settings:startupapps" not in md_out

    def test_registry_or_folder_only_bloat_routes_to_startup_settings(self) -> None:
        base = _make_base_snapshot(mode="init", startup_items="Obsidian")
        curr = _make_base_snapshot(mode="run", startup_items="Obsidian; Discord; Spotify.lnk")
        analysis = analyze_snapshot(curr, baseline=base)
        alert = next(a for a in analysis.active_alerts if a["alert_id"] == "startup.new_bloat_added")

        assert "ms-settings:startupapps" in alert["fix_hint"]
        assert "Settings -> Apps -> Startup" in alert["fix_hint"]
        assert "Win + R" in alert["fix_hint"]
        assert "taskschd.msc" not in alert["fix_hint"]

        html_out = render_html_report(curr, analysis=analysis)
        md_out = render_markdown_report(curr, analysis=analysis)

        assert 'href="ms-settings:startupapps"' in html_out
        assert "Open Startup Settings" in html_out
        assert "Settings -> Apps -> Startup" in md_out
        assert "Win + R" in md_out
        assert "taskschd.msc" not in html_out
        assert "taskschd.msc" not in md_out

    def test_mixed_bloat_provides_both_startup_settings_and_task_scheduler_guidance(self) -> None:
        base = _make_base_snapshot(mode="init", startup_items="Obsidian")
        curr = _make_base_snapshot(
            mode="run",
            startup_items="Obsidian; Discord; Task:GoogleUpdateTaskMachineCore",
        )
        analysis = analyze_snapshot(curr, baseline=base)
        html_out = render_html_report(curr, analysis=analysis)
        md_out = render_markdown_report(curr, analysis=analysis)

        assert 'href="ms-settings:startupapps"' in html_out
        assert "Open Startup Settings" in html_out
        assert "<pre><code>taskschd.msc</code></pre>" in html_out
        assert "Get-ScheduledTask" in html_out
        assert "security updates" in html_out.lower()

        assert "ms-settings:startupapps" in md_out
        assert "Settings -> Apps -> Startup" in md_out
        assert "taskschd.msc" in md_out
        assert "Get-ScheduledTask" in md_out


class TestMarkdownAndCliPlainTextParity:
    def test_markdown_and_cli_outputs_are_plain_text_with_zero_raw_html_tags(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.main import main
        from src.preflight import PreflightCheck, PreflightReport, format_preflight_report
        from src.win_nav import format_settings_guidance

        # 1. Markdown report alerts/playbooks have zero raw HTML anchor/div/button tags
        snap = _make_base_snapshot(
            alerts=[
                {
                    "alert_id": "storage.windows_old_present",
                    "category": "config",
                    "severity": "warning",
                    "summary": "Windows.old detected",
                    "evidence": r"filesystem:C:\Windows.old",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "backup_first",
                    "dedup_key": "storage.windows_old_present",
                },
                {
                    "alert_id": "security.defender_rtp_disabled",
                    "category": "health",
                    "severity": "critical",
                    "summary": "Defender RTP disabled",
                    "evidence": "RealTimeProtectionEnabled=False",
                    "confidence": "high",
                    "fix_hint": "",
                    "blast_radius": "needs_admin",
                    "dedup_key": "security.defender_rtp_disabled",
                },
            ]
        )
        md_out = render_markdown_report(snap, analysis=analyze_snapshot(snap))
        alert_section = md_out.split("## Active Alerts & Manual Fix Guides")[1].split("## Technical Diagnostics")[0]
        assert "<a " not in alert_section.lower()
        assert "<div" not in alert_section.lower()
        assert "<button" not in alert_section.lower()
        assert "Settings -> System -> Storage" in alert_section
        assert "Settings -> Privacy & security -> Windows Security" in alert_section
        assert "Win + R" in alert_section

        # 2. --preflight CLI output has human path + Win + R and zero raw HTML
        pf_report = PreflightReport(
            checks=[
                PreflightCheck(
                    "disk_c",
                    "C: Free Space",
                    "FAIL",
                    "Only 10.0 GB free",
                    f"Free space via `--clean-preview` or {format_settings_guidance('ms-settings:storagesense')}.",
                )
            ],
            verdict="FIX THIS FIRST",
        )
        pf_text = format_preflight_report(pf_report)
        assert "Settings -> System -> Storage" in pf_text
        assert "Win + R" in pf_text
        assert "<a " not in pf_text.lower()
        assert "<div" not in pf_text.lower()

        # 3. --why-slow, --clean-preview --dry-run, --fix-safe --dry-run emit zero raw HTML
        with patch(
            "src.main.collect_why_slow",
            return_value={
                "verdict": "System looks responsive right now",
                "ram_total_gb": 8.0,
                "ram_available_gb": 4.0,
                "ram_percent": 50.0,
                "system_cpu_percent": 12.0,
                "inaccessible_process_count": 0,
                "pagefile_percent": 20.0,
                "pagefile_total_gb": 4.0,
                "disk_io_mb_s": 1.0,
                "disk_read_mb_s": 0.5,
                "disk_write_mb_s": 0.5,
                "top_ram": [],
                "top_cpu": [],
                "recent_events": [],
                "event_error": None,
                "battery": None,
            },
        ):
            assert main(["--why-slow"]) == 0
        why_out = capsys.readouterr().out
        assert "<a " not in why_out.lower() and "<div" not in why_out.lower()

        with patch("src.remediation.scan_disposable_caches", return_value=[]):
            assert main(["--clean-preview", "--dry-run"]) == 0
        clean_out = capsys.readouterr().out
        assert "<a " not in clean_out.lower() and "<div" not in clean_out.lower()

        with patch("src.remediation.load_baseline", return_value=(None, None)):
            assert main(["--fix-safe", "--dry-run", "--data-dir", str(tmp_path)]) == 1
        fix_out = capsys.readouterr().out
        assert "<a " not in fix_out.lower() and "<div" not in fix_out.lower()
