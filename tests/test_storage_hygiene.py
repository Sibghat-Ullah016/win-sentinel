from __future__ import annotations

import json
import os
from collections import namedtuple
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.collectors import storage_hygiene
from src.config import CulpritTarget
from src.main import main, render_markdown_summary
from src.models import AlertSeverity, MetricStatus, ModuleStatus

FakePartition = namedtuple("FakePartition", ["device", "mountpoint", "fstype", "opts"])
FakeUsage = namedtuple("FakeUsage", ["total", "used", "free", "percent"])

GB = 1024**3


def _make_usage(total_gb: float, free_gb: float) -> FakeUsage:
    total = int(total_gb * GB)
    free = int(free_gb * GB)
    used = total - free
    percent = round((used / total) * 100.0, 1) if total else 0.0
    return FakeUsage(total=total, used=used, free=free, percent=percent)


class TestVolumeThresholds:
    @pytest.mark.parametrize(
        ("total_gb", "free_gb", "expected_status", "expected_phrases"),
        [
            (256.0, 80.0, MetricStatus.HEALTHY, []),
            # 20 GB / 100 GB = 20% (>= 15%) -> absolute GB rule only
            (100.0, 20.0, MetricStatus.WARNING, ["25.0 GB", "absolute"]),
            # 40 GB / 500 GB = 8% (>= 25 GB) -> percentage rule only
            (500.0, 40.0, MetricStatus.WARNING, ["15.0%", "percentage"]),
            # 12 GB / 256 GB = 4.7% -> both rules (and critical < 5%)
            (256.0, 12.0, MetricStatus.CRITICAL, ["25.0 GB", "15.0%"]),
        ],
    )
    def test_volume_threshold_rules_and_triggered_reason(
        self,
        total_gb: float,
        free_gb: float,
        expected_status: MetricStatus,
        expected_phrases: list[str],
    ) -> None:
        partitions = [FakePartition("C:\\", "C:\\", "NTFS", "rw,fixed")]
        usage = _make_usage(total_gb, free_gb)

        with (
            patch("src.collectors.storage_hygiene.psutil.disk_partitions", return_value=partitions),
            patch("src.collectors.storage_hygiene.psutil.disk_usage", return_value=usage),
        ):
            metrics, alerts, errors = storage_hygiene._collect_volumes()

        assert errors == []
        free_gb_metric = next(m for m in metrics if m.name == "storage.volume.c.free_gb")
        free_pct_metric = next(m for m in metrics if m.name == "storage.volume.c.free_percent")
        assert free_gb_metric.status == expected_status
        assert free_pct_metric.status == expected_status

        if expected_status == MetricStatus.HEALTHY:
            assert alerts == []
        else:
            assert len(alerts) == 1
            for phrase in expected_phrases:
                assert phrase.lower() in free_gb_metric.reason.lower()
                assert phrase.lower() in alerts[0].evidence.lower()
            if expected_status == MetricStatus.CRITICAL:
                assert alerts[0].severity == AlertSeverity.CRITICAL
            else:
                assert alerts[0].severity == AlertSeverity.WARNING

    def test_tiny_oem_partition_under_10gb_does_not_trigger_false_critical_alert(self) -> None:
        # 4 GB OEM recovery partition with 2 GB free (50% free) must NOT trigger < 10 GB critical
        partitions = [FakePartition("R:\\", "R:\\", "NTFS", "rw,fixed")]
        usage = _make_usage(total_gb=4.0, free_gb=2.0)

        with (
            patch("src.collectors.storage_hygiene.psutil.disk_partitions", return_value=partitions),
            patch("src.collectors.storage_hygiene.psutil.disk_usage", return_value=usage),
        ):
            metrics, alerts, errors = storage_hygiene._collect_volumes()

        assert errors == []
        assert alerts == []
        free_gb_metric = next(m for m in metrics if m.name == "storage.volume.r.free_gb")
        assert free_gb_metric.status == MetricStatus.HEALTHY


class TestPartitionStyleAndEfi:
    def test_gpt_with_unmounted_efi_without_guid_never_mounts_and_marks_unavailable(self) -> None:
        combined_payload = {
            "Disks": [
                {
                    "Number": 0,
                    "FriendlyName": "NVMe SSD",
                    "PartitionStyle": "GPT",
                    "IsBoot": True,
                    "IsSystem": True,
                }
            ],
            "EfiPartitions": [
                {
                    "DiskNumber": 0,
                    "PartitionNumber": 1,
                    "Size": 260 * 1024 * 1024,
                    "DriveLetter": None,
                    "AccessPaths": [],
                }
            ],
            "EfiError": None,
        }

        with patch(
            "src.collectors.storage_hygiene.run_powershell_json",
            return_value=(combined_payload, None),
        ) as mock_ps:
            metrics, alerts, errors = storage_hygiene._collect_partition_and_efi()

        assert mock_ps.call_count == 1
        assert errors == []
        assert alerts == []
        style_metric = next(m for m in metrics if m.name == "storage.system_disk.partition_style")
        efi_metric = next(m for m in metrics if m.name == "storage.efi_partition.free_mb")
        assert style_metric.value == "GPT"
        assert style_metric.status == MetricStatus.HEALTHY
        assert efi_metric.value is None
        assert efi_metric.status == MetricStatus.UNAVAILABLE
        assert "unmounted" in efi_metric.reason.lower()

        # Verify no mutating mount commands were ever passed to PowerShell
        for call in mock_ps.call_args_list:
            cmd = call.args[0].lower()
            assert "mountvol" not in cmd
            assert "set-partition" not in cmd
            assert "add-partitionaccesspath" not in cmd

    def test_efi_low_space_emits_critical_and_warning_alerts_via_non_mounting_volume_guid(self) -> None:
        combined_payload = {
            "Disks": [
                {
                    "Number": 0,
                    "FriendlyName": "NVMe SSD",
                    "PartitionStyle": "GPT",
                    "IsBoot": True,
                    "IsSystem": True,
                }
            ],
            "EfiPartitions": [
                {
                    "DiskNumber": 0,
                    "PartitionNumber": 1,
                    "Size": 100 * 1024 * 1024,
                    "DriveLetter": None,
                    "AccessPaths": [r"\\?\Volume{11111111-2222-3333-4444-555555555555}\\"],
                }
            ],
            "EfiError": None,
        }

        # 1. Critically low EFI (12.1 MB < 15 MB) -> CRITICAL metric + CRITICAL alert in single PS call
        with (
            patch(
                "src.collectors.storage_hygiene.run_powershell_json",
                return_value=(combined_payload, None),
            ) as mock_ps,
            patch(
                "src.collectors.storage_hygiene._get_volume_free_bytes",
                return_value=(int(12.1 * 1024 * 1024), 0),
            ),
        ):
            metric, alert, err = storage_hygiene.collect_efi_free_mb()

        assert mock_ps.call_count == 1
        assert err is None
        assert metric.name == "storage.efi_partition.free_mb"
        assert metric.value == 12.1
        assert metric.status == MetricStatus.CRITICAL
        assert alert is not None
        assert alert.alert_id == "storage.efi_low_space"
        assert alert.severity == AlertSeverity.CRITICAL
        assert "mountvol Y: /s" in alert.fix_hint
        assert "mountvol Y: /d" in alert.fix_hint
        assert "BCD" in alert.fix_hint and "bootmgfw.efi" in alert.fix_hint
        assert "never format" in alert.fix_hint.lower()

        # 2. Warning EFI (22.0 MB < 35 MB) -> WARNING metric + WARNING alert
        with (
            patch(
                "src.collectors.storage_hygiene.run_powershell_json",
                return_value=(combined_payload, None),
            ),
            patch(
                "src.collectors.storage_hygiene._get_volume_free_bytes",
                return_value=(22 * 1024 * 1024, 0),
            ),
        ):
            warn_metric, warn_alert, warn_err = storage_hygiene.collect_efi_free_mb()

        assert warn_err is None
        assert warn_metric.status == MetricStatus.WARNING
        assert warn_alert is not None
        assert warn_alert.severity == AlertSeverity.WARNING

        # 3. Win32 error 5 -> PERMISSION_DENIED without alert
        with (
            patch(
                "src.collectors.storage_hygiene.run_powershell_json",
                return_value=(combined_payload, None),
            ),
            patch(
                "src.collectors.storage_hygiene._get_volume_free_bytes",
                return_value=(None, 5),
            ),
        ):
            denied_metric, denied_alert, _ = storage_hygiene.collect_efi_free_mb()

        assert denied_metric.value is None
        assert denied_metric.status == MetricStatus.PERMISSION_DENIED
        assert denied_alert is None

    def test_mbr_marks_efi_unsupported(self) -> None:
        combined_payload = {
            "Disks": [
                {
                    "Number": 0,
                    "FriendlyName": "Legacy HDD",
                    "PartitionStyle": "MBR",
                    "IsBoot": True,
                    "IsSystem": True,
                }
            ],
            "EfiPartitions": [],
            "EfiError": None,
        }

        with patch(
            "src.collectors.storage_hygiene.run_powershell_json",
            return_value=(combined_payload, None),
        ):
            metrics, alerts, errors = storage_hygiene._collect_partition_and_efi()

        assert errors == []
        assert alerts == []
        style_metric = next(m for m in metrics if m.name == "storage.system_disk.partition_style")
        efi_metric = next(m for m in metrics if m.name == "storage.efi_partition.free_mb")
        assert style_metric.value == "MBR"
        assert efi_metric.status == MetricStatus.UNSUPPORTED
        assert "not_applicable" in efi_metric.reason.lower()

    def test_cim_resource_unavailable_maps_to_permission_denied(self) -> None:
        cim_error = (
            'exit_code_1:Exception calling "ProcessRecord": '
            '"Access to a CIM resource was not available to the client."'
        )
        with patch(
            "src.collectors.storage_hygiene.run_powershell_json",
            return_value=(None, cim_error),
        ):
            metrics, alerts, errors = storage_hygiene._collect_partition_and_efi()

        assert len(errors) == 1
        assert alerts == []
        style_metric = next(m for m in metrics if m.name == "storage.system_disk.partition_style")
        efi_metric = next(m for m in metrics if m.name == "storage.efi_partition.free_mb")
        assert style_metric.status == MetricStatus.PERMISSION_DENIED
        assert efi_metric.status == MetricStatus.PERMISSION_DENIED


class TestStorageSenseRegistry:
    def test_storage_sense_missing_key_reports_unavailable(self) -> None:
        with patch("src.collectors.storage_hygiene.winreg.OpenKey", side_effect=FileNotFoundError):
            metric = storage_hygiene._collect_storage_sense()

        assert metric.name == "storage.storage_sense.enabled"
        assert metric.value is None
        assert metric.status == MetricStatus.UNAVAILABLE

    def test_storage_sense_enabled_reports_true(self) -> None:
        mock_key = MagicMock()
        mock_key.__enter__.return_value = mock_key
        with (
            patch("src.collectors.storage_hygiene.winreg.OpenKey", return_value=mock_key),
            patch("src.collectors.storage_hygiene.winreg.QueryValueEx", return_value=(1, 4)),
        ):
            metric = storage_hygiene._collect_storage_sense()

        assert metric.value is True
        assert metric.status == MetricStatus.HEALTHY


class TestBoundedCulpritScan:
    def test_skips_reparse_points_and_symlinks(self, tmp_path: Path) -> None:
        import stat

        scan_root = tmp_path / "downloads"
        scan_root.mkdir()
        real_file = scan_root / "installer.bin"
        real_file.write_bytes(b"x" * 1024)

        reparse_dir = scan_root / "linked_junction"
        reparse_dir.mkdir()
        (reparse_dir / "inside_junction.bin").write_bytes(b"y" * 50_000)

        symlink_file = scan_root / "symlinked_file.bin"
        symlink_file.write_bytes(b"z" * 20_000)

        real_scandir = os.scandir

        class _WrappedEntry:
            def __init__(self, inner: os.DirEntry[str]) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_symlink(self) -> bool:
                if Path(self.path) == symlink_file:
                    return True
                return self._inner.is_symlink()

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_file(follow_symlinks=follow_symlinks)

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                st = self._inner.stat(follow_symlinks=follow_symlinks)
                if Path(self.path) == reparse_dir:
                    mock_st = MagicMock(wraps=st)
                    mock_st.st_mode = st.st_mode
                    mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                    return mock_st
                return st

        class _WrappedScandir:
            def __init__(self, path: os.PathLike[str] | str) -> None:
                self._ctx = real_scandir(path)

            def __enter__(self):
                entries = self._ctx.__enter__()
                return (_WrappedEntry(e) for e in entries)

            def __exit__(self, *args):
                return self._ctx.__exit__(*args)

        with patch("src.collectors.storage_hygiene.os.scandir", side_effect=_WrappedScandir):
            stats = storage_hygiene.scan_directory_bounded(scan_root)

        assert stats.exists is True
        assert stats.total_bytes == 1024
        assert stats.file_count == 1
        assert stats.skipped_reparse == 2

    def test_enforces_depth_and_file_caps_and_handles_access_denied(self, tmp_path: Path) -> None:
        root = tmp_path / "cache"
        deep = root / "a" / "b" / "c"
        deep.mkdir(parents=True)
        (root / "f1.bin").write_bytes(b"1" * 100)
        (root / "a" / "f2.bin").write_bytes(b"2" * 200)
        (deep / "too_deep.bin").write_bytes(b"3" * 9999)

        depth_stats = storage_hygiene.scan_directory_bounded(root, max_depth=1, max_files=100)
        assert depth_stats.hit_depth_cap is True
        assert depth_stats.total_bytes == 300

        file_cap_stats = storage_hygiene.scan_directory_bounded(root, max_depth=4, max_files=1)
        assert file_cap_stats.hit_file_cap is True
        assert file_cap_stats.file_count == 1

        locked_dir = root / "locked"
        locked_dir.mkdir()
        real_scandir = os.scandir

        def fake_scandir(path: os.PathLike[str] | str):
            if Path(path) == locked_dir:
                raise PermissionError("Access denied")
            return real_scandir(path)

        with patch("src.collectors.storage_hygiene.os.scandir", side_effect=fake_scandir):
            perm_stats = storage_hygiene.scan_directory_bounded(root, max_depth=4, max_files=100)

        assert perm_stats.skipped_access_denied == 1

    def test_wsl_vhdx_target_includes_virtual_fs_caveat(self, tmp_path: Path) -> None:
        wsl_dir = tmp_path / "wsl"
        wsl_dir.mkdir()
        (wsl_dir / "ext4.vhdx").write_bytes(b"0" * 4096)
        (wsl_dir / "ignored.txt").write_bytes(b"1" * 8192)

        targets = [
            CulpritTarget(
                key="wsl_vhdx",
                label="WSL Virtual Disks (.vhdx)",
                paths=(wsl_dir,),
                match_extensions=(".vhdx",),
                note="Host .vhdx file size does not equal live virtual filesystem usage.",
            )
        ]

        metrics = storage_hygiene._collect_culprit_targets(targets)
        assert len(metrics) == 1
        assert metrics[0].name == "storage.culprit.wsl_vhdx.size_gb"
        assert metrics[0].status == MetricStatus.HEALTHY
        assert "does not equal live virtual filesystem usage" in metrics[0].reason.lower()

    def test_scan_directory_bounded_checks_lstat_before_exists_and_blocks_ancestor_reparse(
        self, tmp_path: Path
    ) -> None:
        import stat

        ancestor = tmp_path / "junction_parent"
        target_root = ancestor / "cache"
        target_root.mkdir(parents=True)
        (target_root / "payload.bin").write_bytes(b"x" * 2048)

        real_lstat = os.lstat

        def fake_lstat_root(path: os.PathLike[str] | str):
            st = real_lstat(path)
            if Path(path) == target_root:
                mock_st = MagicMock(wraps=st)
                mock_st.st_mode = st.st_mode
                mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                return mock_st
            return st

        # Even if Path.exists were False (broken symlink), lstat must catch reparse first
        with (
            patch("src.collectors.storage_hygiene.os.lstat", side_effect=fake_lstat_root),
            patch.object(Path, "exists", side_effect=AssertionError("exists() must not be called before lstat()")),
        ):
            root_stats = storage_hygiene.scan_directory_bounded(target_root)

        assert root_stats.skipped_reparse == 1
        assert root_stats.total_bytes == 0

        # Ancestor symlink/junction must also block scanning target_root
        def fake_lstat_ancestor(path: os.PathLike[str] | str):
            st = real_lstat(path)
            if Path(path) == ancestor:
                mock_st = MagicMock(wraps=st)
                mock_st.st_mode = st.st_mode
                mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                mock_st.st_reparse_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
                return mock_st
            return st

        with patch("src.collectors.storage_hygiene.os.lstat", side_effect=fake_lstat_ancestor):
            anc_stats = storage_hygiene.scan_directory_bounded(target_root)

        assert anc_stats.skipped_reparse == 1
        assert anc_stats.total_bytes == 0

    def test_config_rejects_unc_and_drive_root_env_overrides(self) -> None:
        from src.config import get_allowlisted_culprit_targets

        targets = get_allowlisted_culprit_targets(
            env={
                "SystemDrive": "C:",
                "USERPROFILE": r"C:\Users\demo",
                "LOCALAPPDATA": r"C:\Users\demo\AppData\Local",
                "TEMP": r"\\evil-server\share\temp",
                "TMP": r"C:\\",
                "PIP_CACHE_DIR": r"\\fileserver\pip",
                "npm_config_cache": r"D:\\",
            }
        )
        by_key = {t.key: t for t in targets}
        for key in ("temp", "pip_cache", "npm_cache"):
            for p in by_key[key].paths:
                assert not str(p).startswith("\\\\")
                assert p.parent != p

    def test_partition_query_uses_shared_access_denied_detection(self) -> None:
        with patch(
            "src.collectors.storage_hygiene.run_powershell_json",
            return_value=(None, "exit_code_1:Unable to set proper privileges. Access was denied."),
        ):
            metrics, _alerts, _errors = storage_hygiene._collect_partition_and_efi()

        style = next(m for m in metrics if m.name == "storage.system_disk.partition_style")
        assert style.status == MetricStatus.PERMISSION_DENIED

    def test_inaccessible_or_symlink_culprit_root_reports_permission_denied_or_unavailable_not_zero(
        self, tmp_path: Path
    ) -> None:
        import stat

        denied_root = tmp_path / "denied_downloads"
        denied_root.mkdir()
        reparse_root = tmp_path / "reparse_temp"
        reparse_root.mkdir()

        real_lstat = os.lstat

        def fake_lstat(path: os.PathLike[str] | str):
            p = Path(path)
            if p == denied_root:
                raise PermissionError("Access denied")
            st = real_lstat(path)
            if p == reparse_root:
                mock_st = MagicMock(wraps=st)
                mock_st.st_mode = st.st_mode
                mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
                return mock_st
            return st

        targets = [
            CulpritTarget(key="downloads", label="Downloads", paths=(denied_root,)),
            CulpritTarget(key="temp", label="Temp", paths=(reparse_root,)),
        ]
        with patch("src.collectors.storage_hygiene.os.lstat", side_effect=fake_lstat):
            metrics = storage_hygiene._collect_culprit_targets(targets)

        by_name = {m.name: m for m in metrics}
        assert by_name["storage.culprit.downloads.size_gb"].value is None
        assert by_name["storage.culprit.downloads.size_gb"].status == MetricStatus.PERMISSION_DENIED
        assert by_name["storage.culprit.temp.size_gb"].value is None
        assert by_name["storage.culprit.temp.size_gb"].status == MetricStatus.UNAVAILABLE

    def test_windows_old_handles_symlink_and_permission_error_via_lstat(self) -> None:
        import stat

        # 1. PermissionError on lstat must NOT crash or call Path.exists()
        with (
            patch("src.collectors.storage_hygiene.os.lstat", side_effect=PermissionError("denied")),
            patch.object(Path, "exists", side_effect=AssertionError("must use lstat, not exists")),
        ):
            metrics, alerts = storage_hygiene._collect_windows_old(system_drive="C:")

        by_name = {m.name: m for m in metrics}
        assert by_name["storage.windows_old.present"].status == MetricStatus.PERMISSION_DENIED
        assert by_name["storage.windows_old.size_gb"].value is None
        assert by_name["storage.windows_old.size_gb"].status == MetricStatus.PERMISSION_DENIED
        assert alerts == []

        # 2. Reparse point / symlink at C:\Windows.old must be skipped safely
        mock_st = MagicMock()
        mock_st.st_mode = stat.S_IFDIR
        mock_st.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        with (
            patch("src.collectors.storage_hygiene.os.lstat", return_value=mock_st),
            patch("src.collectors.storage_hygiene._has_reparse_ancestor", return_value=False),
            patch.object(Path, "exists", side_effect=AssertionError("must use lstat, not exists")),
        ):
            rep_metrics, rep_alerts = storage_hygiene._collect_windows_old(system_drive="C:")

        rep_by_name = {m.name: m for m in rep_metrics}
        assert rep_by_name["storage.windows_old.size_gb"].value is None
        assert rep_by_name["storage.windows_old.size_gb"].status == MetricStatus.UNAVAILABLE
        assert rep_alerts == []

    def test_windows_old_alert_fix_hint_includes_storage_sense_and_cleanmgr_fallback(
        self, tmp_path: Path
    ) -> None:
        win_old_dir = tmp_path / "Windows.old"
        win_old_dir.mkdir()
        (win_old_dir / "old_file.bin").write_bytes(b"x" * 4096)

        with patch("src.collectors.storage_hygiene.Path", return_value=win_old_dir):
            _metrics, alerts = storage_hygiene._collect_windows_old(system_drive="C:")

        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.alert_id == "storage.windows_old_present"
        assert alert.severity == AlertSeverity.WARNING
        assert alert.category.value == "config"
        assert all(m.status == MetricStatus.WARNING for m in _metrics)
        assert "ms-settings:storagesense" in alert.fix_hint
        assert "cleanmgr" in alert.fix_hint.lower()
        assert "clean up system files" in alert.fix_hint.lower()
        assert "previous windows installation" in alert.fix_hint.lower()

    def test_pip_and_npm_depth_5_caches_and_targeted_packages_localstate_are_measured(
        self, tmp_path: Path
    ) -> None:
        # Depth 5 pip http-v2 cache & npm _cacache/content-v2/sha512
        pip_leaf = tmp_path / "pip" / "Cache" / "http-v2" / "a" / "b" / "c" / "d" / "wheel.whl"
        pip_leaf.parent.mkdir(parents=True)
        pip_leaf.write_bytes(b"p" * (2 * 1024 * 1024))

        npm_leaf = (
            tmp_path / "npm-cache" / "_cacache" / "content-v2" / "sha512" / "aa" / "bb" / "pkg.tgz"
        )
        npm_leaf.parent.mkdir(parents=True)
        npm_leaf.write_bytes(b"n" * (3 * 1024 * 1024))

        # Packages: must find ext4.vhdx inside <pkg>\LocalState without walking unrelated AC/LocalCache
        packages_dir = tmp_path / "Packages"
        wsl_vhdx = packages_dir / "CanonicalGroupLimited.Ubuntu_123" / "LocalState" / "ext4.vhdx"
        wsl_vhdx.parent.mkdir(parents=True)
        wsl_vhdx.write_bytes(b"w" * (4 * 1024 * 1024))
        unrelated = packages_dir / "SomeStoreApp_999" / "LocalCache" / "deep" / "junk.vhdx"
        unrelated.parent.mkdir(parents=True)
        unrelated.write_bytes(b"x" * (8 * 1024 * 1024))

        targets = [
            CulpritTarget(key="pip_cache", label="pip Cache", paths=(tmp_path / "pip" / "Cache",)),
            CulpritTarget(key="npm_cache", label="npm Cache", paths=(tmp_path / "npm-cache",)),
            CulpritTarget(
                key="wsl_vhdx",
                label="WSL Virtual Disks (.vhdx)",
                paths=(packages_dir,),
                match_extensions=(".vhdx",),
                note="Host .vhdx file size does not equal live virtual filesystem usage.",
            ),
        ]
        metrics = storage_hygiene._collect_culprit_targets(targets)
        by_name = {m.name: m for m in metrics}

        assert by_name["storage.culprit.pip_cache.size_gb"].value > 0
        assert "depth capped" not in by_name["storage.culprit.pip_cache.size_gb"].reason
        assert by_name["storage.culprit.npm_cache.size_gb"].value > 0
        assert "depth capped" not in by_name["storage.culprit.npm_cache.size_gb"].reason
        # Only the 4 MB LocalState\ext4.vhdx (~0.004 GB) should be counted, NOT the 8 MB LocalCache file
        assert by_name["storage.culprit.wsl_vhdx.size_gb"].value == round((4 * 1024 * 1024) / GB, 3)


class TestCliZeroBaselineMutation:
    def test_dry_run_prints_plan_without_running_collectors_or_writing_files(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"

        with patch("src.main.collect_storage_hygiene") as mock_collector:
            rc = main(["--dry-run", "--data-dir", str(data_dir)])

        assert rc == 0
        mock_collector.assert_not_called()
        assert not data_dir.exists()
        out = capsys.readouterr().out
        assert "storage_hygiene" in out
        assert "25.0 GB" in out
        assert "15.0%" in out

    def test_portable_audit_never_creates_or_modifies_baseline_or_state(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        baseline_file = data_dir / "baseline.json"
        original_baseline = {"schema_version": 1, "marker": "do-not-touch"}
        baseline_file.write_text(json.dumps(original_baseline), encoding="utf-8")

        fake_result = storage_hygiene.CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            duration_ms=10,
            requires_admin=False,
            metrics=[],
            alerts=[],
            errors=[],
        )

        with patch("src.main.run_collectors", return_value=[fake_result]):
            rc = main(["--portable-audit", "--data-dir", str(data_dir)])

        assert rc == 0
        assert json.loads(baseline_file.read_text(encoding="utf-8")) == original_baseline
        assert not (data_dir / "state.json").exists()
        assert not (data_dir / "history").exists()
        out = capsys.readouterr().out
        assert "# win-sentinel" in out
        assert "storage_hygiene" in out

    def test_markdown_summary_sanitizes_multiline_reasons_in_table_rows(self) -> None:
        snapshot = {
            "schema_version": 1,
            "collected_at": "2026-12-24T00:00:00Z",
            "mode": "portable_audit",
            "collectors": [
                {
                    "module": "storage_hygiene",
                    "status": "partial",
                    "duration_ms": 5,
                    "metrics": [
                        {
                            "name": "storage.system_disk.partition_style",
                            "value": None,
                            "unit": "style",
                            "status": "permission_denied",
                            "source": "cim:Get-Disk",
                            "reason": "Line one\r\nLine two | piped",
                        }
                    ],
                    "alerts": [],
                    "errors": [],
                }
            ],
        }

        md = render_markdown_summary(snapshot)
        metric_rows = [line for line in md.splitlines() if "`storage.system_disk.partition_style`" in line]
        assert len(metric_rows) == 1
        assert "Line one Line two \\| piped" in metric_rows[0]


class TestCliSafetyRetentionAndJson:
    def test_run_with_dry_run_exits_with_parser_error_and_writes_nothing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        with (
            patch("src.main.run_collectors") as mock_collect,
            pytest.raises(SystemExit) as exc_info,
        ):
            main(["--run", "--dry-run", "--data-dir", str(data_dir)])

        assert exc_info.value.code == 2
        mock_collect.assert_not_called()
        assert not data_dir.exists()
        assert "--dry-run" in capsys.readouterr().err

    def test_init_with_dry_run_exits_with_parser_error_and_writes_nothing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        data_dir = tmp_path / "data"
        with (
            patch("src.main.run_collectors") as mock_collect,
            pytest.raises(SystemExit) as exc_info,
        ):
            main(["--init", "--dry-run", "--data-dir", str(data_dir)])

        assert exc_info.value.code == 2
        mock_collect.assert_not_called()
        assert not data_dir.exists()
        assert "--dry-run" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "bad_argv",
        [
            ["--portable-audit", "--dry-run"],
            ["--bundle", "--dry-run"],
            ["--why-slow", "--dry-run"],
            ["--preflight", "--dry-run"],
            ["--run", "--out", "out.zip"],
            ["--portable-audit", "--force"],
            ["--init", "--open"],
            ["--init", "--notify"],
            ["--fix-safe", "--json"],
            ["--clean-preview", "--json"],
        ],
    )
    def test_incompatible_cli_flag_combinations_rejected(
        self, tmp_path: Path, bad_argv: list[str]
    ) -> None:
        with pytest.raises(SystemExit) as exc_info:
            main([*bad_argv, "--data-dir", str(tmp_path / "data")])
        assert exc_info.value.code == 2

    def test_report_pruning_retains_latest_max_report_pairs(self, tmp_path: Path) -> None:
        from src.main import _prune_old_reports

        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        keep_unrelated = reports_dir / "notes.txt"
        keep_unrelated.write_text("user note", encoding="utf-8")

        base_ts = 1_700_000_000.0
        # 2 legacy report_* pairs + 13 sentinel_report_* pairs = 15 pairs total
        stems = [f"report_20261201T00000{i}Z" for i in range(2)] + [
            f"sentinel_report_2026-12-{10 + i:02d}_10-00-AM" for i in range(13)
        ]
        for idx, stem in enumerate(stems):
            ts = base_ts + idx * 60.0
            for ext in (".md", ".html"):
                p = reports_dir / f"{stem}{ext}"
                p.write_text(f"report {idx}", encoding="utf-8")
                os.utime(p, (ts, ts))

        removed = _prune_old_reports(reports_dir, max_keep=12)

        assert removed == 6  # 3 oldest pairs * 2 files
        remaining_stems = {
            p.stem for p in reports_dir.iterdir() if p.suffix in (".md", ".html")
        }
        assert len(remaining_stems) == 12
        assert remaining_stems == set(stems[-12:])
        assert keep_unrelated.exists()

    def test_why_slow_preflight_bundle_and_dry_run_utilities_support_json_flag(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from src.preflight import PreflightCheck, PreflightReport
        from src.remediation import CacheScanResult, SafeFixAction

        # 1. --why-slow --json
        fake_diag = {"verdict": "OK", "ram_percent": 50.0, "top_ram": [], "top_cpu": []}
        with patch("src.main.collect_why_slow", return_value=fake_diag):
            rc = main(["--why-slow", "--json"])
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["verdict"] == "OK"

        # 2. --preflight --json
        fake_pre = PreflightReport(
            checks=[PreflightCheck("disk_c", "C: Free Space", "PASS", "70 GB free")],
            verdict="SAFE TO UPDATE",
        )
        with patch("src.main.run_preflight", return_value=fake_pre):
            rc = main(["--preflight", "--json"])
        assert rc == 0
        pre_payload = json.loads(capsys.readouterr().out)
        assert pre_payload["verdict"] == "SAFE TO UPDATE"
        assert pre_payload["checks"][0]["key"] == "disk_c"

        # 3. --fix-safe --dry-run --json
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        (data_dir / "baseline.json").write_text('{"schema_version": 1, "collectors": []}', encoding="utf-8")
        fake_action = SafeFixAction("power.fast_startup.enabled", "Fast Startup", True, False, True)
        with patch("src.main.plan_safe_fixes", return_value=[fake_action]):
            rc = main(["--fix-safe", "--dry-run", "--json", "--data-dir", str(data_dir)])
        assert rc == 0
        fix_payload = json.loads(capsys.readouterr().out)
        assert fix_payload["dry_run"] is True
        assert fix_payload["actions"][0]["metric"] == "power.fast_startup.enabled"

        # 4. --clean-preview --dry-run --json
        fake_scan = [
            CacheScanResult(
                key="temp",
                label="User Temp",
                roots=(tmp_path / "Temp",),
                candidates=[tmp_path / "Temp" / "a.tmp"],
                reclaimable_bytes=2048,
            )
        ]
        with patch("src.main.scan_disposable_caches", return_value=fake_scan):
            rc = main(["--clean-preview", "--dry-run", "--json"])
        assert rc == 0
        clean_payload = json.loads(capsys.readouterr().out)
        assert clean_payload["dry_run"] is True
        assert clean_payload["total_files"] == 1
        assert clean_payload["total_bytes"] == 2048

        # 5. --bundle --json
        out_zip = tmp_path / "bundle.zip"
        fake_res = storage_hygiene.CheckResult(
            module="storage_hygiene",
            status=ModuleStatus.OK,
            duration_ms=5,
            requires_admin=False,
            metrics=[],
            alerts=[],
            errors=[],
        )
        with patch("src.main.run_collectors", return_value=[fake_res]):
            rc = main(["--bundle", "--json", "--data-dir", str(data_dir), "--out", str(out_zip)])
        assert rc == 0
        bundle_payload = json.loads(capsys.readouterr().out)
        assert Path(bundle_payload["bundle_path"]) == out_zip
        assert out_zip.exists()
