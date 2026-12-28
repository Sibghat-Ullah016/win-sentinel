from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from src.collector_runner import _run_bounded_process, summarize_powershell_stderr
from src.config import PS_MAX_OUTPUT_BYTES, PS_TIMEOUT_SEC
from src.utils import get_powershell_exe

_REAL_SUBPROCESS_RUN = subprocess.run
_SAFE_QUERY_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_DEFAULT_BATCH_TIMEOUT_SEC: int = max(PS_TIMEOUT_SEC * 2, 30)
_EFI_GPT_GUID = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
_WU_LOOKBACK_DAYS = 7

_STABILITY_TARGET_PROVIDERS = (
    "'Microsoft-Windows-WHEA-Logger',"
    "'Display','amdwddmg','nvlddmkm','igfx','igfxn','amdkmdag',"
    "'Audiosrv','AudioEndpointBuilder','HDAudBus','IntcAzAudAddService','RTKVHD64',"
    "'disk','storahci','stornvme'"
)


@dataclass(frozen=True)
class BatchQueryResult:
    """Outcome of a single read-only query executed inside a batched PowerShell run."""

    ok: bool
    data: Any = None
    error: str | None = None
    duration_ms: int = 0


@dataclass
class PowerShellBatchContext:
    """Pre-fetched, fault-isolated results from a single batched PowerShell/CIM invocation."""

    results: dict[str, BatchQueryResult] = field(default_factory=dict)
    batch_duration_ms: int = 0
    batch_error: str | None = None

    def has(self, key: str) -> bool:
        """Return True if the query key was executed and recorded in this batch."""
        return key in self.results

    def is_ok(self, key: str) -> bool:
        """Return True if the query key succeeded inside the batch."""
        entry = self.results.get(key)
        return entry is not None and entry.ok

    def get_result(self, key: str) -> BatchQueryResult | None:
        """Return the raw BatchQueryResult for key, or None if absent."""
        return self.results.get(key)

    def get(self, key: str, default: Any = None, *, expect_list: bool = False) -> Any:
        """Return normalized query data when ok=True, else default.

        When expect_list=True, normalizes Windows PowerShell 5.1 single-object JSON unwrapping
        (dict -> [dict]) and null/empty results (None -> []).
        """
        entry = self.results.get(key)
        if entry is None or not entry.ok:
            return default
        data = entry.data
        if expect_list:
            if data is None:
                return []
            if isinstance(data, list):
                return data
            return [data]
        return data

    def error(self, key: str) -> str | None:
        """Return the recorded error string for a failed query key, or None."""
        entry = self.results.get(key)
        if entry is None or entry.ok:
            return None
        return entry.error or "batch_query_failed"

    @property
    def timings(self) -> dict[str, int]:
        """Per-query execution durations in milliseconds."""
        return {key: entry.duration_ms for key, entry in self.results.items()}


def resolve_powershell_exe() -> str:
    """Return canonical absolute path to Windows PowerShell 5.1 (Win32 API + SYSTEMROOT fallback)."""
    return get_powershell_exe()


def get_default_batch_queries(
    *,
    include_battery: bool = True,
    include_admin_queries: bool = True,
    collectors: Collection[str] | None = None,
) -> dict[str, str]:
    """Return the ordered mapping of strictly read-only PowerShell queries for selected collectors."""
    selected = None if collectors is None else {c.strip() for c in collectors}

    def _want(collector_name: str) -> bool:
        return selected is None or collector_name in selected

    queries: dict[str, str] = {}

    if _want("memory_startup"):
        queries["memory_logon_tasks"] = (
            "if ($null -eq $script:__wsAllTasks) { "
            "$script:__wsAllTasks = @(Get-CimInstance -Namespace Root/Microsoft/Windows/TaskScheduler "
            "-ClassName MSFT_ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 1 }) }; "
            "$stMap = @{ 0='Unknown'; 1='Disabled'; 2='Queued'; 3='Ready'; 4='Running' }; "
            "$matched = @($script:__wsAllTasks | Where-Object { "
            "($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }) } "
            "| ForEach-Object { "
            "$exec = ''; $argsStr = ''; "
            "if ($_.Actions) { $a = $_.Actions | Where-Object { $_.Execute } | Select-Object -First 1; "
            "if ($a) { $exec = [string]$a.Execute; if ($a.Arguments) { $argsStr = [string]$a.Arguments } } }; "
            "$stVal = if ($stMap.ContainsKey([int]$_.State)) { $stMap[[int]$_.State] } else { [string]$_.State }; "
            "[PSCustomObject]@{ TaskName=$_.TaskName; TaskPath=$_.TaskPath; Author=$_.Author; State=$stVal; Execute=$exec; Arguments=$argsStr } "
            "}); return ,$matched"
        )
        queries["memory_startup_signatures"] = (
            "$rawCmds = New-Object System.Collections.Generic.List[string]; "
            "foreach ($rk in @('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
            "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
            "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run')) { "
            "try { $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop; "
            "foreach ($p in $props.PSObject.Properties) { "
            "if ($p.Name -notlike 'PS*' -and $p.Value) { $rawCmds.Add([string]$p.Value) } } } catch {} }; "
            "if ($null -eq $script:__wsAllTasks) { "
            "try { $script:__wsAllTasks = @(Get-CimInstance -Namespace Root/Microsoft/Windows/TaskScheduler "
            "-ClassName MSFT_ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 1 }) } catch { $script:__wsAllTasks = @() } }; "
            "foreach ($t in @($script:__wsAllTasks)) { "
            "if ($t.TaskPath -like '\\Microsoft\\Windows\\*') { continue }; "
            "if ($t.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }) { "
            "$a = $t.Actions | Where-Object { $_.Execute } | Select-Object -First 1; "
            "if ($a -and $a.Execute) { $rawCmds.Add([string]$a.Execute) } } }; "
            "$lnkDirs = @(); "
            "if ($env:APPDATA) { $lnkDirs += (Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\Startup') }; "
            "if ($env:ProgramData) { $lnkDirs += (Join-Path $env:ProgramData 'Microsoft\\Windows\\Start Menu\\Programs\\Startup') }; "
            "$exePat = '([A-Za-z]:\\\\[^\\x00\"*?<>|\\r\\n]{3,260}\\.(?:exe|com|bat|cmd|ps1|vbs|dll))'; "
            "foreach ($sd in $lnkDirs) { "
            "if (-not (Test-Path -LiteralPath $sd -PathType Container)) { continue }; "
            "try { foreach ($fi in @(Get-ChildItem -LiteralPath $sd -File -ErrorAction Stop)) { "
            "if ($fi.Name -ieq 'desktop.ini') { continue }; "
            "if ($fi.Extension -ieq '.lnk' -and $fi.Length -gt 0 -and $fi.Length -le 131072) { "
            "try { $bytes = [System.IO.File]::ReadAllBytes($fi.FullName); "
            "$uTxt = [System.Text.Encoding]::Unicode.GetString($bytes); "
            "$m = [regex]::Match($uTxt, $exePat, 'IgnoreCase'); "
            "if ($m.Success) { $rawCmds.Add($m.Groups[1].Value) } else { "
            "$aTxt = [System.Text.Encoding]::ASCII.GetString($bytes); "
            "$m2 = [regex]::Match($aTxt, $exePat, 'IgnoreCase'); "
            "if ($m2.Success) { $rawCmds.Add($m2.Groups[1].Value) } } } catch {} "
            "} elseif ($fi.Extension -match '^\\.(exe|com|ps1|vbs|bat|cmd)$') { $rawCmds.Add($fi.FullName) } } } catch {} }; "
            "$seen = @{}; $candidates = New-Object System.Collections.Generic.List[string]; "
            "foreach ($rc in $rawCmds) { "
            "$exp = [System.Environment]::ExpandEnvironmentVariables($rc.Trim()); "
            "if (-not $exp) { continue }; "
            "$tok = ''; "
            "if ($exp.StartsWith('\"')) { $eq = $exp.IndexOf('\"', 1); $tok = if ($eq -gt 1) { $exp.Substring(1, $eq - 1) } else { $exp.Trim('\"') } } "
            "else { $em = [regex]::Match($exp, '^([A-Za-z]:\\\\[^\"*?<>|\\r\\n]*?\\.(?:exe|com|bat|cmd|ps1|vbs|dll))(?:\\s|$)', 'IgnoreCase'); "
            "$tok = if ($em.Success) { $em.Groups[1].Value } else { ($exp -split '\\s+')[0] } }; "
            "$tok = $tok.Trim(); "
            "if (-not $tok -or $tok.StartsWith('\\\\')) { continue }; "
            "$low = $tok.ToLowerInvariant(); "
            "if ($low -match '\\\\windows\\\\(system32|syswow64|winsxs|systemapps)\\\\|\\\\microsoft\\\\windowsapps\\\\') { continue }; "
            "if ($seen.ContainsKey($low)) { continue }; "
            "try { if (Test-Path -LiteralPath $tok -PathType Leaf) { "
            "$item = Get-Item -LiteralPath $tok -ErrorAction Stop; "
            "if ($item.Length -gt 0 -and -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { "
            "$seen[$low] = $true; $candidates.Add($tok) } } } catch {} }; "
            "$capped = @($candidates | Select-Object -First 20); "
            "$rows = @($capped | ForEach-Object { "
            "$p = $_; $status = 'UnknownError'; $signer = ''; "
            "try { $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; "
            "$status = [string]$sig.Status; "
            "if ($sig.SignerCertificate -and $sig.SignerCertificate.Subject) { "
            "$subj = [string]$sig.SignerCertificate.Subject; "
            "$signer = if ($subj.Length -gt 120) { $subj.Substring(0, 120) } else { $subj } } "
            "} catch { $status = 'Error' }; "
            "[PSCustomObject]@{ Path=$p; Status=$status; Signer=$signer } }); "
            "return ,$rows"
        )

    if _want("storage_hygiene"):
        queries["storage_partition_efi"] = (
            "$styleMap = @{ 0='RAW'; 1='MBR'; 2='GPT' }; "
            "$disks = @(Get-CimInstance -Namespace Root/Microsoft/Windows/Storage -ClassName MSFT_Disk "
            "-Property Number, FriendlyName, PartitionStyle, IsBoot, IsSystem -ErrorAction Stop "
            "| ForEach-Object { "
            "$ps = if ($styleMap.ContainsKey([int]$_.PartitionStyle)) { $styleMap[[int]$_.PartitionStyle] } else { [string]$_.PartitionStyle }; "
            "[PSCustomObject]@{ Number=$_.Number; FriendlyName=$_.FriendlyName; PartitionStyle=$ps; IsBoot=$_.IsBoot; IsSystem=$_.IsSystem } }); "
            "$sys = $disks | Where-Object { $_.IsSystem -or $_.IsBoot } | Select-Object -First 1; "
            "if (-not $sys -and $disks.Count -gt 0) { $sys = $disks[0] }; "
            "$efi = @(); $efiErr = $null; "
            "if ($sys -and ([string]$sys.PartitionStyle).Trim().ToUpperInvariant() -eq 'GPT') { "
            "try { "
            f"$efi = @(Get-CimInstance -Namespace Root/Microsoft/Windows/Storage -ClassName MSFT_Partition "
            f"-Filter \"GptType='{_EFI_GPT_GUID}'\" "
            "-Property DiskNumber, PartitionNumber, Size, DriveLetter, AccessPaths -ErrorAction Stop "
            "| Select-Object DiskNumber, PartitionNumber, Size, DriveLetter, AccessPaths) "
            "} catch { "
            "$efiErr = \"$($_.CategoryInfo.Category): $($_.Exception.Message)\" "
            "} }; "
            "[PSCustomObject]@{ Disks=$disks; EfiPartitions=$efi; EfiError=$efiErr }"
        )

    if _want("hardware_smart"):
        queries["hardware_physical_disks"] = (
            "$hsMap = @{ 0='Healthy'; 1='Warning'; 2='Unhealthy'; 5='Unknown' }; "
            "$mtMap = @{ 0='Unspecified'; 3='HDD'; 4='SSD'; 5='SCM' }; "
            "$rawDisks = @(Get-CimInstance -Namespace Root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk "
            "-Property DeviceId, FriendlyName, MediaType, HealthStatus, OperationalStatus -ErrorAction Stop); "
            "$rows = @($rawDisks | ForEach-Object { "
            "$hs = if ($hsMap.ContainsKey([int]$_.HealthStatus)) { $hsMap[[int]$_.HealthStatus] } else { [string]$_.HealthStatus }; "
            "$mt = if ($mtMap.ContainsKey([int]$_.MediaType)) { $mtMap[[int]$_.MediaType] } else { [string]$_.MediaType }; "
            "[PSCustomObject]@{ DeviceId=$_.DeviceId; FriendlyName=$_.FriendlyName; MediaType=$mt; HealthStatus=$hs; OperationalStatus=$_.OperationalStatus } }); "
            "return ,$rows"
        )
        if include_admin_queries:
            queries["hardware_reliability_counters"] = (
                "$pDisks = @(Get-PhysicalDisk -ErrorAction Stop); "
                "$relList = @(); "
                "foreach ($d in $pDisks) { "
                "try { "
                "$c = $d | Get-StorageReliabilityCounter -ErrorAction Stop; "
                "if ($c) { $relList += [PSCustomObject]@{ "
                "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
                "Wear=$c.Wear; Temperature=$c.Temperature; "
                "ReadErrorsTotal=$c.ReadErrorsTotal; ReadErrorsUncorrected=$c.ReadErrorsUncorrected; "
                "WriteErrorsTotal=$c.WriteErrorsTotal; WriteErrorsUncorrected=$c.WriteErrorsUncorrected; "
                "Error=$null; Category=$null } } "
                "} catch { "
                "$relList += [PSCustomObject]@{ "
                "DeviceId=$d.DeviceId; FriendlyName=$d.FriendlyName; "
                "Error=$_.Exception.Message; Category=$_.CategoryInfo.Category.ToString() } } }; "
                "return ,$relList"
            )
        if include_battery:
            queries["hardware_battery_static"] = (
                "$rows = @(Get-CimInstance -Namespace root\\wmi -ClassName BatteryStaticData "
                "-Property InstanceName, DesignedCapacity -ErrorAction Stop "
                "| Select-Object InstanceName, DesignedCapacity); return ,$rows"
            )
            queries["hardware_battery_full"] = (
                "$rows = @(Get-CimInstance -Namespace root\\wmi -ClassName BatteryFullChargedCapacity "
                "-Property InstanceName, FullChargedCapacity -ErrorAction Stop "
                "| Select-Object InstanceName, FullChargedCapacity); return ,$rows"
            )
        queries["hardware_thermal"] = (
            "$rows = @(Get-CimInstance -Namespace root\\wmi -ClassName MSAcpi_ThermalZoneTemperature "
            "-Property InstanceName, CurrentTemperature -ErrorAction Stop "
            "| Select-Object InstanceName, CurrentTemperature); return ,$rows"
        )
        queries["hardware_cpu_perf"] = (
            "Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation "
            "-Filter \"Name='_Total'\" "
            "-Property Name, PercentProcessorPerformance, PercentofMaximumFrequency, PercentProcessorTime "
            "-ErrorAction Stop "
            "| Select-Object Name, PercentProcessorPerformance, PercentofMaximumFrequency, PercentProcessorTime"
        )
        queries["hardware_bios"] = (
            "Get-CimInstance -ClassName Win32_BIOS -Property SMBIOSBIOSVersion, Manufacturer -ErrorAction Stop "
            "| Select-Object SMBIOSBIOSVersion, Manufacturer"
        )
        queries["hardware_drivers"] = (
            "$rows = @(Get-CimInstance -ClassName Win32_PnPSignedDriver "
            "-Filter \"DeviceClass='Display' OR DeviceClass='Net' OR DeviceClass='MEDIA'\" "
            "-Property DeviceClass, DeviceName, DriverVersion -ErrorAction Stop "
            "| Where-Object { $_.DriverVersion } "
            "| Select-Object DeviceClass, DeviceName, DriverVersion "
            "| Sort-Object DeviceClass, DeviceName, DriverVersion); return ,$rows"
        )
        if include_admin_queries:
            queries["hardware_tpm"] = (
                "$t = Get-Tpm -ErrorAction Stop 2>&1; "
                "if ($t -is [string] -or $t -is [System.Management.Automation.ErrorRecord]) { "
                "[PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=[string]$t } "
                "} elseif ($null -ne $t -and $t.PSObject.Properties['TpmReady']) { "
                "[PSCustomObject]@{ TpmPresent=$t.TpmPresent; TpmReady=$t.TpmReady; TpmEnabled=$t.TpmEnabled; RawError=$null } "
                "} else { "
                "[PSCustomObject]@{ TpmPresent=$null; TpmReady=$null; TpmEnabled=$null; RawError=([string]$t) } }"
            )
            queries["hardware_secure_boot"] = (
                "try { "
                "$v = Confirm-SecureBootUEFI; "
                "[PSCustomObject]@{ Supported=$true; Enabled=[bool]$v; Error=$null; ExceptionType=$null } "
                "} catch [System.PlatformNotSupportedException] { "
                "[PSCustomObject]@{ Supported=$false; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } "
                "} catch { "
                "[PSCustomObject]@{ Supported=$null; Enabled=$null; Error=$_.Exception.Message; ExceptionType=$_.Exception.GetType().FullName } }"
            )

    if _want("power_stability"):
        queries["power_stability_events"] = (
            "$since = (Get-Date).AddDays(-7); "
            "$corrSince = (Get-Date).AddDays(-9); "
            f"$targets = @({_STABILITY_TARGET_PROVIDERS}); "
            "$filter = @{ LogName='System'; Level=@(1,2,3); StartTime=$since }; "
            "$eventsOut = @(); "
            "try { "
            "$matched = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Where-Object { "
            "($_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41) "
            "-or ($targets -contains $_.ProviderName) "
            "}); "
            "if ($matched.Count -gt 0) { "
            "$eventsOut = @($matched | Group-Object ProviderName | ForEach-Object { "
            "$_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 50 "
            "} | Sort-Object TimeCreated -Descending | ForEach-Object { "
            "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; Level=$_.Level; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o') } "
            "}) } "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -ne 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') { throw } }; "
            "$bootType = $null; "
            "try { "
            "$bootEv = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=27 } -MaxEvents 20 -ErrorAction Stop "
            "| Where-Object { $_.ProviderName -eq 'Microsoft-Windows-Kernel-Boot' } | Select-Object -First 1; "
            "if ($bootEv -and $bootEv.Properties -and $bootEv.Properties.Count -gt 0 -and $null -ne $bootEv.Properties[0].Value) { "
            "$bootType = $bootEv.Properties[0].Value } "
            "} catch {}; "
            "$crashEvents = @(); "
            "try { "
            "$crashRaw = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(1001,41,6008); StartTime=$since } -MaxEvents 120 -ErrorAction Stop "
            "| Where-Object { "
            "($_.Id -eq 1001 -and ($_.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting' -or $_.ProviderName -eq 'BugCheck')) "
            "-or ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') "
            "-or ($_.Id -eq 6008 -and $_.ProviderName -eq 'EventLog') "
            "} | Sort-Object TimeCreated -Descending | Select-Object -First 50); "
            "$crashEvents = @($crashRaw | ForEach-Object { "
            "$bc = ''; $detail = ''; "
            "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { "
            "$bcStr = [string]$_.Properties[0].Value; "
            "$bc = if ($bcStr.Length -gt 200) { $bcStr.Substring(0, 200) } else { $bcStr } }; "
            "if ($_.Id -in @(1001,6008) -and $_.Message) { "
            "$firstLine = ([string]$_.Message -split '[\\r\\n]+')[0].Trim(); "
            "$detail = if ($firstLine.Length -gt 200) { $firstLine.Substring(0, 200) } else { $firstLine } }; "
            "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); BugcheckCode=$bc; Detail=$detail } "
            "}) "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { } }; "
            "$recentUpdates = @(); "
            "$updLogs = @('Microsoft-Windows-WindowsUpdateClient/Operational', 'System'); "
            "$updRaw = @(); "
            "foreach ($uLog in $updLogs) { "
            "try { "
            "$updRaw += @(Get-WinEvent -FilterHashtable @{ LogName=$uLog; Id=19; StartTime=$corrSince } -MaxEvents 40 -ErrorAction Stop "
            "| Where-Object { $_.ProviderName -eq 'Microsoft-Windows-WindowsUpdateClient' }) "
            "} catch { "
            "$uFqid = $_.FullyQualifiedErrorId; "
            "if ($uFqid -like 'NoMatchingEventsFound,*' -or $uFqid -like 'EventLogNotFoundException,*') { continue } } }; "
            "if ($updRaw.Count -gt 0) { "
            "$recentUpdates = @($updRaw | Sort-Object TimeCreated -Descending | Select-Object -First 40 | ForEach-Object { "
            "$uTitle = ''; "
            "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { "
            "$tStr = [string]$_.Properties[0].Value; "
            "$uTitle = if ($tStr.Length -gt 180) { $tStr.Substring(0, 180) } else { $tStr } }; "
            "[PSCustomObject]@{ TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); Title=$uTitle } "
            "}) }; "
            "$recentServices = @(); "
            "try { "
            "$svcRaw = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$corrSince } -MaxEvents 60 -ErrorAction Stop "
            "| Where-Object { $_.ProviderName -eq 'Service Control Manager' } "
            "| Sort-Object TimeCreated -Descending | Select-Object -First 40); "
            "$recentServices = @($svcRaw | ForEach-Object { "
            "$sn = ''; $ip = ''; $st = ''; "
            "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { $sn = [string]$_.Properties[0].Value }; "
            "if ($_.Properties -and $_.Properties.Count -gt 1 -and $null -ne $_.Properties[1].Value) { $ip = [string]$_.Properties[1].Value }; "
            "if ($_.Properties -and $_.Properties.Count -gt 2 -and $null -ne $_.Properties[2].Value) { $st = [string]$_.Properties[2].Value }; "
            "[PSCustomObject]@{ TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); ServiceName=$sn; ImagePath=$ip; ServiceType=$st } "
            "}) "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { } }; "
            "$wifiEvents = @(); $wifiErr = $null; "
            "try { "
            "$wRaw = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=@(8002,8003,11002,11004); StartTime=$since } -MaxEvents 100 -ErrorAction Stop "
            "| Sort-Object TimeCreated -Descending); "
            "$wifiEvents = @($wRaw | ForEach-Object { "
            "$rc = ''; $rt = ''; "
            "try { "
            "$xml = [xml]$_.ToXml(); "
            "foreach ($nd in $xml.Event.EventData.Data) { "
            "if ($nd.Name -eq 'ReasonCode' -and $nd.'#text') { $rc = [string]$nd.'#text' } "
            "elseif (($nd.Name -eq 'FailureReason' -or $nd.Name -eq 'Reason') -and $nd.'#text' -and -not $rt) { "
            "$rStr = [string]$nd.'#text'; "
            "$rt = if ($rStr.Length -gt 160) { $rStr.Substring(0, 160) } else { $rStr } } } "
            "} catch {}; "
            "[PSCustomObject]@{ Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); ReasonCode=$rc; ReasonText=$rt } "
            "}) "
            "} catch { "
            "$wFqid = [string]$_.FullyQualifiedErrorId; "
            "$wMsg = [string]$_.Exception.Message; "
            "if ($wFqid -like 'NoMatchingEventsFound,*') { $wifiEvents = @() } "
            "elseif ($wFqid -match 'UnauthorizedAccess|PermissionDenied' -or $wMsg -match 'unauthorized|access is denied') { $wifiErr = 'permission_denied' } "
            "else { $wifiErr = 'log_unavailable' } }; "
            "[PSCustomObject]@{ Events=$eventsOut; LastBootType=$bootType; CrashEvents=$crashEvents; RecentUpdates=$recentUpdates; RecentServices=$recentServices; WifiEvents=$wifiEvents; WifiError=$wifiErr }"
        )

    if _want("os_servicing"):
        queries["os_windows_update_events"] = (
            f"$start = (Get-Date).AddDays(-{_WU_LOOKBACK_DAYS}); "
            "$all = @(); "
            "$logs = @('Microsoft-Windows-WindowsUpdateClient/Operational', 'System'); "
            "foreach ($log in $logs) { "
            "$filter = @{ LogName=$log; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=@(19,20,25); StartTime=$start }; "
            "try { "
            "$all += @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) "
            "} catch { "
            "$fqid = $_.FullyQualifiedErrorId; "
            "if ($fqid -like 'NoMatchingEventsFound,*') { continue } "
            "if ($log -eq 'Microsoft-Windows-WindowsUpdateClient/Operational' -and "
            "($fqid -like 'EventLogNotFoundException,*' -or $_.Exception.Message -like '*No events were found*')) { continue } "
            "throw } }; "
            "$rows = @($all | Sort-Object TimeCreated -Descending | Select-Object -First 200 | ForEach-Object { "
            "$p0 = ''; $p1 = ''; "
            "if ($_.Properties -and $_.Properties.Count -gt 0 -and $null -ne $_.Properties[0].Value) { $p0 = [string]$_.Properties[0].Value }; "
            "if ($_.Properties -and $_.Properties.Count -gt 1 -and $null -ne $_.Properties[1].Value) { $p1 = [string]$_.Properties[1].Value }; "
            "$title = ''; $errCode = ''; "
            "if ($_.Id -eq 19) { $title = $p0 } "
            "elseif ($p0 -match '^(?:-?\\d+|0x[0-9a-fA-F]{1,8})$') { $errCode = $p0; $title = $p1 } "
            "elseif ($p1 -match '^(?:-?\\d+|0x[0-9a-fA-F]{1,8})$') { $title = $p0; $errCode = $p1 } "
            "else { $title = $p0 }; "
            "[PSCustomObject]@{ Provider=$_.ProviderName; LogName=$_.LogName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o'); Title=$title; ErrorCode=$errCode } "
            "}); return ,$rows"
        )
        queries["os_cbs_events"] = (
            "$start = (Get-Date).AddDays(-7); "
            "$filter = @{ LogName='Setup'; ProviderName='Microsoft-Windows-Servicing'; Level=@(1,2); StartTime=$start }; "
            "$rows = @(); "
            "try { "
            "$rows = @(@(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop) "
            "| Sort-Object TimeCreated -Descending | Select-Object -First 200 | ForEach-Object { "
            "[PSCustomObject]@{ Provider=$_.ProviderName; Id=$_.Id; TimeUtc=$_.TimeCreated.ToUniversalTime().ToString('o') } "
            "}) "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -ne 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand') { throw } }; "
            "return ,$rows"
        )

    if _want("security_tasks"):
        queries["security_defender"] = (
            "Get-CimInstance -Namespace Root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus "
            "-Property RealTimeProtectionEnabled, IsTamperProtected, AMServiceEnabled, AntivirusEnabled -ErrorAction Stop "
            "| Select-Object RealTimeProtectionEnabled, IsTamperProtected, AMServiceEnabled, AntivirusEnabled"
        )
        queries["security_antivirus_products"] = (
            "$rows = @(Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct "
            "-Property displayName, productState -ErrorAction Stop "
            "| Select-Object displayName, productState); return ,$rows"
        )
        queries["security_scheduled_tasks"] = (
            "if ($null -eq $script:__wsAllTasks) { "
            "$script:__wsAllTasks = @(Get-CimInstance -Namespace Root/Microsoft/Windows/TaskScheduler "
            "-ClassName MSFT_ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 1 }) }; "
            "$stMap = @{ 0='Unknown'; 1='Disabled'; 2='Queued'; 3='Ready'; 4='Running' }; "
            "$rows = @($script:__wsAllTasks | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } "
            "| ForEach-Object { "
            "$acts = @($_.Actions | ForEach-Object { [PSCustomObject]@{ "
            "CimClassName=$_.CimClass.CimClassName; Execute=$_.Execute; Arguments=$_.Arguments; ClassId=$_.ClassId } }); "
            "$stVal = if ($stMap.ContainsKey([int]$_.State)) { $stMap[[int]$_.State] } else { [string]$_.State }; "
            "[PSCustomObject]@{ TaskName=$_.TaskName; TaskPath=$_.TaskPath; Author=$_.Author; State=$stVal; Actions=$acts } "
            "}); return ,$rows"
        )

    return queries


def build_batch_script(queries: Mapping[str, str]) -> str:
    """Assemble a fault-isolated PowerShell 5.1 batch script emitting one compressed JSON envelope."""
    parts: list[str] = [
        "$ProgressPreference = 'SilentlyContinue'",
        "$WarningPreference = 'SilentlyContinue'",
        "$VerbosePreference = 'SilentlyContinue'",
        "$InformationPreference = 'SilentlyContinue'",
        "$ErrorActionPreference = 'Stop'",
        "$__wsUtf8 = [System.Text.UTF8Encoding]::new($false)",
        "[Console]::OutputEncoding = $__wsUtf8",
        "$OutputEncoding = $__wsUtf8",
        "$script:__wsAllTasks = $null",
        "$__wsOut = [ordered]@{}",
    ]

    for key, body in queries.items():
        if not _SAFE_QUERY_KEY_RE.fullmatch(key):
            raise ValueError(f"Invalid batch query key: {key!r}")
        block = (
            "$__sw = [System.Diagnostics.Stopwatch]::StartNew(); "
            "try { "
            f"$__qData = & {{ {body} }}; "
            "$__sw.Stop(); "
            f"$__wsOut['{key}'] = [PSCustomObject]@{{ ok=$true; data=$__qData; error=$null; duration_ms=[int]$__sw.ElapsedMilliseconds }} "
            "} catch { "
            "$__sw.Stop(); "
            "$__cat = [string]$_.CategoryInfo.Category; "
            "$__msg = ([string]$_.Exception.Message) -replace '[\\r\\n]+',' '; "
            "$__fqid = [string]$_.FullyQualifiedErrorId; "
            "$__err = if ($__cat) { \"${__cat}: ${__msg}\" } else { $__msg }; "
            "if ($__fqid -match 'InvalidClass|NotSupported|Windows System Error 5|0x80070005|UnauthorizedAccess|PermissionDenied') { "
            "$__err = \"$__err [$__fqid]\" }; "
            f"$__wsOut['{key}'] = [PSCustomObject]@{{ ok=$false; data=$null; error=$__err.Trim(); duration_ms=[int]$__sw.ElapsedMilliseconds }} "
            "}"
        )
        parts.append(block)

    parts.append("$__wsOut | ConvertTo-Json -Depth 8 -Compress")
    return "; ".join(parts)


def _decode_utf8_no_bom(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _parse_batch_envelope(raw_stdout: bytes, batch_duration_ms: int) -> PowerShellBatchContext | None:
    text = _decode_utf8_no_bom(raw_stdout).strip()
    if not text or text.lower() == "null":
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None

    results: dict[str, BatchQueryResult] = {}
    for key, entry in parsed.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            continue
        ok = bool(entry.get("ok", False))
        raw_err = entry.get("error")
        err_str = str(raw_err).strip() if isinstance(raw_err, str) and raw_err.strip() else None
        if not ok and err_str is None:
            err_str = "batch_query_failed"
        raw_dur = entry.get("duration_ms", 0)
        dur_ms = int(raw_dur) if isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool) and raw_dur >= 0 else 0
        results[key] = BatchQueryResult(
            ok=ok,
            data=entry.get("data") if ok else None,
            error=None if ok else err_str,
            duration_ms=dur_ms,
        )

    return PowerShellBatchContext(
        results=results,
        batch_duration_ms=batch_duration_ms,
        batch_error=None,
    )


def run_powershell_batch(
    queries: Mapping[str, str],
    *,
    timeout: int = _DEFAULT_BATCH_TIMEOUT_SEC,
    max_output_bytes: int = PS_MAX_OUTPUT_BYTES,
) -> PowerShellBatchContext | None:
    """Execute read-only PowerShell queries in one subprocess and return a PowerShellBatchContext.

    Returns an empty PowerShellBatchContext when queries is empty (spawning zero subprocesses).
    Returns None on batch-level subprocess failure (timeout, non-zero exit, overflow, malformed JSON)
    so collectors fall back transparently to their standalone helpers.
    """
    if not queries:
        return PowerShellBatchContext(results={}, batch_duration_ms=0, batch_error=None)

    script = build_batch_script(queries)
    argv = [
        resolve_powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    started = time.perf_counter()

    if subprocess.run is not _REAL_SUBPROCESS_RUN:
        try:
            completed = subprocess.run(  # noqa: S603 — hardened shell=False argument list
                argv,
                capture_output=True,
                timeout=timeout,
                check=False,
                shell=False,
                creationflags=creationflags,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        stdout_bytes = completed.stdout or b""
        if len(stdout_bytes) > max_output_bytes or completed.returncode != 0:
            return None
        batch_duration_ms = int((time.perf_counter() - started) * 1000)
        return _parse_batch_envelope(stdout_bytes, batch_duration_ms)

    returncode, stdout_bytes, stderr_bytes, exec_err = _run_bounded_process(
        argv,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    batch_duration_ms = int((time.perf_counter() - started) * 1000)
    if exec_err is not None or returncode != 0:
        _ = summarize_powershell_stderr(_decode_utf8_no_bom(stderr_bytes)) if stderr_bytes else ""
        return None
    return _parse_batch_envelope(stdout_bytes, batch_duration_ms)
