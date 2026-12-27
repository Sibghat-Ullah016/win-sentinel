<#
.SYNOPSIS
    Register or unregister an event-driven local Windows Scheduled Task for win-sentinel.

.DESCRIPTION
    Configures a battery-aware Windows Task Scheduler job (default RunLevel Limited for safety on
    user-writable workspaces; optional -RunLevel Highest for Administrator/SYSTEM-locked directories)
    that runs invisibly via pythonw.exe:
        .venv\Scripts\pythonw.exe -m src.main --run --notify
    Attaches 3 native triggers (zero background daemon):
      1. Weekly schedule (default Sunday at 10:00 AM)
      2. Post-OS-Servicing trigger (Setup log Microsoft-Windows-Servicing EventID=2, PT5M delay, MultipleInstances=IgnoreNew)
      3. Post-Crash / Freeze trigger (System Kernel-Power EventID=41, PT2M delay)
    Supports -WhatIf for dry-run preview without touching Windows Task Scheduler.

.EXAMPLE
    .\scripts\register_task.ps1 -Register -WhatIf

.EXAMPLE
    .\scripts\register_task.ps1 -Register -DayOfWeek Sunday -Time 10:00

.EXAMPLE
    .\scripts\register_task.ps1 -Unregister
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Register,
    [switch]$Unregister,
    [ValidatePattern("^[A-Za-z0-9_-]{1,64}$")]
    [string]$TaskName = "WinSentinelWeeklyAudit",
    [ValidateSet("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")]
    [string]$DayOfWeek = "Sunday",
    [ValidatePattern("^([01]\d|2[0-3]):[0-5]\d$")]
    [string]$Time = "10:00",
    [ValidateSet("Highest", "Limited")]
    [string]$RunLevel = "Limited"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Register -and $Unregister) {
    throw "Specify either -Register or -Unregister, not both."
}
if (-not $Register -and -not $Unregister) {
    throw "Specify -Register or -Unregister (add -WhatIf to preview without making changes)."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonwExe = Join-Path $RepoRoot ".venv\Scripts\pythonw.exe"
$PythonCliExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path -LiteralPath $PythonwExe) { $PythonwExe } else { $PythonCliExe }
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-HasReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Test-HasReparseAncestor {
    param([Parameter(Mandatory = $true)][string]$Path)
    $current = $Path
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-HasReparsePoint -Path $current) {
            return $current
        }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
    return $null
}

function Assert-ElevatedWorkspaceHardened {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRootPath,
        [Parameter(Mandatory = $true)][string]$PythonExePath
    )
    $allowedAdminSids = @(
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    )
    $allowedAdminNames = @(
        "NT AUTHORITY\SYSTEM",
        "BUILTIN\Administrators",
        "NT SERVICE\TrustedInstaller"
    )
    # Atomic write/delete/ACL-change bits only (never composite Modify/FullControl, which include Read/Execute bits)
    $dangerousWriteMask = (
        [System.Security.AccessControl.FileSystemRights]::WriteData -bor
        [System.Security.AccessControl.FileSystemRights]::CreateFiles -bor
        [System.Security.AccessControl.FileSystemRights]::AppendData -bor
        [System.Security.AccessControl.FileSystemRights]::CreateDirectories -bor
        [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    )
    $dangerousInt = ([int64]([int]$dangerousWriteMask)) -bor 0x10000000 -bor 0x40000000

    $venvDir = Join-Path $RepoRootPath ".venv"
    $venvScriptsDir = Join-Path $venvDir "Scripts"
    $venvSitePackagesDir = Join-Path $venvDir "Lib\site-packages"
    $pyvenvCfg = Join-Path $venvDir "pyvenv.cfg"
    $srcDir = Join-Path $RepoRootPath "src"

    if (-not (Test-Path -LiteralPath $pyvenvCfg)) {
        throw "Refusing -RunLevel Highest: missing virtual environment config '$pyvenvCfg'. Cannot verify base Python installation hardening."
    }
    if (Test-HasReparsePoint -Path $pyvenvCfg) {
        throw "Refusing -RunLevel Highest: NTFS symlink or reparse point detected at '$pyvenvCfg'."
    }

    $basePythonHome = $null
    foreach ($cfgLine in (Get-Content -LiteralPath $pyvenvCfg -ErrorAction Stop)) {
        if ($cfgLine -match '^\s*home\s*=\s*(.+?)\s*$') {
            $basePythonHome = $Matches[1].Trim()
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($basePythonHome) -or -not (Test-Path -LiteralPath $basePythonHome)) {
        throw "Refusing -RunLevel Highest: valid base Python 'home' directory not found in '$pyvenvCfg' (value: '$basePythonHome')."
    }

    foreach ($ancestorTarget in @($RepoRootPath, $basePythonHome)) {
        $reparseAncestor = Test-HasReparseAncestor -Path $ancestorTarget
        if ($null -ne $reparseAncestor) {
            throw "Refusing -RunLevel Highest: NTFS symlink or reparse point detected in path hierarchy at '$reparseAncestor'. Elevated scheduled tasks cannot target symlinked paths. Use '-RunLevel Limited' or install into a hardened local directory."
        }
    }

    $pathsToCheck = New-Object System.Collections.Generic.List[string]
    foreach ($p in @(
        $RepoRootPath,
        $PythonExePath,
        $venvDir,
        $pyvenvCfg,
        $venvScriptsDir,
        $venvSitePackagesDir,
        $srcDir,
        $basePythonHome
    )) {
        $pathsToCheck.Add($p)
    }

    if (Test-Path -LiteralPath $srcDir) {
        foreach ($srcItem in (Get-ChildItem -LiteralPath $srcDir -Recurse -Force -ErrorAction Stop)) {
            $pathsToCheck.Add($srcItem.FullName)
        }
    }

    $unsafeFindings = New-Object System.Collections.Generic.List[string]
    foreach ($checkPath in $pathsToCheck) {
        if (-not (Test-Path -LiteralPath $checkPath)) {
            throw "Refusing -RunLevel Highest: required workspace path is missing: '$checkPath'."
        }
        if (Test-HasReparsePoint -Path $checkPath) {
            throw "Refusing -RunLevel Highest: NTFS symlink or reparse point detected at '$checkPath'. Elevated scheduled tasks cannot target symlinked paths. Use '-RunLevel Limited' or install into a hardened local directory."
        }
        $acl = Get-Acl -LiteralPath $checkPath
        $ownerName = $acl.Owner
        $ownerSid = $null
        try {
            $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            $ownerSid = $null
        }
        $ownerAllowed = (
            ($null -ne $ownerSid -and $allowedAdminSids -contains $ownerSid) -or
            ($allowedAdminNames -contains $ownerName)
        )
        if (-not $ownerAllowed) {
            $unsafeFindings.Add("'$checkPath' owner is non-admin '$ownerName'")
        }
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                continue
            }
            $rightsInt = [int64]([int]$rule.FileSystemRights)
            if (($rightsInt -band $dangerousInt) -eq 0) {
                continue
            }
            $idName = $rule.IdentityReference.Value
            $sidValue = $null
            try {
                $sidValue = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            } catch {
                $sidValue = $null
            }
            $isAllowed = (
                ($null -ne $sidValue -and $allowedAdminSids -contains $sidValue) -or
                ($allowedAdminNames -contains $idName)
            )
            if (-not $isAllowed) {
                $unsafeFindings.Add("'$checkPath' grants $($rule.FileSystemRights) to '$idName'")
            }
        }
    }

    if ($unsafeFindings.Count -gt 0) {
        $sample = ($unsafeFindings | Select-Object -Unique -First 6) -join "; "
        throw (
            "Refusing -RunLevel Highest: workspace or base Python installation is not ACL-hardened (Local Privilege Escalation risk - " +
            "non-privileged identities own or can modify code executed as Administrator). " +
            "Unsafe NTFS ACL/owner finding(s): $sample. " +
            "Recommendation: use '-RunLevel Limited' for user-writable dev folders, or move win-sentinel (with a system-wide Python install) to an " +
            "Administrators/SYSTEM-only directory (e.g., '%ProgramFiles%\win-sentinel') and lock down NTFS ownership and ACLs before using '-RunLevel Highest'."
        )
    }
}

function New-EventTriggerCim {
    param(
        [Parameter(Mandatory = $true)][string]$SubscriptionXml,
        [string]$Delay = "PT2M"
    )
    # Function-scoped: prevents CimCmdlets module auto-import from printing Set-Alias WhatIf noise
    $WhatIfPreference = $false
    $cimClass = Get-CimClass -ClassName "MSFT_TaskEventTrigger" -Namespace "Root/Microsoft/Windows/TaskScheduler"
    $trigger = New-CimInstance -CimClass $cimClass -ClientOnly
    $trigger.Subscription = $SubscriptionXml
    $trigger.Delay = $Delay
    $trigger.Enabled = $true
    return $trigger
}

if ($Register) {
    if (-not (Test-Path -LiteralPath $PythonExe)) {
        throw "Virtual environment Python not found at '$PythonwExe' or '$PythonCliExe'. Create .venv and install requirements.txt first."
    }
    if ($PythonExe -match '["'']') {
        throw "Refusing unsafe Python executable path containing quotes: '$PythonExe'"
    }
    $QuotedPythonExe = "`"$PythonExe`""

    if ($RunLevel -eq "Highest") {
        Assert-ElevatedWorkspaceHardened -RepoRootPath $RepoRoot -PythonExePath $PythonExe
        if (-not (Test-IsAdministrator)) {
            if ($WhatIfPreference) {
                Write-Warning "Current terminal is not elevated. Previewing -WhatIf only; re-run PowerShell as Administrator (or pass -RunLevel Limited) to register with -RunLevel Highest."
            } else {
                throw "Registering with -RunLevel Highest requires an Administrator PowerShell terminal. Right-click PowerShell -> 'Run as administrator' and re-run, or pass '-RunLevel Limited' for a non-elevated task."
            }
        }
    }

    $ParsedTime = [datetime]::ParseExact(
        $Time,
        "HH:mm",
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    $ServicingSubscription = "<QueryList><Query Id='0' Path='Setup'><Select Path='Setup'>*[System[Provider[@Name='Microsoft-Windows-Servicing'] and (EventID=2)]]</Select></Query></QueryList>"
    $CrashSubscription = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41)]]</Select></Query></QueryList>"

    $Action = New-ScheduledTaskAction `
        -Execute $QuotedPythonExe `
        -Argument "-m src.main --run --notify" `
        -WorkingDirectory $RepoRoot

    $WeeklyTrigger = New-ScheduledTaskTrigger `
        -Weekly `
        -DaysOfWeek $DayOfWeek `
        -At $ParsedTime

    $ServicingTrigger = New-EventTriggerCim -SubscriptionXml $ServicingSubscription -Delay "PT5M"
    $CrashTrigger = New-EventTriggerCim -SubscriptionXml $CrashSubscription -Delay "PT2M"

    # Omitting -AllowStartIfOnBatteries keeps DisallowStartIfOnBatteries = $true by default.
    $Settings = New-ScheduledTaskSettingsSet `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
        -MultipleInstances IgnoreNew `
        -DontStopIfGoingOnBatteries

    $Principal = New-ScheduledTaskPrincipal `
        -UserId $CurrentUser `
        -LogonType Interactive `
        -RunLevel $RunLevel

    Write-Output "Task Name         : $TaskName"
    Write-Output "Triggers          : (1) Weekly $DayOfWeek at $Time | (2) Post-OS-Servicing Setup/Microsoft-Windows-Servicing EventID=2 (PT5M) | (3) Post-Crash Kernel-Power EventID=41 (PT2M)"
    Write-Output "Command           : $QuotedPythonExe -m src.main --run --notify"
    Write-Output "Working Directory : $RepoRoot"
    Write-Output "Battery Policy    : DisallowStartIfOnBatteries=$($Settings.DisallowStartIfOnBatteries), DontStopIfGoingOnBatteries (StopIfGoingOnBatteries=$($Settings.StopIfGoingOnBatteries))"
    Write-Output "Concurrency       : MultipleInstances = $($Settings.MultipleInstances)"
    Write-Output "Run Level         : $RunLevel (invisible pythonw.exe scheduled runs after registration) for user '$CurrentUser'"

    if ($PSCmdlet.ShouldProcess($TaskName, "Register event-driven win-sentinel audit ($DayOfWeek at $Time, RunLevel=$RunLevel)")) {
        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $Action `
            -Trigger @($WeeklyTrigger, $ServicingTrigger, $CrashTrigger) `
            -Settings $Settings `
            -Principal $Principal `
            -Description "Event-driven & weekly local read-only Windows diagnostic and drift audit (win-sentinel)." `
            -Force | Out-Null
        Write-Output "Registered scheduled task '$TaskName' ($DayOfWeek at $Time + Servicing/Crash event triggers, RunLevel=$RunLevel)."
    }
    return
}

if ($Unregister) {
    if ($PSCmdlet.ShouldProcess($TaskName, "Unregister scheduled task")) {
        $existing = @(
            Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue |
                Where-Object { $_.TaskName -ieq $TaskName }
        )
        if ($existing.Count -eq 0) {
            Write-Output "Scheduled task '$TaskName' is not currently registered."
            return
        }
        if ($existing.Count -ne 1) {
            throw "Refusing to unregister '$TaskName': expected exactly 1 exact task match, found $($existing.Count)."
        }
        Unregister-ScheduledTask -TaskName $existing[0].TaskName -TaskPath $existing[0].TaskPath -Confirm:$false
        Write-Output "Unregistered scheduled task '$TaskName'."
    }
}
