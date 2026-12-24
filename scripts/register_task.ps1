<#
.SYNOPSIS
    Register or unregister an elevated, event-driven local Windows Scheduled Task for win-sentinel.

.DESCRIPTION
    Configures a battery-aware Windows Task Scheduler job (default RunLevel Highest after a one-time
    Admin approval during -Register) that runs invisibly via pythonw.exe with full hardware telemetry visibility:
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
    [string]$RunLevel = "Highest"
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

function New-EventTriggerCim {
    param(
        [Parameter(Mandatory = $true)][string]$SubscriptionXml,
        [string]$Delay = "PT2M"
    )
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

    if ($RunLevel -eq "Highest" -and -not (Test-IsAdministrator)) {
        if ($WhatIfPreference) {
            Write-Warning "Current terminal is not elevated. Previewing -WhatIf only; re-run PowerShell as Administrator (or pass -RunLevel Limited) to register with -RunLevel Highest."
        } else {
            throw "Registering with -RunLevel Highest requires an Administrator PowerShell terminal. Right-click PowerShell -> 'Run as administrator' and re-run, or pass '-RunLevel Limited' for a non-elevated task."
        }
    }

    $ParsedTime = [datetime]::ParseExact(
        $Time,
        "HH:mm",
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    $ServicingSubscription = "<QueryList><Query Id='0' Path='Setup'><Select Path='Setup'>*[System[Provider[@Name='Microsoft-Windows-Servicing'] and (EventID=2)]]</Select></Query></QueryList>"
    $CrashSubscription = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41)]]</Select></Query></QueryList>"

    Write-Output "Task Name         : $TaskName"
    Write-Output "Triggers          : (1) Weekly $DayOfWeek at $Time | (2) Post-OS-Servicing Setup/Microsoft-Windows-Servicing EventID=2 (PT5M) | (3) Post-Crash Kernel-Power EventID=41 (PT2M)"
    Write-Output "Command           : `"$PythonExe`" -m src.main --run --notify"
    Write-Output "Working Directory : $RepoRoot"
    Write-Output "Battery Policy    : DisallowStartIfOnBatteries, DontStopIfGoingOnBatteries"
    Write-Output "Concurrency       : MultipleInstances = IgnoreNew"
    Write-Output "Run Level         : $RunLevel (invisible pythonw.exe scheduled runs after registration) for user '$CurrentUser'"

    if ($PSCmdlet.ShouldProcess($TaskName, "Register event-driven win-sentinel audit ($DayOfWeek at $Time, RunLevel=$RunLevel)")) {
        $Action = New-ScheduledTaskAction `
            -Execute $PythonExe `
            -Argument "-m src.main --run --notify" `
            -WorkingDirectory $RepoRoot

        $WeeklyTrigger = New-ScheduledTaskTrigger `
            -Weekly `
            -DaysOfWeek $DayOfWeek `
            -At $ParsedTime

        $ServicingTrigger = New-EventTriggerCim -SubscriptionXml $ServicingSubscription -Delay "PT5M"
        $CrashTrigger = New-EventTriggerCim -SubscriptionXml $CrashSubscription -Delay "PT2M"

        $Settings = New-ScheduledTaskSettingsSet `
            -StartWhenAvailable `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
            -MultipleInstances IgnoreNew `
            -DisallowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries

        $Principal = New-ScheduledTaskPrincipal `
            -UserId $CurrentUser `
            -LogonType Interactive `
            -RunLevel $RunLevel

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
