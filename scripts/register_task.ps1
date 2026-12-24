<#
.SYNOPSIS
    Register or unregister a weekly local Windows Scheduled Task for win-sentinel.

.DESCRIPTION
    Configures a non-elevated, battery-aware weekly Windows Task Scheduler job that runs:
        .venv\Scripts\python.exe -m src.main --run
    inside the win-sentinel repository root. Supports -WhatIf for dry-run preview without
    touching Windows Task Scheduler.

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
    [string]$TaskName = "WinSentinelWeeklyAudit",
    [ValidateSet("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")]
    [string]$DayOfWeek = "Sunday",
    [ValidatePattern("^\d{2}:\d{2}$")]
    [string]$Time = "10:00"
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
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if ($Register) {
    if (-not (Test-Path -LiteralPath $PythonExe)) {
        throw "Virtual environment Python not found at '$PythonExe'. Create .venv and install requirements.txt first."
    }

    Write-Output "Task Name         : $TaskName"
    Write-Output "Schedule          : Weekly on $DayOfWeek at $Time (StartWhenAvailable, PT10M limit, IgnoreNew)"
    Write-Output "Command           : `"$PythonExe`" -m src.main --run"
    Write-Output "Working Directory : $RepoRoot"
    Write-Output "Battery Policy    : DisallowStartIfOnBatteries, DontStopIfGoingOnBatteries"
    Write-Output "Run Level         : Limited (no UAC prompt) for user '$env:USERNAME'"

    if ($PSCmdlet.ShouldProcess($TaskName, "Register weekly win-sentinel audit ($DayOfWeek at $Time)")) {
        $Action = New-ScheduledTaskAction `
            -Execute $PythonExe `
            -Argument "-m src.main --run" `
            -WorkingDirectory $RepoRoot

        $Trigger = New-ScheduledTaskTrigger `
            -Weekly `
            -DaysOfWeek $DayOfWeek `
            -At $Time

        $Settings = New-ScheduledTaskSettingsSet `
            -StartWhenAvailable `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
            -MultipleInstances IgnoreNew `
            -DisallowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries

        $Principal = New-ScheduledTaskPrincipal `
            -UserId $env:USERNAME `
            -LogonType Interactive `
            -RunLevel Limited

        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $Action `
            -Trigger $Trigger `
            -Settings $Settings `
            -Principal $Principal `
            -Description "Weekly local read-only Windows diagnostic and drift audit (win-sentinel)." `
            -Force | Out-Null
        Write-Output "Registered scheduled task '$TaskName' ($DayOfWeek at $Time) using '$PythonExe'."
    }
    return
}

if ($Unregister) {
    if ($PSCmdlet.ShouldProcess($TaskName, "Unregister scheduled task")) {
        $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            Write-Output "Scheduled task '$TaskName' is not currently registered."
            return
        }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Output "Unregistered scheduled task '$TaskName'."
    }
}
