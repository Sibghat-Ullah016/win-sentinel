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
    [ValidatePattern("^[A-Za-z0-9_-]{1,64}$")]
    [string]$TaskName = "WinSentinelWeeklyAudit",
    [ValidateSet("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")]
    [string]$DayOfWeek = "Sunday",
    [ValidatePattern("^([01]\d|2[0-3]):[0-5]\d$")]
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
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

if ($Register) {
    if (-not (Test-Path -LiteralPath $PythonExe)) {
        throw "Virtual environment Python not found at '$PythonExe'. Create .venv and install requirements.txt first."
    }

    $ParsedTime = [datetime]::ParseExact(
        $Time,
        "HH:mm",
        [System.Globalization.CultureInfo]::InvariantCulture
    )

    Write-Output "Task Name         : $TaskName"
    Write-Output "Schedule          : Weekly on $DayOfWeek at $Time (StartWhenAvailable, PT10M limit, IgnoreNew)"
    Write-Output "Command           : `"$PythonExe`" -m src.main --run"
    Write-Output "Working Directory : $RepoRoot"
    Write-Output "Battery Policy    : DisallowStartIfOnBatteries, DontStopIfGoingOnBatteries"
    Write-Output "Run Level         : Limited (no UAC prompt) for user '$CurrentUser'"

    if ($PSCmdlet.ShouldProcess($TaskName, "Register weekly win-sentinel audit ($DayOfWeek at $Time)")) {
        $Action = New-ScheduledTaskAction `
            -Execute $PythonExe `
            -Argument "-m src.main --run" `
            -WorkingDirectory $RepoRoot

        $Trigger = New-ScheduledTaskTrigger `
            -Weekly `
            -DaysOfWeek $DayOfWeek `
            -At $ParsedTime

        $Settings = New-ScheduledTaskSettingsSet `
            -StartWhenAvailable `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
            -MultipleInstances IgnoreNew `
            -DisallowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries

        $Principal = New-ScheduledTaskPrincipal `
            -UserId $CurrentUser `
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
