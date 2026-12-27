<#
.SYNOPSIS
    Interactive 1-click desktop menu for win-sentinel (100% local Windows 11 diagnostics).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $PythonExe)) {
    Write-Host "ERROR: Virtual environment Python not found at '$PythonExe'." -ForegroundColor Red
    Write-Host "Create .venv and install requirements.txt first." -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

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

function Test-ReportPathSafe {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$StopAtRoot
    )
    $current = $TargetPath
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-HasReparsePoint -Path $current) {
            return $false
        }
        if ($current.TrimEnd('\') -ieq $StopAtRoot.TrimEnd('\')) {
            break
        }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $current) {
            break
        }
        $current = $parent
    }
    return $true
}

function Get-SentinelConfig {
    $cfg = @{
        report_format = "both"
        auto_open     = $true
    }
    Push-Location $RepoRoot
    try {
        $outputLines = & $PythonExe -m src.main --config show 2>$null
        foreach ($line in $outputLines) {
            $text = [string]$line
            if ($text -match '^\s*report_format\s*=\s*(\S+)') {
                $fmt = $Matches[1].Trim().ToLowerInvariant()
                if ($fmt -in @("html", "md", "both")) {
                    $cfg.report_format = $fmt
                }
            } elseif ($text -match '^\s*auto_open\s*=\s*(\S+)') {
                $flag = $Matches[1].Trim().ToLowerInvariant()
                if ($flag -eq "false") {
                    $cfg.auto_open = $false
                } elseif ($flag -eq "true") {
                    $cfg.auto_open = $true
                }
            }
        }
    } catch {
        # Fall back safely to defaults
    } finally {
        Pop-Location
    }
    return $cfg
}

function Open-LatestHtmlReport {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRootPath,
        [Nullable[datetime]]$OnlyNewerThan = $null,
        [string]$ReportFormat = ""
    )
    $reportsDir = Join-Path $RepoRootPath "data\reports"
    if (-not (Test-Path -LiteralPath $reportsDir)) {
        Write-Host "Reports directory '$reportsDir' does not exist yet. Run option [1] or [2] first." -ForegroundColor Yellow
        return
    }
    if (-not (Test-ReportPathSafe -TargetPath $reportsDir -StopAtRoot $RepoRootPath)) {
        Write-Host "WARNING: Refusing to open report - symlink or NTFS reparse point detected on '$reportsDir' or its parent." -ForegroundColor Red
        return
    }
    $effectiveFormat = if ([string]::IsNullOrWhiteSpace($ReportFormat)) {
        (Get-SentinelConfig).report_format
    } else {
        $ReportFormat.Trim().ToLowerInvariant()
    }
    $filter = if ($effectiveFormat -eq "md") { "*.md" } else { "*.html" }
    $label = if ($effectiveFormat -eq "md") { "Markdown" } else { "HTML" }

    $candidates = Get-ChildItem -LiteralPath $reportsDir -Filter $filter -File -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) }
    if ($null -ne $OnlyNewerThan) {
        $cutoff = $OnlyNewerThan.AddSeconds(-2)
        $candidates = $candidates | Where-Object { $_.LastWriteTime -ge $cutoff }
    }
    $latestReport = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -eq $latestReport) {
        if ($null -ne $OnlyNewerThan) {
            Write-Host "No newly generated $label report found in '$reportsDir'." -ForegroundColor Yellow
        } else {
            Write-Host "No $label reports found in '$reportsDir'. Run option [1] or [2] first." -ForegroundColor Yellow
        }
        return
    }
    if (-not (Test-ReportPathSafe -TargetPath $latestReport.FullName -StopAtRoot $RepoRootPath)) {
        Write-Host "WARNING: Refusing to open '$($latestReport.FullName)' - symlink or NTFS reparse point detected." -ForegroundColor Red
        return
    }
    Write-Host "Opening latest $label report: $($latestReport.FullName)" -ForegroundColor Green
    Start-Process -FilePath $latestReport.FullName
}

function Read-MenuInput {
    param([Parameter(Mandatory = $true)][string]$Prompt)
    if ([Console]::IsInputRedirected) {
        Write-Host -NoNewline ("{0}: " -f $Prompt)
        return [Console]::In.ReadLine()
    }
    try {
        return Read-Host $Prompt
    } catch {
        return $null
    }
}

function Invoke-Sentinel {
    param([string[]]$Arguments)
    Push-Location $RepoRoot
    try {
        & $PythonExe -m src.main @Arguments
    } finally {
        Pop-Location
    }
}

function Invoke-SentinelElevated {
    param([string[]]$Arguments)
    $system32Dir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
    $psExe = Join-Path $system32Dir "WindowsPowerShell\v1.0\powershell.exe"
    $escapedRoot = $RepoRoot.Replace("'", "''")
    $escapedPy = $PythonExe.Replace("'", "''")
    $escapedArgs = ($Arguments | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ", "
    $innerScript = @"
Set-Location -LiteralPath '$escapedRoot'
& '$escapedPy' -m src.main @($escapedArgs)
`$rc = `$LASTEXITCODE
Write-Host ''
if (`$rc -eq 0) {
    Write-Host 'Completed successfully (exit code 0).' -ForegroundColor Green
} else {
    Write-Host "Completed with exit code `$rc. Review the output above." -ForegroundColor Red
}
[void](Read-Host 'Press Enter to close this elevated window...')
exit `$rc
"@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($innerScript))
    try {
        $proc = Start-Process -FilePath $psExe -ArgumentList @("-NoProfile", "-EncodedCommand", $encoded) -WorkingDirectory $RepoRoot -Verb RunAs -Wait -PassThru
        return ($null -ne $proc -and $proc.ExitCode -eq 0)
    } catch {
        Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Show-SettingsMenu {
    while ($true) {
        Write-Host ""
        Write-Host "============================================================" -ForegroundColor Cyan
        Write-Host "   win-sentinel - Settings / Preferences (--config)         " -ForegroundColor Cyan
        Write-Host "============================================================" -ForegroundColor Cyan
        Invoke-Sentinel -Arguments @("--config", "show")
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host "  [1] Set Report Format         (html | md | both)" -ForegroundColor White
        Write-Host "  [2] Set Auto-Open Report      (true | false)" -ForegroundColor White
        Write-Host "  [3] Set Report Theme          (auto | dark | light)" -ForegroundColor White
        Write-Host "  [4] Set Battery Deferral %    (5..80)" -ForegroundColor White
        Write-Host "  [5] Set Report Retention      (5..365)" -ForegroundColor White
        Write-Host "  [6] Set Redact Local Markdown (true | false)" -ForegroundColor White
        Write-Host "  [7] Reset All Settings to Defaults" -ForegroundColor Yellow
        Write-Host "  [0] Back to Main Menu" -ForegroundColor DarkGray
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan

        $rawSetting = Read-MenuInput -Prompt "Select a setting (0-7)"
        if ($null -eq $rawSetting) {
            return
        }
        $settingChoice = ([string]$rawSetting).Trim()
        Write-Host ""

        switch ($settingChoice) {
            "1" {
                $val = Read-MenuInput -Prompt "Enter report_format (html / md / both)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("report_format={0}" -f ([string]$val).Trim()))
                }
            }
            "2" {
                $val = Read-MenuInput -Prompt "Enter auto_open (true / false)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("auto_open={0}" -f ([string]$val).Trim()))
                }
            }
            "3" {
                $val = Read-MenuInput -Prompt "Enter theme (auto / dark / light)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("theme={0}" -f ([string]$val).Trim()))
                }
            }
            "4" {
                $val = Read-MenuInput -Prompt "Enter battery_deferral_pct (5-80)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("battery_deferral_pct={0}" -f ([string]$val).Trim()))
                }
            }
            "5" {
                $val = Read-MenuInput -Prompt "Enter retention_count (5-365)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("retention_count={0}" -f ([string]$val).Trim()))
                }
            }
            "6" {
                $val = Read-MenuInput -Prompt "Enter redact_markdown (true / false)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    Invoke-Sentinel -Arguments @("--config", "set", ("redact_markdown={0}" -f ([string]$val).Trim()))
                }
            }
            "7" {
                $confirmReset = Read-MenuInput -Prompt "Reset all settings in config.json to defaults? [y/N]"
                if ($null -ne $confirmReset -and ([string]$confirmReset).Trim().ToLowerInvariant() -in @("y", "yes")) {
                    Invoke-Sentinel -Arguments @("--config", "reset")
                } else {
                    Write-Host "Reset cancelled." -ForegroundColor DarkGray
                }
            }
            "0" {
                return
            }
            default {
                Write-Host "Invalid selection '$settingChoice'. Please enter a number from 0 to 7." -ForegroundColor Red
            }
        }
    }
}

while ($true) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "   win-sentinel - Local Windows 11 Health & Utility Menu    " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  [1] Quick Health Check                      (--run --open --force)" -ForegroundColor Green
    Write-Host "  [2] Full Hardware Check (Admin)             (UAC -> --run --force; opens report non-elevated)" -ForegroundColor Yellow
    Write-Host "  [3] Why is my laptop slow / freezing?       (--why-slow)" -ForegroundColor White
    Write-Host "  [4] Restore my safe settings                (--fix-safe)" -ForegroundColor White
    Write-Host "  [5] Reclaim safe cache space                (--clean-preview)" -ForegroundColor White
    Write-Host "  [6] Pre-Update Safety Check                 (--preflight)" -ForegroundColor White
    Write-Host "  [7] Update Baseline                         (--init)" -ForegroundColor White
    Write-Host "  [8] Export Redacted Bundle                  (--bundle)" -ForegroundColor White
    Write-Host "  [9] Open Latest Report                      (data\reports\*.html / *.md)" -ForegroundColor White
    Write-Host " [10] Settings / Preferences                  (--config)" -ForegroundColor White
    Write-Host " [11] Verify a Fix                            (--verify-fix)" -ForegroundColor Green
    Write-Host "  [0] Exit" -ForegroundColor DarkGray
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan

    $rawChoice = Read-MenuInput -Prompt "Select an option (0-11)"
    if ($null -eq $rawChoice) {
        Write-Host "Input stream closed. Exiting." -ForegroundColor DarkGray
        break
    }
    $choice = ([string]$rawChoice).Trim()
    Write-Host ""

    switch ($choice) {
        "1" {
            Write-Host "Running Quick Health Check..." -ForegroundColor Green
            $cfg = Get-SentinelConfig
            $runStartedAt = Get-Date
            if ($cfg.auto_open) {
                if ($cfg.report_format -eq "md") {
                    Invoke-Sentinel -Arguments @("--run", "--force")
                    if ($LASTEXITCODE -eq 0) {
                        Open-LatestHtmlReport -RepoRootPath $RepoRoot -OnlyNewerThan $runStartedAt -ReportFormat "md"
                    }
                } else {
                    Invoke-Sentinel -Arguments @("--run", "--open", "--force")
                }
            } else {
                Invoke-Sentinel -Arguments @("--run", "--force")
            }
        }
        "2" {
            Write-Host "Launching Full Hardware Check (Administrator)..." -ForegroundColor Yellow
            $cfg = Get-SentinelConfig
            $runStartedAt = Get-Date
            $elevatedOk = Invoke-SentinelElevated -Arguments @("--run", "--force")
            if ($elevatedOk) {
                if ($cfg.auto_open) {
                    Open-LatestHtmlReport -RepoRootPath $RepoRoot -OnlyNewerThan $runStartedAt -ReportFormat $cfg.report_format
                } else {
                    Write-Host "Auto-open is disabled (auto_open=false). Use option [9] to open the latest report." -ForegroundColor DarkGray
                }
            }
        }
        "3" {
            Write-Host "Running Why-Slow Live Diagnosis..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--why-slow")
        }
        "4" {
            Write-Host "Checking reversible safe settings against baseline..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--fix-safe")
            if (-not (Test-IsAdministrator)) {
                $elevAnswer = Read-MenuInput -Prompt "Need Administrator privileges for HKLM settings (Fast Startup / PCIe ASPM)? Re-run --fix-safe as Administrator? [y/N]"
                if ($null -ne $elevAnswer -and ([string]$elevAnswer).Trim().ToLowerInvariant() -in @("y", "yes")) {
                    [void](Invoke-SentinelElevated -Arguments @("--fix-safe"))
                }
            }
        }
        "5" {
            Write-Host "Scanning strictly allowlisted disposable caches..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--clean-preview")
        }
        "6" {
            Write-Host "Running Windows Update Pre-Flight Safety Check..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--preflight")
        }
        "7" {
            $confirmInit = Read-MenuInput -Prompt "Update baseline.json with current system state? (Prior baseline is backed up) [y/N]"
            if ($null -ne $confirmInit -and ([string]$confirmInit).Trim().ToLowerInvariant() -in @("y", "yes")) {
                Write-Host "Updating baseline..." -ForegroundColor Cyan
                Invoke-Sentinel -Arguments @("--init")
            } else {
                Write-Host "Baseline update cancelled." -ForegroundColor DarkGray
            }
        }
        "8" {
            Write-Host "Exporting redacted diagnostic ZIP bundle..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--bundle")
        }
        "9" {
            $cfg = Get-SentinelConfig
            Open-LatestHtmlReport -RepoRootPath $RepoRoot -ReportFormat $cfg.report_format
        }
        "10" {
            Show-SettingsMenu
        }
        "11" {
            Write-Host "Running Fix Verification against previous snapshot..." -ForegroundColor Cyan
            $cfg = Get-SentinelConfig
            $runStartedAt = Get-Date
            if ($cfg.auto_open) {
                if ($cfg.report_format -eq "md") {
                    Invoke-Sentinel -Arguments @("--verify-fix")
                    if ($LASTEXITCODE -eq 0) {
                        Open-LatestHtmlReport -RepoRootPath $RepoRoot -OnlyNewerThan $runStartedAt -ReportFormat "md"
                    }
                } else {
                    Invoke-Sentinel -Arguments @("--verify-fix", "--open")
                }
            } else {
                Invoke-Sentinel -Arguments @("--verify-fix")
            }
        }
        "0" {
            Write-Host "Goodbye." -ForegroundColor DarkGray
            break
        }
        default {
            Write-Host "Invalid selection '$choice'. Please enter a number from 0 to 11." -ForegroundColor Red
        }
    }

    if ($choice -eq "0") {
        break
    }

    Write-Host ""
    $pause = Read-MenuInput -Prompt "Press Enter to return to menu..."
    if ($null -eq $pause) {
        break
    }
}
