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
    $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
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
        Start-Process -FilePath $psExe -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded) -WorkingDirectory $RepoRoot -Verb RunAs -Wait
    } catch {
        Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

while ($true) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "   win-sentinel - Local Windows 11 Health & Utility Menu    " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  [1] Quick Health Check                      (--run --open --force)" -ForegroundColor Green
    Write-Host "  [2] Full Hardware Check (Admin)             (UAC -> --run --open --force)" -ForegroundColor Yellow
    Write-Host "  [3] Why is my laptop slow / freezing?       (--why-slow)" -ForegroundColor White
    Write-Host "  [4] Restore my safe settings                (--fix-safe)" -ForegroundColor White
    Write-Host "  [5] Reclaim safe cache space                (--clean-preview)" -ForegroundColor White
    Write-Host "  [6] Pre-Update Safety Check                 (--preflight)" -ForegroundColor White
    Write-Host "  [7] Update Baseline                         (--init)" -ForegroundColor White
    Write-Host "  [8] Export Redacted Bundle                  (--bundle)" -ForegroundColor White
    Write-Host "  [9] Open Latest HTML Report                 (data\reports\*.html)" -ForegroundColor White
    Write-Host "  [0] Exit" -ForegroundColor DarkGray
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan

    $rawChoice = Read-MenuInput -Prompt "Select an option (0-9)"
    if ($null -eq $rawChoice) {
        Write-Host "Input stream closed. Exiting." -ForegroundColor DarkGray
        break
    }
    $choice = ([string]$rawChoice).Trim()
    Write-Host ""

    switch ($choice) {
        "1" {
            Write-Host "Running Quick Health Check..." -ForegroundColor Green
            Invoke-Sentinel -Arguments @("--run", "--open", "--force")
        }
        "2" {
            Write-Host "Launching Full Hardware Check (Administrator)..." -ForegroundColor Yellow
            Invoke-SentinelElevated -Arguments @("--run", "--open", "--force")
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
                    Invoke-SentinelElevated -Arguments @("--fix-safe")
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
            $reportsDir = Join-Path $RepoRoot "data\reports"
            if (Test-Path -LiteralPath $reportsDir) {
                $latestHtml = Get-ChildItem -LiteralPath $reportsDir -Filter "*.html" -File -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending |
                    Select-Object -First 1
                if ($null -ne $latestHtml) {
                    Write-Host "Opening latest HTML report: $($latestHtml.FullName)" -ForegroundColor Green
                    Start-Process -FilePath $latestHtml.FullName
                } else {
                    Write-Host "No HTML reports found in '$reportsDir'. Run option [1] or [2] first." -ForegroundColor Yellow
                }
            } else {
                Write-Host "Reports directory '$reportsDir' does not exist yet. Run option [1] or [2] first." -ForegroundColor Yellow
            }
        }
        "0" {
            Write-Host "Goodbye." -ForegroundColor DarkGray
            break
        }
        default {
            Write-Host "Invalid selection '$choice'. Please enter a number from 0 to 9." -ForegroundColor Red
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
