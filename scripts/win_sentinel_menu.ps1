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

function Invoke-Sentinel {
    param([string[]]$Arguments)
    Push-Location $RepoRoot
    try {
        & $PythonExe -m src.main @Arguments
    } finally {
        Pop-Location
    }
}

while ($true) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "   win-sentinel - Local Windows 11 Health & Utility Menu    " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  [1] Quick Health Check                      (--run --open)" -ForegroundColor Green
    Write-Host "  [2] Full Hardware Check (Admin)             (UAC -> --run --open)" -ForegroundColor Yellow
    Write-Host "  [3] Why is my laptop slow / freezing?       (--why-slow)" -ForegroundColor White
    Write-Host "  [4] Restore my safe settings                (--fix-safe)" -ForegroundColor White
    Write-Host "  [5] Reclaim safe cache space                (--clean-preview)" -ForegroundColor White
    Write-Host "  [6] Pre-Update Safety Check                 (--preflight)" -ForegroundColor White
    Write-Host "  [0] Exit" -ForegroundColor DarkGray
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan

    $choice = Read-Host "Select an option (0-6)"
    Write-Host ""

    switch ($choice.Trim()) {
        "1" {
            Write-Host "Running Quick Health Check..." -ForegroundColor Green
            Invoke-Sentinel -Arguments @("--run", "--open")
        }
        "2" {
            Write-Host "Launching Full Hardware Check (Administrator)..." -ForegroundColor Yellow
            $argLine = "-m src.main --run --open"
            try {
                Start-Process -FilePath $PythonExe -ArgumentList $argLine -WorkingDirectory $RepoRoot -Verb RunAs -Wait
            } catch {
                Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        "3" {
            Write-Host "Running Why-Slow Live Diagnosis..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--why-slow")
        }
        "4" {
            Write-Host "Checking reversible safe settings against baseline..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--fix-safe")
        }
        "5" {
            Write-Host "Scanning strictly allowlisted disposable caches..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--clean-preview")
        }
        "6" {
            Write-Host "Running Windows Update Pre-Flight Safety Check..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--preflight")
        }
        "0" {
            Write-Host "Goodbye." -ForegroundColor DarkGray
            break
        }
        default {
            Write-Host "Invalid selection '$choice'. Please enter a number from 0 to 6." -ForegroundColor Red
        }
    }

    if ($choice.Trim() -eq "0") {
        break
    }

    Write-Host ""
    [void](Read-Host "Press Enter to return to menu...")
}
