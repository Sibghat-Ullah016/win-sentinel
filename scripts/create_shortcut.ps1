<#
.SYNOPSIS
    Create a 1-click "Win Sentinel.lnk" Desktop (and optional Start Menu) shortcut.

.EXAMPLE
    .\scripts\create_shortcut.ps1 -WhatIf

.EXAMPLE
    .\scripts\create_shortcut.ps1 -StartMenu
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$StartMenu
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$MenuScript = Join-Path $RepoRoot "scripts\win_sentinel_menu.ps1"

if (-not (Test-Path -LiteralPath $MenuScript)) {
    throw "Menu script not found at '$MenuScript'."
}

$Targets = @(
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "Win Sentinel.lnk")
)
if ($StartMenu) {
    $ProgramsDir = [Environment]::GetFolderPath("Programs")
    $Targets += (Join-Path $ProgramsDir "Win Sentinel.lnk")
}

$PsExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$MenuScript`""

foreach ($ShortcutPath in $Targets) {
    Write-Output "Shortcut Path : $ShortcutPath"
    Write-Output "Target        : `"$PsExe`" $Arguments"
    Write-Output "Working Dir   : $RepoRoot"

    if ($PSCmdlet.ShouldProcess($ShortcutPath, "Create Win Sentinel shortcut")) {
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath = $PsExe
        $Shortcut.Arguments = $Arguments
        $Shortcut.WorkingDirectory = $RepoRoot
        $Shortcut.Description = "win-sentinel - Local Windows 11 Health & Utility Menu"
        $Shortcut.Save()
        Write-Output "Created shortcut: $ShortcutPath"
    }
}
