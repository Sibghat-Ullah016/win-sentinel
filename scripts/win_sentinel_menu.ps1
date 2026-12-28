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
        report_format        = "both"
        auto_open            = $true
        theme                = "auto"
        battery_deferral_pct = 20
        retention_count      = 30
        redact_markdown      = $true
    }
    Push-Location $RepoRoot
    try {
        $configShowArgs = @("--config", "show")
        $outputLines = & $PythonExe -m src.main @configShowArgs 2>$null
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
            } elseif ($text -match '^\s*theme\s*=\s*(\S+)') {
                $th = $Matches[1].Trim().ToLowerInvariant()
                if ($th -in @("auto", "dark", "light")) {
                    $cfg.theme = $th
                }
            } elseif ($text -match '^\s*battery_deferral_pct\s*=\s*(\d+)') {
                $cfg.battery_deferral_pct = [int]$Matches[1]
            } elseif ($text -match '^\s*retention_count\s*=\s*(\d+)') {
                $cfg.retention_count = [int]$Matches[1]
            } elseif ($text -match '^\s*redact_markdown\s*=\s*(\S+)') {
                $flag = $Matches[1].Trim().ToLowerInvariant()
                if ($flag -eq "false") {
                    $cfg.redact_markdown = $false
                } elseif ($flag -eq "true") {
                    $cfg.redact_markdown = $true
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

function Format-ReportFormatLabel {
    param([string]$Value)
    switch (([string]$Value).Trim().ToLowerInvariant()) {
        "html" { return "Web Page" }
        "md" { return "Text" }
        "both" { return "Both" }
        default { return "Both" }
    }
}

function Format-OnOffLabel {
    param([bool]$Value)
    if ($Value) { return "On" }
    return "Off"
}

function Format-ThemeLabel {
    param([string]$Value)
    switch (([string]$Value).Trim().ToLowerInvariant()) {
        "auto" { return "Auto" }
        "dark" { return "Dark" }
        "light" { return "Light" }
        default { return "Auto" }
    }
}

function ConvertTo-ReportFormatValue {
    param([string]$RawInput)
    if ([string]::IsNullOrWhiteSpace($RawInput)) {
        return $null
    }
    $norm = $RawInput.Trim().ToLowerInvariant()
    switch ($norm) {
        { $_ -in @("web", "webpage", "web page", "html", "1") } { return "html" }
        { $_ -in @("text", "md", "2") } { return "md" }
        { $_ -in @("both", "3") } { return "both" }
        default { return $null }
    }
}

function ConvertTo-BoolConfigValue {
    param([string]$RawInput)
    if ([string]::IsNullOrWhiteSpace($RawInput)) {
        return $null
    }
    $norm = $RawInput.Trim().ToLowerInvariant()
    switch ($norm) {
        { $_ -in @("on", "y", "yes", "true", "1") } { return "true" }
        { $_ -in @("off", "n", "no", "false", "0") } { return "false" }
        default { return $null }
    }
}

function ConvertTo-ThemeValue {
    param([string]$RawInput)
    if ([string]::IsNullOrWhiteSpace($RawInput)) {
        return $null
    }
    $norm = $RawInput.Trim().ToLowerInvariant()
    switch ($norm) {
        { $_ -in @("auto", "1") } { return "auto" }
        { $_ -in @("dark", "2") } { return "dark" }
        { $_ -in @("light", "3") } { return "light" }
        default { return $null }
    }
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

function Test-ValidCheckpointName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) {
        return $false
    }
    return ($Name -cmatch '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$')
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

function Invoke-SentinelListCheckpointsJson {
    Push-Location $RepoRoot
    try {
        $listArgs = @("--list-checkpoints", "--json")
        $rawLines = & $PythonExe -m src.main @listArgs 2>$null
        $rc = $LASTEXITCODE
        $outArr = @()
        if ($null -ne $rawLines) {
            $outArr = @($rawLines)
        }
        return @{ ExitCode = $rc; Output = $outArr }
    } finally {
        Pop-Location
    }
}

function Get-SavedCheckpoints {
    try {
        $res = Invoke-SentinelListCheckpointsJson
    } catch {
        return @{ Ok = $false; Checkpoints = @(); Error = "Could not load saved checkpoints." }
    }
    if ($null -eq $res -or $res.ExitCode -ne 0) {
        return @{ Ok = $false; Checkpoints = @(); Error = "Could not load saved checkpoints." }
    }
    $outLines = @()
    if ($null -ne $res.Output) {
        $outLines = @($res.Output | Where-Object { $null -ne $_ })
    }
    $jsonText = ($outLines | ForEach-Object { [string]$_ }) -join "`n"
    if ([string]::IsNullOrWhiteSpace($jsonText)) {
        return @{ Ok = $false; Checkpoints = @(); Error = "Saved checkpoints output was empty." }
    }
    try {
        $parsed = $jsonText | ConvertFrom-Json
    } catch {
        return @{ Ok = $false; Checkpoints = @(); Error = "Could not parse saved checkpoints list." }
    }
    if ($null -eq $parsed -or $null -eq $parsed.PSObject.Properties["checkpoints"] -or $null -eq $parsed.checkpoints) {
        return @{ Ok = $false; Checkpoints = @(); Error = "Saved checkpoints response was malformed." }
    }
    $items = @($parsed.checkpoints | Where-Object { $null -ne $_ })
    if ($items.Count -gt 1) {
        $items = @(
            $items | Sort-Object -Descending -Property @{
                Expression = {
                    if ($null -ne $_.saved_at -and -not [string]::IsNullOrWhiteSpace([string]$_.saved_at)) {
                        [string]$_.saved_at
                    } elseif ($null -ne $_.collected_at -and -not [string]::IsNullOrWhiteSpace([string]$_.collected_at)) {
                        [string]$_.collected_at
                    } else {
                        ""
                    }
                }
            }
        )
    }
    return @{ Ok = $true; Checkpoints = $items; Error = "" }
}

function Invoke-SaveCheckpointMenu {
    $rawCp = Read-MenuInput -Prompt "Enter checkpoint name (press Enter for automatic timestamp)"
    if ($null -eq $rawCp) {
        Write-Host "Checkpoint save cancelled." -ForegroundColor DarkGray
        return
    }
    $cpName = ([string]$rawCp).Trim()
    if ([string]::IsNullOrWhiteSpace($cpName)) {
        $cpName = "cp_{0}" -f (Get-Date -Format "yyyyMMdd_HHmmss")
    }
    if (-not (Test-ValidCheckpointName -Name $cpName)) {
        Write-Host "Invalid checkpoint name '$cpName'. Start with a letter or digit and use only letters, digits, '_' or '-' (max 48 chars)." -ForegroundColor Red
        return
    }
    Write-Host "Saving named checkpoint '$cpName'..." -ForegroundColor Cyan
    Invoke-Sentinel -Arguments @("--checkpoint", $cpName)
}

function Invoke-CompareCheckpointMenu {
    $listResult = Get-SavedCheckpoints
    if (-not $listResult.Ok) {
        Write-Host $listResult.Error -ForegroundColor Red
        return
    }
    $checkpoints = @()
    if ($null -ne $listResult.Checkpoints) {
        $checkpoints = @($listResult.Checkpoints | Where-Object { $null -ne $_ })
    }
    if ($checkpoints.Count -eq 0) {
        Write-Host "No saved checkpoints yet. Use option [12] first." -ForegroundColor Yellow
        return
    }
    Write-Host "Saved checkpoints:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $checkpoints.Count; $i++) {
        $cp = $checkpoints[$i]
        $entryName = if ($null -ne $cp.name) { [string]$cp.name } else { "" }
        $entryTs = if ($null -ne $cp.saved_at -and -not [string]::IsNullOrWhiteSpace([string]$cp.saved_at)) {
            [string]$cp.saved_at
        } elseif ($null -ne $cp.collected_at -and -not [string]::IsNullOrWhiteSpace([string]$cp.collected_at)) {
            [string]$cp.collected_at
        } else {
            "unknown"
        }
        $latestTag = if ($i -eq 0) { " (latest)" } else { "" }
        $corruptTag = if ($null -ne $cp.PSObject.Properties["valid"] -and $cp.valid -eq $false) { " [corrupt]" } else { "" }
        Write-Host ("  [{0}] {1}  ({2}){3}{4}" -f ($i + 1), $entryName, $entryTs, $latestTag, $corruptTag) -ForegroundColor White
    }
    $rawPick = Read-MenuInput -Prompt ("Select checkpoint number (1-{0}, Enter for [1] latest)" -f $checkpoints.Count)
    if ($null -eq $rawPick) {
        Write-Host "Checkpoint comparison cancelled." -ForegroundColor DarkGray
        return
    }
    $pickText = ([string]$rawPick).Trim()
    $parsedNum = 0
    if ([string]::IsNullOrWhiteSpace($pickText)) {
        $selectedIndex = 1
    } elseif ($pickText -match '^\d+$' -and [int]::TryParse($pickText, [ref]$parsedNum) -and $parsedNum -ge 1 -and $parsedNum -le $checkpoints.Count) {
        $selectedIndex = $parsedNum
    } else {
        Write-Host "Invalid selection '$pickText'. Enter a number from 1 to $($checkpoints.Count)." -ForegroundColor Red
        return
    }
    $selectedCp = $checkpoints[$selectedIndex - 1]
    $cpName = if ($null -ne $selectedCp.name) { ([string]$selectedCp.name).Trim() } else { "" }
    if (-not (Test-ValidCheckpointName -Name $cpName)) {
        Write-Host "Invalid checkpoint name '$cpName'. Start with a letter or digit and use only letters, digits, '_' or '-' (max 48 chars)." -ForegroundColor Red
        return
    }
    Write-Host "Comparing current PC state against checkpoint '$cpName'..." -ForegroundColor Cyan
    $cfg = Get-SentinelConfig
    $runStartedAt = Get-Date
    if ($cfg.auto_open) {
        if ($cfg.report_format -eq "md") {
            Invoke-Sentinel -Arguments @("--compare-checkpoint", $cpName)
            if ($LASTEXITCODE -eq 0) {
                Open-LatestHtmlReport -RepoRootPath $RepoRoot -OnlyNewerThan $runStartedAt -ReportFormat "md"
            }
        } else {
            Invoke-Sentinel -Arguments @("--compare-checkpoint", $cpName, "--open")
        }
    } else {
        Invoke-Sentinel -Arguments @("--compare-checkpoint", $cpName)
    }
}

function Invoke-SentinelElevated {
    param([string[]]$Arguments)
    $system32Dir = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
    $psExe = Join-Path $system32Dir "WindowsPowerShell\v1.0\powershell.exe"
    $escapedRoot = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($RepoRoot)
    $escapedPy = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($PythonExe)
    $escapedArgs = ($Arguments | ForEach-Object { "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($_) + "'" }) -join ", "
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
        $cfg = Get-SentinelConfig
        $fmtDisplay = Format-ReportFormatLabel -Value $cfg.report_format
        $autoOpenDisplay = Format-OnOffLabel -Value ([bool]$cfg.auto_open)
        $themeDisplay = Format-ThemeLabel -Value $cfg.theme
        $redactDisplay = Format-OnOffLabel -Value ([bool]$cfg.redact_markdown)

        Write-Host ""
        Write-Host "==================================================================" -ForegroundColor Cyan
        Write-Host "   win-sentinel - Settings" -ForegroundColor Cyan
        Write-Host "==================================================================" -ForegroundColor Cyan
        Write-Host "  Current Settings:" -ForegroundColor DarkCyan
        Write-Host ("   Report File Type          : {0}" -f $fmtDisplay) -ForegroundColor White
        Write-Host ("   Open Report Automatically : {0}" -f $autoOpenDisplay) -ForegroundColor White
        Write-Host ("   Color Theme               : {0}" -f $themeDisplay) -ForegroundColor White
        Write-Host ("   Skip Auto-Scan Under %    : {0}%" -f $cfg.battery_deferral_pct) -ForegroundColor White
        Write-Host ("   Keep Last N Reports       : {0}" -f $cfg.retention_count) -ForegroundColor White
        Write-Host ("   Hide Private Info in Text : {0}" -f $redactDisplay) -ForegroundColor White
        Write-Host "------------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host "  [1] Report File Type          (Web Page / Text / Both)" -ForegroundColor White
        Write-Host "  [2] Open Report Automatically (On / Off)" -ForegroundColor White
        Write-Host "  [3] Color Theme               (Auto / Dark / Light)" -ForegroundColor White
        Write-Host "  [4] Skip Auto-Scan Under %    (5% - 80% battery)" -ForegroundColor White
        Write-Host "  [5] Keep Last N Reports       (5 - 365)" -ForegroundColor White
        Write-Host "  [6] Hide Private Info in Text (On / Off)" -ForegroundColor White
        Write-Host "  [7] Reset All Settings to Default" -ForegroundColor Yellow
        Write-Host "  [0] Back to Main Menu" -ForegroundColor DarkGray
        Write-Host "------------------------------------------------------------------" -ForegroundColor DarkCyan

        $rawSetting = Read-MenuInput -Prompt "Select a setting (0-7)"
        if ($null -eq $rawSetting) {
            return
        }
        $settingChoice = ([string]$rawSetting).Trim()
        Write-Host ""

        switch ($settingChoice) {
            "1" {
                $val = Read-MenuInput -Prompt "Choose report file type: [1] Web Page, [2] Text, [3] Both"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $mapped = ConvertTo-ReportFormatValue -RawInput ([string]$val)
                    if ($null -ne $mapped) {
                        Invoke-Sentinel -Arguments @("--config", "set", ("report_format={0}" -f $mapped))
                    } else {
                        Write-Host "Unrecognized choice '$val'. Enter Web Page, Text, Both (or 1, 2, 3)." -ForegroundColor Red
                    }
                }
            }
            "2" {
                $val = Read-MenuInput -Prompt "Open report automatically after a scan? (On / Off)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $mapped = ConvertTo-BoolConfigValue -RawInput ([string]$val)
                    if ($null -ne $mapped) {
                        Invoke-Sentinel -Arguments @("--config", "set", ("auto_open={0}" -f $mapped))
                    } else {
                        Write-Host "Unrecognized choice '$val'. Enter On or Off." -ForegroundColor Red
                    }
                }
            }
            "3" {
                $val = Read-MenuInput -Prompt "Choose color theme: [1] Auto, [2] Dark, [3] Light"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $mapped = ConvertTo-ThemeValue -RawInput ([string]$val)
                    if ($null -ne $mapped) {
                        Invoke-Sentinel -Arguments @("--config", "set", ("theme={0}" -f $mapped))
                    } else {
                        Write-Host "Unrecognized choice '$val'. Enter Auto, Dark, Light (or 1, 2, 3)." -ForegroundColor Red
                    }
                }
            }
            "4" {
                $val = Read-MenuInput -Prompt "Skip automatic scans when battery is under what %? (5 - 80)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $cleaned = ([string]$val).Trim().TrimEnd('%').Trim()
                    if ($cleaned -match '^\d+$') {
                        Invoke-Sentinel -Arguments @("--config", "set", ("battery_deferral_pct={0}" -f $cleaned))
                    } else {
                        Write-Host "Invalid battery percentage '$val'. Enter a whole number between 5 and 80." -ForegroundColor Red
                    }
                }
            }
            "5" {
                $val = Read-MenuInput -Prompt "How many recent reports should be kept? (5 - 365)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $cleaned = ([string]$val).Trim()
                    if ($cleaned -match '^\d+$') {
                        Invoke-Sentinel -Arguments @("--config", "set", ("retention_count={0}" -f $cleaned))
                    } else {
                        Write-Host "Invalid report count '$val'. Enter a whole number between 5 and 365." -ForegroundColor Red
                    }
                }
            }
            "6" {
                $val = Read-MenuInput -Prompt "Hide private info (username, PC name, IPs) in saved text reports? (On / Off)"
                if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                    $mapped = ConvertTo-BoolConfigValue -RawInput ([string]$val)
                    if ($null -ne $mapped) {
                        Invoke-Sentinel -Arguments @("--config", "set", ("redact_markdown={0}" -f $mapped))
                    } else {
                        Write-Host "Unrecognized choice '$val'. Enter On or Off." -ForegroundColor Red
                    }
                }
            }
            "7" {
                $confirmReset = Read-MenuInput -Prompt "Reset all settings back to default? [y/N]"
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
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "   win-sentinel - Local Windows 11 Health & Utility Menu" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  Health & Checks:" -ForegroundColor DarkCyan
    Write-Host "   [1] Quick Health Check          Fast everyday PC scan" -ForegroundColor Green
    Write-Host "   [2] Full Hardware Check (Admin) Adds SSD wear, TPM & Secure Boot" -ForegroundColor Yellow
    Write-Host "   [3] Why Is My Laptop Slow?      Finds heavy apps & bottlenecks" -ForegroundColor White
    Write-Host "   [4] Check If a Fix Worked       Compares with your last scan" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Maintenance & Safety:" -ForegroundColor DarkCyan
    Write-Host "   [5] Check Safe Cache to Clean   Preview only, deletes nothing" -ForegroundColor White
    Write-Host "   [6] Pre-Update Safety Check     Checks space & readiness first" -ForegroundColor White
    Write-Host "   [7] Restore Safe Settings       Fixes common Windows drift" -ForegroundColor White
    Write-Host "   [8] Save Current PC as Normal   Updates your normal baseline" -ForegroundColor White
    Write-Host ""
    Write-Host "  Reports & Settings:" -ForegroundColor DarkCyan
    Write-Host "   [9] Open Latest Report          View your last saved report" -ForegroundColor White
    Write-Host "  [10] Create Shareable Report     Hides private info for AI/support" -ForegroundColor White
    Write-Host "  [11] Settings                    Format, theme, auto-open & privacy" -ForegroundColor White
    Write-Host "  [12] Save Named Checkpoint       Saves a named snapshot before changes" -ForegroundColor White
    Write-Host "  [13] Compare Against Checkpoint  Checks changes since a saved checkpoint" -ForegroundColor White
    Write-Host "   [0] Exit" -ForegroundColor DarkGray
    Write-Host "------------------------------------------------------------------" -ForegroundColor DarkCyan

    $rawChoice = Read-MenuInput -Prompt "Select an option (0-13)"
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
                    Write-Host "Auto-open is turned Off. Use option [9] to open the latest report." -ForegroundColor DarkGray
                }
            }
        }
        "3" {
            Write-Host "Checking what is slowing down your PC..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--why-slow")
        }
        "4" {
            Write-Host "Checking if your fix worked (comparing with your last scan)..." -ForegroundColor Cyan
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
        "5" {
            Write-Host "Scanning safe temporary caches (preview only)..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--clean-preview")
        }
        "6" {
            Write-Host "Running Pre-Update Safety Check..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--preflight")
        }
        "7" {
            Write-Host "Checking safe Windows settings against your normal baseline..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--fix-safe")
            if (-not (Test-IsAdministrator)) {
                $elevAnswer = Read-MenuInput -Prompt "Need Administrator privileges for system-wide settings (Fast Startup / PCIe ASPM)? Re-run as Administrator? [y/N]"
                if ($null -ne $elevAnswer -and ([string]$elevAnswer).Trim().ToLowerInvariant() -in @("y", "yes")) {
                    [void](Invoke-SentinelElevated -Arguments @("--fix-safe"))
                }
            }
        }
        "8" {
            $confirmInit = Read-MenuInput -Prompt "Save current PC state as your new normal baseline? (Previous baseline is backed up) [y/N]"
            if ($null -ne $confirmInit -and ([string]$confirmInit).Trim().ToLowerInvariant() -in @("y", "yes")) {
                Write-Host "Saving current PC state as normal..." -ForegroundColor Cyan
                Invoke-Sentinel -Arguments @("--init")
            } else {
                Write-Host "Baseline update cancelled." -ForegroundColor DarkGray
            }
        }
        "9" {
            $cfg = Get-SentinelConfig
            Open-LatestHtmlReport -RepoRootPath $RepoRoot -ReportFormat $cfg.report_format
        }
        "10" {
            Write-Host "Creating redacted shareable report ZIP..." -ForegroundColor Cyan
            Invoke-Sentinel -Arguments @("--bundle")
        }
        "11" {
            Show-SettingsMenu
        }
        "12" {
            Invoke-SaveCheckpointMenu
        }
        "13" {
            Invoke-CompareCheckpointMenu
        }
        "0" {
            Write-Host "Goodbye." -ForegroundColor DarkGray
            break
        }
        default {
            Write-Host "Invalid selection '$choice'. Please enter a number from 0 to 13." -ForegroundColor Red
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
