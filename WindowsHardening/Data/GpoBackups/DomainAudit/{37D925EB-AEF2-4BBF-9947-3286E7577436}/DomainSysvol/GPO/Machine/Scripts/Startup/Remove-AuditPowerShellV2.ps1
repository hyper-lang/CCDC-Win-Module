# CCDC domain auditing (row 30): remove Windows PowerShell 2.0 ONLY when it is present (GPO startup script, Windows PowerShell 5.1).
#
# Why a script: there is no policy setting that removes a Windows feature.
#
# What it does, in order:
#   1. Captures the pre-state ONCE in the protected baseline (AuditBaseline.ps1, write-once). The baseline records the real feature
#      state (installed / InstallState / mechanism) of PowerShell-V2 (Server Manager feature), MicrosoftWindowsPowerShellV2 and
#      MicrosoftWindowsPowerShellV2Root (DISM names). No baseline (or one that does not cover these features) = no change, exit 1.
#   2. Reads each feature by its own mechanism (Get-WindowsFeature for PowerShell-V2, Get-WindowsOptionalFeature for the DISM
#      names). A name the OS does not have is NOT APPLICABLE (Windows Server 2025 / Windows 11 24H2 no longer ship PowerShell 2.0).
#      An absent or already disabled feature is left alone: no command runs.
#   3. Removes a feature that IS installed with Uninstall-WindowsFeature / Disable-WindowsOptionalFeature, without -Remove (the
#      payload stays in the component store, so a reinstall needs no source media). The command result (Success / exit code /
#      RestartNeeded) is checked; a failed command is a failure (exit 1), never reported as removed. Windows PowerShell 5.1 and
#      .NET are never touched.
#   4. Reboot handling: the script never restarts the computer. When servicing reports RestartNeeded the result is recorded as
#      REBOOT-PENDING in psv2-state.json; later runs before the next boot make no further change. The removal is complete after
#      the next restart (a startup script runs at every boot, so the next boot verifies it and logs OK).
#
# Restore: run `.\Remove-AuditPowerShellV2.ps1 -Restore [-Source <path>]` elevated, with the GPO unlinked first (otherwise the next
# startup removes it again). It reinstalls ONLY a feature that was installed at capture and is absent now, checks the result,
# reports RestartNeeded (no automatic restart) and fails honestly when the feature is not available on this image or its payload
# is missing (use -Source with matching install media, for example <drive>:\sources\sxs, or a WIM source).
# Logs: %ProgramData%\CCDC\AuditGpo\psv2.log   State: %ProgramData%\CCDC\AuditGpo\psv2-state.json
[CmdletBinding()]
param(
    [switch]$Restore,
    # Install source for -Restore when the payload was removed from the component store.
    [string]$Source,
    # Test hook: define the functions only (dot-source), run nothing.
    [switch]$NoRun,
    [string]$StateRoot
)
$ErrorActionPreference = 'Continue'
$script:Here = $PSScriptRoot
if (-not $StateRoot) { $StateRoot = Join-Path $env:ProgramData 'CCDC\AuditGpo' }
$script:StateRoot = $StateRoot
$script:LogPath = Join-Path $StateRoot 'psv2.log'
$script:StatePath = Join-Path $StateRoot 'psv2-state.json'
# Removal order: Server Manager feature first (it removes the engine), then the DISM child, then the DISM root.
$script:PsV2Features = @('PowerShell-V2', 'MicrosoftWindowsPowerShellV2', 'MicrosoftWindowsPowerShellV2Root')

foreach ($support in 'AuditBaseline.ps1', 'AuditDeploymentParameters.ps1') {
    $p = Join-Path $script:Here $support
    if (Test-Path -LiteralPath $p -PathType Leaf) { . $p }
}

function Write-PsV2Log {
    param([string]$Level, [string]$Message)
    $line = '{0} {1} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        $dir = Split-Path -Path $script:LogPath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        Add-Content -LiteralPath $script:LogPath -Value $line -ErrorAction Stop
    } catch { }
    if ($Level -in 'FAIL', 'WARN') { Write-Warning $line } else { Write-Verbose $line }
}

function Get-AuditLastBootTime {
    # Seam for tests. Returns $null when it cannot be read.
    try { return (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { return $null }
}

function Read-PsV2State {
    if (-not (Test-Path -LiteralPath $script:StatePath -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $script:StatePath -Raw -ErrorAction Stop | ConvertFrom-Json) } catch { return $null }
}

function Write-PsV2State {
    param([bool]$RebootPending, [string[]]$Removed)
    $obj = [pscustomobject]@{ RebootPending = $RebootPending; RemovedAt = (Get-Date).ToString('o'); Removed = @($Removed) }
    try {
        $dir = Split-Path -Path $script:StatePath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        $obj | ConvertTo-Json | Set-Content -LiteralPath $script:StatePath -Encoding ASCII -ErrorAction Stop
    } catch { Write-PsV2Log 'WARN' "cannot write $($script:StatePath): $($_.Exception.Message)" }
}

function Invoke-AuditPowerShellV2Removal {
    # Returns @{ ExitCode; Status; Results }. Status: NA | OK | REMOVED | REBOOT-PENDING | FAIL.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    $cap = Invoke-AuditBaselineCapture -Spec $Spec -Root $baselineRoot -CapturePoint StartupScript -PostGpo
    switch ($cap.Status) {
        'Captured' { Write-PsV2Log 'INFO' "baseline captured at $($cap.Path)" }
        'Existing' {
            if ($cap.Valid -eq $false) {
                Write-PsV2Log 'FAIL' "existing baseline is NOT valid ($($cap.ValidationErrors -join '; ')); no feature was changed because the prior state could not be restored"
                return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
            }
            Write-PsV2Log 'INFO' 'baseline already captured (kept)'
        }
        default {
            Write-PsV2Log 'FAIL' "baseline capture failed, no feature was changed: $($cap.Errors -join '; ')"
            return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
        }
    }

    try { $missing = @(Get-AuditBaselineMissingItem -Root $baselineRoot -ItemId @($script:PsV2Features | ForEach-Object { "Feature:$_" })) }
    catch { Write-PsV2Log 'FAIL' "cannot read the baseline, no feature was changed: $($_.Exception.Message)"; return @{ ExitCode = 1; Status = 'FAIL'; Results = @() } }
    if ($missing.Count -gt 0) {
        Write-PsV2Log 'FAIL' "the baseline does not cover $($missing -join ', ') (captured by an older payload); no feature was changed. Recapture the baseline on this host before the first change."
        return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
    }

    # A removal already done and waiting for a restart is not repeated.
    $state = Read-PsV2State
    if ($state -and $state.RebootPending) {
        $boot = Get-AuditLastBootTime
        $removedAt = $null; try { $removedAt = [datetime]::Parse([string]$state.RemovedAt) } catch { }
        if ($boot -and $removedAt -and $boot -lt $removedAt) {
            Write-PsV2Log 'PENDING' 'PowerShell 2.0 was already removed; the computer has not restarted since. Restart to complete the removal. No further change made.'
            return @{ ExitCode = 0; Status = 'REBOOT-PENDING'; Results = @() }
        }
    }

    $results = New-Object System.Collections.ArrayList
    $failed = 0; $restart = $false; $removed = New-Object System.Collections.ArrayList; $seen = 0
    foreach ($name in $script:PsV2Features) {
        $f = $null
        try { $f = Get-BaselineFeature -Name $name }
        catch { $failed++; Write-PsV2Log 'FAIL' "cannot read feature ${name}: $($_.Exception.Message)"; [void]$results.Add(@{ Name = $name; Status = 'FAIL'; Detail = 'read failed' }); continue }
        if (-not $f.Exists) { Write-PsV2Log 'NA' "$name (feature not present on this OS image or cmdlet unavailable)"; [void]$results.Add(@{ Name = $name; Status = 'NA'; Detail = 'not present' }); continue }
        $seen++
        if (-not $f.Installed) { Write-PsV2Log 'OK' "$name already absent (InstallState $($f.InstallState)); unchanged"; [void]$results.Add(@{ Name = $name; Status = 'OK'; Detail = "absent ($($f.InstallState))" }); continue }
        $r = $null
        try { $r = Set-BaselineFeature -Name $name -Ensure Absent }
        catch { $failed++; Write-PsV2Log 'FAIL' "removal of $name failed: $($_.Exception.Message)"; [void]$results.Add(@{ Name = $name; Status = 'FAIL'; Detail = $_.Exception.Message }); continue }
        if (-not $r.Success) { $failed++; Write-PsV2Log 'FAIL' "removal of $name reported failure: $($r.Message)"; [void]$results.Add(@{ Name = $name; Status = 'FAIL'; Detail = $r.Message }); continue }
        [void]$removed.Add($name)
        if ($r.RestartNeeded) { $restart = $true }
        Write-PsV2Log 'SET' "$name removed (payload kept, restart needed: $($r.RestartNeeded))"
        [void]$results.Add(@{ Name = $name; Status = 'SET'; Detail = "restart needed: $($r.RestartNeeded)" })
    }

    if ($failed -gt 0) { return @{ ExitCode = 1; Status = 'FAIL'; Results = @($results) } }
    if ($seen -eq 0) { Write-PsV2Log 'NA' 'Windows PowerShell 2.0 is not part of this OS image; nothing to remove'; return @{ ExitCode = 0; Status = 'NA'; Results = @($results) } }
    if ($removed.Count -eq 0) {
        if ($state -and $state.RebootPending) { Write-PsV2State -RebootPending $false -Removed @($state.Removed) }
        Write-PsV2Log 'OK' 'Windows PowerShell 2.0 is not installed'
        return @{ ExitCode = 0; Status = 'OK'; Results = @($results) }
    }
    Write-PsV2State -RebootPending $restart -Removed @($removed)
    if ($restart) { Write-PsV2Log 'REBOOT-PENDING' 'Windows PowerShell 2.0 removed; a restart is required to complete it (the script never restarts the computer)'; return @{ ExitCode = 0; Status = 'REBOOT-PENDING'; Results = @($results) } }
    Write-PsV2Log 'OK' 'Windows PowerShell 2.0 removed, no restart required'
    return @{ ExitCode = 0; Status = 'REMOVED'; Results = @($results) }
}

function Invoke-AuditPowerShellV2Restore {
    # Reinstalls only a feature that was installed at capture. Returns @{ ExitCode; RestartNeeded; Results }.
    param([Parameter(Mandatory = $true)][hashtable]$Spec, [string]$FeatureSource)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    $ids = @($script:PsV2Features | ForEach-Object { "Feature:$_" })
    try { $res = Restore-AuditBaseline -Spec $Spec -Root $baselineRoot -Kind 'Feature' -ItemId $ids -FeatureSource $FeatureSource }
    catch {
        Write-PsV2Log 'FAIL' "restore refused, no feature changed: $($_.Exception.Message)"
        return @{ ExitCode = 1; RestartNeeded = $false; Results = @() }
    }
    foreach ($r in $res.Results) {
        if ($r.Ok) { Write-PsV2Log 'RESTORED' "$($r.Id) $($r.Note)" }
        else { Write-PsV2Log 'FAIL' "restore of $($r.Id) failed: $($r.Error)" }
    }
    if ($res.RestartNeeded) { Write-PsV2Log 'REBOOT-PENDING' 'a restart is required to complete the feature restore (never done automatically)' }
    if (-not $res.Failed) { Write-PsV2State -RebootPending $false -Removed @() }
    Write-PsV2Log 'INFO' "restore done: restored=$($res.Restored) failed=$($res.Failed)"
    $code = 0; if ($res.Failed -gt 0) { $code = 1 }
    return @{ ExitCode = $code; RestartNeeded = [bool]$res.RestartNeeded; Results = @($res.Results) }
}

if (-not $NoRun) {
    $exitCode = 1
    try {
        if (-not (Get-Command -Name Invoke-AuditBaselineCapture -ErrorAction SilentlyContinue)) { throw 'AuditBaseline.ps1 not found next to the script.' }
        $specPath = $null
        foreach ($c in @((Join-Path $script:Here 'AuditGpoSpec.psd1'), (Join-Path (Split-Path -Path $script:Here -Parent) 'AuditGpoSpec.psd1'))) {
            if (Test-Path -LiteralPath $c -PathType Leaf) { $specPath = $c; break }
        }
        if (-not $specPath) { throw 'AuditGpoSpec.psd1 not found next to the script.' }
        $spec = Import-PowerShellDataFile -LiteralPath $specPath
        if ($Restore) { $out = Invoke-AuditPowerShellV2Restore -Spec $spec -FeatureSource $Source } else { $out = Invoke-AuditPowerShellV2Removal -Spec $spec }
        $exitCode = $out.ExitCode
    } catch {
        Write-PsV2Log 'FAIL' "unexpected error: $($_.Exception.Message)"
    }
    exit $exitCode
}
