# CCDC domain auditing (row 43): SMB signing/encryption COMPATIBILITY AUDIT flags (GPO startup script, Windows PowerShell 5.1).
#
# These four properties only LOG events for peers that do not support signing/encryption; they never enforce anything:
#   server side (Get/Set-SmbServerConfiguration): AuditClientDoesNotSupportSigning, AuditClientDoesNotSupportEncryption
#   client side (Get/Set-SmbClientConfiguration): AuditServerDoesNotSupportSigning, AuditServerDoesNotSupportEncryption
# Events: SMBServer/Audit 3021 and 3022, SMBClient/Audit 31998 and 31999. This script never touches RequireSecuritySignature,
# EnableSecuritySignature, EncryptData, RejectUnencryptedAccess, SMB1 or any Reset-Smb* command. Enforcement is a separate change.
#
# Supported builds only: Windows Server 2025 / Windows 11 24H2 and later (build 26100+). Windows Server 2016/2019/2022 do not have
# the properties: the result is NOT APPLICABLE (logged and recorded in smb-audit-state.json), nothing is changed, exit 0.
#
# Order: (1) capture the prior values in the protected baseline (write-once; no baseline or a baseline that does not cover the SMB
# items = no change, exit 1); (2) gate on the build and on the properties being exposed; (3) for each property already $true do
# nothing (existing value preserved), otherwise set ONLY that property to $true, with a read-back check. A failed command is a
# failure (exit 1) and the next startup retries. Channel sizing of Microsoft-Windows-SMBServer/Audit stays in Set-AuditEventChannels.ps1.
#
# Restore: `.\Set-AuditSmbCompatibilityAudit.ps1 -Restore` elevated, with the GPO unlinked first. Each property is returned to its
# captured value one by one (only when it differs; a property the build did not expose is never touched).
# Logs: %ProgramData%\CCDC\AuditGpo\smb-audit.log   State: %ProgramData%\CCDC\AuditGpo\smb-audit-state.json
[CmdletBinding()]
param(
    [switch]$Restore,
    # Test hook: define the functions only (dot-source), run nothing.
    [switch]$NoRun,
    [string]$StateRoot
)
$ErrorActionPreference = 'Continue'
$script:Here = $PSScriptRoot
if (-not $StateRoot) { $StateRoot = Join-Path $env:ProgramData 'CCDC\AuditGpo' }
$script:StateRoot = $StateRoot
$script:LogPath = Join-Path $StateRoot 'smb-audit.log'
$script:StatePath = Join-Path $StateRoot 'smb-audit-state.json'
$script:MinBuild = 26100
$script:SmbSides = @(
    @{ Side = 'Server'; Properties = @('AuditClientDoesNotSupportSigning', 'AuditClientDoesNotSupportEncryption') }
    @{ Side = 'Client'; Properties = @('AuditServerDoesNotSupportSigning', 'AuditServerDoesNotSupportEncryption') }
)

foreach ($support in 'AuditBaseline.ps1', 'AuditDeploymentParameters.ps1') {
    $p = Join-Path $script:Here $support
    if (Test-Path -LiteralPath $p -PathType Leaf) { . $p }
}

function Write-SmbAuditLog {
    param([string]$Level, [string]$Message)
    $line = '{0} {1} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        $dir = Split-Path -Path $script:LogPath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        Add-Content -LiteralPath $script:LogPath -Value $line -ErrorAction Stop
    } catch { }
    if ($Level -in 'FAIL', 'WARN') { Write-Warning $line } else { Write-Verbose $line }
}

function Get-AuditOsBuild {
    # Seam for tests. Returns @{ Build = <int>; Caption = <string> }; throws when the OS cannot be read.
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    return @{ Build = [int]$os.BuildNumber; Caption = [string]$os.Caption }
}

function Write-SmbAuditState {
    param([string]$Status, [string]$Detail)
    $obj = [pscustomobject]@{ Status = $Status; Detail = $Detail; Utc = [datetime]::UtcNow.ToString('o') }
    try {
        $dir = Split-Path -Path $script:StatePath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        $obj | ConvertTo-Json | Set-Content -LiteralPath $script:StatePath -Encoding ASCII -ErrorAction Stop
    } catch { Write-SmbAuditLog 'WARN' "cannot write $($script:StatePath): $($_.Exception.Message)" }
}

function Invoke-AuditSmbCompatibilityConfiguration {
    # Returns @{ ExitCode; Status; Results }. Status: NA | OK | SET | FAIL.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    $cap = Invoke-AuditBaselineCapture -Spec $Spec -Root $baselineRoot -CapturePoint StartupScript -PostGpo
    switch ($cap.Status) {
        'Captured' { Write-SmbAuditLog 'INFO' "baseline captured at $($cap.Path)" }
        'Existing' {
            if ($cap.Valid -eq $false) {
                Write-SmbAuditLog 'FAIL' "existing baseline is NOT valid ($($cap.ValidationErrors -join '; ')); no SMB property was changed because the prior values could not be restored"
                return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
            }
            Write-SmbAuditLog 'INFO' 'baseline already captured (kept)'
        }
        default {
            Write-SmbAuditLog 'FAIL' "baseline capture failed, nothing was changed: $($cap.Errors -join '; ')"
            return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
        }
    }
    try { $missing = @(Get-AuditBaselineMissingItem -Root $baselineRoot -ItemId @('SmbAudit:Server', 'SmbAudit:Client')) }
    catch { Write-SmbAuditLog 'FAIL' "cannot read the baseline, nothing was changed: $($_.Exception.Message)"; return @{ ExitCode = 1; Status = 'FAIL'; Results = @() } }
    if ($missing.Count -gt 0) {
        Write-SmbAuditLog 'FAIL' "the baseline does not cover $($missing -join ', ') (captured by an older payload); nothing was changed. Recapture the baseline on this host before the first change."
        return @{ ExitCode = 1; Status = 'FAIL'; Results = @() }
    }

    $os = $null
    try { $os = Get-AuditOsBuild }
    catch { Write-SmbAuditLog 'FAIL' "cannot determine the OS build, nothing was changed: $($_.Exception.Message)"; return @{ ExitCode = 1; Status = 'FAIL'; Results = @() } }
    if ($os.Build -lt $script:MinBuild) {
        $msg = "build $($os.Build) ($($os.Caption)) is older than $($script:MinBuild) (Windows Server 2025 / Windows 11 24H2): the SMB signing/encryption compatibility audit properties are not supported; nothing changed"
        Write-SmbAuditLog 'NA' $msg
        Write-SmbAuditState -Status 'NotApplicable' -Detail $msg
        return @{ ExitCode = 0; Status = 'NA'; Results = @(@{ Name = 'SMB compatibility audit'; Status = 'NA'; Detail = $msg }) }
    }

    $results = New-Object System.Collections.ArrayList
    $failed = 0; $changed = 0
    foreach ($side in $script:SmbSides) {
        $cfg = $null
        try { $cfg = Get-BaselineSmbConfig -Side $side.Side -Properties @($side.Properties) }
        catch { $failed++; Write-SmbAuditLog 'FAIL' "cannot read the SMB $($side.Side) configuration: $($_.Exception.Message)"; [void]$results.Add(@{ Name = $side.Side; Status = 'FAIL'; Detail = 'read failed' }); continue }
        if (-not $cfg.Exists) { $failed++; Write-SmbAuditLog 'FAIL' "Get-Smb$($side.Side)Configuration is not available on build $($os.Build)"; [void]$results.Add(@{ Name = $side.Side; Status = 'FAIL'; Detail = 'cmdlet missing' }); continue }
        foreach ($prop in $side.Properties) {
            $cur = $cfg.Values[$prop]
            if ($null -eq $cur) {
                $failed++; Write-SmbAuditLog 'FAIL' "$prop is not exposed by the SMB $($side.Side) configuration on build $($os.Build) although the build gate passed"
                [void]$results.Add(@{ Name = $prop; Status = 'FAIL'; Detail = 'property missing' }); continue
            }
            if ($cur -eq $true) { Write-SmbAuditLog 'OK' "$prop already True (unchanged)"; [void]$results.Add(@{ Name = $prop; Status = 'OK'; Detail = 'already enabled' }); continue }
            try {
                Set-BaselineSmbConfig -Side $side.Side -Property $prop -Value $true
                $back = Get-BaselineSmbConfig -Side $side.Side -Properties @($prop)
                if ($back.Values[$prop] -ne $true) { throw "read-back after set shows '$($back.Values[$prop])'" }
                $changed++
                Write-SmbAuditLog 'SET' "$prop = True (was False)"
                [void]$results.Add(@{ Name = $prop; Status = 'SET'; Detail = 'was False' })
            } catch {
                $failed++; Write-SmbAuditLog 'FAIL' "setting $prop failed: $($_.Exception.Message)"
                [void]$results.Add(@{ Name = $prop; Status = 'FAIL'; Detail = $_.Exception.Message })
            }
        }
    }
    if ($failed -gt 0) { Write-SmbAuditState -Status 'Failed' -Detail "$failed property operation(s) failed"; return @{ ExitCode = 1; Status = 'FAIL'; Results = @($results) } }
    $status = 'OK'; if ($changed -gt 0) { $status = 'SET' }
    Write-SmbAuditState -Status $status -Detail "four compatibility audit properties enabled (changed $changed)"
    Write-SmbAuditLog 'INFO' "done: status=$status changed=$changed"
    return @{ ExitCode = 0; Status = $status; Results = @($results) }
}

function Invoke-AuditSmbCompatibilityRestore {
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    try { $res = Restore-AuditBaseline -Spec $Spec -Root $baselineRoot -Kind 'SmbAudit' }
    catch {
        Write-SmbAuditLog 'FAIL' "restore refused, nothing changed: $($_.Exception.Message)"
        return @{ ExitCode = 1; Results = @() }
    }
    foreach ($r in $res.Results) {
        if ($r.Ok) { Write-SmbAuditLog 'RESTORED' $r.Id } else { Write-SmbAuditLog 'FAIL' "restore of $($r.Id) failed: $($r.Error)" }
    }
    Write-SmbAuditLog 'INFO' "restore done: restored=$($res.Restored) failed=$($res.Failed)"
    $code = 0; if ($res.Failed -gt 0) { $code = 1 }
    return @{ ExitCode = $code; Results = @($res.Results) }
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
        if ($Restore) { $out = Invoke-AuditSmbCompatibilityRestore -Spec $spec } else { $out = Invoke-AuditSmbCompatibilityConfiguration -Spec $spec }
        $exitCode = $out.ExitCode
    } catch {
        Write-SmbAuditLog 'FAIL' "unexpected error: $($_.Exception.Message)"
    }
    exit $exitCode
}
