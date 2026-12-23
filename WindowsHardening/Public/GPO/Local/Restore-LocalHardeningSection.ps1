#Requires -Version 5.1

# Restore-LocalHardeningSection.ps1 - explicit, previewable per-section restore from the whole-state backup
# folder written by New-LocalHardeningBackup. Every section reads from that same copy (Registry.pol, security.inf,
# firewall-policy.json, LocalState.json); the current catalog is never read. There is no full-run restore.
# Order: stored Registry.pol records -> security template (LGPO /s) -> policy refresh -> live registry values -> firewall.
# A later policy refresh can re-apply whatever stored policy then exists. See docs/local-section-restore.md.

function Set-LocalRestoreRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
          [Parameter(Mandatory = $true)][string]$Kind, [AllowNull()]$Value)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.CreateSubKey($Matches[1])
        $k.SetValue($ValueName, $Value, [Microsoft.Win32.RegistryValueKind]$Kind)
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Remove-LocalRestoreRegistryValue {
    # Removes only the named value; the key (which may pre-exist) is left alone.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey($Matches[1], $true)
        if ($null -ne $k) { $k.DeleteValue($ValueName, $false) }
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Test-LocalRestoreProtectedValue {
    # A service's own definition (DependOnService, ImagePath, Start, ...) under CurrentControlSet\Services\<name> is never
    # deleted, even when the capture says absent: stock Windows always has it (QA main-ee84ba8: LanmanWorkstation lost
    # DependOnService and the secure channel died).
    param([string]$Key, [string]$ValueName)
    return ($Key -match '^(?i:HKLM)\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+$') -and ($ValueName -in 'DependOnService', 'DependOnGroup', 'ImagePath', 'Start', 'Type', 'ObjectName', 'ErrorControl')
}

function ConvertTo-LocalRestoreData {
    # JSON gives numbers and arrays; the registry wants the exact .NET type for the recorded kind. Arrays are returned
    # with the unary comma: a plain return would unroll them into object[] (or a bare string for one element) and
    # SetValue rejects that for MultiString/Binary.
    param([string]$Kind, $Data)
    switch ($Kind) {
        'DWord' { return [int]$Data }
        'QWord' { return [long]$Data }
        'MultiString' { if ($null -eq $Data) { return ,([string[]]@()) }; return ,([string[]]@($Data)) }
        'Binary' { if ($null -eq $Data) { return ,([byte[]]@()) }; return ,([byte[]]@($Data)) }
        default { return [string]$Data }
    }
}

function Get-LocalRestoreSecurityValue {
    # Reads "Key = value" under [Section] from the backed-up security.inf; $null when it is not there.
    param([string]$Path, [string]$Section, [string]$Key)
    $in = $false
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $t = $line.Trim()
        if ($t -match '^\[(.+)\]$') { $in = ($Matches[1] -ieq $Section); continue }
        if ($in -and $t -match '^([^=]+?)\s*=\s*(.*)$' -and $Matches[1] -ieq $Key) { return $Matches[2] }
    }
    return $null
}

function Restore-LocalHardeningSection {
    <#
    .SYNOPSIS
        Restores named sections (and optionally the firewall) from a whole-state local hardening backup folder.
    .DESCRIPTION
        Explicit operator action; there is no full-run restore. Reads only the backup folder written by
        Invoke-LocalHardening (never the current catalog). For each named section it puts back the stored Registry.pol
        records from the backed-up copy, the security template settings from the backed-up security.inf, and the live
        registry values captured before the run. -Firewall removes the CCDC firewall rules this run wrote to the local
        policy store and resets the profile settings to the backed-up snapshot; it never opens or verifies any port
        (TCP 22 included) and is refused when a GPO-delivered setting would ignore local rules. Shared-step effects
        (passwords, account removal, VSS, Splunk, NetBIOS) are not undone. Use -WhatIf to preview.
    .PARAMETER BackupPath
        The LocalHardening_<timestamp> folder from the backup.
    .PARAMETER Section
        Section id(s) to restore, as recorded in the backup (LocalState.json).
    .PARAMETER Firewall
        Also restore the local-policy firewall from the backup.
    .PARAMETER LgpoPath
        Operator-supplied LGPO.exe for the security template restore. Never downloaded here.
    .PARAMETER PolicyPath
        Machine Registry.pol path override (tests and lab).
    .PARAMETER Force
        Skip the confirmation question (-Confirm still asks and -WhatIf still previews).
    .EXAMPLE
        Restore-LocalHardeningSection -BackupPath C:\Windows\Logs\Hardening\LocalBackup\LocalHardening_20261211T120000Z -Section CommonBaseline -WhatIf
    .EXAMPLE
        Restore-LocalHardeningSection -BackupPath $folder -Section SmbAccess -Firewall -LgpoPath C:\Tools\LGPO.exe
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string[]]$Section = @(),
        [switch]$Firewall,
        [string]$LgpoPath,
        [string]$PolicyPath,
        [switch]$Force
    )
    if ($Section.Count -eq 0 -and -not $Firewall) { throw 'Name at least one -Section, or pass -Firewall.' }
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) { throw "Backup folder '$BackupPath' does not exist." }
    $folder = (Resolve-Path -LiteralPath $BackupPath).ProviderPath
    $statePath = Join-Path $folder 'LocalState.json'
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { throw "Backup folder '$folder' has no LocalState.json." }
    try { $state = Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { throw "LocalState.json is malformed: $($_.Exception.Message)" }
    foreach ($s in $Section) { if (@($state.Sections) -cnotcontains $s) { throw "Section '$s' is not in this backup (it holds: $(@($state.Sections) -join ', '))." } }
    $targets = @(@($state.Targets) | Where-Object { $Section -ccontains [string]$_.SectionId })
    $regTargets = @($targets | Where-Object { $_.Channel -eq 'RegistryPolicy' })
    $secTargets = @($targets | Where-Object { $_.Channel -eq 'SecurityTemplate' })
    $polCopy = Join-Path $folder 'Registry.pol'
    $infCopy = Join-Path $folder 'security.inf'
    if ($regTargets.Count -gt 0 -and -not (Test-Path -LiteralPath $polCopy -PathType Leaf)) { throw "Backup folder is missing Registry.pol." }
    if ($secTargets.Count -gt 0 -and -not (Test-Path -LiteralPath $infCopy -PathType Leaf)) { throw "Backup folder is missing security.inf." }
    $fwFile = Join-Path $folder 'firewall-policy.json'
    if ($Firewall) {
        if (-not (Test-Path -LiteralPath $fwFile -PathType Leaf)) { throw 'Backup folder is missing firewall-policy.json.' }
    }
    $policyFile = Get-LocalBackupRegistryRoot -PolicyRoot $PolicyPath
    $actions = @(@($regTargets | ForEach-Object { "[$($_.SectionId)] put back $($_.Key)\$($_.ValueName) (stored record and live value)" }) +
                 @($secTargets | ForEach-Object { "[$($_.SectionId)] put back security template [$($_.TemplateSection)] $($_.TemplateKey)" }) +
                 @(if ($Firewall) { 'Firewall: remove the CCDC-* rules this run added to the local policy store and reset the profile settings to the backup. No port is opened.' }))
    $result = [ordered]@{ BackupPath = $folder; Sections = @($Section); Firewall = [bool]$Firewall; Performed = $false; Actions = $actions }
    if ($actions.Count -eq 0) { return [pscustomobject]$result }
    if (-not $Force -and -not $PSCmdlet.ShouldProcess($folder, "Restore from '$folder':`n  " + ($actions -join "`n  "))) { return [pscustomobject]$result }

    $lgpo = $null
    if ($secTargets.Count -gt 0) {
        if ($LgpoPath) { if (-not (Test-Path -LiteralPath $LgpoPath -PathType Leaf)) { throw "LGPO executable '$LgpoPath' does not exist." }; $lgpo = Install-LGPO -LGPOPath $LgpoPath -NoDownload }
        else { $lgpo = Install-LGPO -NoDownload }
    }
    $stage = 'start'; $work = $null; $changed = 0
    try {
        $stage = 'stored Registry.pol records'
        $copy = @(Get-LocalRegistryPolRecords -Path $polCopy -ErrorAction SilentlyContinue)
        $current = @(Get-LocalRegistryPolRecords -Path $policyFile)
        foreach ($t in $regTargets) {
            $rel = ConvertTo-LocalRegistryPolKey -Key $t.Key
            $want = @($copy | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq $t.ValueName })
            $have = @($current | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq $t.ValueName })
            if ($want.Count -gt 0) {
                if ($have.Count -eq 1 -and [Convert]::ToBase64String($have[0].Bytes) -ceq [Convert]::ToBase64String($want[0].Bytes)) { continue }
                $dir = Split-Path -Parent $policyFile
                if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
                Set-LocalRegistryPolRecord -Path $policyFile -Key $t.Key -ValueName $t.ValueName -RecordBytes $want[0].Bytes
            } else {
                if ($have.Count -eq 0) { continue }
                Set-LocalRegistryPolRecord -Path $policyFile -Key $t.Key -ValueName $t.ValueName -RecordBytes $null
            }
            $changed++
        }
        if ($secTargets.Count -gt 0) {
            $stage = 'security template import'
            $text = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n"
            foreach ($g in @($secTargets | Group-Object TemplateSection)) {
                $text += "[$($g.Name)]`r`n"
                foreach ($s in $g.Group) {
                    $v = Get-LocalRestoreSecurityValue -Path $infCopy -Section $s.TemplateSection -Key $s.TemplateKey
                    if ($null -eq $v) { Write-Warning "Kept [$($s.TemplateSection)] $($s.TemplateKey): it is not in the backed-up security.inf."; continue }
                    $text += "$($s.TemplateKey) = $v`r`n"
                }
            }
            $work = Join-Path ([IO.Path]::GetTempPath()) ('local-restore-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
            $inf = Join-Path $work 'security.inf'
            [IO.File]::WriteAllBytes($inf, [byte[]](ConvertTo-LocalPolicyPayloadBytes -Text $text -Format SecurityTemplate))
            $r = Invoke-LocalImportNative -Label 'LGPO /s (section restore)' -ExecutablePath $lgpo -ArgumentList @('/s', $inf)
            if ($r.Status -ne 'Succeeded') { throw (Format-LocalImportNativeResult -Label $r.Label -Result $r) }
            $changed++
        }
        if ($changed -gt 0) {
            # Refresh first so policy processing cannot overwrite the live values restored next.
            $stage = 'policy refresh'
            $r = Invoke-LocalImportNative -Label 'gpupdate /target:computer' -ExecutablePath (Get-LocalImportGpupdatePath) -ArgumentList @('/target:computer')
            if ($r.Status -ne 'Succeeded') { throw (Format-LocalImportNativeResult -Label $r.Label -Result $r) }
        }
        $stage = 'live registry values'
        foreach ($t in $regTargets) {
            if ($t.Live.Exists) { Set-LocalRestoreRegistryValue -Key $t.Key -ValueName $t.ValueName -Kind ([string]$t.Live.Type) -Value (ConvertTo-LocalRestoreData -Kind ([string]$t.Live.Type) -Data $t.Live.Data) }
            elseif (Test-LocalRestoreProtectedValue -Key $t.Key -ValueName $t.ValueName) { Write-Warning "Kept $($t.Key)\$($t.ValueName): a service definition value is never deleted." }
            else { Remove-LocalRestoreRegistryValue -Key $t.Key -ValueName $t.ValueName }
        }
        if ($Firewall) {
            $stage = 'firewall local policy restore'
            Restore-FirewallPolicySnapshot -Snapshot (Get-Content -LiteralPath $fwFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
        }
    } catch {
        throw (New-Object System.InvalidOperationException("Section restore failed during '$stage': $($_.Exception.Message)", $_.Exception))
    } finally {
        if ($work -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $result.Performed = $true
    return [pscustomobject]$result
}
