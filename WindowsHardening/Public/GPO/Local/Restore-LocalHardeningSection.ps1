#Requires -Version 5.1

# Restore-LocalHardeningSection.ps1 - explicit, previewable per-section restore from the
# one-shot backup folder written by New-LocalHardeningBackup.
#
# Not a journal, not ownership tracking: the backup folder is the only input, the operator
# names the sections, and the current catalog is never read. Capture validation lives in
# Public/GPO/Local/Restore-LocalSectionCapture.ps1 and runs before any mutation.
# It deliberately avoids Initialize-System/Initialize-Context (they download data files);
# LGPO is resolved with Install-LGPO -NoDownload only.
#
# Order: stored Registry.pol records + security template (LGPO /s) -> policy refresh ->
# independently captured live values -> firewall import -> readback of everything.
# Limit: a LATER policy refresh (gpupdate, background refresh) can re-apply whatever stored
# policy then exists; live values restored here are not pinned. See docs/local-section-restore.md.

function Restore-LocalHardeningSection {
    <#
    .SYNOPSIS
        Restores named sections from a one-shot local hardening backup folder.
    .DESCRIPTION
        Explicit operator action; there is no full-run Restore. Reads only the backup folder written by
        Invoke-LocalHardening (never the current catalog), validates it before any change, and copies the
        named sections' captured registry values, stored Registry.pol records and security template
        settings back. Live values and stored policy records are independent captured states and are
        restored independently; unrelated values and records are untouched. A firewall section imports the
        captured firewall.wfw, which replaces the WHOLE Windows Firewall policy, and is refused when
        a GPO-delivered local-rule-merge setting would ignore local rules. The restore puts back exactly what
        was captured; it never opens or verifies any port (TCP 22 included). Use -WhatIf to preview. A later policy refresh can re-apply stored policy over
        restored live values. Shared-step effects (passwords, account removal, VSS, Splunk) are not undone.
        See docs/local-section-restore.md.
    .PARAMETER BackupPath
        The LocalHardening_<timestamp> folder from the one-shot backup.
    .PARAMETER Section
        Section id(s) to restore, as recorded in the backup.
    .PARAMETER LgpoPath
        Operator-supplied LGPO.exe for security template restore. Never downloaded here.
    .PARAMETER PolicyPath
        Machine Registry.pol path override (tests and lab).
    .PARAMETER Force
        Skip the confirmation question. The command is ConfirmImpact Medium, so it does not prompt by default under
        the normal preference either (unattended runs never hang); -Confirm still asks and -WhatIf still previews.
        A value under CurrentControlSet\Services\<name> that defines the service (for example DependOnService) is
        never deleted, even when the capture recorded it as absent.
    .EXAMPLE
        Restore-LocalHardeningSection -BackupPath C:\Windows\Logs\Hardening\LocalBackup\LocalHardening_20261211T120000Z -Section CommonBaseline -WhatIf
    .EXAMPLE
        Restore-LocalHardeningSection -BackupPath $folder -Section SmbAccess,FirewallBaseline -LgpoPath C:\Tools\LGPO.exe
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [Parameter(Mandatory = $true)][string[]]$Section,
        [string]$LgpoPath,
        [string]$PolicyPath,
        [switch]$Force
    )

    $plan = Read-LocalRestoreCapture -BackupPath $BackupPath -Section $Section
    $policyFile = Get-LocalBackupRegistryRoot -PolicyRoot $PolicyPath

    # Read-only preflight: refuse before anything changes when local firewall rules cannot take effect.
    # The restore puts back exactly what the backup captured; it never opens or proves any port (not 22 either).
    # Same logic as the hardening step: the False our own local policy store wrote is not a domain GPO (refresh and residue handling included).
    if ($plan.Firewall.Count -gt 0) { Assert-FirewallPolicyMergeable }

    $actions = @(Format-LocalRestoreAction -Plan $plan)
    $limit = 'A later policy refresh can re-apply stored policy over restored live values; live 1 with stored 0 is a valid captured state.'
    $result = [ordered]@{ BackupPath = $plan.BackupPath; Sections = @($plan.Sections | ForEach-Object { $_.SectionId }); Performed = $false; Actions = $actions; Refreshed = $false; Verification = @(); Note = $limit }
    if ($actions.Count -eq 0) { return [pscustomobject]$result }

    $description = "Restore section(s) $($result.Sections -join ', ') from '$($plan.BackupPath)':`n  " + ($actions -join "`n  ")
    if (-not $Force -and -not $PSCmdlet.ShouldProcess($plan.BackupPath, $description)) { return [pscustomobject]$result }

    $lgpo = $null
    if ($plan.Security.Count -gt 0) {
        # An explicit path still goes through Install-LGPO -NoDownload: it validates Authenticode/identity and registers the
        # byte identity Invoke-LgpoProcess requires in a fresh process (found natively on Windows Server 2016, 2026-12-12).
        if ($LgpoPath) { if (-not (Test-Path -LiteralPath $LgpoPath -PathType Leaf)) { throw "LGPO executable '$LgpoPath' does not exist." }; $lgpo = Install-LGPO -LGPOPath $LgpoPath -NoDownload }
        else { $lgpo = Install-LGPO -NoDownload }
    }

    $done = New-Object 'System.Collections.Generic.List[string]'
    $stage = 'start'
    $work = $null
    try {
        # 1. Stored records (only when they differ, so unrelated policy bytes are untouched).
        $stage = 'stored Registry.pol records'
        $current = @(Get-LocalRegistryPolRecords -Path $policyFile)
        $changed = 0
        foreach ($t in $plan.Targets) {
            $rel = ConvertTo-LocalRegistryPolKey -Key $t.Key
            $have = @($current | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq $t.ValueName })
            if ($have.Count -gt 1) { throw "Registry.pol has duplicate records for $($t.Key)\$($t.ValueName)." }
            if ($t.Stored.Present) {
                if ($have.Count -eq 1 -and [Convert]::ToBase64String($have[0].Bytes) -ceq [Convert]::ToBase64String($t.Stored.Bytes)) { continue }
                $dir = Split-Path -Parent $policyFile
                if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
                Set-LocalRegistryPolRecord -Path $policyFile -Key $t.Key -ValueName $t.ValueName -RecordBytes $t.Stored.Bytes
            } else {
                if ($have.Count -eq 0) { continue }
                Set-LocalRegistryPolRecord -Path $policyFile -Key $t.Key -ValueName $t.ValueName -RecordBytes $null
            }
            $changed++
        }
        $done.Add("stored records ($changed changed)")

        # 2. Non-registry security targets: minimal generated template via LGPO /s.
        if ($plan.Security.Count -gt 0) {
            $stage = 'security template import'
            $work = Join-Path ([IO.Path]::GetTempPath()) ('local-restore-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
            $inf = Join-Path $work 'security.inf'
            [IO.File]::WriteAllBytes($inf, [byte[]](ConvertTo-LocalPolicyPayloadBytes -Text (ConvertTo-LocalRestoreSecurityTemplate -Security $plan.Security) -Format SecurityTemplate))
            $r = Invoke-LocalImportNative -Label 'LGPO /s (section restore)' -ExecutablePath $lgpo -ArgumentList @('/s', $inf)
            if ($r.Status -ne 'Succeeded') { throw (Format-LocalImportNativeResult -Label $r.Label -Result $r) }
            $done.Add("security template ($($plan.Security.Count) target(s))")
        }

        # 3. Refresh so policy processing cannot overwrite the live values restored next.
        if ($changed -gt 0 -or $plan.Security.Count -gt 0) {
            $stage = 'policy refresh'
            $r = Invoke-LocalImportNative -Label 'gpupdate /target:computer' -ExecutablePath (Get-LocalImportGpupdatePath) -ArgumentList @('/target:computer')
            if ($r.Status -ne 'Succeeded') { throw (Format-LocalImportNativeResult -Label $r.Label -Result $r) }
            $result.Refreshed = $true
            $done.Add('policy refresh')
        }

        # 4. Independently captured live values (named values only; keys are never deleted).
        $stage = 'live registry values'
        foreach ($t in $plan.Targets) {
            if ($t.Live.Exists) { Set-LocalRestoreRegistryValue -Key $t.Key -ValueName $t.ValueName -Kind $t.Live.Kind -Value $t.Live.Value }
            elseif (Test-LocalRestoreProtectedValue -Key $t.Key -ValueName $t.ValueName) { Write-Warning "Kept $($t.Key)\$($t.ValueName): it was captured as absent but a service definition value is never deleted." }
            else { Remove-LocalRestoreRegistryValue -Key $t.Key -ValueName $t.ValueName }
        }
        $done.Add("live values ($($plan.Targets.Count))")

        # 5. Firewall: put back the captured policy exactly; no port is opened or verified afterwards.
        foreach ($f in $plan.Firewall) {
            if ($f.PolicyPath) {
                $stage = 'firewall local policy restore'
                $snap = Get-Content -LiteralPath $f.PolicyPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                Restore-FirewallPolicySnapshot -Snapshot $snap
                $done.Add("firewall local policy ($($f.SectionId))")
                continue
            }
            $stage = 'firewall import'
            $r = Invoke-LocalRestoreNetsh -ArgumentList @('advfirewall', 'import', $f.Path)
            if ($null -eq $r -or $r.ExitCode -isnot [int] -or $r.ExitCode -ne 0) { throw "netsh advfirewall import failed (exit $(if ($r) { $r.ExitCode } else { '<none>' })): $(if ($r) { $r.Output })" }
            $done.Add("firewall import ($($f.SectionId))")
        }
    } catch {
        $ex = New-Object System.InvalidOperationException("Section restore failed during '$stage': $($_.Exception.Message) Completed before the failure: $(if ($done.Count) { $done -join '; ' } else { 'nothing' }). The backup at '$($plan.BackupPath)' is unchanged.", $_.Exception)
        $ex.Data['LocalRestoreCompleted'] = @($done)
        throw $ex
    } finally {
        if ($work -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    }

    $result.Performed = $true
    $rows = @(Test-LocalRestoreReadback -Plan $plan -PolicyPath $policyFile)
    $result.Verification = $rows
    $bad = @($rows | Where-Object { -not $_.Ok })
    if ($bad.Count -gt 0) {
        $ex = New-Object System.InvalidOperationException("Section restore was applied but readback does not match the capture: " + (($bad | ForEach-Object { "[$($_.SectionId)] $($_.Source) $($_.Target): $($_.Detail)" }) -join '; ') + ". $limit")
        $ex.Data['LocalRestoreVerification'] = $rows
        throw $ex
    }
    return [pscustomobject]$result
}
