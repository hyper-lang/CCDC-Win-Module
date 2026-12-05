#Requires -Version 5.1

<#
.SYNOPSIS
    Read-only verification of the local-GPO hardening state.
.NOTES
    Nothing in this file mutates configuration, recovery artifacts, or the
    backup root. It never calls Install-LGPO or any download helper: an
    existing LGPO.exe is only inspected (identity check and /parse).

    Every check separates four facts that must not be conflated:
      Local     - what the stored machine Registry.pol / GptTmpl.inf defines
      Effective - what the running system reports (registry, SMB, SCM, PowerShell)
      Outcome   - what the durable journal says import/refresh did
      Evidence  - whether the recovery manifest/journal links validate
    A successful import or refresh is recorded as an outcome only; a check is
    Verified only when both the stored definition and the live observation
    match the expectation.
#>

$script:LocalGpoVerificationSchemaVersion = '1.0.0'

$script:LocalGpoVerificationRegistryTargets = @(
    [pscustomobject]@{ EntryId = 'SMB.SMB1'; Group = 'SMB'; Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Type = 'DWord'; Value = [uint32]0; Baseline = $true; SmbProperty = 'EnableSMB1Protocol' }
    [pscustomobject]@{ EntryId = 'SMB.SMB2'; Group = 'SMB'; Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; Type = 'DWord'; Value = [uint32]1; Baseline = $true; SmbProperty = 'EnableSMB2Protocol' }
    [pscustomobject]@{ EntryId = 'SMB.EnableSecuritySignature'; Group = 'SMB'; Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; Type = 'DWord'; Value = [uint32]1; Baseline = $true; SmbProperty = 'EnableSecuritySignature' }
    [pscustomobject]@{ EntryId = 'SMB.RequireSecuritySignature'; Group = 'SMB'; Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Type = 'DWord'; Value = [uint32]1; Baseline = $true; SmbProperty = 'RequireSecuritySignature' }
    [pscustomobject]@{ EntryId = 'WDigest.UseLogonCredential'; Group = 'WDigest'; Path = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Type = 'DWord'; Value = [uint32]0; Baseline = $true; SmbProperty = $null }
    [pscustomobject]@{ EntryId = 'RDP.Policy.fDenyTSConnections'; Group = 'RDP'; Path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; Type = 'DWord'; Value = [uint32]1; Baseline = $false; SmbProperty = $null }
    [pscustomobject]@{ EntryId = 'RDP.Policy.UserAuthentication'; Group = 'RDP'; Path = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication'; Type = 'DWord'; Value = [uint32]1; Baseline = $false; SmbProperty = $null }
    [pscustomobject]@{ EntryId = 'WinRM.Policy.AllowAutoConfig'; Group = 'WinRM'; Path = 'SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig'; Type = 'DWord'; Value = [uint32]0; Baseline = $false; SmbProperty = $null }
    [pscustomobject]@{ EntryId = 'PowerShell.ExecutionPolicy'; Group = 'ExecutionPolicy'; Path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'; Name = 'ExecutionPolicy'; Type = 'String'; Value = 'Restricted'; Baseline = $true; SmbProperty = $null }
)

$script:LocalGpoVerificationServiceTargets = @(
    [pscustomobject]@{ Name = 'TermService'; EntryId = $null }
    [pscustomobject]@{ Name = 'WinRM'; EntryId = 'ServicePolicy.WinRM' }
    [pscustomobject]@{ Name = 'RemoteRegistry'; EntryId = 'ServicePolicy.RemoteRegistry' }
    [pscustomobject]@{ Name = 'sshd'; EntryId = 'ServicePolicy.sshd' }
    [pscustomobject]@{ Name = 'LanmanServer'; EntryId = $null }
)

function ConvertTo-LocalGpoVerificationSafeText {
    [CmdletBinding()]
    param([AllowNull()]$Text)

    $value = [string]$Text
    $value = [regex]::Replace($value, '(?i)(password|passwd|secret|token|credential|apikey)(\s*[=:]\s*)\S+', '$1$2<redacted>')
    if ($value.Length -gt 500) { $value = $value.Substring(0, 500) + '...' }
    return $value
}

function New-LocalGpoVerificationCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('Verified', 'Recovered', 'Observed', 'NotApplicable', 'LocalOnly', 'EffectiveOnly', 'DomainOverride', 'PolicyOverride', 'RestartRequired', 'Unavailable', 'Incomplete', 'Interrupted', 'Mismatch')][string]$Status,
        [AllowNull()]$Expected,
        [AllowNull()]$Local,
        [AllowNull()]$Effective,
        [AllowNull()]$Outcome,
        [string]$Detail
    )

    return [pscustomobject]@{
        Name = $Name
        Status = $Status
        Expected = $Expected
        Local = $Local
        Effective = $Effective
        Outcome = $Outcome
        Detail = (ConvertTo-LocalGpoVerificationSafeText -Text $Detail)
    }
}

function Get-LocalGpoVerificationStatusRank {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Status)

    switch ($Status) {
        'Mismatch' { return 5 }
        'EffectiveOnly' { return 5 }
        'Interrupted' { return 4 }
        'Unavailable' { return 3 }
        'Incomplete' { return 3 }
        'LocalOnly' { return 3 }
        'DomainOverride' { return 3 }
        'PolicyOverride' { return 3 }
        'RestartRequired' { return 3 }
        default { return 0 }
    }
}

function New-LocalGpoVerificationComponent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowEmptyCollection()][object[]]$Checks = @(),
        [string]$Summary
    )

    $worst = 'Verified'
    $worstRank = 0
    foreach ($check in @($Checks)) {
        $rank = Get-LocalGpoVerificationStatusRank -Status ([string]$check.Status)
        if ($rank -gt $worstRank) { $worstRank = $rank; $worst = [string]$check.Status }
    }
    return [pscustomobject]@{
        Name = $Name
        Status = $worst
        Summary = (ConvertTo-LocalGpoVerificationSafeText -Text $Summary)
        Checks = @($Checks)
    }
}

function Resolve-LocalGpoVerificationLgpo {
    <#
    Finds an existing LGPO.exe without acquiring one. Candidate order matches
    Install-LGPO (explicit, configured, operator copy, cache) but nothing is
    downloaded, extracted, or written. Returns Path or a failure reason.
    #>
    [CmdletBinding()]
    param([string]$LGPOPath)

    $candidates = New-Object 'System.Collections.Generic.List[string]'
    foreach ($explicit in @($LGPOPath, [string]$script:ConfiguredLGPOPath)) {
        if (-not [string]::IsNullOrWhiteSpace($explicit)) { $candidates.Add([IO.Path]::GetFullPath($explicit)); break }
    }
    if ($candidates.Count -eq 0) {
        $candidates.Add([IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $PSScriptRoot) 'LGPO.exe')))
        try { $candidates.Add((Join-Path (Get-LGPOCacheDirectory) 'LGPO.exe')) } catch { }
    }
    $failures = New-Object 'System.Collections.Generic.List[string]'
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        try {
            $version = Assert-LGPOExecutable -ExecutablePath $candidate
            return [pscustomobject]@{ Available = $true; Path = $candidate; Version = [string]$version; Reason = $null }
        } catch {
            $failures.Add($candidate + ': ' + $_.Exception.Message)
        }
    }
    $reason = 'No existing LGPO.exe was found; verification does not acquire or download it.'
    if ($failures.Count -gt 0) { $reason = 'Existing LGPO.exe candidates failed validation: ' + ($failures -join ' | ') }
    return [pscustomobject]@{ Available = $false; Path = $null; Version = $null; Reason = $reason }
}

function Get-LocalGpoVerificationDomainJoined {
    [CmdletBinding()]
    param()

    try {
        $identity = Get-LocalGpoMachineIdentity
        return [pscustomobject]@{ Known = $true; PartOfDomain = [bool]$identity.PartOfDomain }
    } catch {
        return [pscustomobject]@{ Known = $false; PartOfDomain = $false }
    }
}

function Test-LocalGpoVerificationValueMatch {
    [CmdletBinding()]
    param([AllowNull()]$Observed, [Parameter(Mandatory = $true)]$Target)

    if ($null -eq $Observed -or -not [bool]$Observed.Present) { return $false }
    if ($Target.Type -eq 'DWord') {
        $observedType = [string]$Observed.Type
        if ($observedType -notin @('DWord', 'REG_DWORD')) { return $false }
        try { return ([uint64]$Observed.Value -eq [uint64]$Target.Value) } catch { return $false }
    }
    $stringType = [string]$Observed.Type
    if ($stringType -notin @('String', 'REG_SZ')) { return $false }
    return [string]::Equals([string]$Observed.Value, [string]$Target.Value, [StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-LocalGpoVerificationValueView {
    [CmdletBinding()]
    param([AllowNull()]$Observed)

    if ($null -eq $Observed) { return $null }
    return [pscustomobject]@{ Present = [bool]$Observed.Present; Type = [string]$Observed.Type; Value = $Observed.Value }
}

function Get-LocalGpoVerificationJournalEvidence {
    <#
    Reuses the package's manifest/artifact/history/journal/recovery helpers.
    Returns components plus per-entry expectation, recovery, and restart data.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ManifestPath)

    $components = New-Object 'System.Collections.Generic.List[object]'
    $entries = @{}
    $restart = New-Object 'System.Collections.Generic.List[object]'
    $manifest = $null
    $resolvedManifestPath = $null
    try {
        if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw "The recovery manifest is missing: '$ManifestPath'." }
        $resolvedManifestPath = [IO.Path]::GetFullPath($ManifestPath)
        $manifest = Get-Content -LiteralPath $resolvedManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $components.Add((New-LocalGpoVerificationComponent -Name 'Manifest' -Summary 'The recovery manifest could not be read.' -Checks @(
            (New-LocalGpoVerificationCheck -Name 'Manifest.Read' -Status 'Unavailable' -Detail $_.Exception.Message))))
        return [pscustomobject]@{ Components = $components.ToArray(); Entries = $entries; Restart = @(); Manifest = $null }
    }

    $manifestChecks = New-Object 'System.Collections.Generic.List[object]'
    try {
        Assert-LocalGpoBackupManifestReady -Manifest $manifest -ManifestPath $resolvedManifestPath
        $manifestChecks.Add((New-LocalGpoVerificationCheck -Name 'Manifest.Ready' -Status 'Verified' -Detail 'The manifest schema, status, selection, and required inventories validated.'))
    } catch {
        $manifestChecks.Add((New-LocalGpoVerificationCheck -Name 'Manifest.Ready' -Status 'Mismatch' -Detail $_.Exception.Message))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'Manifest' -Checks $manifestChecks.ToArray() -Summary ('Schema ' + [string]$manifest.SchemaVersion + ', status ' + [string]$manifest.Status + '.')))

    $artifactChecks = New-Object 'System.Collections.Generic.List[object]'
    try {
        Assert-LocalGpoBackupManifestArtifacts -Manifest $manifest
        $artifactChecks.Add((New-LocalGpoVerificationCheck -Name 'Artifacts.RequiredIntegrity' -Status 'Verified' -Detail 'Every required artifact is captured with matching length and SHA-256.'))
    } catch {
        $artifactChecks.Add((New-LocalGpoVerificationCheck -Name 'Artifacts.RequiredIntegrity' -Status 'Mismatch' -Detail $_.Exception.Message))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'Artifacts' -Checks $artifactChecks.ToArray()))

    $historyChecks = New-Object 'System.Collections.Generic.List[object]'
    try {
        $history = Get-LocalGpoValidatedOwnershipHistory -ManifestPath $resolvedManifestPath
        $historyStatus = [string]$history.Status
        $mapped = switch ($historyStatus) {
            'Complete' { 'Verified' }
            'NoHistory' { 'Verified' }
            'Missing' { 'Unavailable' }
            default { 'Incomplete' }
        }
        $historyChecks.Add((New-LocalGpoVerificationCheck -Name 'OwnershipHistory.Links' -Status $mapped -Outcome $historyStatus -Detail ('Ownership-history status: ' + $historyStatus + '.')))
    } catch {
        $historyChecks.Add((New-LocalGpoVerificationCheck -Name 'OwnershipHistory.Links' -Status 'Mismatch' -Detail $_.Exception.Message))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'OwnershipHistory' -Checks $historyChecks.ToArray()))

    $journalChecks = New-Object 'System.Collections.Generic.List[object]'
    $ownershipState = $null
    try {
        $ownershipState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
        $pendingOperations = @($ownershipState.Pending).Count
        $pendingMutations = @($ownershipState.PendingMutations).Count
        $pendingSnapshots = @($ownershipState.PendingSnapshotActions).Count
        if (($pendingOperations + $pendingMutations + $pendingSnapshots) -gt 0) {
            $journalChecks.Add((New-LocalGpoVerificationCheck -Name 'OwnershipJournal.Pending' -Status 'Interrupted' `
                -Detail ("Unresolved durable intents: operations=$pendingOperations, mutations=$pendingMutations, snapshot actions=$pendingSnapshots. Their effects are uncertain.")))
        } else {
            $journalChecks.Add((New-LocalGpoVerificationCheck -Name 'OwnershipJournal.Pending' -Status 'Verified' -Detail 'The ownership journal validated with no unresolved intents.'))
        }
    } catch {
        $journalChecks.Add((New-LocalGpoVerificationCheck -Name 'OwnershipJournal.Pending' -Status 'Mismatch' -Detail $_.Exception.Message))
    }

    $recovered = @{}
    $recoveryInterrupted = @{}
    $recoveryChecks = New-Object 'System.Collections.Generic.List[object]'
    if ($null -ne $ownershipState) {
        foreach ($mutationId in @($ownershipState.Mutations.Keys)) {
            $mutation = $ownershipState.Mutations[$mutationId]
            $intent = $mutation.Intent
            $terminal = $mutation.Terminal
            $entryType = [string]$intent.Entry.Type
            if ($entryType -notin @('MachineRegistryPolValue', 'SystemServicePolicy', 'OptionalFeature')) { continue }
            $entryId = [string]$intent.Entry.EntryId
            if ($entryType -eq 'OptionalFeature' -and $null -ne $terminal -and $null -ne $terminal.PSObject.Properties['ObservedState'] -and $null -ne $terminal.ObservedState) {
                $observedFeature = $terminal.ObservedState
                $restartValue = $null
                if ($null -ne $observedFeature.PSObject.Properties['RestartRequired'] -and $observedFeature.RestartRequired -is [bool]) {
                    if ($observedFeature.RestartRequired) { $restartValue = 'Required' }
                }
                if ($null -eq $restartValue -and $null -ne $observedFeature.PSObject.Properties['ObservedFeatureRestartRequired'] -and
                    $null -ne $observedFeature.ObservedFeatureRestartRequired) {
                    try { $restartValue = ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $observedFeature.ObservedFeatureRestartRequired } catch { $restartValue = $null }
                }
                if ($restartValue -in @('Required', 'Possible')) { $restart.Add([pscustomobject]@{ EntryId = $entryId; Requirement = $restartValue }) }
                continue
            }
            if ($entryType -eq 'OptionalFeature') { continue }
            $sequence = [int]$intent.Sequence
            if ($entries.ContainsKey($entryId) -and [int]$entries[$entryId].Sequence -gt $sequence) { continue }
            $state = 'Completed'
            $detail = $null
            if ($null -eq $terminal) { $state = 'Interrupted'; $detail = 'The mutation intent has no terminal record; its effect is uncertain.' }
            elseif ([string]$terminal.Event -ne 'MutationCompleted') { $state = 'Interrupted'; $detail = 'The mutation ended with ' + [string]$terminal.Event + '.' }
            $outcome = $null
            if ($null -ne $terminal -and $null -ne $terminal.PSObject.Properties['ObservedState'] -and $null -ne $terminal.ObservedState) {
                $observed = $terminal.ObservedState
                if ($null -ne $observed.PSObject.Properties['Refresh'] -and $null -ne $observed.Refresh) {
                    $outcome = [pscustomobject]@{ ImportStatus = [string]$observed.Refresh.ImportStatus; RefreshStatus = [string]$observed.Refresh.RefreshStatus }
                } elseif ($null -ne $observed.PSObject.Properties['Import'] -and $null -ne $observed.Import) {
                    $outcome = [pscustomobject]@{ ImportStatus = [string]$observed.Import.Status; RefreshStatus = [string]$observed.Import.RefreshStatus }
                }
            }
            $entries[$entryId] = [pscustomobject]@{
                EntryId = $entryId; MutationId = [string]$mutationId; Sequence = $sequence; Type = $entryType
                State = $state; Detail = $detail; Intended = $intent.IntendedState; Outcome = $outcome
            }
        }

        try {
            $recoveryJournal = Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $manifest -OwnershipState $ownershipState
            foreach ($mutationId in @($recoveryJournal.Entries.Keys)) {
                $recoveryEntry = $recoveryJournal.Entries[$mutationId]
                if ($null -ne $recoveryEntry.Terminal -and [string]$recoveryEntry.Terminal.Event -eq 'RecoveryCompleted') { $recovered[[string]$mutationId] = 'RegistryPolicyRecovery' }
                else {
                    $eventName = if ($null -eq $recoveryEntry.Terminal) { 'OpenIntent' } else { [string]$recoveryEntry.Terminal.Event }
                    $recoveryInterrupted[[string]$mutationId] = 'Registry-policy recovery ended as ' + $eventName + '.'
                }
            }
            $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.RegistryPolicyJournal' -Status 'Verified' -Detail ('Registry-policy recovery journal records: ' + @($recoveryJournal.Records).Count + '.')))
        } catch {
            $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.RegistryPolicyJournal' -Status 'Mismatch' -Detail $_.Exception.Message))
        }

        try {
            $effects = @(Get-LocalGpoAggregateRecoveryEffects -OwnershipState $ownershipState)
            $dependencyPlan = Get-LocalGpoAggregateRecoveryDependencies -Effects $effects -Manifest $manifest
            $dependencies = New-Object 'System.Collections.Generic.List[object]'
            foreach ($chain in @($dependencyPlan.Chains)) { if ($null -ne $chain) { $dependencies.Add($chain) } }
            $progress = Read-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Effects $effects -Dependencies $dependencies.ToArray()
            if ($null -eq $progress) {
                $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.AggregateProgress' -Status 'NotApplicable' -Detail 'No aggregate recovery has been recorded for this manifest.'))
            } else {
                foreach ($effect in @($progress.Effects)) {
                    $effectId = [string]$effect.EffectId
                    if ($effectId -notlike 'Mutation:*') { continue }
                    $mutationId = $effectId.Substring('Mutation:'.Length)
                    $effectStatus = [string]$effect.Status
                    if ($effectStatus -in @('Restored', 'AlreadyRestored')) { $recovered[$mutationId] = 'AggregateRecovery' }
                    elseif ($effectStatus -in @('InProgress', 'Partial', 'Failed', 'Uncertain', 'Conflict')) {
                        $recoveryInterrupted[$mutationId] = 'Aggregate recovery for this effect is ' + $effectStatus + '.'
                    }
                }
                $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.AggregateProgress' -Status 'Verified' -Detail ('Aggregate recovery progress validated for ' + @($progress.Effects).Count + ' effects.')))
            }
        } catch {
            $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.AggregateProgress' -Status 'Mismatch' -Detail $_.Exception.Message))
        }

        foreach ($entryId in @($entries.Keys)) {
            $entry = $entries[$entryId]
            if ($recoveryInterrupted.ContainsKey($entry.MutationId)) {
                $entry.State = 'Interrupted'; $entry.Detail = [string]$recoveryInterrupted[$entry.MutationId]
            } elseif ($recovered.ContainsKey($entry.MutationId)) {
                $entry.State = 'Recovered'; $entry.Detail = 'Recovery was recorded by ' + [string]$recovered[$entry.MutationId] + '.'
            }
        }
    } else {
        $recoveryChecks.Add((New-LocalGpoVerificationCheck -Name 'Recovery.Evidence' -Status 'Unavailable' -Detail 'Recovery evidence cannot be read because the ownership journal did not validate.'))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'OwnershipJournal' -Checks $journalChecks.ToArray()))
    $components.Add((New-LocalGpoVerificationComponent -Name 'RecoveryEvidence' -Checks $recoveryChecks.ToArray()))
    return [pscustomobject]@{ Components = $components.ToArray(); Entries = $entries; Restart = $restart.ToArray(); Manifest = $manifest }
}

function Get-LocalGpoVerificationStoredRegistryPolicy {
    <# Parses the stored machine Registry.pol with an existing LGPO (read-only /parse). #>
    [CmdletBinding()]
    param([string]$RegistryPolicyPath, [string]$LGPOPath)

    $lgpo = $null
    try {
        if ([string]::IsNullOrWhiteSpace($RegistryPolicyPath)) {
            if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; the machine Registry.pol path cannot be derived.' }
            $RegistryPolicyPath = Join-Path $env:windir 'System32/GroupPolicy/Machine/Registry.pol'
        }
        if (-not (Test-Path -LiteralPath $RegistryPolicyPath -PathType Leaf)) {
            return [pscustomobject]@{ Status = 'Absent'; Definitions = @(); Reason = 'The machine Registry.pol does not exist.'; Lgpo = $null; Path = $RegistryPolicyPath }
        }
        $lgpo = Resolve-LocalGpoVerificationLgpo -LGPOPath $LGPOPath
        if (-not $lgpo.Available) {
            return [pscustomobject]@{ Status = 'Unavailable'; Definitions = @(); Reason = [string]$lgpo.Reason; Lgpo = $lgpo; Path = $RegistryPolicyPath }
        }
        $parsed = Invoke-LGPONativeCommand -ExecutablePath $lgpo.Path -ArgumentList @('/parse', '/q', '/m', $RegistryPolicyPath)
        if ($parsed.ExitCode -ne 0) { throw "LGPO could not parse the machine Registry.pol (exit code $($parsed.ExitCode))." }
        $definitions = @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text ([string]$parsed.Output))
        return [pscustomobject]@{ Status = 'Captured'; Definitions = $definitions; Reason = $null; Lgpo = $lgpo; Path = $RegistryPolicyPath }
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; Definitions = @(); Reason = $_.Exception.Message; Lgpo = $lgpo; Path = $RegistryPolicyPath }
    }
}

function Get-LocalGpoVerificationStoredServicePolicy {
    [CmdletBinding()]
    param([string]$ServicePolicyPath)

    try {
        if ([string]::IsNullOrWhiteSpace($ServicePolicyPath)) { $ServicePolicyPath = Get-LocalGpoMachineServiceSecurityTemplatePath }
        if (-not (Test-Path -LiteralPath $ServicePolicyPath -PathType Leaf)) {
            return [pscustomobject]@{ Status = 'Absent'; Definitions = @(); Reason = 'The machine GptTmpl.inf does not exist.' }
        }
        $template = Read-LocalGpoSecurityTemplateFile -Path $ServicePolicyPath
        $definitions = @(ConvertFrom-LocalGpoSecurityTemplateServicePolicy -Text ([string]$template.Text))
        return [pscustomobject]@{ Status = 'Captured'; Definitions = $definitions; Reason = $null }
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; Definitions = @(); Reason = $_.Exception.Message }
    }
}

function Get-LocalGpoVerificationRegistryCheck {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Target,
        [Parameter(Mandatory = $true)]$Stored,
        [AllowNull()]$Entry,
        [Parameter(Mandatory = $true)]$Domain
    )

    $checkName = 'RegistryPolicy.' + [string]$Target.EntryId
    $expectedView = [pscustomobject]@{ Present = $true; Type = [string]$Target.Type; Value = $Target.Value }
    $expectation = $null
    $expectedSource = 'None'
    if ($null -ne $Entry) {
        $expectedSource = 'Journal'
        if ($null -ne $Entry.Intended -and [bool]$Entry.Intended.Present) { $expectation = $expectedView }
        else { $expectedView = [pscustomobject]@{ Present = $false; Type = $null; Value = $null }; $expectation = $expectedView }
    } elseif ([bool]$Target.Baseline) {
        $expectedSource = 'Baseline'
        $expectation = $expectedView
    }

    $localView = $null
    $localKnown = $false
    if ($Stored.Status -in @('Captured', 'Absent')) {
        $localKnown = $true
        $normalizedPath = ConvertTo-LocalGpoMachineRegistryPath -Path ('HKLM\' + [string]$Target.Path)
        $match = @($Stored.Definitions | Where-Object {
            [string]::Equals([string]$_.Path, $normalizedPath, [StringComparison]::OrdinalIgnoreCase) -and
            [string]::Equals([string]$_.Name, [string]$Target.Name, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($match.Count -eq 1) { $localView = ConvertTo-LocalGpoVerificationValueView -Observed $match[0] }
        else { $localView = [pscustomobject]@{ Present = $false; Type = $null; Value = $null } }
    }

    $liveView = $null
    $liveKnown = $false
    $liveError = $null
    try {
        $live = Get-LocalGpoRegistryValueState -Path ('HKLM:\' + [string]$Target.Path) -Name ([string]$Target.Name)
        $liveView = ConvertTo-LocalGpoVerificationValueView -Observed $live
        $liveKnown = $true
    } catch { $liveError = $_.Exception.Message }

    $outcome = $null
    if ($null -ne $Entry) { $outcome = $Entry.Outcome }
    $detail = $null
    if ($null -ne $Entry -and -not [string]::IsNullOrWhiteSpace([string]$Entry.Detail)) { $detail = [string]$Entry.Detail }

    $status = 'Observed'
    if ($null -ne $Entry -and $Entry.State -eq 'Interrupted') { $status = 'Interrupted' }
    elseif ($null -ne $Entry -and $Entry.State -eq 'Recovered') { $status = 'Recovered' }
    elseif ($null -eq $expectation) { $status = 'Observed'; $detail = 'No expectation applies: this entry is not in the journal and is not part of the baseline.' }
    elseif (-not $localKnown -or -not $liveKnown) {
        $status = 'Unavailable'
        $reasons = @()
        if (-not $localKnown) { $reasons += ('Stored definition unavailable: ' + [string]$Stored.Reason) }
        if (-not $liveKnown) { $reasons += ('Live value unavailable: ' + [string]$liveError) }
        $detail = $reasons -join ' '
    } else {
        $localMatch = $false
        $liveMatch = $false
        if ([bool]$expectation.Present) {
            $localMatch = Test-LocalGpoVerificationValueMatch -Observed $localView -Target $Target
            $liveMatch = Test-LocalGpoVerificationValueMatch -Observed $liveView -Target $Target
        } else {
            $localMatch = -not [bool]$localView.Present
            $liveMatch = -not [bool]$liveView.Present
        }
        if ($localMatch -and $liveMatch) { $status = 'Verified' }
        elseif ($localMatch) {
            if ($Domain.Known -and $Domain.PartOfDomain) { $status = 'DomainOverride'; $detail = 'The local definition matches but the live value differs on a domain-joined host; a domain policy or pending refresh may override it.' }
            else { $status = 'LocalOnly'; $detail = 'The local definition matches but the live value differs; the policy has not taken effect (import/refresh success does not prove equivalence).' }
        }
        elseif ($liveMatch) { $status = 'EffectiveOnly'; $detail = 'The live value matches but the stored local definition does not; it is not provided by this package''s local policy.' }
        else { $status = 'Mismatch'; $detail = 'Neither the stored definition nor the live value matches the expectation.' }
    }

    return New-LocalGpoVerificationCheck -Name $checkName -Status $status -Expected $expectation `
        -Local $localView -Effective $liveView -Outcome $outcome -Detail $detail
}

function Get-LocalGpoVerificationSmbChecks {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$SmbTargets, [Parameter(Mandatory = $true)]$Entries)

    $checks = New-Object 'System.Collections.Generic.List[object]'
    $configuration = $null
    $failure = $null
    try {
        if ($null -eq (Get-Command -Name 'Get-SmbServerConfiguration' -ErrorAction SilentlyContinue)) { throw 'Get-SmbServerConfiguration is not available on this host.' }
        $configuration = Get-SmbServerConfiguration -ErrorAction Stop
    } catch { $failure = $_.Exception.Message }

    foreach ($target in $SmbTargets) {
        $entry = $null
        if ($Entries.ContainsKey([string]$target.EntryId)) { $entry = $Entries[[string]$target.EntryId] }
        $name = 'SMB.Live.' + [string]$target.SmbProperty
        if ($null -ne $entry -and $entry.State -in @('Interrupted', 'Recovered')) {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status ([string]$entry.State) -Detail ([string]$entry.Detail)))
            continue
        }
        if ($null -eq $configuration) {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Unavailable' -Detail ('Live SMB configuration unavailable: ' + [string]$failure)))
            continue
        }
        $actual = $configuration.($target.SmbProperty)
        $expected = ([uint64]$target.Value -ne 0)
        if ($null -eq $actual) {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Unavailable' -Expected $expected -Detail 'The live SMB configuration does not report this property.'))
        } elseif ([bool]$actual -eq $expected) {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Verified' -Expected $expected -Effective ([bool]$actual)))
        } else {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Mismatch' -Expected $expected -Effective ([bool]$actual) -Detail 'The live SMB server configuration differs from the hardened value.'))
        }
    }
    return $checks.ToArray()
}

function Get-LocalGpoVerificationServiceChecks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$StoredService,
        [Parameter(Mandatory = $true)]$Entries,
        [Parameter(Mandatory = $true)]$Domain
    )

    $checks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($target in $script:LocalGpoVerificationServiceTargets) {
        $serviceName = [string]$target.Name
        $live = $null
        $liveError = $null
        $liveKnown = $false
        try {
            $live = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $serviceName) -ErrorAction Stop | Select-Object -First 1
            $liveKnown = $true
        } catch { $liveError = $_.Exception.Message }

        $effectiveView = $null
        if ($liveKnown -and $null -ne $live) {
            $effectiveView = [pscustomobject]@{ StartMode = [string]$live.StartMode; State = [string]$live.State }
        }
        $entry = $null
        if ($null -ne $target.EntryId -and $Entries.ContainsKey([string]$target.EntryId)) { $entry = $Entries[[string]$target.EntryId] }

        $localView = $null
        $localKnown = $StoredService.Status -in @('Captured', 'Absent')
        if ($localKnown) {
            $definition = @($StoredService.Definitions | Where-Object { [string]::Equals([string]$_.ServiceName, $serviceName, [StringComparison]::OrdinalIgnoreCase) })
            if ($definition.Count -eq 1) { $localView = [pscustomobject]@{ Present = $true; StartupType = [string]$definition[0].StartupType; StartupValue = [int]$definition[0].StartupValue } }
            else { $localView = [pscustomobject]@{ Present = $false; StartupType = $null; StartupValue = $null } }
        }

        $name = 'Service.' + $serviceName
        if ($null -eq $entry) {
            if (-not $liveKnown) { $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Unavailable' -Local $localView -Detail ('Service state unavailable: ' + [string]$liveError))) }
            elseif ($null -eq $live) { $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'NotApplicable' -Local $localView -Detail 'The service is not installed.')) }
            else { $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Observed' -Local $localView -Effective $effectiveView -Detail 'No System Services policy expectation applies to this service.')) }
            continue
        }

        $expected = [pscustomobject]@{ StartupType = 'Disabled'; StartupValue = 4 }
        if ($entry.State -eq 'Interrupted' -or $entry.State -eq 'Recovered') {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status ([string]$entry.State) -Expected $expected -Local $localView -Effective $effectiveView -Outcome $entry.Outcome -Detail ([string]$entry.Detail)))
            continue
        }
        if (-not $localKnown -or -not $liveKnown) {
            $reasons = @()
            if (-not $localKnown) { $reasons += ('Stored System Services definition unavailable: ' + [string]$StoredService.Reason) }
            if (-not $liveKnown) { $reasons += ('Service state unavailable: ' + [string]$liveError) }
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'Unavailable' -Expected $expected -Local $localView -Effective $effectiveView -Outcome $entry.Outcome -Detail ($reasons -join ' ')))
            continue
        }
        if ($null -eq $live) {
            $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status 'NotApplicable' -Expected $expected -Local $localView -Outcome $entry.Outcome -Detail 'The service is not installed, so startup policy has no effective behavior to compare.'))
            continue
        }
        $localMatch = [bool]$localView.Present -and [int]$localView.StartupValue -eq 4
        $startupMatch = [string]::Equals([string]$live.StartMode, 'Disabled', [StringComparison]::OrdinalIgnoreCase)
        $stopped = [string]::Equals([string]$live.State, 'Stopped', [StringComparison]::OrdinalIgnoreCase)
        $status = 'Mismatch'
        $detail = 'Neither the stored definition nor the service startup mode is Disabled.'
        if ($localMatch -and $startupMatch -and $stopped) { $status = 'Verified'; $detail = $null }
        elseif ($localMatch -and $startupMatch) { $status = 'RestartRequired'; $detail = 'Startup is Disabled but the service is still ' + [string]$live.State + '; it stays running until stopped or the host restarts.' }
        elseif ($localMatch) {
            if ($Domain.Known -and $Domain.PartOfDomain) { $status = 'DomainOverride'; $detail = 'The local System Services definition is Disabled but the live startup mode is ' + [string]$live.StartMode + ' on a domain-joined host.' }
            else { $status = 'LocalOnly'; $detail = 'The local System Services definition is Disabled but the live startup mode is ' + [string]$live.StartMode + '; the policy has not been applied.' }
        }
        elseif ($startupMatch) { $status = 'EffectiveOnly'; $detail = 'The service is Disabled but not by the stored local System Services policy.' }
        $checks.Add((New-LocalGpoVerificationCheck -Name $name -Status $status -Expected $expected -Local $localView -Effective $effectiveView -Outcome $entry.Outcome -Detail $detail))
    }
    return $checks.ToArray()
}

function Get-LocalGpoVerificationExecutionPolicyChecks {
    [CmdletBinding()]
    param([AllowNull()]$Entry, [Parameter(Mandatory = $true)]$Domain)

    $checks = New-Object 'System.Collections.Generic.List[object]'
    $observation = $null
    try { $observation = Get-LocalGpoExecutionPolicyObservation }
    catch {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.Scopes' -Status 'Unavailable' -Detail ('Execution policy scopes unavailable: ' + $_.Exception.Message)))
        return $checks.ToArray()
    }
    $scopeView = [pscustomobject]@{
        LocalMachine = [string]$observation.LocalMachineScope
        MachinePolicy = [string]$observation.HigherPrecedenceScopes.MachinePolicy
        UserPolicy = [string]$observation.HigherPrecedenceScopes.UserPolicy
        Process = [string]$observation.HigherPrecedenceScopes.Process
        CurrentUser = [string]$observation.HigherPrecedenceScopes.CurrentUser
        Effective = [string]$observation.EffectivePolicy
        ControllingScope = [string]$observation.ControllingScope
    }
    if ($null -ne $Entry -and $Entry.State -in @('Interrupted', 'Recovered')) {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.LocalMachine' -Status ([string]$Entry.State) -Expected 'Restricted' -Effective $scopeView -Outcome $Entry.Outcome -Detail ([string]$Entry.Detail)))
        return $checks.ToArray()
    }

    $localMachineMatch = [string]::Equals($scopeView.LocalMachine, 'Restricted', [StringComparison]::OrdinalIgnoreCase)
    if ($localMachineMatch) {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.LocalMachine' -Status 'Verified' -Expected 'Restricted' -Effective $scopeView.LocalMachine))
    } else {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.LocalMachine' -Status 'Mismatch' -Expected 'Restricted' -Effective $scopeView.LocalMachine -Detail 'The LocalMachine execution policy scope is not Restricted.'))
    }

    $overrides = New-Object 'System.Collections.Generic.List[string]'
    foreach ($scopeName in @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser')) {
        $value = [string]$scopeView.$scopeName
        if (-not [string]::Equals($value, 'Undefined', [StringComparison]::OrdinalIgnoreCase) -and
            -not [string]::Equals($value, 'Restricted', [StringComparison]::OrdinalIgnoreCase)) {
            $overrides.Add($scopeName + '=' + $value)
        }
    }
    if ($overrides.Count -gt 0) {
        $domainNote = ''
        if ($Domain.Known -and $Domain.PartOfDomain) { $domainNote = ' The host is domain-joined; MachinePolicy/UserPolicy commonly come from domain Group Policy.' }
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.Overrides' -Status 'PolicyOverride' -Expected 'Restricted' -Effective $scopeView `
            -Detail ('Higher-precedence scopes override LocalMachine: ' + ($overrides -join ', ') + '.' + $domainNote)))
    } elseif (-not [string]::Equals($scopeView.Effective, 'Restricted', [StringComparison]::OrdinalIgnoreCase)) {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.Effective' -Status 'Mismatch' -Expected 'Restricted' -Effective $scopeView -Detail 'The effective execution policy is not Restricted and no higher-precedence scope explains it.'))
    } else {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'ExecutionPolicy.Effective' -Status 'Verified' -Expected 'Restricted' -Effective $scopeView -Detail 'No higher-precedence scope overrides LocalMachine.'))
    }
    return $checks.ToArray()
}

function Get-LocalGpoVerificationRestartChecks {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Restart = @())

    $checks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in @($Restart)) {
        $checks.Add((New-LocalGpoVerificationCheck -Name ('Restart.' + [string]$item.EntryId) -Status 'RestartRequired' -Outcome ([string]$item.Requirement) `
            -Detail ('The journal records a ' + [string]$item.Requirement + ' restart requirement.')))
    }
    if (Test-LocalGpoRegistryRecoveryWindowsHost) {
        $pending = New-Object 'System.Collections.Generic.List[string]'
        foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {
            try { if (Test-Path -LiteralPath $key) { $pending.Add($key) } } catch { }
        }
        if ($pending.Count -gt 0) { $checks.Add((New-LocalGpoVerificationCheck -Name 'Restart.PendingReboot' -Status 'RestartRequired' -Detail 'Windows reports a pending reboot.')) }
        else { $checks.Add((New-LocalGpoVerificationCheck -Name 'Restart.PendingReboot' -Status 'Verified' -Detail 'Windows reports no pending reboot markers.')) }
    } else {
        $checks.Add((New-LocalGpoVerificationCheck -Name 'Restart.PendingReboot' -Status 'Unavailable' -Detail 'Pending-reboot markers can only be read on Windows.'))
    }
    return $checks.ToArray()
}

function Test-LocalGpoHardening {
    <#
    .SYNOPSIS
        Read-only verification of local-GPO hardening policy, services, and recovery evidence.
    .DESCRIPTION
        Compares stored Registry.pol and System Services definitions with live
        SMB, WDigest, RDP/WinRM, service, and execution-policy state, and with
        the durable ownership/recovery evidence when -ManifestPath is given.
        Without a manifest the SMB, WDigest, and execution-policy baseline is
        checked and the other entries are only observed. Makes no
        configuration or recovery writes and never acquires LGPO.exe.
    .PARAMETER ManifestPath
        Optional run-manifest.json of a prior hardening run.
    .PARAMETER LGPOPath
        Optional existing LGPO.exe used to parse the stored Registry.pol.
    .PARAMETER RegistryPolicyPath
        Optional override of the machine Registry.pol location.
    .PARAMETER ServicePolicyPath
        Optional override of the machine GptTmpl.inf location.
    #>
    [CmdletBinding()]
    param(
        [string]$ManifestPath,
        [string]$LGPOPath,
        [string]$RegistryPolicyPath,
        [string]$ServicePolicyPath
    )

    $components = New-Object 'System.Collections.Generic.List[object]'
    $entries = @{}
    $restart = @()
    $mode = 'Baseline'
    if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $mode = 'Manifest'
        $evidence = Get-LocalGpoVerificationJournalEvidence -ManifestPath $ManifestPath
        foreach ($component in @($evidence.Components)) { $components.Add($component) }
        $entries = $evidence.Entries
        $restart = @($evidence.Restart)
    }

    $domain = Get-LocalGpoVerificationDomainJoined
    $storedRegistry = Get-LocalGpoVerificationStoredRegistryPolicy -RegistryPolicyPath $RegistryPolicyPath -LGPOPath $LGPOPath
    $lgpoChecks = New-Object 'System.Collections.Generic.List[object]'
    if ($null -ne $storedRegistry.Lgpo -and [bool]$storedRegistry.Lgpo.Available) {
        $lgpoChecks.Add((New-LocalGpoVerificationCheck -Name 'Lgpo.Executable' -Status 'Verified' -Detail ('Existing LGPO.exe inspected (version ' + [string]$storedRegistry.Lgpo.Version + '); no acquisition was attempted.')))
    } elseif ($storedRegistry.Status -eq 'Absent') {
        $lgpoChecks.Add((New-LocalGpoVerificationCheck -Name 'Lgpo.Executable' -Status 'NotApplicable' -Detail 'No stored Registry.pol exists, so LGPO.exe is not needed.'))
    } else {
        $lgpoChecks.Add((New-LocalGpoVerificationCheck -Name 'Lgpo.Executable' -Status 'Unavailable' -Detail ([string]$storedRegistry.Reason)))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'Lgpo' -Checks $lgpoChecks.ToArray()))

    $registryChecks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($target in $script:LocalGpoVerificationRegistryTargets) {
        if ($target.Group -eq 'ExecutionPolicy') { continue }
        $entry = $null
        if ($entries.ContainsKey([string]$target.EntryId)) { $entry = $entries[[string]$target.EntryId] }
        $registryChecks.Add((Get-LocalGpoVerificationRegistryCheck -Target $target -Stored $storedRegistry -Entry $entry -Domain $domain))
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'RegistryPolicy' -Checks $registryChecks.ToArray() -Summary ('Stored Registry.pol: ' + [string]$storedRegistry.Status + '.')))

    $smbTargets = @($script:LocalGpoVerificationRegistryTargets | Where-Object { $_.Group -eq 'SMB' })
    $components.Add((New-LocalGpoVerificationComponent -Name 'Smb' -Checks @(Get-LocalGpoVerificationSmbChecks -SmbTargets $smbTargets -Entries $entries)))

    $rdpChecks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($directTarget in @((Get-LocalGpoRDPDirectRegistryTarget -EntryId 'RDP.Direct.fDenyTSConnections'), (Get-LocalGpoRDPDirectRegistryTarget -EntryId 'RDP.Direct.UserAuthentication'))) {
        try {
            $directLive = Get-LocalGpoRegistryValueState -Path ([string]$directTarget.Path) -Name ([string]$directTarget.Name)
            $rdpChecks.Add((New-LocalGpoVerificationCheck -Name ('Rdp.' + [string]$directTarget.Name) -Status 'Observed' -Effective (ConvertTo-LocalGpoVerificationValueView -Observed $directLive) -Detail 'Direct RDP value observed; the policy comparison is under RegistryPolicy.'))
        } catch {
            $rdpChecks.Add((New-LocalGpoVerificationCheck -Name ('Rdp.' + [string]$directTarget.Name) -Status 'Unavailable' -Detail $_.Exception.Message))
        }
    }
    $components.Add((New-LocalGpoVerificationComponent -Name 'RdpDirect' -Checks $rdpChecks.ToArray()))

    $storedService = Get-LocalGpoVerificationStoredServicePolicy -ServicePolicyPath $ServicePolicyPath
    $components.Add((New-LocalGpoVerificationComponent -Name 'Services' -Checks @(Get-LocalGpoVerificationServiceChecks -StoredService $storedService -Entries $entries -Domain $domain) -Summary ('Stored System Services policy: ' + [string]$storedService.Status + '.')))

    $executionEntry = $null
    if ($entries.ContainsKey('PowerShell.ExecutionPolicy')) { $executionEntry = $entries['PowerShell.ExecutionPolicy'] }
    $executionTarget = @($script:LocalGpoVerificationRegistryTargets | Where-Object { $_.EntryId -eq 'PowerShell.ExecutionPolicy' })[0]
    $executionChecks = New-Object 'System.Collections.Generic.List[object]'
    $executionChecks.Add((Get-LocalGpoVerificationRegistryCheck -Target $executionTarget -Stored $storedRegistry -Entry $executionEntry -Domain $domain))
    foreach ($check in @(Get-LocalGpoVerificationExecutionPolicyChecks -Entry $executionEntry -Domain $domain)) { $executionChecks.Add($check) }
    $components.Add((New-LocalGpoVerificationComponent -Name 'ExecutionPolicy' -Checks $executionChecks.ToArray()))

    $components.Add((New-LocalGpoVerificationComponent -Name 'Restart' -Checks @(Get-LocalGpoVerificationRestartChecks -Restart $restart)))

    $worstRank = 0
    foreach ($component in $components) {
        foreach ($check in @($component.Checks)) {
            $rank = Get-LocalGpoVerificationStatusRank -Status ([string]$check.Status)
            if ($rank -gt $worstRank) { $worstRank = $rank }
        }
    }
    $overall = 'Verified'
    if ($worstRank -ge 5) { $overall = 'Mismatch' }
    elseif ($worstRank -eq 4) { $overall = 'Interrupted' }
    elseif ($worstRank -ge 3) { $overall = 'Incomplete' }

    return [pscustomobject]@{
        SchemaVersion = $script:LocalGpoVerificationSchemaVersion
        Status = $overall
        Mode = $mode
        GeneratedAtUtc = [DateTime]::UtcNow.ToString('o')
        DomainJoined = $(if ($domain.Known) { [bool]$domain.PartOfDomain } else { $null })
        Components = $components.ToArray()
    }
}
