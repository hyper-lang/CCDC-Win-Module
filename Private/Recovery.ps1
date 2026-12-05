#Requires -Version 5.1

$script:LocalGpoRecoveryHandlers = @{}

function Register-LocalGpoRecoveryHandler {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('MachineRegistryPolValue', 'MachineRegistryValue', 'LocalGroupMembership', 'LocalAccountCreation', 'Service', 'DirectServiceConfiguration', 'SystemServicePolicy', 'WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService', 'OptionalFeature', 'FirewallProfile', 'FirewallRule', 'FirewallRpcTransformation', 'NetworkAdapterBinding', 'AccountPassword', 'VolumeShadowCopy', 'Software', 'Configuration')][string]$Type,
        [Parameter(Mandatory = $true)][scriptblock]$Plan,
        [Parameter(Mandatory = $true)][scriptblock]$RestoreStoredDefinitions,
        [Parameter(Mandatory = $true)][scriptblock]$RefreshPolicy,
        [Parameter(Mandatory = $true)][scriptblock]$RestoreLiveState,
        [Parameter(Mandatory = $true)][scriptblock]$Verify,
        [scriptblock]$GetResourceState
    )

    $script:LocalGpoRecoveryHandlers[$Type] = [pscustomobject]@{
        Type = $Type
        Plan = $Plan
        RestoreStoredDefinitions = $RestoreStoredDefinitions
        RefreshPolicy = $RefreshPolicy
        RestoreLiveState = $RestoreLiveState
        Verify = $Verify
        GetResourceState = $GetResourceState
    }
}

function Assert-LocalGpoMembershipRecoveryReferences {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object[]]$Recorded,
        [Parameter(Mandatory = $true)][object[]]$Expected,
        [Parameter(Mandatory = $true)][string]$EntryId
    )

    if ($Recorded.Count -ne $Expected.Count) {
        throw "Membership mutation '$EntryId' has an incomplete preparation or operation-stage artifact reference list."
    }
    for ($index = 0; $index -lt $Expected.Count; $index++) {
        $actual = $Recorded[$index]
        $expectedReference = $Expected[$index]
        foreach ($propertyName in @('SchemaVersion', 'ArtifactName', 'RelativePath', 'SHA256', 'ArtifactStatus', 'SelectorType', 'Collection', 'PolicyStore', 'StateStatus')) {
            if ([string]$actual.$propertyName -cne [string]$expectedReference.$propertyName) {
                throw "Membership mutation '$EntryId' has an invalid hash-validated reference for '$($expectedReference.ArtifactName)'."
            }
        }
        if ((ConvertTo-Json -InputObject $actual.Match -Compress -Depth 8) -cne
            (ConvertTo-Json -InputObject $expectedReference.Match -Compress -Depth 8)) {
            throw "Membership mutation '$EntryId' has a mismatched selector for '$($expectedReference.ArtifactName)'."
        }
        if ($null -ne $expectedReference.PSObject.Properties['StoredGroup'] -and
            ($null -eq $actual.StoredGroup -or
                (ConvertTo-Json -InputObject $actual.StoredGroup -Compress -Depth 16) -cne
                (ConvertTo-Json -InputObject $expectedReference.StoredGroup -Compress -Depth 16))) {
            throw "Membership mutation '$EntryId' has group evidence that differs from its hash-validated '$($expectedReference.ArtifactName)' artifact."
        }
    }
}

function Get-LocalGpoMembershipRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $intent = $Effect.Intent
    $entry = $intent.Entry
    $operationName = [string]$Effect.OperationName
    $entryId = [string]$Effect.EntryId
    $operationId = [string]$Effect.OperationId
    $groupSid = $null
    $action = $null
    $identity = $null
    switch ($operationName) {
        'Remove Admin Users' {
            $groupSid = 'S-1-5-32-544'; $action = 'Remove'; $entryIdExpected = 'Administrators.Membership'
            $identity = 'LocalGroup:S-1-5-32-544:Members'
            break
        }
        'Remove RDP Users' {
            $groupSid = 'S-1-5-32-555'; $action = 'Remove'; $entryIdExpected = 'RemoteDesktopUsers.Membership'
            $identity = 'LocalGroup:S-1-5-32-555:Members'
            break
        }
        'Add Competition Users' {
            $groupSid = 'S-1-5-32-544'; $action = 'Add'; $entryIdExpected = 'CCDC.ccdcuser1.Administrators'
            $identity = 'LocalGroup:S-1-5-32-544:ccdcuser1'
            break
        }
        default { throw "Membership mutation '$entryId' is not an automatically recoverable package-owned operation." }
    }
    if ([string]$Effect.Type -cne 'LocalGroupMembership' -or [string]$intent.Entry.Type -cne 'LocalGroupMembership' -or
        $entryId -cne $entryIdExpected -or [string]$entry.EntryId -cne $entryIdExpected -or
        [string]$entry.Store -cne 'LocalSAM' -or [string]$entry.Identity -cne $identity -or
        $operationId -notmatch '^[0-9a-fA-F]{32}$' -or [string]$intent.OperationId -cne $operationId -or
        [string]$intent.OperationName -cne $operationName -or
        [string]$intent.Entry.EntryId -cne [string]$Effect.EntryId) {
        throw "Membership mutation '$entryId' does not match an exact package-owned operation and group identity."
    }
    if ([string]$Effect.OwnershipStatus -ne 'Recorded' -or $null -eq $Effect.Terminal -or
        [string]$Effect.Terminal.Event -cne 'MutationCompleted' -or $null -eq $Effect.Terminal.ObservedState) {
        throw "Membership mutation '$entryId' has no successfully completed, durable forward outcome."
    }

    $principalSid = [string]$intent.IntendedState.PrincipalSid
    if ([string]$intent.IntendedState.GroupSid -ine $groupSid -or $principalSid -notmatch '^S-\d(?:-\d+)+$') {
        throw "Membership mutation '$entryId' has an invalid group or principal SID."
    }
    $immediate = $intent.IntendedState.ImmediatePriorMembership
    $separateImmediate = $intent.ImmediatePriorState
    $observed = $Effect.Terminal.ObservedState
    $observedAt = [DateTime]::MinValue
    $intendedProperties = @($intent.IntendedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    $expectedIntendedProperties = if ($action -eq 'Remove') {
        @('GroupSid', 'PrincipalSid', 'ImmediatePriorMembership', 'StageInventoryArtifactName', 'IntendedRemoval') | Sort-Object
    } else {
        @('GroupSid', 'PrincipalSid', 'ImmediatePriorMembership', 'Action', 'AccountName', 'IntendedAddition') | Sort-Object
    }
    $immediateProperties = if ($null -eq $immediate) { @() } else { @($immediate.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object) }
    $terminalProperties = if ($null -eq $observed) { @() } else { @($observed.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object) }
    $expectedImmediateProperties = @('GroupSid', 'PrincipalSid', 'Present', 'Name', 'ObjectClass', 'PrincipalSource', 'ObservedAtUtc') | Sort-Object
    $expectedTerminalProperties = @('GroupSid', 'PrincipalSid', 'MembershipPresent', 'Outcome', 'ObservedAtUtc') | Sort-Object
    if ($null -eq $immediate -or [string]$immediate.GroupSid -ine $groupSid -or
        [string]$immediate.PrincipalSid -ine $principalSid -or $immediate.Present -isnot [bool] -or
        ($immediateProperties -join '|') -cne ($expectedImmediateProperties -join '|') -or
        ($intendedProperties -join '|') -cne ($expectedIntendedProperties -join '|') -or
        ($terminalProperties -join '|') -cne ($expectedTerminalProperties -join '|') -or
        [string]::IsNullOrWhiteSpace([string]$immediate.Name) -or
        -not [DateTime]::TryParse([string]$immediate.ObservedAtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$observedAt) -or
        ($null -ne $separateImmediate -and (ConvertTo-Json -InputObject $separateImmediate -Compress -Depth 8) -cne
            (ConvertTo-Json -InputObject $immediate -Compress -Depth 8)) -or
        [string]$observed.GroupSid -ine $groupSid -or [string]$observed.PrincipalSid -ine $principalSid -or
        $observed.MembershipPresent -isnot [bool] -or
        [string]$observed.Outcome -notin @('Removed', 'Added', 'AlreadyPresent') -or
        -not [DateTime]::TryParse([string]$observed.ObservedAtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$observedAt)) {
        throw "Membership mutation '$entryId' has invalid immediate or terminal membership observations."
    }

    $definitions = @(Get-LocalGpoOperationMutationDefinitions -OperationName $operationName -Manifest $Context.Manifest | Where-Object {
        [string]$_.EntryId -ceq $entryIdExpected
    })
    if ($definitions.Count -ne 1 -or [string]$definitions[0].Identity -cne $identity -or
        [string]$definitions[0].Type -cne 'LocalGroupMembership' -or [string]$definitions[0].Store -cne 'LocalSAM') {
        throw "Membership mutation '$entryId' is absent from the current package mutation catalog."
    }
    $stageArtifactName = if ($action -eq 'Remove') { [string]$intent.IntendedState.StageInventoryArtifactName } else { '' }
    $referenceArguments = @{
        Manifest = $Context.Manifest; Definition = $definitions[0]
    }
    if ($action -eq 'Remove') {
        $referenceArguments.MembershipStageArtifactName = $stageArtifactName
        $referenceArguments.OperationId = [string]$Effect.OperationId
        $referenceArguments.OperationName = $operationName
        $referenceArguments.GroupSid = $groupSid
    }
    # Rebuilding references reads the preparation inventory and, for removals,
    # the operation-stage inventory through the SHA-256 validating artifact reader.
    $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences @referenceArguments)
    Assert-LocalGpoMembershipRecoveryReferences -Recorded @($intent.PriorStateReferences) `
        -Expected $expectedReferences -EntryId $entryId

    if ($action -eq 'Remove') {
        Assert-LocalGpoMembershipRemovalIntent -OperationName $operationName -EntryId $entryId `
            -IntendedState $intent.IntendedState -Manifest $Context.Manifest -OperationId ([string]$Effect.OperationId)
        if ([bool]$immediate.Present -ne $true -or [string]$observed.Outcome -cne 'Removed' -or
            [bool]$observed.MembershipPresent) {
            throw "Membership removal '$entryId' does not record the intended present-to-absent transition."
        }
        $member = [pscustomobject]@{ Name = [string]$immediate.Name; SID = $principalSid }
        if (Test-LocalGpoProtectedGroupMember -Member $member -GroupSid $groupSid) {
            throw "Membership removal '$entryId' targets a protected principal and cannot be automatically reversed."
        }
        $priorPresent = $true
    } else {
        if (-not [string]::IsNullOrWhiteSpace([string]$intent.IntendedState.StageInventoryArtifactName)) {
            throw "Membership addition '$entryId' unexpectedly references an operation-stage removal artifact."
        }
        Assert-LocalGpoMembershipAdditionIntent -OperationName $operationName -EntryId $entryId `
            -IntendedState $intent.IntendedState -Manifest $Context.Manifest -OperationId ([string]$Effect.OperationId) `
            -MutationStates $Context.OwnershipState.Mutations
        if (-not [bool]$observed.MembershipPresent -or [string]$observed.Outcome -notin @('Added', 'AlreadyPresent') -or
            ([string]$observed.Outcome -eq 'Added' -and [bool]$immediate.Present)) {
            throw "Membership addition '$entryId' does not record a valid Added or AlreadyPresent terminal outcome."
        }
        $account = Get-LocalGpoCCDCAccountByName -AccountName 'ccdcuser1'
        if ($null -eq $account -or -not [string]::Equals((Get-LocalGpoPrincipalSid -Principal $account), $principalSid, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The original ccdcuser1 account for membership addition '$entryId' is missing or has a different SID; recovery will not recreate it."
        }
        $priorPresent = [bool]$immediate.Present
    }

    return [pscustomobject]@{
        Action = $action; OperationName = $operationName; EntryId = $entryIdExpected
        GroupSid = $groupSid; PrincipalSid = $principalSid.ToUpperInvariant()
        ImmediatePriorMembership = $immediate; PriorPresent = $priorPresent
        ForwardPresent = [bool]$observed.MembershipPresent; ForwardOutcome = [string]$observed.Outcome
    }
}

function Get-LocalGpoMembershipRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoMembershipRecoveryDetails -Context $Context -Effect $Effect
        $current = Get-LocalGpoMembershipRecoveryResourceState -GroupSid $details.GroupSid -PrincipalSid $details.PrincipalSid
        if ($details.Action -eq 'Add' -and $details.ForwardOutcome -eq 'AlreadyPresent') {
            if ([bool]$current.Present -eq $details.PriorPresent) {
                return [pscustomobject]@{ Status = 'NoEffect'; Reason = 'CCDC membership was already present or has returned to its prior state; no addition is owned.'; Observation = $current }
            }
            return [pscustomobject]@{ Status = 'Conflict'; Reason = 'The CCDC membership was not added by this mutation and current membership differs from its immediate prior state.'; Observation = $current }
        }
        if ([bool]$current.Present -eq $details.PriorPresent) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Current membership matches the validated immediate prior state.'; Observation = $current }
        }
        if ([bool]$current.Present -ne $details.ForwardPresent) {
            return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Current membership differs from both the validated immediate prior state and terminal forward outcome.'; Observation = $current }
        }
        return [pscustomobject]@{ Status = 'Ready'; Reason = 'Current membership matches the validated terminal forward outcome.'; Observation = $current }
    } catch {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "Membership recovery plan could not be validated: $($_.Exception.Message)"; Observation = $null }
    }
}

function Invoke-LocalGpoMembershipRecoveryRestore {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoMembershipRecoveryDetails -Context $Context -Effect $Effect
        $current = Get-LocalGpoMembershipRecoveryResourceState -GroupSid $details.GroupSid -PrincipalSid $details.PrincipalSid
        if ($details.Action -eq 'Add' -and $details.ForwardOutcome -eq 'AlreadyPresent') {
            if ([bool]$current.Present -eq $details.PriorPresent) {
                return [pscustomobject]@{ Status = 'NoEffect'; Reason = 'No CCDC membership addition was owned.'; Observation = $current }
            }
            return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Unowned CCDC membership changed after its forward operation; it was preserved.'; Observation = $current }
        }
        if ([bool]$current.Present -eq $details.PriorPresent) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Current membership already matches the validated immediate prior state.'; Observation = $current }
        }
        if ([bool]$current.Present -ne $details.ForwardPresent) {
            return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Current membership diverged from both validated ownership states; no change was made.'; Observation = $current }
        }

        $groupName = [string]$current.GroupName
        if ([string]::IsNullOrWhiteSpace($groupName)) {
            return [pscustomobject]@{ Status = 'Unresolved'; Reason = 'The existing local group has no usable name; recovery will not recreate it.'; Observation = $current }
        }
        $memberId = ConvertTo-LocalGpoMembershipPrincipalIdentifier -PrincipalSid $details.PrincipalSid
        if ($details.Action -eq 'Remove') {
            Add-LocalGroupMember -Group $groupName -Member $memberId -ErrorAction Stop
        } else {
            # The exact CCDC addition is the one supported inverse that removes
            # ccdcuser1 from Administrators; this does not delete the account.
            Remove-LocalGroupMember -Group $groupName -Member $memberId -Confirm:$false -ErrorAction Stop
        }

        $verified = Get-LocalGpoMembershipRecoveryResourceState -GroupSid $details.GroupSid -PrincipalSid $details.PrincipalSid
        if ([bool]$verified.Present -ne $details.PriorPresent) {
            return [pscustomobject]@{ Status = 'Failed'; Reason = 'The membership command ran but the exact prior membership state did not verify.'; Observation = $verified }
        }
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'The exact membership mutation reached its validated immediate prior state.'; Observation = $verified }
    } catch {
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Membership recovery write failed: $($_.Exception.Message)"; Observation = $null }
    }
}

function Test-LocalGpoMembershipRecoveryRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoMembershipRecoveryDetails -Context $Context -Effect $Effect
        $current = Get-LocalGpoMembershipRecoveryResourceState -GroupSid $details.GroupSid -PrincipalSid $details.PrincipalSid
        if ($details.Action -eq 'Add' -and $details.ForwardOutcome -eq 'AlreadyPresent') {
            if ([bool]$current.Present -eq $details.PriorPresent) {
                return [pscustomobject]@{ Status = 'NoEffect'; Reason = 'No owned CCDC membership addition required reversal.'; Observation = $current }
            }
            return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Unowned CCDC membership does not match its immediate prior state.'; Observation = $current }
        }
        if ([bool]$current.Present -eq $details.PriorPresent) {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'Fresh membership observation matches the validated immediate prior state.'; Observation = $current }
        }
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Fresh membership observation does not match the validated immediate prior state.'; Observation = $current }
    } catch {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "Membership recovery verification failed: $($_.Exception.Message)"; Observation = $null }
    }
}

function Test-LocalGpoNetworkProtocolRecoveryCandidate {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    if ([string]$Effect.Type -eq 'NetworkAdapterBinding') { return $true }
    if ([string]$Effect.Type -ne 'Configuration') { return $false }
    $entry = $Effect.Intent.Entry
    return ([string]$entry.EntryId -like 'NetworkAdapter.NetBIOS.*' -or
        [string]$entry.Identity -like 'NetworkAdapter:*:NetBIOS:TcpipNetbiosOptions')
}

function Assert-LocalGpoNetworkProtocolRecoveryReferences {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object[]]$Recorded,
        [Parameter(Mandatory = $true)][object[]]$Expected,
        [Parameter(Mandatory = $true)][string]$EntryId
    )

    if ($Recorded.Count -ne 2 -or $Expected.Count -ne 2) {
        throw "Network-protocol mutation '$EntryId' must have hash-validated preparation and operation-stage references."
    }
    for ($index = 0; $index -lt $Expected.Count; $index++) {
        $actual = $Recorded[$index]
        $expectedReference = $Expected[$index]
        foreach ($propertyName in @('SchemaVersion', 'ArtifactName', 'RelativePath', 'SHA256', 'ArtifactStatus', 'SelectorType', 'Collection', 'PolicyStore', 'StateStatus')) {
            if ([string]$actual.$propertyName -cne [string]$expectedReference.$propertyName) {
                throw "Network-protocol mutation '$EntryId' has an invalid reference to '$($expectedReference.ArtifactName)'."
            }
        }
        if ((ConvertTo-Json -InputObject $actual.Match -Compress -Depth 8) -cne
            (ConvertTo-Json -InputObject $expectedReference.Match -Compress -Depth 8) -or
            $null -eq $actual.StoredSetting -or
            (ConvertTo-Json -InputObject $actual.StoredSetting -Compress -Depth 12) -cne
            (ConvertTo-Json -InputObject $expectedReference.StoredSetting -Compress -Depth 12)) {
            throw "Network-protocol mutation '$EntryId' has stored settings that differ from hash-validated inventory evidence."
        }
    }
}

function Get-LocalGpoNetworkProtocolRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    if (-not (Test-LocalGpoNetworkProtocolRecoveryCandidate -Effect $Effect)) {
        throw "Configuration mutation '$($Effect.EntryId)' is not an automatically recoverable network-protocol setting."
    }
    $intent = $Effect.Intent
    $entry = $intent.Entry
    $operationId = [string]$Effect.OperationId
    $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $intent.IntendedState.AdapterIdentity
    if ([string]$Effect.OperationName -cne 'Disable Unused Network Protocols' -or
        [string]$intent.OperationName -cne 'Disable Unused Network Protocols' -or
        [string]$intent.OperationId -cne $operationId -or $operationId -notmatch '^[0-9a-fA-F]{32}$' -or
        [string]$Effect.OwnershipStatus -cne 'Recorded' -or
        [string]$Effect.OwnershipEvent -cne 'MutationCompleted' -or
        $null -eq $Effect.Terminal -or [string]$Effect.Terminal.Event -cne 'MutationCompleted' -or
        $null -eq $Effect.Terminal.ObservedState -or $null -eq $identity) {
        throw "Network-protocol mutation '$($Effect.EntryId)' has no valid, durable completed forward outcome."
    }

    $setting = [string]$intent.IntendedState.Setting
    $immediate = $intent.ImmediatePriorState
    $observed = $Effect.Terminal.ObservedState
    $immediatePropertyNames = @($immediate.PSObject.Properties.Name | ForEach-Object { [string]$_ } | Sort-Object)
    $observedPropertyNames = @($observed.PSObject.Properties.Name | ForEach-Object { [string]$_ } | Sort-Object)
    $intendedPropertyNames = @($intent.IntendedState.PSObject.Properties.Name | ForEach-Object { [string]$_ } | Sort-Object)
    if ([string]$Effect.Type -eq 'NetworkAdapterBinding') {
        $entryId = 'NetworkAdapter.IPv6.' + $identity
        $resourceIdentity = 'NetworkAdapter:' + $identity + ':Binding:ms_tcpip6'
        if ([string]$entry.Type -cne 'NetworkAdapterBinding' -or [string]$entry.Store -cne 'NetAdapterBinding:ms_tcpip6' -or
            [string]$entry.EntryId -cne $entryId -or [string]$Effect.EntryId -cne $entryId -or
            [string]$entry.Identity -cne $resourceIdentity -or $setting -cne 'IPv6Binding' -or
            ($intendedPropertyNames -join '|') -cne (@('AdapterIdentity', 'Setting', 'Value') -join '|') -or
            $intent.IntendedState.Value -isnot [bool] -or [bool]$intent.IntendedState.Value -or
            $null -eq $immediate -or ($immediatePropertyNames -join '|') -cne (@('AdapterIdentity', 'AdapterStatus', 'Reason', 'Setting', 'Status', 'Value') -join '|') -or $immediate.Value -isnot [bool] -or
            [string]$immediate.Status -cne 'Captured' -or [string]$immediate.AdapterIdentity -cne $identity -or
            [string]$immediate.Setting -cne 'IPv6Binding' -or [string]$immediate.AdapterStatus -cne 'Up' -or
            -not [bool]$immediate.Value -or [string]$observed.Status -cne 'Captured' -or
            [string]$observed.AdapterIdentity -cne $identity -or [string]$observed.Setting -cne 'IPv6Binding' -or
            [string]$observed.AdapterStatus -cne 'Up' -or
            ($observedPropertyNames -join '|') -cne (@('AdapterIdentity', 'AdapterStatus', 'Reason', 'Setting', 'Status', 'Value') -join '|') -or
            $observed.Value -isnot [bool] -or [bool]$observed.Value) {
            throw "IPv6 binding mutation '$($Effect.EntryId)' does not record an exact owned enabled-to-disabled transition."
        }
        $collection = 'Adapters'
        $stageSourceSetting = 'IPv6Binding'
        $targetValue = [bool]$intent.IntendedState.Value
        $priorValue = [bool]$immediate.Value
    } else {
        $entryId = 'NetworkAdapter.NetBIOS.' + $identity
        $resourceIdentity = 'NetworkAdapter:' + $identity + ':NetBIOS:TcpipNetbiosOptions'
        if ([string]$entry.Type -cne 'Configuration' -or [string]$entry.Store -cne 'Win32_NetworkAdapterConfiguration' -or
            [string]$entry.EntryId -cne $entryId -or [string]$Effect.EntryId -cne $entryId -or
            [string]$entry.Identity -cne $resourceIdentity -or $setting -cne 'NetBIOS' -or
            ($intendedPropertyNames -join '|') -cne (@('AdapterIdentity', 'Setting', 'Value') -join '|') -or
            $null -eq $intent.IntendedState.Value -or [int]$intent.IntendedState.Value -ne 2 -or
            $null -eq $immediate -or ($immediatePropertyNames -join '|') -cne (@('AdapterIdentity', 'IPEnabled', 'Reason', 'Setting', 'Status', 'Value') -join '|') -or
            [string]$immediate.Status -cne 'Captured' -or [string]$immediate.AdapterIdentity -cne $identity -or
            [string]$immediate.Setting -cne 'NetBIOS' -or -not [bool]$immediate.IPEnabled -or
            [int]$immediate.Value -notin @(0, 1) -or [string]$observed.Status -cne 'Captured' -or
            [string]$observed.AdapterIdentity -cne $identity -or [string]$observed.Setting -cne 'NetBIOS' -or
            -not [bool]$observed.IPEnabled -or [int]$observed.Value -ne 2 -or
            ($observedPropertyNames -join '|') -cne (@('AdapterIdentity', 'IPEnabled', 'Reason', 'RestartRequired', 'ReturnValue', 'Setting', 'Status', 'Value') -join '|') -or
            $null -eq $observed.PSObject.Properties['ReturnValue'] -or [int]$observed.ReturnValue -notin @(0, 1) -or
            $observed.RestartRequired -isnot [bool] -or [bool]$observed.RestartRequired -ne ([int]$observed.ReturnValue -eq 1)) {
            throw "NetBIOS mutation '$($Effect.EntryId)' does not record a valid prior observation and successful WMI forward outcome."
        }
        $collection = 'NetbiosConfigurations'
        $stageSourceSetting = 'NetBIOS'
        $targetValue = [int]$intent.IntendedState.Value
        $priorValue = [int]$immediate.Value
    }
    $immediateReason = if ($null -eq $immediate.PSObject.Properties['Reason']) { '' } else { [string]$immediate.Reason }
    if (-not [string]::IsNullOrEmpty($immediateReason)) { throw "Network-protocol mutation '$($Effect.EntryId)' has an immediate observation error." }
    $observedReason = if ($null -eq $observed.PSObject.Properties['Reason']) { '' } else { [string]$observed.Reason }
    if (-not [string]::IsNullOrEmpty($observedReason)) { throw "Network-protocol mutation '$($Effect.EntryId)' has a terminal observation error." }

    $stage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $Context.Manifest -OperationId $operationId
    $definitions = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Disable Unused Network Protocols' `
        -Manifest $Context.Manifest -NetworkProtocolStageInventory $stage | Where-Object { [string]$_.EntryId -ceq $entryId })
    if ($definitions.Count -ne 1 -or [string]$definitions[0].Type -cne [string]$entry.Type -or
        [string]$definitions[0].Store -cne [string]$entry.Store -or [string]$definitions[0].Identity -cne $resourceIdentity) {
        throw "Network-protocol mutation '$($Effect.EntryId)' is absent from the current validated package catalog."
    }
    $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Context.Manifest -Definition $definitions[0] `
        -NetworkProtocolOperationId $operationId)
    Assert-LocalGpoNetworkProtocolRecoveryReferences -Recorded @($intent.PriorStateReferences) `
        -Expected $expectedReferences -EntryId $entryId
    $preparation = $expectedReferences[0].StoredSetting
    $stageSetting = $expectedReferences[1].StoredSetting
    # @(if ...) keeps one matching record an array; a bare if-assignment unrolls it and 5.1 has no .Count on a scalar.
    $stageRecords = @(if ($collection -eq 'Adapters') {
        $stage.Adapters | Where-Object { [string]$_.AdapterIdentity -ceq $identity }
    } else {
        $stage.NetbiosConfigurations | Where-Object { [string]$_.AdapterIdentity -ceq $identity }
    })
    if ([string]$expectedReferences[0].SelectorType -cne 'NetworkProtocolInventory' -or
        [string]$expectedReferences[1].SelectorType -cne 'NetworkProtocolStageInventory' -or
        [string]$expectedReferences[0].Collection -cne $collection -or [string]$expectedReferences[1].Collection -cne $collection -or
        [string]$expectedReferences[0].Match.AdapterIdentity -cne $identity -or
        [string]$expectedReferences[1].Match.AdapterIdentity -cne $identity -or
        [string]$expectedReferences[0].Match.Setting -cne $stageSourceSetting -or
        [string]$expectedReferences[1].Match.Setting -cne $stageSourceSetting -or
        [string]$preparation.AdapterIdentity -cne $identity -or [string]$stageSetting.AdapterIdentity -cne $identity -or
        $stageRecords.Count -ne 1) {
        throw "Network-protocol mutation '$($Effect.EntryId)' has preparation or stage evidence for another resource."
    }
    if ([string]$entry.Type -ceq 'NetworkAdapterBinding') {
        if ([string]$preparation.StateStatus -cne 'Captured' -or [string]$preparation.Setting -cne 'IPv6Binding' -or
            [string]$preparation.ComponentID -cne 'ms_tcpip6' -or $null -eq $preparation.Enabled -or
            [string]$stageSetting.StateStatus -cne 'Captured' -or [string]$stageSetting.Setting -cne 'IPv6Binding' -or
            [string]$stageSetting.ComponentID -cne 'ms_tcpip6' -or $null -eq $stageSetting.Enabled -or
            [string]$stageSetting.Status -cne 'Up' -or [bool]$stageSetting.Enabled -ne $priorValue -or
            [string]$stageRecords[0].Status -cne 'Up') {
            throw "IPv6 binding mutation '$entryId' immediate value does not match captured preparation and operation-stage evidence."
        }
    } else {
        if ((ConvertTo-LocalGpoStableAdapterIdentity -Value $preparation.SettingID) -cne $identity -or
            (ConvertTo-LocalGpoStableAdapterIdentity -Value $stageSetting.SettingID) -cne $identity -or
            [string]$preparation.Setting -cne 'NetBIOS' -or [string]$stageSetting.Setting -cne 'NetBIOS' -or
            -not [bool]$preparation.IPEnabled -or -not [bool]$stageSetting.IPEnabled -or
            [int]$preparation.TcpipNetbiosOptions -notin @(0, 1, 2) -or
            [int]$stageSetting.TcpipNetbiosOptions -notin @(0, 1) -or
            [int]$stageSetting.TcpipNetbiosOptions -ne $priorValue -or
            [string]$stageRecords[0].SettingID -cne [string]$stageSetting.SettingID -or
            [string]$stageRecords[0].Description -cne [string]$stageSetting.Description) {
            throw "NetBIOS mutation '$entryId' immediate value does not match captured preparation and operation-stage evidence."
        }
    }
    return [pscustomobject]@{
        Setting = $stageSourceSetting; Identity = $identity; EntryId = $entryId; ResourceIdentity = $resourceIdentity
        ResourceKey = if ([string]$entry.Type -eq 'NetworkAdapterBinding') {
            'NetworkAdapterBinding:' + $identity + ':ms_tcpip6'
        } else {
            'Configuration:' + $identity + ':TcpipNetbiosOptions'
        }
        PriorValue = $priorValue; TargetValue = $targetValue; Immediate = $immediate; Observed = $observed
        Preparation = $preparation; Stage = $stageRecords[0]; StageSetting = $stageSetting
        RestartRequired = if ([string]$entry.Type -eq 'Configuration') { [bool]$observed.RestartRequired } else { $false }
    }
}

function ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Details,
        [Parameter(Mandatory = $true)]$Observation,
        [Parameter(Mandatory = $true)][string]$ResourceType
    )

    if ($ResourceType -eq 'NetworkAdapterBinding') {
        $value = if ($null -ne $Observation.PSObject.Properties['Value']) { $Observation.Value } else { $Observation.Enabled }
        return [pscustomobject]@{
            ResourceType = 'NetworkAdapterBinding'; AdapterIdentity = [string]$Details.Identity
            ComponentID = 'ms_tcpip6'; InterfaceDescription = [string]$Details.Stage.InterfaceDescription
            AdapterName = [string]$Observation.Name; Status = [string]$Observation.Status
            Enabled = if ($null -eq $value) { $null } else { [bool]$value }
        }
    }
    return [pscustomobject]@{
        ResourceType = 'Configuration'; AdapterIdentity = [string]$Details.Identity
        SettingID = [string]$Details.Stage.SettingID; Setting = 'NetBIOS'
        Description = [string]$Details.Stage.Description
        IPEnabled = if ($null -ne $Observation.PSObject.Properties['IPEnabled']) { [bool]$Observation.IPEnabled } else { $false }
        Status = [string]$Observation.Status
        TcpipNetbiosOptions = if ($null -ne $Observation.PSObject.Properties['TcpipNetbiosOptions']) { $Observation.TcpipNetbiosOptions }
            elseif ($null -ne $Observation.PSObject.Properties['Value']) { $Observation.Value } else { $null }
    }
}

function Get-LocalGpoNetworkProtocolRecoveryResourceState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Evidence)

    $details = Get-LocalGpoNetworkProtocolRecoveryDetails -Context $Context -Effect $Effect
    if ([string]$Evidence.ResourceType -eq 'NetworkAdapterBinding') {
        try {
            $matches = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
                (ConvertTo-LocalGpoStableAdapterIdentity -Value $_.InterfaceGuid) -ceq [string]$details.Identity
            })
            if ($matches.Count -eq 0) { return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{ Status = 'Absent' }) }
            if ($matches.Count -ne 1) { return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{ Status = 'Ambiguous' }) }
            $adapter = $matches[0]
            if (-not [string]::IsNullOrWhiteSpace([string]$details.Stage.InterfaceDescription) -and
                [string]$adapter.InterfaceDescription -cne [string]$details.Stage.InterfaceDescription) {
                return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{ Status = 'Replacement'; Name = [string]$adapter.Name })
            }
            $bindings = @(Get-NetAdapterBinding -Name ([string]$adapter.Name) -ComponentID 'ms_tcpip6' -ErrorAction Stop)
            if ($bindings.Count -ne 1 -or $null -eq $bindings[0].PSObject.Properties['Enabled']) {
                return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{ Status = if ($bindings.Count -gt 1) { 'Ambiguous' } else { 'Absent' }; Name = [string]$adapter.Name })
            }
            return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{
                Status = 'Captured'; Name = [string]$adapter.Name; Enabled = [bool]$bindings[0].Enabled
            })
        } catch {
            return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'NetworkAdapterBinding' -Observation ([pscustomobject]@{ Status = 'Unavailable' })
        }
    }
    $current = Get-LocalGpoCurrentNetbiosConfiguration -AdapterIdentity $details.Identity
    if ([string]$current.Status -eq 'Captured' -and
        (ConvertTo-LocalGpoStableAdapterIdentity -Value $current.SettingID) -cne [string]$details.Identity) {
        $current.Status = 'Replacement'
    }
    if ([string]$current.Status -eq 'Captured' -and -not [string]::IsNullOrWhiteSpace([string]$details.Stage.Description) -and
        [string]$current.Description -cne [string]$details.Stage.Description) {
        $current.Status = 'Replacement'
    }
    return ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -ResourceType 'Configuration' -Observation $current
}

function Test-LocalGpoAggregateNetworkProtocolStateEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Evidence, [Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ([string]$Left.ResourceType -cne [string]$Evidence.ResourceType -or
        [string]$Right.ResourceType -cne [string]$Evidence.ResourceType -or
        [string]$Left.AdapterIdentity -cne [string]$Right.AdapterIdentity -or
        [string]$Left.Status -cne [string]$Right.Status) { return $false }
    if ([string]$Evidence.ResourceType -eq 'NetworkAdapterBinding') {
        return ([string]$Left.ComponentID -ceq 'ms_tcpip6' -and [string]$Right.ComponentID -ceq 'ms_tcpip6' -and
            [bool]$Left.Enabled -eq [bool]$Right.Enabled)
    }
    return ([string]$Left.Setting -ceq 'NetBIOS' -and [string]$Right.Setting -ceq 'NetBIOS' -and
        [string]$Left.SettingID -ceq [string]$Right.SettingID -and
        [bool]$Left.IPEnabled -eq [bool]$Right.IPEnabled -and
        [int]$Left.TcpipNetbiosOptions -eq [int]$Right.TcpipNetbiosOptions)
}

function Get-LocalGpoNetworkProtocolRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoNetworkProtocolRecoveryDetails -Context $Context -Effect $Effect
        $evidence = @($Effect.DependencyResources | Where-Object { [string]$_.ResourceIdentity -ceq [string]$details.ResourceKey })
        if ($evidence.Count -eq 1) { $resource = $evidence[0] }
        else {
            $resource = Get-LocalGpoAggregateOwnedResourceEvidence -Effect $Effect -Manifest $Context.Manifest
        }
        $current = Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $resource
        $before = $resource.BeforeState
        $after = $resource.AfterState
        if ((Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $before) -and
            (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $before -Right $after)) {
            return [pscustomobject]@{ Status = 'NoEffect'; Reason = 'The recorded network-protocol operation did not change this setting; current state is preserved.'; Observation = $current }
        }
        if (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $before) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The current setting matches its validated immediate prior value.'; Observation = $current }
        }
        if (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $after) {
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'The current setting matches the durable forward outcome.'; Observation = $current }
        }
        $status = if ([string]$current.Status -eq 'Captured') { 'Conflict' } else { 'Unresolved' }
        return [pscustomobject]@{ Status = $status; Reason = "Current network-protocol state is '$($current.Status)' or differs from both validated ownership states; no change is authorized."; Observation = $current }
    } catch {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "Network-protocol recovery plan could not be validated: $($_.Exception.Message)"; Observation = $null }
    }
}

function Invoke-LocalGpoNetworkProtocolRecoveryRestore {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoNetworkProtocolRecoveryDetails -Context $Context -Effect $Effect
        $resource = if ($null -ne $Effect.DependencyResources) {
            @($Effect.DependencyResources | Where-Object { [string]$_.ResourceIdentity -ceq [string]$details.ResourceKey })[0]
        } else { Get-LocalGpoAggregateOwnedResourceEvidence -Effect $Effect -Manifest $Context.Manifest }
        if ($null -eq $resource) { throw 'No validated resource evidence is available for this network-protocol mutation.' }
        $current = Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $resource
        $atBefore = Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $resource.BeforeState
        $atAfter = Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $resource.AfterState
        if ($atBefore -and (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $resource.BeforeState -Right $resource.AfterState)) {
            return [pscustomobject]@{ Status = 'NoEffect'; Reason = 'The forward operation left the setting unchanged.'; Observation = $current; RestartRequired = $false }
        }
        if ($atBefore) { return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The setting already matches its validated immediate prior value.'; Observation = $current; RestartRequired = $false } }
        if (-not $atAfter) {
            $status = if ([string]$current.Status -eq 'Captured') { 'Conflict' } else { 'Unresolved' }
            return [pscustomobject]@{ Status = $status; Reason = 'The setting differs from its validated forward outcome; an external edit is preserved.'; Observation = $current; RestartRequired = $false }
        }

        $verifiedBeforeWrite = Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $resource
        if (-not (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $verifiedBeforeWrite -Right $resource.AfterState)) {
            $status = if ([string]$verifiedBeforeWrite.Status -eq 'Captured') { 'Conflict' } else { 'Unresolved' }
            return [pscustomobject]@{ Status = $status; Reason = 'The setting changed before recovery could write; no change was made.'; Observation = $verifiedBeforeWrite; RestartRequired = $false }
        }

        $restartRequired = $false
        if ([string]$Effect.Type -eq 'NetworkAdapterBinding') {
            $adapter = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
                (ConvertTo-LocalGpoStableAdapterIdentity -Value $_.InterfaceGuid) -ceq [string]$details.Identity
            })
            if ($adapter.Count -ne 1 -or
                (-not [string]::IsNullOrWhiteSpace([string]$details.Stage.InterfaceDescription) -and
                    [string]$adapter[0].InterfaceDescription -cne [string]$details.Stage.InterfaceDescription)) {
                return [pscustomobject]@{ Status = 'Unresolved'; Reason = 'The original adapter is missing, replaced, or ambiguous; IPv6 binding was not changed.'; Observation = $verifiedBeforeWrite; RestartRequired = $false }
            }
            if ([bool]$resource.BeforeState.Enabled) {
                Enable-NetAdapterBinding -Name ([string]$adapter[0].Name) -ComponentID 'ms_tcpip6' -Confirm:$false -ErrorAction Stop | Out-Null
            } else {
                Disable-NetAdapterBinding -Name ([string]$adapter[0].Name) -ComponentID 'ms_tcpip6' -Confirm:$false -ErrorAction Stop | Out-Null
            }
        } else {
            $configuration = Get-LocalGpoCurrentNetbiosConfiguration -AdapterIdentity $details.Identity
            if ([string]$configuration.Status -ne 'Captured' -or -not [bool]$configuration.IPEnabled -or
                (ConvertTo-LocalGpoStableAdapterIdentity -Value $configuration.SettingID) -cne [string]$details.Identity -or
                (-not [string]::IsNullOrWhiteSpace([string]$details.Stage.Description) -and
                    [string]$configuration.Description -cne [string]$details.Stage.Description) -or
                [int]$configuration.TcpipNetbiosOptions -ne [int]$details.TargetValue) {
                return [pscustomobject]@{ Status = 'Unresolved'; Reason = 'The original IP-enabled configuration is missing, replaced, ambiguous, or changed; NetBIOS was not changed.'; Observation = $verifiedBeforeWrite; RestartRequired = $false }
            }
            $methodResult = $configuration.Configuration.SetTcpipNetbios([int]$details.PriorValue)
            if ($null -eq $methodResult -or $null -eq $methodResult.PSObject.Properties['ReturnValue']) {
                throw 'SetTcpipNetbios returned no WMI return value.'
            }
            $returnValue = [int]$methodResult.ReturnValue
            if ($returnValue -notin @(0, 1)) { throw "SetTcpipNetbios returned failure code $returnValue." }
            $restartRequired = $returnValue -eq 1
        }

        $verified = Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $resource
        if (-not (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $verified -Right $resource.BeforeState)) {
            return [pscustomobject]@{ Status = 'Failed'; Reason = 'The write ran but the exact prior network-protocol value did not verify.'; Observation = $verified; RestartRequired = $restartRequired }
        }
        $restartMessage = if ($restartRequired) { ' A restart is required for the NetBIOS change to take effect.' } else { '' }
        $restoreObservation = [pscustomobject]@{
            State = $verified; RestartRequired = $restartRequired
            WmiReturnValue = if ([string]$Effect.Type -eq 'Configuration') { $returnValue } else { $null }
        }
        return [pscustomobject]@{ Status = 'Restored'; Reason = ('The exact immediate prior network-protocol value was restored.' + $restartMessage); Observation = $restoreObservation; RestartRequired = $restartRequired }
    } catch {
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Network-protocol recovery write failed: $($_.Exception.Message)"; Observation = $null; RestartRequired = $false }
    }
}

function Test-LocalGpoNetworkProtocolRecoveryRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $details = Get-LocalGpoNetworkProtocolRecoveryDetails -Context $Context -Effect $Effect
        $resource = if ($null -ne $Effect.DependencyResources) {
            @($Effect.DependencyResources | Where-Object { [string]$_.ResourceIdentity -ceq [string]$details.ResourceKey })[0]
        } else { Get-LocalGpoAggregateOwnedResourceEvidence -Effect $Effect -Manifest $Context.Manifest }
        $current = Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $resource
        if (Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $resource -Left $current -Right $resource.BeforeState) {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'Fresh state matches the validated immediate prior value.'; Observation = $current; RestartRequired = [bool]$details.RestartRequired }
        }
        $status = if ([string]$current.Status -eq 'Captured') { 'Conflict' } else { 'Unresolved' }
        return [pscustomobject]@{ Status = $status; Reason = 'Fresh state does not match the validated immediate prior value.'; Observation = $current; RestartRequired = [bool]$details.RestartRequired }
    } catch {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "Network-protocol recovery verification failed: $($_.Exception.Message)"; Observation = $null; RestartRequired = $false }
    }
}

function Register-LocalGpoBuiltInRecoveryHandlers {
    [CmdletBinding()]
    param()

    $registryPlan = {
        param($Context, $Effect)
        if ($null -eq $Context.RegistryPreview) {
            $Context.RegistryPreview = Invoke-LocalGpoOwnedRegistryPolicyRecovery -ManifestPath $Context.ManifestPath `
                -LGPOPath $Context.LGPOPath -RefreshTimeoutSeconds $Context.RefreshTimeoutSeconds -WhatIf -Confirm:$false
        }
        $preview = $Context.RegistryPreview
        $entry = @($preview.Entries | Where-Object { [string]$_.MutationId -eq [string]$Effect.MutationId })
        if ($entry.Count -eq 1) {
            $status = if ([string]$entry[0].Status -eq 'Planned') { 'Ready' } else { [string]$entry[0].Status }
            return [pscustomobject]@{ Status = $status; Reason = [string]$entry[0].Reason; Observation = $entry[0] }
        }
        return [pscustomobject]@{ Status = [string]$preview.Status; Reason = 'Registry-policy recovery plan did not return a per-mutation entry.' }
    }
    $registryDefinitions = {
        param($Context)
        $arguments = @{
            ManifestPath = $Context.ManifestPath; LGPOPath = $Context.LGPOPath
            RefreshTimeoutSeconds = $Context.RefreshTimeoutSeconds; DeferLiveValueRestore = $true; Confirm = $false
        }
        if (@($Context.RegistryApprovedMutationIds).Count -gt 0) { $arguments.MutationIds = @($Context.RegistryApprovedMutationIds) }
        $result = Invoke-LocalGpoOwnedRegistryPolicyRecovery @arguments
        $Context.RegistryDefinitionResult = $result
        return $result
    }
    $registryRefresh = {
        param($Context)
        # The registry import helper performs a bounded computer-policy refresh
        # after each selected definition. Live values remain deferred until the
        # aggregate's definition handlers have all completed.
        return [pscustomobject]@{ Status = 'Completed'; Reason = 'All selected registry definitions were imported and refreshed.' }
    }
    $registryLive = {
        param($Context)
        if ($null -eq $Context.RegistryDefinitionResult) {
            return [pscustomobject]@{ Status = 'Failed'; Entries = @(); Error = 'Registry definition restoration did not produce deferred live-state plans.' }
        }
        $result = Complete-LocalGpoDeferredRegistryPolicyRecovery -DeferredResult $Context.RegistryDefinitionResult `
            -LGPOPath $Context.LGPOPath -RefreshTimeoutSeconds $Context.RefreshTimeoutSeconds
        $Context.RegistryFinalResult = $result
        return $result
    }
    $registryVerify = {
        param($Context)
        if ($null -eq $Context.RegistryFinalResult) {
            return [pscustomobject]@{ Status = 'Failed'; Reason = 'Registry-policy recovery did not reach final-state verification.' }
        }
        return $Context.RegistryFinalResult
    }
    Register-LocalGpoRecoveryHandler -Type MachineRegistryPolValue -Plan $registryPlan `
        -RestoreStoredDefinitions $registryDefinitions -RefreshPolicy $registryRefresh `
        -RestoreLiveState $registryLive -Verify $registryVerify

    $rdpDirectPlan = {
        param($Context, $Effect)
        return Get-LocalGpoRDPDirectRegistryRecoveryPlan -Effect $Effect
    }
    $rdpDirectDefinitions = {
        param($Context, $Effect)
        $null = Get-LocalGpoRDPDirectRegistryRecoveryPlan -Effect $Effect
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'Direct RDP values have no stored policy definition to restore.' }
    }
    $rdpDirectRefresh = {
        param($Context, $Effect)
        return Test-LocalGpoRDPDirectRegistryRecoveryRefreshBarrier -Context $Context
    }
    $rdpDirectLive = {
        param($Context, $Effect)
        return Restore-LocalGpoRDPDirectRegistryValue -Effect $Effect
    }
    $rdpDirectVerify = {
        param($Context, $Effect)
        return Test-LocalGpoRDPDirectRegistryValueRestored -Effect $Effect
    }
    Register-LocalGpoRecoveryHandler -Type MachineRegistryValue -Plan $rdpDirectPlan `
        -RestoreStoredDefinitions $rdpDirectDefinitions -RefreshPolicy $rdpDirectRefresh `
        -RestoreLiveState $rdpDirectLive -Verify $rdpDirectVerify

    $servicePolicyPlan = {
        param($Context, $Effect)
        return Get-LocalGpoServicePolicyRecoveryPlan -Context $Context -Effect $Effect
    }
    $servicePolicyDefinitions = {
        param($Context, $Effect)
        if ($null -ne $Context.ServicePolicyRestoreResult) { return $Context.ServicePolicyRestoreResult }
        $serviceEffects = @($Context.Effects | Where-Object {
            $_.Kind -eq 'Mutation' -and $_.Type -eq 'SystemServicePolicy' -and $_.OwnershipStatus -ne 'Uncertain'
        } | Where-Object {
            $candidateId = [string]$_.EffectId
            @($Context.Progress.Effects | Where-Object {
                [string]$_.EffectId -eq $candidateId -and [string]$_.Status -eq 'InProgress'
            }).Count -eq 1
        })
        $priorDefinitions = New-Object 'System.Collections.Generic.List[object]'
        $expectedDefinitions = New-Object 'System.Collections.Generic.List[object]'
        foreach ($serviceEffect in $serviceEffects) {
            $prior = @($serviceEffect.Intent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredServicePolicyDefinition'] })
            if ($prior.Count -ne 1 -or $null -eq $serviceEffect.Terminal -or $null -eq $serviceEffect.Terminal.ObservedState -or
                $null -eq $serviceEffect.Terminal.ObservedState.Definition) {
                throw "Stored service-policy effect '$($serviceEffect.EntryId)' has no complete captured recovery pair."
            }
            $priorDefinitions.Add($prior[0].StoredServicePolicyDefinition)
            $expectedDefinitions.Add($serviceEffect.Terminal.ObservedState.Definition)
        }
        if ($priorDefinitions.Count -eq 0) {
            $Context.ServicePolicyRestoreResult = [pscustomobject]@{ Status = 'NoEffects'; Entries = @() }
            return $Context.ServicePolicyRestoreResult
        }
        if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; stored service-policy recovery cannot run.' }
        $machineTemplate = Get-LocalGpoMachineServiceSecurityTemplatePath
        $gptIni = Join-Path $env:windir 'System32/GroupPolicy/gpt.ini'
        $result = Restore-LocalGpoServicePolicyDefinitions -MachineGptTmplPath $machineTemplate `
            -PriorDefinitions $priorDefinitions.ToArray() -ExpectedCurrentDefinitions $expectedDefinitions.ToArray() `
            -GptIniPath $gptIni -RefreshTimeoutSeconds $Context.RefreshTimeoutSeconds -DeferPolicyRefresh
        $Context.ServicePolicyRestoreResult = $result
        if ([string]$result.Status -notin @('Restored', 'AlreadyRestored')) {
            throw "Stored service-policy recovery returned '$($result.Status)': $([string]$result.Error)"
        }
        return $result
    }
    $servicePolicyRefresh = {
        param($Context, $Effect)
        return Invoke-LocalGpoServiceRecoveryPolicyRefresh -Context $Context
    }
    $servicePolicyLive = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'Stored service-policy recovery has no separate captured live-value step.' }
    }
    $servicePolicyVerify = {
        param($Context, $Effect)
        $prior = @($Effect.Intent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredServicePolicyDefinition'] })
        if ($prior.Count -ne 1) { return [pscustomobject]@{ Status = 'Unresolved'; Reason = 'No unique prior service-policy definition is available for verification.' } }
        $priorDefinition = $prior[0].StoredServicePolicyDefinition
        $currentDefinition = Get-LocalGpoCurrentServicePolicyDefinition -ServiceName ([string]$priorDefinition.ServiceName)
        if (Test-LocalGpoServicePolicyDefinitionEqual -Left $currentDefinition -Right $priorDefinition) {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'Stored service-policy definition matches the hash-validated prior row.' }
        }
        return [pscustomobject]@{ Status = 'Uncertain'; Reason = 'Stored service-policy definition differs from the hash-validated prior row after refresh.' }
    }
    Register-LocalGpoRecoveryHandler -Type SystemServicePolicy -Plan $servicePolicyPlan `
        -RestoreStoredDefinitions $servicePolicyDefinitions -RefreshPolicy $servicePolicyRefresh `
        -RestoreLiveState $servicePolicyLive -Verify $servicePolicyVerify

    $serviceRuntimePlan = {
        param($Context, $Effect)
        return Get-LocalGpoServiceRecoveryPlan -Context $Context -Effect $Effect
    }
    $serviceNoStoredDefinitions = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'The service effect owns live Service Control Manager state; stored service policy is handled by its separate effect.' }
    }
    $serviceRuntimeRefresh = {
        param($Context, $Effect)
        return Invoke-LocalGpoServiceRecoveryPolicyRefresh -Context $Context
    }
    $serviceRuntimeLive = {
        param($Context, $Effect)
        return Invoke-LocalGpoServiceRecoveryLiveState -Context $Context -Effect $Effect
    }
    $serviceRuntimeVerify = {
        param($Context, $Effect)
        return Verify-LocalGpoServiceRecoveryState -Context $Context -Effect $Effect
    }
    foreach ($type in @('DirectServiceConfiguration', 'WinRMService', 'Service')) {
        Register-LocalGpoRecoveryHandler -Type $type -Plan $serviceRuntimePlan `
            -RestoreStoredDefinitions $serviceNoStoredDefinitions -RefreshPolicy $serviceRuntimeRefresh `
            -RestoreLiveState $serviceRuntimeLive -Verify $serviceRuntimeVerify
    }

    $firewallProfilePlan = {
        param($Context, $Effect)
        return Get-LocalGpoFirewallProfileRecoveryPlan -Context $Context -Effect $Effect
    }
    $firewallProfileNoStoredDefinitions = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'Firewall profile state is stored and applied directly through the localhost NetSecurity policy store.' }
    }
    $firewallProfileNoRefresh = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'Set-NetFirewallProfile applies these localhost profile values directly; no computer-policy refresh is required.' }
    }
    $firewallProfileRestore = {
        param($Context, $Effect)
        return Restore-LocalGpoFirewallProfileState -Context $Context -Effect $Effect
    }
    $firewallProfileVerify = {
        param($Context, $Effect)
        return Test-LocalGpoFirewallProfileStateRestored -Context $Context -Effect $Effect
    }
    Register-LocalGpoRecoveryHandler -Type FirewallProfile -Plan $firewallProfilePlan `
        -RestoreStoredDefinitions $firewallProfileNoStoredDefinitions -RefreshPolicy $firewallProfileNoRefresh `
        -RestoreLiveState $firewallProfileRestore -Verify $firewallProfileVerify

    $firewallRulePlan = {
        param($Context, $Effect)
        return Get-LocalGpoFirewallRuleRecoveryPlan -Context $Context -Effect $Effect
    }
    $firewallRuleNoStoredDefinitions = {
        param($Context, $Effect)
        $null = Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'Firewall rule definitions are stored directly in the writable NetSecurity policy store.' }
    }
    $firewallRuleNoRefresh = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'NetSecurity rule changes apply directly to the selected writable policy store.' }
    }
    $firewallRuleRestore = {
        param($Context, $Effect)
        return Restore-LocalGpoFirewallRuleState -Context $Context -Effect $Effect
    }
    $firewallRuleVerify = {
        param($Context, $Effect)
        return Test-LocalGpoFirewallRuleStateRestored -Context $Context -Effect $Effect
    }
    $firewallRuleResourceState = {
        param($Context, $Effect, $Evidence)
        return Get-LocalGpoFirewallRuleAggregateResourceState -Context $Context -Effect $Effect -Evidence $Evidence
    }
    Register-LocalGpoRecoveryHandler -Type FirewallRule -Plan $firewallRulePlan `
        -RestoreStoredDefinitions $firewallRuleNoStoredDefinitions -RefreshPolicy $firewallRuleNoRefresh `
        -RestoreLiveState $firewallRuleRestore -Verify $firewallRuleVerify -GetResourceState $firewallRuleResourceState

    $firewallRpcPlan = {
        param($Context, $Effect)
        return Get-LocalGpoFirewallRpcRecoveryPlan -Context $Context -Effect $Effect
    }
    $firewallRpcNoStoredDefinitions = {
        param($Context, $Effect)
        $null = Get-LocalGpoFirewallRpcRecoveryDetails -Context $Context -Effect $Effect
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'RPC firewall rules are stored directly in their writable NetSecurity policy stores.' }
    }
    $firewallRpcNoRefresh = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'NetSecurity RPC rule changes apply directly to the selected writable policy stores.' }
    }
    $firewallRpcRestore = {
        param($Context, $Effect)
        return Restore-LocalGpoFirewallRpcState -Context $Context -Effect $Effect
    }
    $firewallRpcVerify = {
        param($Context, $Effect)
        return Test-LocalGpoFirewallRpcStateRestoredHandler -Context $Context -Effect $Effect
    }
    $firewallRpcResourceState = {
        param($Context, $Effect, $Evidence)
        return Get-LocalGpoFirewallRpcAggregateResourceState -Context $Context -Effect $Effect -Evidence $Evidence
    }
    Register-LocalGpoRecoveryHandler -Type FirewallRpcTransformation -Plan $firewallRpcPlan `
        -RestoreStoredDefinitions $firewallRpcNoStoredDefinitions -RefreshPolicy $firewallRpcNoRefresh `
        -RestoreLiveState $firewallRpcRestore -Verify $firewallRpcVerify -GetResourceState $firewallRpcResourceState

    $membershipPlan = {
        param($Context, $Effect)
        return Get-LocalGpoMembershipRecoveryPlan -Context $Context -Effect $Effect
    }
    $membershipNoStoredDefinitions = {
        param($Context, $Effect)
        $null = Get-LocalGpoMembershipRecoveryDetails -Context $Context -Effect $Effect
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'Local group membership is restored directly through the local SAM.' }
    }
    $membershipNoRefresh = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'Local SAM membership changes do not require a policy refresh.' }
    }
    $membershipRestore = {
        param($Context, $Effect)
        return Invoke-LocalGpoMembershipRecoveryRestore -Context $Context -Effect $Effect
    }
    $membershipVerify = {
        param($Context, $Effect)
        return Test-LocalGpoMembershipRecoveryRestored -Context $Context -Effect $Effect
    }
    $membershipResourceState = {
        param($Context, $Effect, $Evidence)
        return Get-LocalGpoMembershipRecoveryResourceState `
            -GroupSid ([string]$Evidence.BeforeState.GroupSid) `
            -PrincipalSid ([string]$Evidence.BeforeState.PrincipalSid)
    }
    Register-LocalGpoRecoveryHandler -Type LocalGroupMembership -Plan $membershipPlan `
        -RestoreStoredDefinitions $membershipNoStoredDefinitions -RefreshPolicy $membershipNoRefresh `
        -RestoreLiveState $membershipRestore -Verify $membershipVerify -GetResourceState $membershipResourceState

    $networkProtocolPlan = {
        param($Context, $Effect)
        if ([string]$Effect.Type -eq 'Configuration' -and -not (Test-LocalGpoNetworkProtocolRecoveryCandidate -Effect $Effect)) {
            return [pscustomobject]@{ Status = 'ManualRequired'; Reason = 'Captured non-network system configuration requires manual reconciliation.' }
        }
        return Get-LocalGpoNetworkProtocolRecoveryPlan -Context $Context -Effect $Effect
    }
    $networkProtocolNoStoredDefinitions = {
        param($Context, $Effect)
        $null = Get-LocalGpoNetworkProtocolRecoveryDetails -Context $Context -Effect $Effect
        return [pscustomobject]@{ Status = 'NoEffects'; Reason = 'Network-protocol settings are restored directly through NetAdapterBinding or Win32_NetworkAdapterConfiguration.' }
    }
    $networkProtocolNoRefresh = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'Network-protocol settings are applied directly and do not require a policy refresh.' }
    }
    $networkProtocolRestore = {
        param($Context, $Effect)
        return Invoke-LocalGpoNetworkProtocolRecoveryRestore -Context $Context -Effect $Effect
    }
    $networkProtocolVerify = {
        param($Context, $Effect)
        return Test-LocalGpoNetworkProtocolRecoveryRestored -Context $Context -Effect $Effect
    }
    $networkProtocolResourceState = {
        param($Context, $Effect, $Evidence)
        return Get-LocalGpoNetworkProtocolRecoveryResourceState -Context $Context -Effect $Effect -Evidence $Evidence
    }
    foreach ($type in @('NetworkAdapterBinding', 'Configuration')) {
        Register-LocalGpoRecoveryHandler -Type $type -Plan $networkProtocolPlan `
            -RestoreStoredDefinitions $networkProtocolNoStoredDefinitions -RefreshPolicy $networkProtocolNoRefresh `
            -RestoreLiveState $networkProtocolRestore -Verify $networkProtocolVerify -GetResourceState $networkProtocolResourceState
    }

    $manualReasons = @{
        LocalAccountCreation = 'Created accounts are retained; aggregate recovery never deletes accounts.'
        WinRMListener = 'WinRM listeners are not recreated automatically; captured listener evidence is retained.'
        WinRMPowerShellRemoting = 'PowerShell remoting endpoint/configuration changes require manual recovery.'
        OptionalFeature = 'Optional features are not re-enabled automatically; captured feature evidence is retained.'
        VolumeShadowCopy = 'Snapshots are retained; aggregate recovery never deletes snapshots.'
        Software = 'Software installation is not automatically removed; captured installation evidence is retained.'
        AccountPassword = 'Prior password material is unavailable and password changes cannot be reversed.'
    }
    foreach ($type in $manualReasons.Keys) {
        $reason = [string]$manualReasons[$type]
        $manualStatus = if ($type -eq 'AccountPassword') { 'NotRestorable' } else { 'ManualRequired' }
        $plan = [scriptblock]::Create("param(`$Context, `$Effect) return [pscustomobject]@{ Status = '$manualStatus'; Reason = '$reason' }")
        $phase = [scriptblock]::Create("param(`$Context, `$Effect) return [pscustomobject]@{ Status = 'NotApplicable'; Reason = '$reason' }")
        Register-LocalGpoRecoveryHandler -Type $type -Plan $plan -RestoreStoredDefinitions $phase `
            -RefreshPolicy $phase -RestoreLiveState $phase -Verify $phase
    }
}

function Get-LocalGpoRDPDirectRegistryRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $intent = $Effect.Intent
    $entryId = [string]$Effect.EntryId
    if ([string]$Effect.Type -cne 'MachineRegistryValue' -or
        [string]$Effect.OperationName -cne 'Remove Remote Management') {
        throw "Mutation '$entryId' is not an owned direct RDP registry change."
    }
    $target = Get-LocalGpoRDPDirectRegistryTarget -EntryId $entryId
    if ($null -eq $target -or [string]$intent.Entry.Identity -cne ('RegistryValue:' + [string]$target.Path + ':' + [string]$target.Name) -or
        [string]$intent.Entry.Type -cne 'MachineRegistryValue' -or [string]$intent.Entry.Store -cne 'LocalRegistry') {
        throw "Direct RDP registry mutation '$entryId' does not match an exact package-owned SYSTEM registry target."
    }

    $definition = [pscustomobject]@{
        EntryId = $entryId; Identity = [string]$intent.Entry.Identity; Type = 'MachineRegistryValue'
        Store = 'LocalRegistry'; Channel = 'RDP'; DirectMutation = $true; FirewallControlled = $false
    }
    $baselineReferences = @($intent.PriorStateReferences | Where-Object {
        [string]$_.SelectorType -ceq 'RegistryValue' -and [string]$_.ArtifactName -ceq 'RegistryValuesInventory' -and
        [string]$_.Collection -ceq 'Values' -and [string]$_.Match.Path -ieq [string]$target.Path -and
        [string]$_.Match.Name -ieq [string]$target.Name -and
        [string]$_.StateStatus -in @('Captured', 'Absent') -and $null -ne $_.PSObject.Properties['StoredValue']
    })
    if ($baselineReferences.Count -ne 1 -or @($intent.PriorStateReferences).Count -ne 1 -or
        [string]$baselineReferences[0].ArtifactStatus -cne 'Captured' -or
        [string]$baselineReferences[0].SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
        [string]$baselineReferences[0].StateStatus -cne [string]$baselineReferences[0].StoredValue.Status) {
        throw "Direct RDP registry mutation '$entryId' has no unique hash-validated captured baseline value or absence."
    }
    $baseline = $baselineReferences[0].StoredValue
    Assert-LocalGpoRDPActionIntent -OperationName ([string]$Effect.OperationName) -Definition $definition `
        -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState `
        -PriorStateReferences @($intent.PriorStateReferences)

    if ($null -eq $Effect.Terminal -or [string]$Effect.Terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed') -or
        $null -eq $Effect.Terminal.ObservedState) {
        throw "Direct RDP registry mutation '$entryId' has no supported forward outcome observation."
    }
    $forward = $Effect.Terminal.ObservedState
    Assert-LocalGpoRDPActionObservation -Definition $definition -IntendedState $intent.IntendedState `
        -ImmediatePriorState $intent.ImmediatePriorState -ObservedState $forward `
        -RequireSuccess:([string]$Effect.Terminal.Event -eq 'MutationCompleted')
    $expectedOutcome = if ([string]$forward.WriteStatus -eq 'Failed') { 'Failed' }
        elseif ([string]$forward.WriteStatus -eq 'Succeeded' -and [string]$forward.State.Status -eq 'Captured' -and
            [string]$forward.State.Type -ceq 'DWord' -and [int]$forward.State.Value -eq 1) { 'Set' }
        else { 'Partial' }
    if ([string]$forward.Outcome -cne $expectedOutcome) {
        throw "Direct RDP registry mutation '$entryId' has a forward outcome inconsistent with its captured write status and value."
    }

    $current = Get-LocalGpoRegistryValueState -Path ([string]$target.Path) -Name ([string]$target.Name)
    Assert-LocalGpoRDPDirectRegistryValueState -State $current -Target $target -Description 'Current recovery registry value'
    return [pscustomobject]@{
        Target = $target; Definition = $definition; Baseline = $baseline
        ImmediatePriorState = $intent.ImmediatePriorState; Forward = $forward; Current = $current
    }
}

function Get-LocalGpoRDPDirectRegistryRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoRDPDirectRegistryRecoveryDetails -Effect $Effect
    if (Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Baseline) {
        return [pscustomobject]@{
            Status = 'Ready'; Reason = 'The captured baseline is already present; the value remains scheduled for the post-refresh restore barrier.'
            Observation = [pscustomobject]@{ Target = $details.Target; Current = $details.Current; Baseline = $details.Baseline; Forward = $details.Forward }
        }
    }
    if (Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Forward.State) {
        return [pscustomobject]@{
            Status = 'Ready'; Reason = 'The live value still matches the journaled forward observation and can be restored.'
            Observation = [pscustomobject]@{ Target = $details.Target; Current = $details.Current; Baseline = $details.Baseline; Forward = $details.Forward }
        }
    }
    return [pscustomobject]@{
        Status = 'Conflict'; Reason = "Live direct RDP value '$($details.Target.Path)\$($details.Target.Name)' diverged from both the hash-validated baseline and journaled forward outcome."
        Observation = [pscustomobject]@{ Target = $details.Target; Current = $details.Current; Baseline = $details.Baseline; Forward = $details.Forward }
    }
}

function Test-LocalGpoRDPDirectRegistryRecoveryRefreshBarrier {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    if ($null -ne $Context.DirectRegistryRefreshResult) { return $Context.DirectRegistryRefreshResult }
    $policyEffects = @($Context.Effects | Where-Object {
        $_.Kind -eq 'Mutation' -and [string]$_.Type -in @('MachineRegistryPolValue', 'SystemServicePolicy') -and
        [string]$_.OwnershipStatus -ne 'NoEffect'
    })
    foreach ($policyEffect in $policyEffects) {
        $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Context.Progress -EffectId ([string]$policyEffect.EffectId)
        if ([string]$entry.PlanDecision -in @('AlreadyRestored', 'NoEffect')) { continue }
        if ([string]$entry.PlanDecision -ne 'Ready') {
            return [pscustomobject]@{
                Status = 'Failed'; Reason = "Direct RDP registry restoration was blocked because policy definition '$($policyEffect.EntryId)' has no ready recovery plan (current decision '$([string]$entry.PlanDecision)')."
                Observation = [pscustomobject]@{ EffectId = [string]$policyEffect.EffectId; PlanDecision = [string]$entry.PlanDecision }
            }
        }
        foreach ($phaseName in @('RestoreStoredDefinitions', 'RefreshPolicy')) {
            $phase = $entry.Phases.PSObject.Properties[$phaseName].Value
            if ($null -eq $phase -or [string]$phase.AttemptId -ne [string]$Context.Progress.CurrentAttemptId -or
                [string]$phase.State -ne 'Completed' -or [string]$phase.Outcome -ne 'Succeeded') {
                return [pscustomobject]@{
                    Status = 'Failed'; Reason = "Direct RDP registry restoration was blocked because policy definition '$($policyEffect.EntryId)' has a failed or pending $phaseName phase."
                    Observation = [pscustomobject]@{ EffectId = [string]$policyEffect.EffectId; Phase = $phase }
                }
            }
        }
    }

    if ($policyEffects.Count -eq 0) {
        $Context.DirectRegistryRefreshResult = [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'No owned registry or service policy definitions require a refresh before direct RDP recovery.' }
        return $Context.DirectRegistryRefreshResult
    }
    try {
        $refresh = Invoke-LocalGpoBoundedPolicyRefresh -TimeoutSeconds $Context.RefreshTimeoutSeconds
        $Context.DirectRegistryRefreshResult = [pscustomobject]@{
            Status = 'Completed'; Reason = 'A final computer policy refresh completed after all selected registry and service definitions were restored.'
            Observation = [pscustomobject]@{ ExitCode = [int]$refresh.ExitCode; Output = [string]$refresh.Output }
        }
    } catch {
        $Context.DirectRegistryRefreshResult = [pscustomobject]@{
            Status = 'Failed'; Reason = "The final policy refresh before direct RDP registry restoration failed: $($_.Exception.Message)"
            Observation = [pscustomobject]@{ Error = $_.Exception.Message }
        }
    }
    return $Context.DirectRegistryRefreshResult
}

function Restore-LocalGpoRDPDirectRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoRDPDirectRegistryRecoveryDetails -Effect $Effect
    if (-not (Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Baseline) -and
        -not (Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Forward.State)) {
        return [pscustomobject]@{
            Status = 'Conflict'; Reason = "Direct RDP registry value '$($details.Target.Path)\$($details.Target.Name)' changed after recovery planning."
            Observation = $details.Current
        }
    }
    $alreadyRestored = Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Baseline
    if (-not $alreadyRestored) {
        Set-LocalGpoRegistryRecoveryLiveValue -State $details.Baseline
    }
    $final = Get-LocalGpoRegistryValueState -Path ([string]$details.Target.Path) -Name ([string]$details.Target.Name)
    Assert-LocalGpoRDPDirectRegistryValueState -State $final -Target $details.Target -Description 'Restored direct RDP registry value'
    if (-not (Test-LocalGpoRDPRegistryValueStateEqual -Left $final -Right $details.Baseline)) {
        return [pscustomobject]@{
            Status = 'Failed'; Reason = "Direct RDP registry value '$($details.Target.Path)\$($details.Target.Name)' did not match its captured baseline after restoration."
            Observation = $final
        }
    }
    return [pscustomobject]@{
        Status = if ($alreadyRestored) { 'AlreadyRestored' } else { 'Restored' }
        Reason = if ($alreadyRestored) { 'The hash-validated captured direct RDP value or absence remains in place after the final policy refresh.' }
            else { 'The hash-validated captured direct RDP value or absence was restored and verified.' }
        Observation = [pscustomobject]@{ Target = $details.Target; State = $final; Baseline = $details.Baseline }
    }
}

function Test-LocalGpoRDPDirectRegistryValueRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoRDPDirectRegistryRecoveryDetails -Effect $Effect
    if (Test-LocalGpoRDPRegistryValueStateEqual -Left $details.Current -Right $details.Baseline) {
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'The direct RDP value matches its hash-validated captured value, type, and key/value absence state.'; Observation = $details.Current }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'The direct RDP value no longer matches the captured recovery baseline.'; Observation = $details.Current }
}

function Invoke-LocalGpoServiceRecoveryPolicyRefresh {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context)

    $policyEffects = @($Context.Effects | Where-Object { [string]$_.Type -eq 'SystemServicePolicy' })
    if ($policyEffects.Count -eq 0) {
        return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'No owned System Services policy definition requires a final refresh.' }
    }
    if ($null -ne $Context.ServicePolicyRefreshResult) { return $Context.ServicePolicyRefreshResult }
    foreach ($policyEffect in $policyEffects) {
        $progressEntry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Context.Progress -EffectId ([string]$policyEffect.EffectId)
        if ([string]$progressEntry.PlanDecision -notin @('Ready', 'AlreadyRestored')) {
            $Context.ServicePolicyRefreshResult = [pscustomobject]@{
                Status = 'Uncertain'; Reason = "System Services policy '$($policyEffect.EntryId)' has no approved current recovery plan; final policy refresh was refused."
            }
            return $Context.ServicePolicyRefreshResult
        }
        if ([string]$progressEntry.PlanDecision -eq 'Ready' -and
            ($null -eq $progressEntry.Phases.PSObject.Properties['RestoreStoredDefinitions'] -or
             $null -eq $progressEntry.Phases.RestoreStoredDefinitions -or
             [string]$progressEntry.Phases.RestoreStoredDefinitions.Outcome -ne 'Succeeded')) {
            $Context.ServicePolicyRefreshResult = [pscustomobject]@{
                Status = 'Failed'; Reason = "System Services policy '$($policyEffect.EntryId)' was not fully restored before the final refresh."
            }
            return $Context.ServicePolicyRefreshResult
        }
    }
    if ($null -ne $Context.ServicePolicyRestoreResult -and [string]$Context.ServicePolicyRestoreResult.Status -notin @('Restored', 'AlreadyRestored', 'NoEffects')) {
        $Context.ServicePolicyRefreshResult = [pscustomobject]@{
            Status = 'Failed'; Reason = "Stored System Services policy restoration returned '$($Context.ServicePolicyRestoreResult.Status)'."
        }
        return $Context.ServicePolicyRefreshResult
    }
    try {
        $refresh = Invoke-LocalGpoBoundedPolicyRefresh -TimeoutSeconds $Context.RefreshTimeoutSeconds
        $Context.ServicePolicyRefreshResult = [pscustomobject]@{
            Status = 'Completed'; Reason = 'The final machine policy refresh completed after all selected stored service definitions were restored.'
            Observation = [pscustomobject]@{ ExitCode = [int]$refresh.ExitCode; Output = [string]$refresh.Output }
        }
    } catch {
        $Context.ServicePolicyRefreshResult = [pscustomobject]@{
            Status = 'Failed'; Reason = "The final service-policy refresh failed: $($_.Exception.Message)"
            Observation = [pscustomobject]@{ Error = $_.Exception.Message }
        }
    }
    return $Context.ServicePolicyRefreshResult
}

Register-LocalGpoBuiltInRecoveryHandlers

function Get-LocalGpoAggregateRecoveryEffects {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OwnershipState)

    $effects = New-Object 'System.Collections.Generic.List[object]'
    foreach ($mutationId in @($OwnershipState.Mutations.Keys | Sort-Object { [int]$OwnershipState.Mutations[$_].Intent.Sequence })) {
        $mutation = $OwnershipState.Mutations[$mutationId]
        $intent = $mutation.Intent
        $terminal = $mutation.Terminal
        $status = if ($null -eq $terminal -or [string]$terminal.Event -eq 'MutationUncertain') { 'Uncertain' }
            elseif ([string]$terminal.Event -eq 'MutationCompleted') { 'Recorded' }
            else { 'ReviewRequired' }
        $effects.Add([pscustomobject]@{
            EffectId = 'Mutation:' + [string]$mutationId; Kind = 'Mutation'; MutationId = [string]$mutationId
            OperationId = [string]$intent.OperationId; OperationName = [string]$intent.OperationName
            EntryId = [string]$intent.Entry.EntryId; Type = [string]$intent.Entry.Type
            Sequence = [int]$intent.Sequence; OwnershipStatus = $status; OwnershipEvent = if ($null -eq $terminal) { 'OpenIntent' } else { [string]$terminal.Event }
            Intent = $intent; Terminal = $terminal
        })
    }

    foreach ($operationId in @($OwnershipState.Operations.Keys | Sort-Object { [int]$OwnershipState.Operations[$_].Intent.Sequence })) {
        $operation = $OwnershipState.Operations[$operationId]
        $terminal = $operation.Terminal
        $open = $null -eq $terminal
        $uncertain = $open -or [string]$terminal.Event -eq 'Uncertain'
        $effects.Add([pscustomobject]@{
            EffectId = 'Operation:' + [string]$operationId; Kind = 'Operation'; MutationId = $null
            OperationId = [string]$operationId; OperationName = [string]$operation.Intent.OperationName
            EntryId = [string]$operation.Intent.OperationName; Type = 'OperationIntent'
            Sequence = [int]$operation.Intent.Sequence; OwnershipStatus = if ($uncertain) { 'Uncertain' } else { 'Recorded' }
            OwnershipEvent = if ($null -eq $terminal) { 'OpenIntent' } else { [string]$terminal.Event }
            Intent = $operation.Intent; Terminal = $terminal
        })
    }

    foreach ($actionId in @($OwnershipState.SnapshotActions.Keys | Sort-Object { [int]$OwnershipState.SnapshotActions[$_].Intent.Sequence })) {
        $action = $OwnershipState.SnapshotActions[$actionId]
        $intent = $action.Intent
        $terminal = $action.Terminal
        if ([string]$intent.IntendedState.DiscoveryStatus -eq 'Failed') {
            $effects.Add([pscustomobject]@{
                EffectId = 'SnapshotAction:' + [string]$actionId + ':Discovery'; Kind = 'SnapshotAction'
                MutationId = $null; OperationId = [string]$intent.OperationId; OperationName = [string]$intent.OperationName
                EntryId = [string]$intent.Entry.EntryId; Type = 'VolumeShadowCopy'; Sequence = [int]$intent.Sequence
                OwnershipStatus = 'NoEffect'
                OwnershipEvent = if ($null -eq $terminal) { 'OpenIntent' } else { [string]$terminal.Event }
                Intent = $intent; Terminal = $terminal
            })
            continue
        }

        if ($null -eq $terminal) {
            $requested = @($intent.IntendedState.Volumes)
            if ($requested.Count -eq 0) {
                $effects.Add([pscustomobject]@{
                    EffectId = 'SnapshotAction:' + [string]$actionId; Kind = 'SnapshotAction'; MutationId = $null
                    OperationId = [string]$intent.OperationId; OperationName = [string]$intent.OperationName
                    EntryId = [string]$intent.Entry.EntryId; Type = 'VolumeShadowCopy'; Sequence = [int]$intent.Sequence
                    OwnershipStatus = 'NoEffect'; OwnershipEvent = 'OpenIntent'; Intent = $intent; Terminal = $null
                })
            }
            foreach ($volume in $requested) {
                $effects.Add([pscustomobject]@{
                    EffectId = 'Snapshot:' + [string]$actionId + ':' + [string]$volume.VolumeIdentity
                    Kind = 'Snapshot'; MutationId = $null; OperationId = [string]$intent.OperationId
                    OperationName = [string]$intent.OperationName; EntryId = [string]$intent.Entry.EntryId
                    Type = 'VolumeShadowCopy'; Sequence = [int]$intent.Sequence
                    OwnershipStatus = if ([bool]$volume.CreationRequested) { 'Uncertain' } else { 'NoEffect' }
                    OwnershipEvent = 'OpenIntent'; Intent = $intent; Terminal = $null
                    Outcome = $null; VolumeIdentity = [string]$volume.VolumeIdentity
                })
            }
            continue
        }

        if (@($terminal.Outcomes).Count -eq 0) {
            $effects.Add([pscustomobject]@{
                EffectId = 'SnapshotAction:' + [string]$actionId; Kind = 'SnapshotAction'; MutationId = $null
                OperationId = [string]$intent.OperationId; OperationName = [string]$intent.OperationName
                EntryId = [string]$intent.Entry.EntryId; Type = 'VolumeShadowCopy'; Sequence = [int]$intent.Sequence
                OwnershipStatus = if ([string]$terminal.Event -eq 'SnapshotActionUncertain') { 'Uncertain' } else { 'NoEffect' }
                OwnershipEvent = [string]$terminal.Event; Intent = $intent; Terminal = $terminal
            })
            continue
        }
        foreach ($outcome in @($terminal.Outcomes)) {
            $effectStatus = if ([string]$outcome.Status -eq 'Created') { 'Recorded' }
                elseif ([string]$outcome.Status -eq 'Unknown') { 'Uncertain' }
                else { 'NoEffect' }
            $effects.Add([pscustomobject]@{
                EffectId = 'Snapshot:' + [string]$actionId + ':' + [string]$outcome.VolumeIdentity
                Kind = 'Snapshot'; MutationId = $null; OperationId = [string]$intent.OperationId
                OperationName = [string]$intent.OperationName; EntryId = [string]$intent.Entry.EntryId
                Type = 'VolumeShadowCopy'; Sequence = [int]$intent.Sequence; OwnershipStatus = $effectStatus
                OwnershipEvent = [string]$outcome.Status; Intent = $intent; Terminal = $terminal; Outcome = $outcome
            })
        }
    }
    return $effects.ToArray()
}

function Test-LocalGpoFirewallRpcTransformationObservationEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ($null -eq $Left -or $null -eq $Right -or
        [string]$Left.ResourceType -cne 'FirewallRpcTransformation' -or
        [string]$Right.ResourceType -cne 'FirewallRpcTransformation' -or
        [string]$Left.PolicyStore -cne [string]$Right.PolicyStore -or
        [string]$Left.Name -cne [string]$Right.Name -or
        [string]$Left.InstanceID -cne [string]$Right.InstanceID) { return $false }
    if ([string]$Left.Status -cne [string]$Right.Status -or $null -eq $Left.Observed -or $null -eq $Right.Observed) { return $false }
    try {
        $leftOriginal = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $Left.Observed.Original `
            -PolicyStore ([string]$Left.PolicyStore) -Name ([string]$Left.Name) -Description 'Left RPC source' -AllowAbsent)
        $rightOriginal = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $Right.Observed.Original `
            -PolicyStore ([string]$Right.PolicyStore) -Name ([string]$Right.Name) -Description 'Right RPC source' -AllowAbsent)
        if ($leftOriginal.Count -ne $rightOriginal.Count) { return $false }
        if ($leftOriginal.Count -eq 1 -and -not (Compare-LocalGpoFirewallRuleObservation -Expected $leftOriginal[0] -Actual $rightOriginal[0]).Equal) { return $false }

        foreach ($kind in @('RpcRule', 'ResidualRule')) {
            $generatedName = [string]$Left.Observed.$kind.Name
            $rightName = [string]$Right.Observed.$kind.Name
            if ($generatedName -cne $rightName) { return $false }
            $leftRules = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $Left.Observed.$kind -PolicyStore 'localhost' `
                -Name $generatedName -Description "Left $kind" -AllowAbsent)
            $rightRules = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $Right.Observed.$kind -PolicyStore 'localhost' `
                -Name $rightName -Description "Right $kind" -AllowAbsent)
            if (-not (Test-LocalGpoFirewallRuleObservationSetEqual -Left $leftRules -Right $rightRules)) { return $false }
        }
        return $true
    } catch { return $false }
}

function Get-LocalGpoAggregateOwnedResourceEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect, $Manifest)

    $intent = $Effect.Intent
    if ([string]$Effect.Type -eq 'LocalGroupMembership') {
        $entry = $intent.Entry
        $groupSid = [string]$intent.IntendedState.GroupSid
        $principalSid = [string]$intent.IntendedState.PrincipalSid
        if ($groupSid -notmatch '^S-1-5-32-(544|555)$' -or $principalSid -notmatch '^S-\d(?:-\d+)+$' -or
            [string]$entry.Store -cne 'LocalSAM' -or
            [string]$entry.Identity -notmatch ('^LocalGroup:' + [regex]::Escape($groupSid) + ':(Members|ccdcuser1)$')) {
            throw "Membership effect '$($Effect.EffectId)' has no exact validated group/principal resource identity."
        }
        $beforeRecord = $intent.IntendedState.ImmediatePriorMembership
        if ($null -eq $beforeRecord -or [string]$beforeRecord.GroupSid -ine $groupSid -or
            [string]$beforeRecord.PrincipalSid -ine $principalSid -or
            $null -eq $beforeRecord.PSObject.Properties['Present'] -or $beforeRecord.Present -isnot [bool]) {
            throw "Membership effect '$($Effect.EffectId)' has no valid immediate prior membership state."
        }
        $desiredRecord = if ($null -ne $intent.IntendedState.PSObject.Properties['IntendedAddition']) { $intent.IntendedState.IntendedAddition } else { $intent.IntendedState.IntendedRemoval }
        if ($null -eq $desiredRecord -or [string]$desiredRecord.GroupSid -ine $groupSid -or
            [string]$desiredRecord.PrincipalSid -ine $principalSid -or
            $null -eq $desiredRecord.PSObject.Properties['Present'] -or $desiredRecord.Present -isnot [bool]) {
            throw "Membership effect '$($Effect.EffectId)' has no valid intended membership state."
        }
        $observed = if ($null -ne $Effect.Terminal) { $Effect.Terminal.ObservedState } else { $null }
        if ($null -eq $observed -or [string]$observed.GroupSid -ine $groupSid -or
            [string]$observed.PrincipalSid -ine $principalSid -or
            $null -eq $observed.PSObject.Properties['MembershipPresent'] -or $observed.MembershipPresent -isnot [bool] -or
            [bool]$observed.MembershipPresent -ne [bool]$desiredRecord.Present) {
            throw "Membership effect '$($Effect.EffectId)' has no terminal observation matching its intended resource state."
        }
        $resourceKey = "LocalGroupMembership:${groupSid}:$($principalSid.ToUpperInvariant())"
        return [pscustomobject]@{
            ResourceKey = $resourceKey; ResourceIdentity = $resourceKey; ResourceType = 'LocalGroupMembership'
            BeforeState = [pscustomobject]@{ ResourceType = 'LocalGroupMembership'; GroupSid = $groupSid; PrincipalSid = $principalSid.ToUpperInvariant(); Present = [bool]$beforeRecord.Present }
            AfterState = [pscustomobject]@{ ResourceType = 'LocalGroupMembership'; GroupSid = $groupSid; PrincipalSid = $principalSid.ToUpperInvariant(); Present = [bool]$desiredRecord.Present }
        }
    }

    if ([string]$Effect.Type -in @('NetworkAdapterBinding', 'Configuration') -and
        (Test-LocalGpoNetworkProtocolRecoveryCandidate -Effect $Effect)) {
        if ($null -eq $Manifest) { throw 'Network-protocol resource evidence requires the validated recovery manifest.' }
        $details = Get-LocalGpoNetworkProtocolRecoveryDetails -Context ([pscustomobject]@{ Manifest = $Manifest }) -Effect $Effect
        $resourceType = if ([string]$Effect.Type -eq 'NetworkAdapterBinding') { 'NetworkAdapterBinding' } else { 'Configuration' }
        $beforeObservation = if ($resourceType -eq 'NetworkAdapterBinding') {
            [pscustomobject]@{ Status = [string]$details.Immediate.Status; AdapterIdentity = [string]$details.Identity; Name = [string]$details.Stage.Name; Value = [bool]$details.Immediate.Value }
        } else {
            [pscustomobject]@{ Status = [string]$details.Immediate.Status; AdapterIdentity = [string]$details.Identity; SettingID = [string]$details.Stage.SettingID; IPEnabled = [bool]$details.Immediate.IPEnabled; Value = [int]$details.Immediate.Value }
        }
        $afterObservation = if ($resourceType -eq 'NetworkAdapterBinding') {
            [pscustomobject]@{ Status = [string]$details.Observed.Status; AdapterIdentity = [string]$details.Identity; Name = [string]$details.Stage.Name; Value = [bool]$details.Observed.Value }
        } else {
            [pscustomobject]@{ Status = [string]$details.Observed.Status; AdapterIdentity = [string]$details.Identity; SettingID = [string]$details.Stage.SettingID; IPEnabled = [bool]$details.Observed.IPEnabled; Value = [int]$details.Observed.Value }
        }
        $before = ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -Observation $beforeObservation -ResourceType $resourceType
        $after = ConvertTo-LocalGpoNetworkProtocolRecoveryResourceState -Details $details -Observation $afterObservation -ResourceType $resourceType
        $resourceKey = if ($resourceType -eq 'NetworkAdapterBinding') {
            'NetworkAdapterBinding:' + $details.Identity + ':ms_tcpip6'
        } else {
            'Configuration:' + $details.Identity + ':TcpipNetbiosOptions'
        }
        return [pscustomobject]@{
            ResourceKey = $resourceKey; ResourceIdentity = $resourceKey; ResourceType = $resourceType
            PolicyStore = [string]$Effect.Intent.Entry.Store; Name = [string]$details.Stage.Name
            InstanceID = ''; AdapterIdentity = [string]$details.Identity
            BeforeState = $before; AfterState = $after
        }
    }

    if ([string]$Effect.Type -eq 'FirewallRule') {
        $entry = $intent.Entry
        $store = [string]$entry.Store
        $name = [string]$entry.ResourceName
        $resolvedIdentity = if ([string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId)) {
            "FirewallRule:$($store):$($name)"
        } else {
            "FirewallRule:$($store):$($name):$([string]$entry.ResourceInstanceId)"
        }
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or
            [string]$entry.Identity -cne $resolvedIdentity) {
            throw "Firewall effect '$($Effect.EffectId)' has no exact validated store/name resource identity."
        }
        $instanceIds = New-Object 'System.Collections.Generic.List[string]'
        if (-not [string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId)) { $instanceIds.Add([string]$entry.ResourceInstanceId) }
        foreach ($observation in @($intent.ImmediatePriorState, $(if ($null -ne $Effect.Terminal) { $Effect.Terminal.ObservedState } else { $null }))) {
            if ($null -eq $observation) { continue }
            if ([string]$observation.ResourceType -cne 'FirewallRule' -or [string]$observation.PolicyStore -cne $store -or
                -not [string]::Equals([string]$observation.Name, $name, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Firewall effect '$($Effect.EffectId)' has a prior or terminal observation for another resource."
            }
            $instanceId = [string]$observation.InstanceID
            if ([string]::IsNullOrWhiteSpace($instanceId) -and $null -ne $observation.Observed -and $null -ne $observation.Observed.Rule) {
                $instanceId = [string]$observation.Observed.Rule.InstanceID
            }
            if (-not [string]::IsNullOrWhiteSpace($instanceId)) { $instanceIds.Add($instanceId) }
        }
        $uniqueIds = @($instanceIds | Sort-Object -Unique)
        if ($uniqueIds.Count -ne 1) { throw "Firewall effect '$($Effect.EffectId)' does not resolve to one exact rule InstanceID." }
        $resolvedId = [string]$uniqueIds[0]
        $resolvedIdentity2 = if ([string]::IsNullOrWhiteSpace($resolvedId)) {
            "FirewallRule:$($store):$($name)"
        } else {
            "FirewallRule:$($store):$($name):$($resolvedId)"
        }
        if ([string]$entry.Identity -cne $resolvedIdentity2) {
            throw "Firewall effect '$($Effect.EffectId)' identity does not match its observed rule InstanceID."
        }
        foreach ($observation in @($intent.ImmediatePriorState, $Effect.Terminal.ObservedState)) {
            if ($null -eq $observation) { throw "Firewall effect '$($Effect.EffectId)' has an incomplete state observation." }
            if ([string]$observation.Status -eq 'Absent' -and [string]::IsNullOrWhiteSpace([string]$observation.InstanceID)) {
                $observation | Add-Member -MemberType NoteProperty -Name InstanceID -Value $resolvedId -Force
            }
        }
        $before = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $intent.ImmediatePriorState
        $after = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Effect.Terminal.ObservedState
        if ([string]$before.InstanceID -cne $resolvedId -or [string]$after.InstanceID -cne $resolvedId) {
            throw "Firewall effect '$($Effect.EffectId)' prior and terminal states do not identify the same rule instance."
        }
        $resourceKey = "FirewallRule:${store}:${name}:$resolvedId"
        return [pscustomobject]@{
            ResourceKey = $resourceKey; ResourceIdentity = $resourceKey; ResourceType = 'FirewallRule'
            PolicyStore = $store; Name = $name; InstanceID = $resolvedId
            BeforeState = $before; AfterState = $after
        }
    }

    if ([string]$Effect.Type -eq 'FirewallRpcTransformation') {
        $entry = $intent.Entry
        $store = [string]$entry.Store
        $name = [string]$entry.ResourceName
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name)) {
            throw "RPC transformation effect '$($Effect.EffectId)' has no validated store/name resource identity."
        }
        $before = $intent.ImmediatePriorState
        if ($null -eq $before -or [string]$before.ResourceType -cne 'FirewallRpcTransformation' -or
            [string]$before.PolicyStore -cne $store -or [string]$before.Name -cne $name -or
            [string]$before.InstanceID -cne [string]$entry.ResourceInstanceId) {
            throw "RPC transformation effect '$($Effect.EffectId)' has no exact immediate prior state."
        }
        $after = $(if ($null -ne $Effect.Terminal) { $Effect.Terminal.ObservedState } else { $null })
        if ($null -eq $after) { throw "RPC transformation effect '$($Effect.EffectId)' has no terminal observation." }
        if ([string]$after.ResourceType -cne 'FirewallRpcTransformation' -or
            [string]$after.PolicyStore -cne $store -or [string]$after.Name -cne $name) {
            throw "RPC transformation effect '$($Effect.EffectId)' has a terminal observation for another resource."
        }
        $instanceId = [string]$after.InstanceID
        if ([string]::IsNullOrWhiteSpace($instanceId)) {
            if ($null -ne $after.Observed -and $null -ne $after.Observed.Original -and $null -ne $after.Observed.Original.Rule) {
                $instanceId = [string]$after.Observed.Original.Rule.InstanceID
            }
        }
        if ([string]::IsNullOrWhiteSpace($instanceId)) { throw "RPC transformation effect '$($Effect.EffectId)' has no InstanceID." }
        $resourceKey = "FirewallRpcTransformation:${store}:${name}:${instanceId}"
        return [pscustomobject]@{
            ResourceKey = $resourceKey; ResourceIdentity = $resourceKey; ResourceType = 'FirewallRpcTransformation'
            PolicyStore = $store; Name = $name; InstanceID = $instanceId
            BeforeState = $before; AfterState = $after
        }
    }
    return $null
}

function Test-LocalGpoAggregateResourceStateEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Evidence, [Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ([string]$Evidence.ResourceType -eq 'LocalGroupMembership') {
        return ([string]$Left.ResourceType -ceq 'LocalGroupMembership' -and
            [string]$Right.ResourceType -ceq 'LocalGroupMembership' -and
            [string]$Left.GroupSid -ieq [string]$Right.GroupSid -and
            [string]$Left.PrincipalSid -ieq [string]$Right.PrincipalSid -and
            [bool]$Left.Present -eq [bool]$Right.Present)
    }
    if ([string]$Evidence.ResourceType -in @('NetworkAdapterBinding', 'Configuration')) {
        return Test-LocalGpoAggregateNetworkProtocolStateEqual -Evidence $Evidence -Left $Left -Right $Right
    }
    if ([string]$Evidence.ResourceType -eq 'FirewallRule') {
        try { return (Compare-LocalGpoFirewallRuleObservation -Expected $Left -Actual $Right).Equal }
        catch { return $false }
    }
    if ([string]$Evidence.ResourceType -eq 'FirewallRuleCollection') {
        if ([string]$Left.ResourceType -cne 'FirewallRuleCollection' -or [string]$Right.ResourceType -cne 'FirewallRuleCollection' -or
            [string]$Left.PolicyStore -cne [string]$Right.PolicyStore -or [string]$Left.Name -cne [string]$Right.Name) { return $false }
        return Test-LocalGpoFirewallRuleObservationSetEqual -Left @($Left.Rules) -Right @($Right.Rules) -IgnoreInstanceID
    }
    if ([string]$Evidence.ResourceType -eq 'FirewallRpcTransformation') {
        return Test-LocalGpoFirewallRpcTransformationObservationEqual -Left $Left -Right $Right
    }
    return $false
}

function Get-LocalGpoAggregateResourceState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Evidence)

    $handler = $script:LocalGpoRecoveryHandlers[[string]$Effect.Type]
    if ($null -ne $handler -and $null -ne $handler.PSObject.Properties['GetResourceState'] -and $null -ne $handler.GetResourceState) {
        $state = & $handler.GetResourceState $Context $Effect $Evidence
        if ($null -eq $state) { throw "The resource-state reader for '$($Effect.EffectId)' returned no state for '$($Evidence.ResourceKey)'." }
        return $state
    }
    if ([string]$Evidence.ResourceType -eq 'LocalGroupMembership') {
        $current = Get-LocalGpoMembershipObservation -GroupSid ([string]$Evidence.BeforeState.GroupSid) -PrincipalSid ([string]$Evidence.BeforeState.PrincipalSid)
        return [pscustomobject]@{
            ResourceType = 'LocalGroupMembership'; GroupSid = [string]$current.GroupSid
            PrincipalSid = [string]$current.PrincipalSid; Present = [bool]$current.MembershipPresent
        }
    }
    if ([string]$Evidence.ResourceType -eq 'FirewallRule') {
        return Get-LocalGpoFirewallRuleObservation -PolicyStore ([string]$Evidence.PolicyStore) -Name ([string]$Evidence.Name) -InstanceID ([string]$Evidence.InstanceID)
    }
    if ([string]$Evidence.ResourceType -eq 'FirewallRpcTransformation') {
        return Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore ([string]$Evidence.PolicyStore) -Name ([string]$Evidence.Name) -InstanceID ([string]$Evidence.InstanceID) `
            -RpcRuleName 'Dependency-Rule' -ResidualRuleName "Res-$($Evidence.Name)"
    }
    throw "No resource-state reader is available for '$($Effect.EffectId)'."
}


function Get-LocalGpoAggregateFirewallObservationRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation, [Parameter(Mandatory = $true)][string]$Role, [string]$FallbackInstanceID = '')
    $records = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $Observation) { return $records.ToArray() }
    if ([string]$Observation.ResourceType -eq 'FirewallRpcTransformation') {
        if ([string]$Observation.Status -cne 'Captured' -or $null -eq $Observation.Observed) { throw 'RPC evidence is incomplete.' }
        foreach ($part in @($Observation.Observed.Original, $Observation.Observed.RpcRule, $Observation.Observed.ResidualRule)) {
            if ($null -eq $part) { throw 'RPC evidence is missing a rule collection.' }
            foreach ($record in @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $part -Role $Role)) { $records.Add($record) }
        }
        return $records.ToArray()
    }
    if ([string]$Observation.ResourceType -cne 'FirewallRule') { throw 'Unsupported firewall resource evidence.' }
    $store = [string]$Observation.PolicyStore
    $name = [string]$Observation.Name
    if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name)) { throw 'Firewall evidence has no writable store/name.' }
    $members = @()
    if ($null -ne $Observation.Observed) {
        foreach ($property in @('Instances', 'Rules', 'Items')) {
            if ($null -ne $Observation.Observed.PSObject.Properties[$property]) { $members = @($Observation.Observed.$property); break }
        }
    }
    if ($members.Count -gt 0) {
        foreach ($member in $members) {
            if ([string]$member.ResourceType -ceq 'FirewallRule') {
                foreach ($record in @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $member -Role $Role)) { $records.Add($record) }
                continue
            }
            if ($null -eq $member.Rule) { throw 'Firewall collection evidence contains a member without a rule object.' }
            $memberName = [string]$member.Rule.Name
            $memberInstance = [string]$member.Rule.InstanceID
            $memberObservation = [pscustomobject]@{
                ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $memberName; InstanceID = $memberInstance
                Status = 'Captured'; ObservedAtUtc = [string]$Observation.ObservedAtUtc
                Ownership = [pscustomobject]@{
                    PolicyStoreSource = [string]$member.Rule.PolicyStoreSource
                    PolicyStoreSourceType = [string]$member.Rule.PolicyStoreSourceType
                }
                Observed = $member
            }
            foreach ($record in @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $memberObservation -Role $Role)) { $records.Add($record) }
        }
        return $records.ToArray()
    }
    $instanceId = [string]$Observation.InstanceID
    if ([string]::IsNullOrWhiteSpace($instanceId)) { $instanceId = $FallbackInstanceID }
    if ([string]$Observation.Status -eq 'Absent') {
        if ([string]::IsNullOrWhiteSpace($instanceId)) {
            $records.Add([pscustomobject]@{ Role = $Role; ResourceKey = $null; Store = $store; Name = $name; InstanceID = ''; State = $null; CollectionStatus = 'Absent' })
        } else {
            $state = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $name; InstanceID = $instanceId; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $Observation.Ownership; Observed = $null })
            $records.Add([pscustomobject]@{ Role = $Role; ResourceKey = ('FirewallRule:' + $store + ':' + $name + ':' + $instanceId); Store = $store; Name = $name; InstanceID = $instanceId; State = $state; CollectionStatus = $null })
        }
        return $records.ToArray()
    }
    if ([string]$Observation.Status -cne 'Captured') { throw 'Firewall observation status is invalid.' }
    if ($null -eq $Observation.Observed -or $null -eq $Observation.Observed.PSObject.Properties['Rule']) {
        $records.Add([pscustomobject]@{ Role = $Role; ResourceKey = $null; Store = $store; Name = $name; InstanceID = ''; State = $null; CollectionStatus = 'Captured' })
        return $records.ToArray()
    }
    if ([string]::IsNullOrWhiteSpace($instanceId)) { $instanceId = [string]$Observation.Observed.Rule.InstanceID }
    $state = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $name; InstanceID = $instanceId; Status = 'Captured'; ObservedAtUtc = [string]$Observation.ObservedAtUtc; Ownership = $Observation.Ownership; Observed = $Observation.Observed })
    $records.Add([pscustomobject]@{ Role = $Role; ResourceKey = ('FirewallRule:' + $store + ':' + $name + ':' + $instanceId); Store = $store; Name = $name; InstanceID = $instanceId; State = $state; CollectionStatus = $null })
    return $records.ToArray()
}

function Get-LocalGpoAggregateFirewallPriorRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)
    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($reference in @($Effect.Intent.PriorStateReferences)) {
        if ([string]$reference.SelectorType -cne 'FirewallStore' -or [string]$reference.Collection -cne 'Rules') { continue }
        $store = [string]$reference.PolicyStore
        $name = [string]$reference.Match.Name
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or
            [string]$reference.ArtifactStatus -cne 'Captured' -or
            [string]$reference.SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
            [string]$reference.StateStatus -notin @('Captured', 'Absent')) { throw 'Firewall prior evidence is not hash-verified.' }
        $storedRules = New-Object 'System.Collections.Generic.List[object]'
        if ($null -ne $reference.PSObject.Properties['StoredRule'] -and $null -ne $reference.StoredRule) { $storedRules.Add($reference.StoredRule) }
        if ($null -ne $reference.PSObject.Properties['StoredRules']) { foreach ($stored in @($reference.StoredRules)) { $storedRules.Add($stored) } }
        if ($storedRules.Count -eq 0) { throw 'Hash-verified firewall prior evidence contains no stored rule.' }
        foreach ($stored in $storedRules) {
            $instanceId = [string]$reference.Match.InstanceID
            if ([string]::IsNullOrWhiteSpace($instanceId)) { $instanceId = [string]$stored.SourceIdentity.InstanceID }
            if ([string]::IsNullOrWhiteSpace($instanceId)) {
                $prefix = 'FirewallRule:' + $store + ':' + $name + ':'
                if ([string]$stored.Identity -and ([string]$stored.Identity).StartsWith($prefix, [StringComparison]::Ordinal)) {
                    $instanceId = ([string]$stored.Identity).Substring($prefix.Length)
                }
            }
            $expectedStoredIdentity = if ([string]::IsNullOrWhiteSpace($instanceId)) { 'FirewallRule:' + $store + ':' + $name } else { 'FirewallRule:' + $store + ':' + $name + ':' + $instanceId }
            $authorizedAbsentCollectionIdentity = [string]$stored.Status -ceq 'Absent' -and
                [string]::IsNullOrWhiteSpace($instanceId) -and
                [string]::IsNullOrWhiteSpace([string]$reference.Match.InstanceID) -and
                [bool]$reference.Match.AllowAbsent -eq $true -and
                [string]$stored.Identity -ceq ('FirewallRule:' + $store + ':' + $name + ':')
            if ([string]$stored.Identity -cne $expectedStoredIdentity -and -not $authorizedAbsentCollectionIdentity) {
                throw 'Hash-verified firewall prior evidence has a mismatched stored identity.'
            }
            if ([string]$stored.Status -eq 'Absent') {
                if ([string]::IsNullOrWhiteSpace($instanceId)) {
                    $records.Add([pscustomobject]@{ Role = 'Prior'; ResourceKey = $null; Store = $store; Name = $name; InstanceID = ''; State = $null; CollectionStatus = 'Absent' })
                    continue
                }
                $state = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $name; InstanceID = $instanceId; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            } else {
                $state = ConvertTo-LocalGpoFirewallStoredRuleObservation -PolicyStore $store -Name $name -StoredRule $stored
                $instanceId = [string]$state.InstanceID
            }
            if ([string]::IsNullOrWhiteSpace($instanceId) -or [string]$state.InstanceID -cne $instanceId) { throw 'Hash-verified firewall prior evidence has no exact InstanceID.' }
            $records.Add([pscustomobject]@{ Role = 'Prior'; ResourceKey = ('FirewallRule:' + $store + ':' + $name + ':' + $instanceId); Store = $store; Name = $name; InstanceID = $instanceId; State = $state; CollectionStatus = $null })
        }
    }
    return $records.ToArray()
}

function Get-LocalGpoAggregateOwnedResourceEvidenceSet {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect, $Manifest)
    if ([string]$Effect.Type -eq 'LocalGroupMembership') { return @((Get-LocalGpoAggregateOwnedResourceEvidence -Effect $Effect)) }
    if ([string]$Effect.Type -in @('NetworkAdapterBinding', 'Configuration')) {
        if (-not (Test-LocalGpoNetworkProtocolRecoveryCandidate -Effect $Effect)) { return @() }
        return @((Get-LocalGpoAggregateOwnedResourceEvidence -Effect $Effect -Manifest $Manifest))
    }
    if ([string]$Effect.Type -notin @('FirewallRule', 'FirewallRpcTransformation')) { return @() }
    $entry = $Effect.Intent.Entry
    $store = [string]$entry.Store
    $name = [string]$entry.ResourceName
    $instanceId = [string]$entry.ResourceInstanceId
    if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name)) { throw 'Firewall effect has an invalid writable store/name.' }
    if ([string]$Effect.Type -eq 'FirewallRule') {
        $identity = if ([string]::IsNullOrWhiteSpace($instanceId)) { 'FirewallRule:' + $store + ':' + $name } else { 'FirewallRule:' + $store + ':' + $name + ':' + $instanceId }
        if ([string]$entry.Identity -cne $identity) { throw 'Firewall effect identity does not match its declared resource.' }
    } elseif ([string]::IsNullOrWhiteSpace($instanceId) -or [string]$entry.Identity -cne ('FirewallRpcTransformation:' + $store + ':' + $name + ':' + $instanceId)) {
        throw 'RPC effect identity does not match its declared resource.'
    }
    $beforeObservation = $Effect.Intent.ImmediatePriorState
    $afterObservation = if ($null -ne $Effect.Terminal) { $Effect.Terminal.ObservedState } else { $null }
    if ([string]$Effect.Type -eq 'FirewallRule' -and [string]::IsNullOrWhiteSpace($instanceId) -and
        [string]$Effect.OperationName -in @('Configure Firewall', 'Add Firewall Ports')) {
        $beforeRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $beforeObservation `
            -PolicyStore $store -Name $name -Description 'Firewall collection immediate prior state')
        $afterRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $afterObservation `
            -PolicyStore $store -Name $name -Description 'Firewall collection terminal state')
        $priorRecords = @(Get-LocalGpoAggregateFirewallPriorRecords -Effect $Effect)
        foreach ($record in $priorRecords) {
            if ([string]$record.Store -cne $store -or [string]$record.Name -cne $name) {
                throw 'Firewall preparation evidence contains a different writable store or literal Name.'
            }
        }
        $collectionKey = 'FirewallRuleCollection:' + $store + ':' + $name
        $resources = New-Object 'System.Collections.Generic.List[object]'
        $resources.Add([pscustomobject]@{
            ResourceKey = $collectionKey; ResourceIdentity = $collectionKey; ResourceType = 'FirewallRuleCollection'
            PolicyStore = $store; Name = $name; InstanceID = ''
            BeforeState = (New-LocalGpoFirewallRecoveryObservationSet -PolicyStore $store -Name $name -Rules $beforeRules)
            AfterState = (New-LocalGpoFirewallRecoveryObservationSet -PolicyStore $store -Name $name -Rules $afterRules)
        })
        $memberIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($member in @($beforeRules) + @($afterRules) + @($priorRecords | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.InstanceID) })) {
            if (-not [string]::IsNullOrWhiteSpace([string]$member.InstanceID)) { $null = $memberIds.Add([string]$member.InstanceID) }
        }
        foreach ($memberId in @($memberIds | Sort-Object)) {
            $memberBefore = @($beforeRules | Where-Object { [string]$_.InstanceID -ceq $memberId })
            $memberAfter = @($afterRules | Where-Object { [string]$_.InstanceID -ceq $memberId })
            if ($memberBefore.Count -gt 1 -or $memberAfter.Count -gt 1) {
                throw 'Firewall collection evidence contains an ambiguous exact InstanceID.'
            }
            $beforeState = if ($memberBefore.Count -eq 1) { $memberBefore[0] } else {
                ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $name; InstanceID = $memberId; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            }
            $afterState = if ($memberAfter.Count -eq 1) { $memberAfter[0] } else {
                ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $name; InstanceID = $memberId; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            }
            $memberKey = 'FirewallRule:' + $store + ':' + $name + ':' + $memberId
            $resources.Add([pscustomobject]@{
                ResourceKey = $memberKey; ResourceIdentity = $memberKey; ResourceType = 'FirewallRule'
                PolicyStore = $store; Name = $name; InstanceID = $memberId
                BeforeState = $beforeState; AfterState = $afterState
            })
        }
        return $resources.ToArray()
    }
    if ([string]$Effect.Type -eq 'FirewallRpcTransformation') {
        foreach ($observation in @($beforeObservation, $afterObservation)) {
            if ($null -eq $observation -or [string]$observation.ResourceType -cne 'FirewallRpcTransformation' -or
                [string]$observation.PolicyStore -cne $store -or [string]$observation.Name -cne $name -or
                [string]$observation.InstanceID -cne $instanceId) { throw 'RPC immediate/terminal evidence does not match its exact identity.' }
        }
        $expectedNames = Get-LocalGpoFirewallRpcTransformNames -PolicyStore $store -Name $name -InstanceID $instanceId
        if ([string]$Effect.Intent.IntendedState.RpcRuleName -cne [string]$expectedNames.RpcRuleName -or
            [string]$Effect.Intent.IntendedState.ResidualRuleName -cne [string]$expectedNames.ResidualRuleName) {
            throw 'RPC generated rule names do not match the deterministic transformation identity.'
        }
    }
    $beforeRecords = @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $beforeObservation -Role 'Before' -FallbackInstanceID $instanceId)
    $afterRecords = @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $afterObservation -Role 'After' -FallbackInstanceID $instanceId)
    $priorRecords = @(Get-LocalGpoAggregateFirewallPriorRecords -Effect $Effect)
    $allRecords = @($beforeRecords) + @($afterRecords) + @($priorRecords)
    $allowedResources = New-Object 'System.Collections.Generic.List[object]'
    $allowedResources.Add([pscustomobject]@{ Store = $store; Name = $name })
    if ([string]$Effect.Type -eq 'FirewallRpcTransformation') {
        $allowedResources.Add([pscustomobject]@{ Store = 'localhost'; Name = [string]$Effect.Intent.IntendedState.RpcRuleName })
        $allowedResources.Add([pscustomobject]@{ Store = 'localhost'; Name = [string]$Effect.Intent.IntendedState.ResidualRuleName })
    }
    foreach ($record in $allRecords) {
        $allowed = @($allowedResources | Where-Object { [string]$_.Store -ceq [string]$record.Store -and [string]$_.Name -ceq [string]$record.Name })
        if ($allowed.Count -ne 1) { throw 'Firewall evidence contains a resource outside the effect declared resource set.' }
    }
    $states = @{}
    foreach ($record in $allRecords) {
        if ([string]::IsNullOrWhiteSpace([string]$record.ResourceKey)) { continue }
        if (-not $states.ContainsKey([string]$record.ResourceKey)) {
            $states[[string]$record.ResourceKey] = [pscustomobject]@{ Store = $record.Store; Name = $record.Name; InstanceID = $record.InstanceID; Before = $null; After = $null; Prior = $null }
        }
        $slot = if ($record.Role -eq 'Before') { 'Before' } elseif ($record.Role -eq 'After') { 'After' } else { 'Prior' }
        if ($null -ne $record.State) { $states[[string]$record.ResourceKey].$slot = $record.State }
    }
    $resources = New-Object 'System.Collections.Generic.List[object]'
    foreach ($key in @($states.Keys | Sort-Object)) {
        $item = $states[$key]
        $before = $item.Before
        if ($null -eq $before) {
            $marker = @($allRecords | Where-Object { [string]$_.Role -in @('Before', 'Prior') -and [string]$_.Store -ceq $item.Store -and [string]$_.Name -ceq $item.Name -and [string]$_.CollectionStatus -eq 'Absent' })
            if ($marker.Count -gt 0) {
                $before = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $item.Store; Name = $item.Name; InstanceID = $item.InstanceID; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            } elseif ([string]$Effect.Type -eq 'FirewallRule' -and [string]::IsNullOrWhiteSpace($instanceId) -and
                [string]$beforeObservation.Status -in @('Captured', 'Absent')) {
                $before = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $item.Store; Name = $item.Name; InstanceID = $item.InstanceID; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            } else { $before = $item.Prior }
        }
        $after = $item.After
        if ($null -eq $after) {
            $marker = @($afterRecords | Where-Object { [string]$_.Store -ceq $item.Store -and [string]$_.Name -ceq $item.Name -and [string]$_.CollectionStatus -eq 'Absent' })
            if ($marker.Count -gt 0 -or ([string]$Effect.Type -eq 'FirewallRule' -and [string]::IsNullOrWhiteSpace($instanceId) -and
                [string]$afterObservation.Status -in @('Captured', 'Absent'))) {
                $after = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $item.Store; Name = $item.Name; InstanceID = $item.InstanceID; Status = 'Absent'; ObservedAtUtc = ''; Ownership = $null; Observed = $null })
            }
        }
        if ($null -eq $before -or $null -eq $after) { throw ('Firewall effect has incomplete evidence for resource ' + $key + '.') }
        if ([string]$Effect.Type -eq 'FirewallRule' -and -not [string]::IsNullOrWhiteSpace($instanceId) -and [string]$item.InstanceID -cne $instanceId) { throw 'Firewall evidence contains another InstanceID.' }
        $resources.Add([pscustomobject]@{ ResourceKey = $key; ResourceIdentity = $key; ResourceType = 'FirewallRule'; PolicyStore = $item.Store; Name = $item.Name; InstanceID = $item.InstanceID; BeforeState = $before; AfterState = $after })
    }
    if ($resources.Count -eq 0) { throw 'Firewall effect has no validated resource set.' }
    return $resources.ToArray()
}

function Get-LocalGpoAggregateFirewallInstanceMapping {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$OriginalInstanceID
    )

    if ($null -eq $Context.Progress -or $null -eq $Context.Progress.PSObject.Properties['FirewallInstanceMappings']) { return $null }
    $identity = "FirewallRule:${PolicyStore}:${Name}:${OriginalInstanceID}"
    $matches = @($Context.Progress.FirewallInstanceMappings | Where-Object { [string]$_.ResourceIdentity -ceq $identity })
    if ($matches.Count -gt 1) { throw "Firewall resource '$identity' has ambiguous persisted InstanceID mappings." }
    if ($matches.Count -eq 0) { return $null }
    return $matches[0]
}

function Set-LocalGpoAggregateFirewallInstanceMapping {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Effect,
        [Parameter(Mandatory = $true)]$DesiredObservation,
        [Parameter(Mandatory = $true)]$CreationObservation
    )

    if ($null -eq $Context.Progress) { throw 'Cannot persist a recreated firewall InstanceID without aggregate recovery progress.' }
    if ($null -eq $Context.Progress.PSObject.Properties['FirewallInstanceMappings']) {
        $Context.Progress | Add-Member -MemberType NoteProperty -Name FirewallInstanceMappings -Value @() -Force
    }
    $desired = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $DesiredObservation
    $created = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $CreationObservation
    if ([string]$desired.Status -cne 'Captured' -or [string]$created.Status -cne 'Captured' -or
        [string]$desired.PolicyStore -cne [string]$created.PolicyStore -or
        [string]$desired.Name -cne [string]$created.Name) {
        throw 'Recreated firewall rule mapping has mismatched store, Name, or captured observations.'
    }
    $resourceIdentity = "FirewallRule:$($desired.PolicyStore):$($desired.Name):$($desired.InstanceID)"
    $entry = $Effect.Intent.Entry
    $expectedOwnerIdentity = if ([string]$Effect.Type -ceq 'FirewallRpcTransformation') {
        "FirewallRpcTransformation:$($desired.PolicyStore):$($desired.Name):$($desired.InstanceID)"
    } else { $resourceIdentity }
    if ([string]$Effect.Type -notin @('FirewallRule', 'FirewallRpcTransformation') -or
        [string]$entry.Store -cne [string]$desired.PolicyStore -or
        [string]$entry.ResourceName -cne [string]$desired.Name -or
        [string]$entry.ResourceInstanceId -cne [string]$desired.InstanceID -or
        [string]$entry.Identity -cne $expectedOwnerIdentity) {
        throw "Recreated firewall rule '$resourceIdentity' is outside the owning effect resource set."
    }
    $evidenceReferences = @($Effect.Intent.PriorStateReferences | Where-Object {
        [string]$_.ArtifactStatus -ceq 'Captured' -and [string]$_.SHA256 -match '^[0-9A-Fa-f]{64}$' -and
        [string]$_.ArtifactName -match '^(FirewallRulesInventory|FirewallCleanupStageInventory:[0-9a-fA-F]{32})$'
    })
    $stageEvidence = @($evidenceReferences | Where-Object { [string]$_.SelectorType -ceq 'FirewallStageInventory' })
    $evidence = if ($stageEvidence.Count -eq 1) { $stageEvidence[0] } elseif ($evidenceReferences.Count -gt 0) { $evidenceReferences[0] } else { $null }
    if ($null -eq $evidence) { throw 'Recreated firewall rule has no captured preparation artifact to bind its InstanceID mapping.' }

    $mapping = [pscustomobject]@{
        EffectId = [string]$Effect.EffectId
        OperationId = [string]$Effect.OperationId
        ResourceIdentity = $resourceIdentity
        PolicyStore = [string]$desired.PolicyStore
        Name = [string]$desired.Name
        OriginalInstanceID = [string]$desired.InstanceID
        RecreatedInstanceID = [string]$created.InstanceID
        EvidenceArtifactName = [string]$evidence.ArtifactName
        EvidenceSHA256 = [string]$evidence.SHA256
        CreatedAtUtc = [DateTime]::UtcNow.ToString('o')
        CreationObservation = $created
        DesiredObservation = $desired
    }
    $mappings = New-Object 'System.Collections.Generic.List[object]'
    foreach ($existing in @($Context.Progress.FirewallInstanceMappings)) {
        if ([string]$existing.ResourceIdentity -cne $resourceIdentity) { $mappings.Add($existing) }
    }
    $mappings.Add($mapping)
    $Context.Progress.FirewallInstanceMappings = $mappings.ToArray()
    Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
    return $mapping
}

function Get-LocalGpoAggregateClaimedResourceKeys {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)
    if ([string]$Effect.Type -eq 'LocalGroupMembership') {
        $entry = $Effect.Intent.Entry
        $groupSid = [string]$Effect.Intent.IntendedState.GroupSid
        $principalSid = [string]$Effect.Intent.IntendedState.PrincipalSid
        if ($groupSid -match '^S-1-5-32-(544|555)$' -and $principalSid -match '^S-\d(?:-\d+)+$' -and [string]$entry.Store -ceq 'LocalSAM') {
            return @('LocalGroupMembership:' + $groupSid + ':' + $principalSid.ToUpperInvariant())
        }
        return @()
    }
    if ([string]$Effect.Type -in @('NetworkAdapterBinding', 'Configuration')) {
        if (-not (Test-LocalGpoNetworkProtocolRecoveryCandidate -Effect $Effect)) { return @() }
        $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $Effect.Intent.IntendedState.AdapterIdentity
        if ($null -eq $identity) { return @() }
        if ([string]$Effect.Type -eq 'NetworkAdapterBinding') {
            return @('NetworkAdapterBinding:' + $identity + ':ms_tcpip6')
        }
        return @('Configuration:' + $identity + ':TcpipNetbiosOptions')
    }
    if ([string]$Effect.Type -notin @('FirewallRule', 'FirewallRpcTransformation')) { return @() }
    $keys = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $entry = $Effect.Intent.Entry
    if ([string]$Effect.Type -eq 'FirewallRule' -and -not [string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId)) {
        $null = $keys.Add('FirewallRule:' + [string]$entry.Store + ':' + [string]$entry.ResourceName + ':' + [string]$entry.ResourceInstanceId)
    }
    if ([string]$Effect.Type -eq 'FirewallRule' -and [string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId) -and
        [string]$Effect.OperationName -in @('Configure Firewall', 'Add Firewall Ports')) {
        $null = $keys.Add('FirewallRuleCollection:' + [string]$entry.Store + ':' + [string]$entry.ResourceName)
    }
    foreach ($observation in @($Effect.Intent.ImmediatePriorState, $(if ($null -ne $Effect.Terminal) { $Effect.Terminal.ObservedState } else { $null }))) {
        if ($null -eq $observation) { continue }
        try {
            foreach ($record in @(Get-LocalGpoAggregateFirewallObservationRecords -Observation $observation -Role 'Candidate' -FallbackInstanceID ([string]$entry.ResourceInstanceId))) {
                if (-not [string]::IsNullOrWhiteSpace([string]$record.ResourceKey)) { $null = $keys.Add([string]$record.ResourceKey) }
            }
        } catch { }
    }
    try {
        foreach ($record in @(Get-LocalGpoAggregateFirewallPriorRecords -Effect $Effect)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$record.ResourceKey)) { $null = $keys.Add([string]$record.ResourceKey) }
        }
    } catch { }
    return @($keys)
}

function Get-LocalGpoAggregateCandidateResourceKey {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)
    return @(Get-LocalGpoAggregateClaimedResourceKeys -Effect $Effect)
}

function Get-LocalGpoAggregateRecoveryDependencies {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Effects, $Manifest)
    $effectById = @{}
    $groups = @{}
    $evidenceErrors = @{}
    foreach ($effect in @($Effects | Where-Object { [string]$_.Type -in @('LocalGroupMembership', 'FirewallRule', 'FirewallRpcTransformation', 'NetworkAdapterBinding', 'Configuration') })) {
        $id = [string]$effect.EffectId
        $keys = @(Get-LocalGpoAggregateClaimedResourceKeys -Effect $effect)
        if ($keys.Count -eq 0) { continue }
        $effectById[$id] = $effect
        try {
            $resources = @(if ([string]$effect.Type -eq 'LocalGroupMembership') { Get-LocalGpoAggregateOwnedResourceEvidence -Effect $effect } else { Get-LocalGpoAggregateOwnedResourceEvidenceSet -Effect $effect -Manifest $Manifest })
            if ($resources.Count -eq 0) { throw 'Owned resource evidence was incomplete.' }
            $effect | Add-Member -MemberType NoteProperty -Name DependencyResources -Value $resources -Force
            $effectEvidence = if ($resources.Count -eq 1) { $resources[0] } else { [pscustomobject]@{ ResourceType = 'FirewallRuleCollection'; Resources = $resources } }
            $effect | Add-Member -MemberType NoteProperty -Name DependencyEvidence -Value $effectEvidence -Force
            foreach ($resource in $resources) {
                if (-not $groups.ContainsKey([string]$resource.ResourceKey)) { $groups[[string]$resource.ResourceKey] = New-Object 'System.Collections.Generic.List[object]' }
                $groups[[string]$resource.ResourceKey].Add([pscustomobject]@{ Effect = $effect; Evidence = $resource })
            }
        } catch {
            $evidenceErrors[$id] = $_.Exception.Message
            foreach ($key in $keys) {
                if (-not $groups.ContainsKey([string]$key)) { $groups[[string]$key] = New-Object 'System.Collections.Generic.List[object]' }
                $groups[[string]$key].Add([pscustomobject]@{ Effect = $effect; Evidence = $null })
            }
        }
    }
    $neighbors = @{}
    foreach ($id in @($effectById.Keys)) { $neighbors[$id] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal) }
    foreach ($key in @($groups.Keys)) {
        $ids = @($groups[$key].ToArray() | ForEach-Object { [string]$_.Effect.EffectId } | Sort-Object -Unique)
        for ($i = 0; $i -lt $ids.Count; $i++) { for ($j = $i + 1; $j -lt $ids.Count; $j++) { $null = $neighbors[$ids[$i]].Add($ids[$j]); $null = $neighbors[$ids[$j]].Add($ids[$i]) } }
    }
    $chains = New-Object 'System.Collections.Generic.List[object]'
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($startId in @($neighbors.Keys | Sort-Object { [int]$effectById[$_].Sequence })) {
        if ($neighbors[$startId].Count -eq 0 -or $visited.Contains([string]$startId)) { continue }
        $queue = New-Object 'System.Collections.Generic.Queue[string]'
        $component = New-Object 'System.Collections.Generic.List[string]'
        $queue.Enqueue([string]$startId); $null = $visited.Add([string]$startId)
        while ($queue.Count -gt 0) {
            $current = $queue.Dequeue(); $component.Add($current)
            foreach ($next in @($neighbors[$current])) { if ($visited.Add([string]$next)) { $queue.Enqueue([string]$next) } }
        }
        $members = @($component.ToArray() | ForEach-Object { $effectById[$_] } | Sort-Object { [int]$_.Sequence })
        $ids = @($members | ForEach-Object { [string]$_.EffectId })
        $memberSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($id in $ids) { $null = $memberSet.Add($id) }
        $reason = ''
        foreach ($member in $members) {
            if ($evidenceErrors.ContainsKey([string]$member.EffectId)) { $reason = "Ownership evidence for effect '$($member.EffectId)' is invalid: $($evidenceErrors[[string]$member.EffectId])"; break }
        }
        $resourceItems = New-Object 'System.Collections.Generic.List[object]'
        $edges = New-Object 'System.Collections.Generic.List[object]'
        foreach ($key in @($groups.Keys | Sort-Object)) {
            $participants = @($groups[$key].ToArray() | Where-Object { $memberSet.Contains([string]$_.Effect.EffectId) } | Sort-Object { [int]$_.Effect.Sequence })
            if ($participants.Count -eq 0) { continue }
            $good = @($participants | Where-Object { $null -ne $_.Evidence })
            if ($good.Count -ne $participants.Count) {
                if ([string]::IsNullOrWhiteSpace($reason)) { $reason = "One or more effects have invalid evidence for shared resource '$key'." }
                for ($i = 1; $i -lt $participants.Count; $i++) {
                    $edges.Add([pscustomobject]@{
                        PredecessorEffectId = [string]$participants[$i - 1].Effect.EffectId
                        SuccessorEffectId = [string]$participants[$i].Effect.EffectId
                        ResourceIdentity = [string]$key; Status = 'Pending'; Reason = $null; Observation = $null; UpdatedAtUtc = $null
                    })
                }
                $resourceType = if ([string]$key -like 'LocalGroupMembership:*') { 'LocalGroupMembership' }
                    elseif ([string]$key -like 'FirewallRuleCollection:*') { 'FirewallRuleCollection' }
                    elseif ([string]$key -like 'NetworkAdapterBinding:*') { 'NetworkAdapterBinding' }
                    elseif ([string]$key -like 'Configuration:*') { 'Configuration' } else { 'FirewallRule' }
                $resourceItems.Add([pscustomobject]@{
                    ResourceIdentity = [string]$key; ResourceType = $resourceType
                    PolicyStore = ''; Name = ''; InstanceID = ''
                    EffectIds = @($participants | ForEach-Object { [string]$_.Effect.EffectId } | Sort-Object -Unique)
                    FinalTarget = $null
                })
                continue
            }
            for ($i = 1; $i -lt $good.Count; $i++) {
                if (-not (Test-LocalGpoAggregateResourceStateEqual -Evidence $good[$i].Evidence -Left $good[$i - 1].Evidence.AfterState -Right $good[$i].Evidence.BeforeState)) {
                    if ([string]::IsNullOrWhiteSpace($reason)) { $reason = "Ownership states do not form a continuous chain for resource '$key'." }
                }
                $edges.Add([pscustomobject]@{ PredecessorEffectId = [string]$good[$i - 1].Effect.EffectId; SuccessorEffectId = [string]$good[$i].Effect.EffectId; ResourceIdentity = [string]$key; Status = 'Pending'; Reason = $null; Observation = $null; UpdatedAtUtc = $null })
            }
            $resourceItems.Add([pscustomobject]@{
                ResourceIdentity = [string]$key
                ResourceType = [string]$good[0].Evidence.ResourceType
                PolicyStore = [string]$good[0].Evidence.PolicyStore
                Name = [string]$good[0].Evidence.Name
                InstanceID = [string]$good[0].Evidence.InstanceID
                EffectIds = @($good | ForEach-Object { [string]$_.Effect.EffectId })
                BeforeState = $good[0].Evidence.BeforeState
                AfterState = $good[$good.Count - 1].Evidence.AfterState
                FinalTarget = $good[0].Evidence.BeforeState
            })
        }
        $seed = (@($ids) -join '|') + '|' + (@($resourceItems.ToArray() | ForEach-Object { [string]$_.ResourceIdentity } | Sort-Object -Unique) -join '|')
        $chainId = (Get-LocalGpoAggregateRecoveryPayloadHash -PayloadJson $seed).Substring(0, 24).ToLowerInvariant()
        $resources = $resourceItems.ToArray()
        $chainIdentity = 'Compound:' + $chainId
        $chainType = 'Compound'
        if ($resources.Count -eq 1) {
            $chainIdentity = [string]$resources[0].ResourceIdentity
            $chainType = [string]$resources[0].ResourceType
        }
        $chains.Add([pscustomobject]@{ ChainId = $chainId; ResourceIdentity = $chainIdentity; ResourceType = $chainType; EffectIds = $ids; Edges = $edges.ToArray(); Resources = $resources; FinalTarget = if ($resources.Count -eq 1) { $resources[0].FinalTarget } else { $null }; Status = if ([string]::IsNullOrWhiteSpace($reason)) { 'Pending' } else { 'Conflict' }; Reason = $reason; ValidationReason = $reason; Observation = $null; UpdatedAtUtc = $null })
    }
    return [pscustomobject]@{ Chains = $chains.ToArray(); EffectIds = @($chains.ToArray() | ForEach-Object { $_.EffectIds } | ForEach-Object { $_ } | Sort-Object -Unique) }
}

function Get-LocalGpoAggregateDependencyIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Dependencies)

    $identity = New-Object 'System.Collections.Generic.List[object]'
    foreach ($chain in @($Dependencies | Sort-Object ChainId)) {
        $edges = New-Object 'System.Collections.Generic.List[object]'
        foreach ($edge in @($chain.Edges)) {
            $edges.Add([pscustomobject]@{
                PredecessorEffectId = [string]$edge.PredecessorEffectId
                SuccessorEffectId = [string]$edge.SuccessorEffectId
                ResourceIdentity = [string]$edge.ResourceIdentity
            })
        }
        $resources = New-Object 'System.Collections.Generic.List[object]'
        foreach ($resource in @($chain.Resources | Sort-Object ResourceIdentity)) {
            $target = $resource.FinalTarget
            if ([string]$resource.ResourceType -eq 'FirewallRule' -and $null -ne $target) {
                $target = Get-LocalGpoFirewallRuleSemanticPayload -Observation $target
            } elseif ([string]$resource.ResourceType -eq 'FirewallRuleCollection' -and $null -ne $target) {
                $semanticRules = New-Object 'System.Collections.Generic.List[string]'
                foreach ($rule in @($target.Rules)) {
                    $semanticRules.Add((ConvertTo-Json -InputObject (Get-LocalGpoFirewallRuleSemanticPayload -Observation $rule) -Compress -Depth 32))
                }
                $target = [pscustomobject]@{
                    ResourceType = 'FirewallRuleCollection'; PolicyStore = [string]$target.PolicyStore; Name = [string]$target.Name
                    Status = [string]$target.Status; Rules = @($semanticRules.ToArray() | Sort-Object)
                }
            }
            $resources.Add([pscustomobject]@{
                ResourceIdentity = [string]$resource.ResourceIdentity
                ResourceType = [string]$resource.ResourceType
                EffectIds = @($resource.EffectIds | ForEach-Object { [string]$_ } | Sort-Object)
                FinalTarget = $target
            })
        }
        $identity.Add([pscustomobject]@{
            ChainId = [string]$chain.ChainId; ResourceIdentity = [string]$chain.ResourceIdentity
            ResourceType = [string]$chain.ResourceType; EffectIds = @($chain.EffectIds)
            Edges = $edges.ToArray(); Resources = $resources.ToArray()
        })
    }
    return ConvertTo-Json -InputObject $identity.ToArray() -Depth 24 -Compress
}

function Get-LocalGpoAggregateRecoveryProgressPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)
    $path = Join-Path ([string]$Manifest.BackupPath) 'owned-state-recovery.json'
    $null = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $path
    return $path
}

function Get-LocalGpoAggregateRecoveryPayloadHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PayloadJson)
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($PayloadJson)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Assert-LocalGpoAggregateFirewallInstanceMappings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Payload,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Effects
    )

    if ($null -eq $Payload.PSObject.Properties['FirewallInstanceMappings']) {
        throw 'Aggregate recovery progress has no firewall InstanceID mapping collection.'
    }
    $seenResources = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $seenInstances = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($mapping in @($Payload.FirewallInstanceMappings)) {
        $expectedProperties = @(
            'EffectId', 'OperationId', 'ResourceIdentity', 'PolicyStore', 'Name', 'OriginalInstanceID',
            'RecreatedInstanceID', 'EvidenceArtifactName', 'EvidenceSHA256', 'CreatedAtUtc',
            'CreationObservation', 'DesiredObservation'
        )
        if ($null -eq $mapping -or
            ((@($mapping.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($expectedProperties | Sort-Object)) -join '|')) {
            throw 'Aggregate recovery progress contains an invalid firewall InstanceID mapping schema.'
        }
        $store = [string]$mapping.PolicyStore
        $name = [string]$mapping.Name
        $originalId = [string]$mapping.OriginalInstanceID
        $recreatedId = [string]$mapping.RecreatedInstanceID
        $resourceIdentity = "FirewallRule:${store}:${name}:${originalId}"
        $instanceIdentity = "${store}:${name}:${recreatedId}"
        $owner = @($Effects | Where-Object { [string]$_.EffectId -ceq [string]$mapping.EffectId })
        $ownerHasJournalIntent = $owner.Count -eq 1 -and $null -ne $owner[0].PSObject.Properties['Intent'] -and
            $null -ne $owner[0].PSObject.Properties['OperationId']
        $ownerType = if ($owner.Count -eq 1) { [string]$owner[0].Type } else { '<missing>' }
        $duplicateResource = $seenResources.Contains($resourceIdentity)
        $duplicateInstance = $seenInstances.Contains($instanceIdentity)
        $createdAtOffset = [DateTimeOffset]::MinValue
        $createdAtValid = $false
        if ($mapping.CreatedAtUtc -is [DateTime]) {
            $createdAtValid = $mapping.CreatedAtUtc.Kind -eq [DateTimeKind]::Utc
        } elseif ([DateTimeOffset]::TryParse([string]$mapping.CreatedAtUtc, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::RoundtripKind, [ref]$createdAtOffset)) {
            $createdAtValid = $createdAtOffset.Offset -eq [TimeSpan]::Zero
        }
        if ($store -notin @('localhost', 'PersistentStore') -or
            [string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($originalId) -or
            [string]::IsNullOrWhiteSpace($recreatedId) -or [string]$mapping.ResourceIdentity -cne $resourceIdentity -or
            [string]$mapping.OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
            [string]$mapping.EvidenceArtifactName -notmatch '^(FirewallRulesInventory|FirewallCleanupStageInventory:[0-9a-fA-F]{32})$' -or
            [string]$mapping.EvidenceSHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or -not $createdAtValid -or
            $owner.Count -ne 1 -or $ownerType -notin @('FirewallRule', 'FirewallRpcTransformation') -or
            ($ownerHasJournalIntent -and [string]$owner[0].OperationId -cne [string]$mapping.OperationId) -or
            $duplicateResource -or $duplicateInstance) {
            throw 'Aggregate recovery progress contains an unbound, duplicate, or invalid firewall InstanceID mapping.'
        }
        $null = $seenResources.Add($resourceIdentity)
        $null = $seenInstances.Add($instanceIdentity)
        $created = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $mapping.CreationObservation
        $desired = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $mapping.DesiredObservation
        if ([string]$created.PolicyStore -cne $store -or [string]$created.Name -cne $name -or
            [string]$created.InstanceID -cne $recreatedId -or [string]$created.Status -cne 'Captured' -or
            [string]$desired.PolicyStore -cne $store -or [string]$desired.Name -cne $name -or
            [string]$desired.InstanceID -cne $originalId -or [string]$desired.Status -cne 'Captured') {
            throw 'Firewall InstanceID mapping observations do not match their exact store, Name, or InstanceID identities.'
        }
        if (-not $ownerHasJournalIntent) { continue }
        $evidence = @($owner[0].Intent.PriorStateReferences | Where-Object {
            [string]$_.ArtifactName -ceq [string]$mapping.EvidenceArtifactName -and
            [string]$_.SHA256 -ceq [string]$mapping.EvidenceSHA256
        })
        if ($evidence.Count -ne 1) { throw 'Firewall InstanceID mapping is not bound to one validated preparation artifact.' }
        $ownerEntry = $owner[0].Intent.Entry
        $expectedOwnerIdentity = if ([string]$owner[0].Type -ceq 'FirewallRpcTransformation') {
            "FirewallRpcTransformation:${store}:${name}:$originalId"
        } else { $resourceIdentity }
        if ([string]$ownerEntry.Store -cne $store -or [string]$ownerEntry.ResourceName -cne $name -or
            [string]$ownerEntry.ResourceInstanceId -cne $originalId -or [string]$ownerEntry.Identity -cne $expectedOwnerIdentity) {
            throw 'Firewall InstanceID mapping refers to a resource outside its owning effect.'
        }
    }
}

function Read-LocalGpoAggregateRecoveryProgress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Effects,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Dependencies
    )

    $path = Get-LocalGpoAggregateRecoveryProgressPath -Manifest $Manifest
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $path -Root ([string]$Manifest.BackupPath)
    try { $document = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Aggregate recovery progress could not be parsed: $($_.Exception.Message)" }
    if ([string]$document.SchemaVersion -notin @('1.0.0', '1.1.0', '1.2.0', '1.3.0', '1.4.0', '1.5.0') -or [string]::IsNullOrWhiteSpace([string]$document.PayloadJson) -or
        [string]$document.SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
        -not [string]::Equals([string]$document.SHA256, (Get-LocalGpoAggregateRecoveryPayloadHash -PayloadJson ([string]$document.PayloadJson)), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Aggregate recovery progress failed schema or SHA-256 validation.'
    }
    try { $payload = [string]$document.PayloadJson | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Aggregate recovery progress payload could not be parsed.' }
    $sessionGuid = [guid]::Empty
    if ([string]$payload.RunId -ne [string]$Manifest.RunId -or
        [string]$payload.SessionId -ne [string]$Manifest.Ownership.SessionId -or
        -not [guid]::TryParse([string]$payload.RecoveryId, [ref]$sessionGuid) -or
        [int]$payload.Sequence -lt 1) {
        throw 'Aggregate recovery progress does not match the validated run/session identity.'
    }
    $expectedIds = @($Effects | ForEach-Object { [string]$_.EffectId } | Sort-Object -Unique)
    $recordedIds = @($payload.Effects | ForEach-Object { [string]$_.EffectId } | Sort-Object -Unique)
    if (($expectedIds -join "`n") -ne ($recordedIds -join "`n") -or
        @($payload.Effects).Count -ne $expectedIds.Count -or
        @($payload.Effects | Where-Object { [string]$_.Status -notin @('Pending', 'InProgress', 'Planned', 'Restored', 'AlreadyRestored', 'NoEffect', 'ManualRequired', 'NotRestorable', 'Unresolved', 'Uncertain', 'Unsupported', 'Failed', 'Partial', 'Conflict') }).Count -gt 0) {
        throw 'Aggregate recovery progress does not match the complete validated effect inventory.'
    }
    if ([string]$document.SchemaVersion -in @('1.3.0', '1.4.0', '1.5.0')) {
        if ($null -eq $payload.PSObject.Properties['Dependencies'] -or
            (Get-LocalGpoAggregateDependencyIdentity -Dependencies @($payload.Dependencies)) -cne
            (Get-LocalGpoAggregateDependencyIdentity -Dependencies @($Dependencies))) {
            throw 'Aggregate recovery progress dependencies do not match the validated shared-resource graph.'
        }
        foreach ($chain in @($payload.Dependencies)) {
            if ([string]$chain.Status -notin @('Pending', 'InProgress', 'Complete', 'Conflict', 'Failed', 'Blocked') -or
                [string]$chain.ResourceIdentity -notmatch '^(Compound:|FirewallRule:|FirewallRuleCollection:|LocalGroupMembership:|NetworkAdapterBinding:|Configuration:)' -or
                @($chain.EffectIds).Count -lt 2 -or @($chain.Edges).Count -lt 1 -or @($chain.Resources).Count -lt 1) {
                throw 'Aggregate recovery progress contains an invalid dependency chain.'
            }
            $resourceIds = @($chain.Resources | ForEach-Object { [string]$_.ResourceIdentity } | Sort-Object -Unique)
            if (@($chain.Resources | Where-Object { [string]$_.ResourceType -notin @('FirewallRule', 'FirewallRuleCollection', 'LocalGroupMembership', 'NetworkAdapterBinding', 'Configuration') -or @($_.EffectIds).Count -lt 1 }).Count -gt 0) {
                throw 'Aggregate recovery progress contains an invalid resource evidence record.'
            }
            foreach ($edge in @($chain.Edges)) {
                if ([string]$edge.Status -notin @('Pending', 'InProgress', 'Completed', 'Blocked', 'Failed') -or
                    [string]$edge.ResourceIdentity -notin $resourceIds -or
                    [string]$edge.PredecessorEffectId -notin @($chain.EffectIds) -or
                    [string]$edge.SuccessorEffectId -notin @($chain.EffectIds) -or
                    [string]$edge.PredecessorEffectId -ceq [string]$edge.SuccessorEffectId) {
                    throw 'Aggregate recovery progress contains an invalid dependency edge.'
                }
            }
        }
    } elseif ($Dependencies.Count -gt 0) {
        throw 'Aggregate recovery progress predates shared-resource scheduling; refusing to trust its incomplete dependency evidence.'
    }
    if ([string]$document.SchemaVersion -in @('1.1.0', '1.2.0', '1.3.0', '1.4.0')) {
        $attemptGuid = [guid]::Empty
        if (-not [guid]::TryParse([string]$payload.CurrentAttemptId, [ref]$attemptGuid)) {
            throw 'Aggregate recovery progress has no valid current attempt identifier.'
        }
        $phaseNames = @('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState', 'Verify')
        $planOutcomes = @('Ready', 'AlreadyRestored', 'NoEffect', 'ManualRequired', 'NotRestorable', 'Unresolved', 'Uncertain', 'Conflict', 'Unsupported', 'Failed')
        $phaseOutcomes = @('InProgress', 'Succeeded', 'Failed', 'Partial', 'Conflict', 'Uncertain', 'Unsupported', 'Unresolved', 'ManualRequired', 'NotRestorable', 'Planned')
        foreach ($entry in @($payload.Effects)) {
            if ($null -eq $entry.PSObject.Properties['PlanHistory'] -or $null -eq $entry.PSObject.Properties['PhaseHistory'] -or
                $null -eq $entry.PSObject.Properties['Phases']) { throw 'Aggregate recovery progress has an incomplete phase-evidence record.' }
            foreach ($plan in @($entry.PlanHistory)) {
                $attempt = [guid]::Empty
                if (-not [guid]::TryParse([string]$plan.AttemptId, [ref]$attempt) -or [string]$plan.Status -notin $planOutcomes) {
                    throw 'Aggregate recovery progress contains an invalid plan-decision record.'
                }
            }
            foreach ($phase in @($entry.PhaseHistory)) {
                $attempt = [guid]::Empty
                if (-not [guid]::TryParse([string]$phase.AttemptId, [ref]$attempt) -or [string]$phase.Phase -notin $phaseNames -or
                    [int]$phase.PhaseAttempt -lt 1 -or [string]$phase.State -notin @('Started', 'Completed') -or
                    [string]$phase.Outcome -notin $phaseOutcomes -or
                    ([string]$phase.State -eq 'Started' -and [string]$phase.Outcome -ne 'InProgress') -or
                    ([string]$phase.State -eq 'Completed' -and [string]$phase.Outcome -eq 'InProgress')) {
                    throw 'Aggregate recovery progress contains an invalid phase-evidence record.'
                }
            }
        }
    }
    if ([string]$document.SchemaVersion -in @('1.4.0', '1.5.0')) {
        Assert-LocalGpoAggregateFirewallInstanceMappings -Payload $payload -Effects $Effects
    } elseif ($null -ne $payload.PSObject.Properties['FirewallInstanceMappings']) {
        Assert-LocalGpoAggregateFirewallInstanceMappings -Payload $payload -Effects $Effects
    }
    return $payload
}

function Write-LocalGpoAggregateRecoveryProgress {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)]$Payload)

    $Payload.Sequence = [int]$Payload.Sequence + 1
    $Payload.UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
    $payloadJson = ConvertTo-Json -InputObject $Payload -Depth 24 -Compress
    $document = [ordered]@{
        SchemaVersion = '1.5.0'
        PayloadJson = $payloadJson
        SHA256 = Get-LocalGpoAggregateRecoveryPayloadHash -PayloadJson $payloadJson
    }
    $path = Get-LocalGpoAggregateRecoveryProgressPath -Manifest $Manifest
    $directory = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw 'The validated recovery directory is no longer available.' }
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $path -Root ([string]$Manifest.BackupPath)
    $temporary = '{0}.{1}.tmp' -f $path, [guid]::NewGuid().ToString('N')
    $previous = '{0}.{1}.previous' -f $path, [guid]::NewGuid().ToString('N')
    try {
        $text = ConvertTo-Json -InputObject $document -Depth 28
        [IO.File]::WriteAllText($temporary, $text, (New-Object System.Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $path -PathType Leaf) { [IO.File]::Replace($temporary, $path, $previous) }
        else { [IO.File]::Move($temporary, $path) }
        Sync-LocalGpoBackupFile -Path $path
        $dependencyList = New-Object 'System.Collections.Generic.List[object]'
        if ($null -ne $Payload.PSObject.Properties['Dependencies'] -and $null -ne $Payload.Dependencies) {
            foreach ($dependency in @($Payload.Dependencies)) {
                if ($null -ne $dependency) { $dependencyList.Add($dependency) }
            }
        }
        $dependencies = $dependencyList.ToArray()
        $verified = Read-LocalGpoAggregateRecoveryProgress -Manifest $Manifest -Effects @($Payload.Effects) -Dependencies $dependencies
        if ([int]$verified.Sequence -ne [int]$Payload.Sequence -or [string]$verified.RecoveryId -ne [string]$Payload.RecoveryId) {
            throw 'Aggregate recovery progress replacement failed full-record verification.'
        }
        if (Test-Path -LiteralPath $previous -PathType Leaf) { Remove-Item -LiteralPath $previous -Force -ErrorAction Stop }
    } catch {
        if ((Test-Path -LiteralPath $previous -PathType Leaf) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            $failed = '{0}.{1}.failed' -f $path, [guid]::NewGuid().ToString('N')
            [IO.File]::Replace($previous, $path, $failed)
            Remove-Item -LiteralPath $failed -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
        throw "Could not persist aggregate recovery progress: $($_.Exception.Message)"
    }
}

function Set-LocalGpoAggregateEffectResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)][string]$EffectId,
        [Parameter(Mandatory = $true)][string]$Status,
        [AllowEmptyString()][string]$Reason,
        [AllowEmptyString()][string]$Handler
    )
    $entries = @($Progress.Effects | Where-Object { [string]$_.EffectId -eq $EffectId })
    if ($entries.Count -eq 0) { throw "Aggregate recovery progress has no effect '$EffectId'." }
    foreach ($entry in $entries) {
        $entry.Status = $Status
        $entry.Reason = $Reason
        $entry.Handler = $Handler
        $entry.UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function Get-LocalGpoAggregateEffectProgressEntry {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Progress, [Parameter(Mandatory = $true)][string]$EffectId)
    $entry = @($Progress.Effects | Where-Object { [string]$_.EffectId -eq $EffectId })
    if ($entry.Count -eq 0) { throw "Aggregate recovery progress has no effect '$EffectId'." }
    return $entry[0]
}

function Add-LocalGpoAggregatePhaseEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)][string]$EffectId,
        [Parameter(Mandatory = $true)][guid]$AttemptId,
        [Parameter(Mandatory = $true)][ValidateSet('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState', 'Verify')][string]$Phase,
        [Parameter(Mandatory = $true)][ValidateSet('Started', 'Completed')][string]$State,
        [Parameter(Mandatory = $true)][string]$Outcome,
        [AllowEmptyString()][string]$Reason,
        $Observation = $null
    )
    $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Progress -EffectId $EffectId
    $history = @($entry.PhaseHistory)
    $sameAttempt = @($history | Where-Object { [string]$_.AttemptId -eq $AttemptId.ToString('D') -and [string]$_.Phase -eq $Phase })
    $phaseAttempt = 1
    if ($sameAttempt.Count -gt 0) {
        $phaseAttempt = [int](($sameAttempt | Measure-Object -Property PhaseAttempt -Maximum).Maximum)
        if ($State -eq 'Started') { $phaseAttempt++ }
    }
    $record = [pscustomobject]@{
        AttemptId = $AttemptId.ToString('D'); Phase = $Phase; PhaseAttempt = $phaseAttempt
        State = $State; Outcome = $Outcome; Reason = $Reason; Observation = $Observation
        RecordedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $entry.PhaseHistory = @($history) + @($record)
    $entry.Phases | Add-Member -MemberType NoteProperty -Name $Phase -Value $record -Force
}

function Invoke-LocalGpoAggregateEffectPhase {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Effect,
        [Parameter(Mandatory = $true)]$Handler,
        [Parameter(Mandatory = $true)][guid]$AttemptId,
        [Parameter(Mandatory = $true)][ValidateSet('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState', 'Verify')][string]$Phase,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    $effectId = [string]$Effect.EffectId
    if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $Context.Progress -EffectId $effectId -AttemptId $AttemptId -Phase $Phase)) {
        return [pscustomobject]@{ Succeeded = $false; Outcome = 'Failed'; Reason = "The $Phase phase was blocked because its prerequisite phase did not succeed."; Observation = $null }
    }
    Add-LocalGpoAggregatePhaseEvidence -Progress $Context.Progress -EffectId $effectId -AttemptId $AttemptId `
        -Phase $Phase -State Started -Outcome 'InProgress' -Reason "The $Phase phase started." -Observation $null
    Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress

    try {
        $rawResult = & $Action $Context $Effect
        $decision = ConvertTo-LocalGpoAggregatePhaseDecision -Result $rawResult -Phase $Phase
        if ($Phase -eq 'Verify') {
            $verificationStatus = Get-LocalGpoAggregateVerificationStatus -Result $rawResult
            if ($verificationStatus -notin @('Restored', 'AlreadyRestored', 'NoEffect')) {
                $decision.Succeeded = $false
                $decision.Outcome = $verificationStatus
                if ([string]::IsNullOrWhiteSpace([string]$decision.Reason)) { $decision.Reason = "Verification returned '$verificationStatus' without successful recovery evidence." }
            }
        }
    } catch {
        $rawResult = [pscustomobject]@{ Status = 'Failed'; Reason = $_.Exception.Message }
        $decision = [pscustomobject]@{ Succeeded = $false; Outcome = 'Failed'; Reason = $_.Exception.Message; Observation = $rawResult }
    }

    Add-LocalGpoAggregatePhaseEvidence -Progress $Context.Progress -EffectId $effectId -AttemptId $AttemptId `
        -Phase $Phase -State Completed -Outcome ([string]$decision.Outcome) -Reason ([string]$decision.Reason) -Observation $decision.Observation
    if (-not $decision.Succeeded) {
        Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status ([string]$decision.Outcome) `
            -Reason ([string]$decision.Reason) -Handler ([string]$Handler.Type)
    } elseif ($Phase -eq 'Verify') {
        $verifiedStatus = Get-LocalGpoAggregateVerificationStatus -Result $rawResult
        Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status $verifiedStatus `
            -Reason ([string]$decision.Reason) -Handler ([string]$Handler.Type)
    }
    Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
    return $decision
}

function Set-LocalGpoAggregateDependencyChainState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)][string]$ChainId,
        [Parameter(Mandatory = $true)][ValidateSet('Pending', 'InProgress', 'Complete', 'Conflict', 'Failed', 'Blocked')][string]$Status,
        [AllowEmptyString()][string]$Reason,
        $Observation = $null
    )
    $matches = @($Progress.Dependencies | Where-Object { [string]$_.ChainId -ceq $ChainId })
    if ($matches.Count -ne 1) { throw "Aggregate recovery progress has no unique dependency chain '$ChainId'." }
    $matches[0].Status = $Status
    $matches[0].Reason = $Reason
    $matches[0].Observation = $Observation
    $matches[0].UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
}

function Set-LocalGpoAggregateDependencyEdgeState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)][string]$ChainId,
        [Parameter(Mandatory = $true)][string]$SuccessorEffectId,
        [Parameter(Mandatory = $true)][ValidateSet('Pending', 'InProgress', 'Completed', 'Blocked', 'Failed')][string]$Status,
        [AllowEmptyString()][string]$Reason,
        $Observation = $null
    )
    $chain = @($Progress.Dependencies | Where-Object { [string]$_.ChainId -ceq $ChainId })
    if ($chain.Count -ne 1) { throw "Aggregate recovery progress has no unique dependency chain '$ChainId'." }
    $edges = @($chain[0].Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $SuccessorEffectId })
    if ($edges.Count -eq 0) { throw "Aggregate recovery dependency '$ChainId' has no edge for '$SuccessorEffectId'." }
    foreach ($edge in $edges) {
        $edge.Status = $Status
        $edge.Reason = $Reason
        $edge.Observation = $Observation
        $edge.UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function Add-LocalGpoAggregateEffectPlanEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)]$Effect,
        [Parameter(Mandatory = $true)][guid]$AttemptId,
        [Parameter(Mandatory = $true)]$Decision,
        [Parameter(Mandatory = $true)][string]$HandlerType
    )
    $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Progress -EffectId ([string]$Effect.EffectId)
    $entry.PlanDecision = [string]$Decision.Status
    $entry.Observation = $Decision.Observation
    $entry.PlanHistory = @($entry.PlanHistory) + @([pscustomobject]@{
        AttemptId = $AttemptId.ToString('D'); Status = [string]$Decision.Status; Reason = [string]$Decision.Reason
        Observation = $Decision.Observation; RecordedAtUtc = [DateTime]::UtcNow.ToString('o')
    })
    Set-LocalGpoAggregateEffectResult -Progress $Progress -EffectId ([string]$Effect.EffectId) `
        -Status (Get-LocalGpoAggregatePlanEffectStatus -PlanStatus ([string]$Decision.Status)) `
        -Reason ([string]$Decision.Reason) -Handler $HandlerType
}

function Get-LocalGpoAggregateDependencyPreflight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Chain
    )

    if ([string]$Chain.ValidationReason -ne '') {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = [string]$Chain.ValidationReason; Observation = $null }
    }
    $effectById = @{}
    foreach ($effect in $Context.Effects) { $effectById[[string]$effect.EffectId] = $effect }
    $ordered = @($Chain.EffectIds | ForEach-Object { $effectById[[string]$_] })
    if (@($ordered | Where-Object { $null -eq $_ }).Count -gt 0) {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "Dependency chain '$($Chain.ChainId)' does not match the current effect inventory."; Observation = $null }
    }
    $unrecorded = @($ordered | Where-Object { [string]$_.OwnershipStatus -ne 'Recorded' })
    if ($unrecorded.Count -gt 0) {
        return [pscustomobject]@{
            Status = if ([string]$unrecorded[0].OwnershipStatus -in @('Uncertain', 'ReviewRequired')) { 'Uncertain' } else { 'Failed' }
            Reason = "Dependency recovery is blocked because effect '$($unrecorded[0].EffectId)' has ownership status '$($unrecorded[0].OwnershipStatus)'."
            Observation = $null
        }
    }
    $missingHandler = @($ordered | Where-Object { $null -eq $script:LocalGpoRecoveryHandlers[[string]$_.Type] })
    if ($missingHandler.Count -gt 0) {
        return [pscustomobject]@{ Status = 'Unresolved'; Reason = "No recovery handler is registered for dependency effect '$($missingHandler[0].EffectId)'."; Observation = $null }
    }

    $composedBaselineMatches = $true
    try {
        foreach ($resource in @($Chain.Resources)) {
            $ownerId = [string]$resource.EffectIds[0]
            $owner = @($ordered | Where-Object { [string]$_.EffectId -ceq $ownerId })
            if ($owner.Count -ne 1) { $composedBaselineMatches = $false; break }
            $current = Get-LocalGpoAggregateResourceState -Context $Context -Effect $owner[0] -Evidence $resource
            if (-not (Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $current -Right $resource.FinalTarget)) {
                $composedBaselineMatches = $false
                break
            }
        }
    } catch { $composedBaselineMatches = $false }
    if ($composedBaselineMatches) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Fresh reads of every shared resource match the composed recovery baseline.'; Observation = @($Chain.Resources) }
    }

    # Only the newest successor is planned before approval. Every predecessor
    # remains unplanned until successor recovery has restored the exact boundary
    # state that its plan needs to inspect.
    $latest = $ordered[$ordered.Count - 1]
    $handler = $script:LocalGpoRecoveryHandlers[[string]$latest.Type]
    try {
        return ConvertTo-LocalGpoAggregatePlanDecision -Result (& $handler.Plan $Context $latest)
    } catch {
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Recovery plan failed: $($_.Exception.Message)"; Observation = $null }
    }
}


function Get-LocalGpoAggregateDependencyPredecessors {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Chain, [Parameter(Mandatory = $true)][string]$EffectId)
    $found = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($EffectId)
    while ($queue.Count -gt 0) {
        $successor = $queue.Dequeue()
        foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $successor })) {
            $predecessor = [string]$edge.PredecessorEffectId
            if ($found.Add($predecessor)) { $queue.Enqueue($predecessor) }
        }
    }
    return @($found)
}

function Invoke-LocalGpoAggregateDependencyChain {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Chain,
        [Parameter(Mandatory = $true)][guid]$AttemptId,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Errors
    )

    $effectById = @{}
    foreach ($effect in $Context.Effects) { $effectById[[string]$effect.EffectId] = $effect }
    $ordered = @($Chain.EffectIds | ForEach-Object { $effectById[[string]$_] })
    if (@($ordered | Where-Object { $null -eq $_ }).Count -gt 0) { throw "Dependency chain '$($Chain.ChainId)' refers to an effect outside the validated inventory." }

    if ([string]$Chain.ValidationReason -ne '') {
        foreach ($effect in $ordered) {
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Conflict' -Reason ([string]$Chain.ValidationReason) -Handler 'DependencyValidation'
        }
        foreach ($edge in @($Chain.Edges)) {
            Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId ([string]$edge.SuccessorEffectId) -Status 'Blocked' -Reason ([string]$Chain.ValidationReason)
        }
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Conflict -Reason ([string]$Chain.ValidationReason)
        $Errors.Add([string]$Chain.ValidationReason)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }

    $unrecorded = @($ordered | Where-Object { [string]$_.OwnershipStatus -ne 'Recorded' })
    if ($unrecorded.Count -gt 0) {
        $reason = "Dependency recovery is blocked because effect '$($unrecorded[0].EffectId)' has ownership status '$($unrecorded[0].OwnershipStatus)'."
        foreach ($effect in $ordered) {
            if ([string]$effect.OwnershipStatus -eq 'Recorded') { continue }
            $status = if ([string]$effect.OwnershipStatus -in @('Uncertain', 'ReviewRequired')) { 'Uncertain' } else { 'Failed' }
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status $status -Reason $reason -Handler 'DependencyOwnership'
        }
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Blocked -Reason $reason
        $Errors.Add($reason)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }
    $missingHandler = @($ordered | Where-Object { $null -eq $script:LocalGpoRecoveryHandlers[[string]$_.Type] })
    if ($missingHandler.Count -gt 0) {
        $reason = "No recovery handler is registered for dependency effect '$($missingHandler[0].EffectId)'."
        foreach ($effect in $ordered) { Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Unresolved' -Reason $reason -Handler '' }
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Blocked -Reason $reason
        $Errors.Add($reason)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }

    try {
        $baselineMatches = $true
        foreach ($resource in @($Chain.Resources)) {
            $owner = $effectById[[string]$resource.EffectIds[0]]
            $current = Get-LocalGpoAggregateResourceState -Context $Context -Effect $owner -Evidence $resource
            if (-not (Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $current -Right $resource.FinalTarget)) { $baselineMatches = $false; break }
        }
        if ($baselineMatches) {
            foreach ($effect in $ordered) {
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'AlreadyRestored' -Reason 'Fresh reads of every shared resource match the composed baseline.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
            }
            foreach ($edge in @($Chain.Edges)) {
                Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId ([string]$edge.SuccessorEffectId) -Status 'Completed' -Reason 'The composed baseline was freshly verified.' -Observation $null
            }
            Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Complete -Reason 'Every resource matched its composed baseline.' -Observation $null
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            return
        }
    } catch {
        $reason = "Composed resource state could not be read for '$($Chain.ResourceIdentity)': $($_.Exception.Message)"
        foreach ($effect in $ordered) { Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Uncertain' -Reason $reason -Handler 'DependencyState' }
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Failed -Reason $reason
        $Errors.Add($reason)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }

    Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status InProgress -Reason 'Recovering each shared-resource effect once, in successor-first sequence.'
    Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
    $blocked = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $recovered = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $failed = $false

    for ($index = $ordered.Count - 1; $index -ge 0; $index--) {
        $effect = $ordered[$index]
        $effectId = [string]$effect.EffectId
        if ($blocked.Contains($effectId)) { continue }
        $resources = @($effect.DependencyResources)
        if ($resources.Count -eq 0) {
            $reason = "Effect '$effectId' has no validated resource set."
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status 'Conflict' -Reason $reason -Handler 'DependencyValidation'
            $failed = $true
            foreach ($predecessor in @(Get-LocalGpoAggregateDependencyPredecessors -Chain $Chain -EffectId $effectId)) { $null = $blocked.Add([string]$predecessor) }
            $Errors.Add($reason)
            continue
        }

        $currentStates = New-Object 'System.Collections.Generic.List[object]'
        $allBefore = $true
        $stateConflict = $false
        $stateReason = ''
        foreach ($resource in $resources) {
            try {
                $current = Get-LocalGpoAggregateResourceState -Context $Context -Effect $effect -Evidence $resource
                $currentStates.Add([pscustomobject]@{ Evidence = $resource; State = $current })
                $isBefore = Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $current -Right $resource.BeforeState
                $isAfter = Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $current -Right $resource.AfterState
                if (-not $isBefore) { $allBefore = $false }
                if (-not $isBefore -and -not $isAfter) {
                    $stateConflict = $true
                    $stateReason = "Current state diverged from both owned states for '$($resource.ResourceKey)'."
                    break
                }
            } catch {
                $stateConflict = $true
                $stateReason = "Resource state could not be read for '$($resource.ResourceKey)': $($_.Exception.Message)"
                break
            }
        }

        if ($stateConflict) {
            $failed = $true
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status 'Conflict' -Reason $stateReason -Handler 'DependencyState'
            foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $effectId })) {
                Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId $effectId -Status 'Failed' -Reason $stateReason
            }
            foreach ($predecessor in @(Get-LocalGpoAggregateDependencyPredecessors -Chain $Chain -EffectId $effectId)) {
                $null = $blocked.Add([string]$predecessor)
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId ([string]$predecessor) -Status 'Failed' -Reason "Blocked because successor '$effectId' did not recover." -Handler 'DependencyBlocked'
            }
            $Errors.Add("$($effect.EntryId) recovery dependency: $stateReason")
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            continue
        }

        if ($allBefore) {
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status 'InProgress' -Reason 'The effect immediate prior resource set is already present.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
            foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $effectId })) {
                Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId $effectId -Status 'Completed' -Reason 'Fresh reads match the successor immediate prior resource set.' -Observation $null
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            continue
        }

        $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
        try { $decision = ConvertTo-LocalGpoAggregatePlanDecision -Result (& $handler.Plan $Context $effect) }
        catch { $decision = [pscustomobject]@{ Status = 'Failed'; Reason = "Recovery plan failed: $($_.Exception.Message)"; Observation = $null } }
        Add-LocalGpoAggregateEffectPlanEvidence -Progress $Context.Progress -Effect $effect -AttemptId $AttemptId -Decision $decision -HandlerType ([string]$handler.Type)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        if ($decision.Status -ne 'Ready') {
            $failed = $true
            $failedStatus = if ($decision.Status -in @('Conflict', 'Uncertain', 'Unresolved', 'Unsupported')) { 'Conflict' } elseif ($decision.Status -eq 'Failed') { 'Failed' } else { 'Blocked' }
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status $failedStatus -Reason ([string]$decision.Reason) -Handler ([string]$handler.Type)
            foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $effectId })) {
                Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId $effectId -Status 'Failed' -Reason ([string]$decision.Reason)
            }
            foreach ($predecessor in @(Get-LocalGpoAggregateDependencyPredecessors -Chain $Chain -EffectId $effectId)) {
                $null = $blocked.Add([string]$predecessor)
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId ([string]$predecessor) -Status 'Failed' -Reason "Blocked because successor '$effectId' has plan status '$($decision.Status)'." -Handler 'DependencyBlocked'
            }
            if ($decision.Status -eq 'Failed') { $Errors.Add("$($effect.EntryId) recovery plan: $($decision.Reason)") }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            continue
        }

        $phaseFailed = $false
        foreach ($phase in @('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState')) {
            $contextEffect = $Context.Effect
            $Context.Effect = $effect
            try {
                $phaseDecision = Invoke-LocalGpoAggregateEffectPhase -Context $Context -Effect $effect -Handler $handler -AttemptId $AttemptId -Phase $phase -Action $handler.$phase
            } finally { $Context.Effect = $contextEffect }
            if ($phaseDecision.Succeeded) { continue }
            $phaseFailed = $true
            $failed = $true
            $reason = [string]$phaseDecision.Reason
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status ([string]$phaseDecision.Outcome) -Reason $reason -Handler ([string]$handler.Type)
            foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $effectId })) {
                Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId $effectId -Status 'Failed' -Reason $reason -Observation $phaseDecision.Observation
            }
            foreach ($predecessor in @(Get-LocalGpoAggregateDependencyPredecessors -Chain $Chain -EffectId $effectId)) {
                $null = $blocked.Add([string]$predecessor)
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId ([string]$predecessor) -Status 'Failed' -Reason "Blocked because successor '$effectId' failed during $phase." -Handler 'DependencyBlocked'
            }
            if ($phase -eq 'RestoreLiveState') {
                foreach ($doneId in @($recovered)) {
                    Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId ([string]$doneId) -Status 'Partial' -Reason 'This successor recovered, but a dependent effect did not reach the composed baseline.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effectById[[string]$doneId].Type].Type)
                }
            }
            $Errors.Add("$($effect.EntryId) $phase dependency phase: $reason")
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            break
        }
        if ($phaseFailed) { continue }

        $restored = $true
        foreach ($resource in $resources) {
            try {
                $state = Get-LocalGpoAggregateResourceState -Context $Context -Effect $effect -Evidence $resource
                if (-not (Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $state -Right $resource.BeforeState)) { $restored = $false }
            } catch { $restored = $false }
        }
        if (-not $restored) {
            $failed = $true
            $reason = "The effect restore did not reach every validated immediate prior resource state for '$effectId'."
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status 'Failed' -Reason $reason -Handler 'DependencyVerification'
            foreach ($predecessor in @(Get-LocalGpoAggregateDependencyPredecessors -Chain $Chain -EffectId $effectId)) {
                $null = $blocked.Add([string]$predecessor)
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId ([string]$predecessor) -Status 'Failed' -Reason "Blocked because successor '$effectId' did not reach its immediate prior resource set." -Handler 'DependencyBlocked'
            }
            $Errors.Add("$($effect.EntryId) dependency verification: $reason")
            Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
            continue
        }
        $null = $recovered.Add($effectId)
        foreach ($edge in @($Chain.Edges | Where-Object { [string]$_.SuccessorEffectId -ceq $effectId })) {
            Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId $effectId -Status 'Completed' -Reason 'The successor effect restored all immediate prior resources.' -Observation $null
        }
        Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effectId -Status 'InProgress' -Reason 'All immediate prior resources are present; awaiting composed-target verification.' -Handler ([string]$handler.Type)
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
    }

    if ($failed) {
        foreach ($effect in $ordered) {
            if ($blocked.Contains([string]$effect.EffectId)) { continue }
            $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Context.Progress -EffectId ([string]$effect.EffectId)
            if ([string]$entry.Status -eq 'InProgress') {
                Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Partial' -Reason 'This effect reached its immediate prior state, but its full shared-resource graph did not complete.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
            }
        }
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Failed -Reason 'One or more effects failed; predecessor effects were blocked and independent effects continued.'
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }

    $finalStates = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($resource in @($Chain.Resources)) {
            $owner = $effectById[[string]$resource.EffectIds[0]]
            $final = Get-LocalGpoAggregateResourceState -Context $Context -Effect $owner -Evidence $resource
            if (-not (Test-LocalGpoAggregateResourceStateEqual -Evidence $resource -Left $final -Right $resource.FinalTarget)) {
                throw "Final state for '$($resource.ResourceIdentity)' does not match its composed baseline."
            }
            $finalStates.Add($final)
        }
        $finalEffect = $ordered[0]
        $finalHandler = $script:LocalGpoRecoveryHandlers[[string]$finalEffect.Type]
        $Context.Effect = $finalEffect
        $verifyDecision = Invoke-LocalGpoAggregateEffectPhase -Context $Context -Effect $finalEffect -Handler $finalHandler -AttemptId $AttemptId -Phase Verify -Action $finalHandler.Verify
        if (-not $verifyDecision.Succeeded) { throw [string]$verifyDecision.Reason }
    } catch {
        $reason = "Composed final target verification failed: $($_.Exception.Message)"
        Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Failed -Reason $reason
        Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $ordered[0].EffectId -Status 'Failed' -Reason $reason -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$ordered[0].Type].Type)
        foreach ($effect in @($ordered | Select-Object -Skip 1)) {
            Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Partial' -Reason 'This effect returned its immediate prior resources, but the composed target did not verify.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
        }
        $Errors.Add("$($ordered[0].EntryId) composed verification: $reason")
        Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
        return
    }

    foreach ($effect in $ordered) {
        Set-LocalGpoAggregateEffectResult -Progress $Context.Progress -EffectId $effect.EffectId -Status 'Restored' -Reason 'The shared-resource graph reached and verified its composed baseline.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
    }
    foreach ($edge in @($Chain.Edges)) {
        Set-LocalGpoAggregateDependencyEdgeState -Progress $Context.Progress -ChainId $Chain.ChainId -SuccessorEffectId ([string]$edge.SuccessorEffectId) -Status 'Completed' -Reason 'All successor resource effects were unwound and the composed target verified.' -Observation $null
    }
    Set-LocalGpoAggregateDependencyChainState -Progress $Context.Progress -ChainId $Chain.ChainId -Status Complete -Reason 'Every shared resource matched its composed baseline after successor-first recovery.' -Observation $finalStates.ToArray()
    Write-LocalGpoAggregateRecoveryProgress -Manifest $Context.Manifest -Payload $Context.Progress
}

function ConvertTo-LocalGpoAggregatePlanDecision {
    [CmdletBinding()]
    param($Result)
    if ($null -eq $Result -or $Result -is [array] -or $null -eq $Result.PSObject.Properties['Status']) {
        return [pscustomobject]@{ Status = 'Failed'; Reason = 'Recovery plan did not return one object with a Status.'; Observation = $Result }
    }
    $status = [string]$Result.Status
    $allowed = @('Ready', 'AlreadyRestored', 'NoEffect', 'ManualRequired', 'NotRestorable', 'Unresolved', 'Uncertain', 'Conflict', 'Unsupported', 'Failed', 'Restored')
    if ($status -notin $allowed) {
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Recovery plan returned unsupported outcome '$status'."; Observation = $Result }
    }
    return [pscustomobject]@{
        Status = $status
        Reason = if ($null -ne $Result.PSObject.Properties['Reason']) { [string]$Result.Reason } else { '' }
        Observation = if ($null -ne $Result.PSObject.Properties['Observation']) { $Result.Observation } else { $Result }
    }
}

function ConvertTo-LocalGpoAggregatePhaseDecision {
    [CmdletBinding()]
    param($Result, [string]$Phase)
    if ($null -eq $Result -or $Result -is [array] -or $null -eq $Result.PSObject.Properties['Status']) {
        return [pscustomobject]@{ Succeeded = $false; Outcome = 'Failed'; Reason = "$Phase handler did not return one object with a Status."; Observation = $Result }
    }
    $status = [string]$Result.Status
    $successful = @('Completed', 'Succeeded', 'DefinitionsRestored', 'Complete', 'Restored', 'AlreadyRestored', 'NoEffects', 'NoEffect', 'NotApplicable', 'NoInstalledServices', 'Applied')
    $failures = @('Failed', 'Partial', 'Conflict', 'Uncertain', 'Unsupported', 'Unresolved', 'ManualRequired', 'NotRestorable', 'Planned')
    if ($status -in $successful) {
        return [pscustomobject]@{
            Succeeded = $true; Outcome = 'Succeeded'
            Reason = if ($null -ne $Result.PSObject.Properties['Reason']) { [string]$Result.Reason } else { "The $Phase phase returned '$status'." }
            Observation = if ($null -ne $Result.PSObject.Properties['Observation']) { $Result.Observation } else { $Result }
        }
    }
    if ($status -notin $failures) { $status = 'Failed'; $reason = "$Phase handler returned unsupported outcome '$($Result.Status)'." }
    else { $reason = if ($null -ne $Result.PSObject.Properties['Reason']) { [string]$Result.Reason } else { "The $Phase phase returned '$status'." } }
    return [pscustomobject]@{
        Succeeded = $false; Outcome = $status; Reason = $reason
        Observation = if ($null -ne $Result.PSObject.Properties['Observation']) { $Result.Observation } else { $Result }
    }
}

function Test-LocalGpoAggregatePhasePrerequisites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Progress,
        [Parameter(Mandatory = $true)][string]$EffectId,
        [Parameter(Mandatory = $true)][guid]$AttemptId,
        [Parameter(Mandatory = $true)][ValidateSet('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState', 'Verify')][string]$Phase
    )
    $required = switch ($Phase) {
        'RestoreStoredDefinitions' { @() }
        'RefreshPolicy' { @('RestoreStoredDefinitions') }
        'RestoreLiveState' { @('RestoreStoredDefinitions', 'RefreshPolicy') }
        'Verify' { @('RestoreStoredDefinitions', 'RefreshPolicy', 'RestoreLiveState') }
    }
    $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $Progress -EffectId $EffectId
    foreach ($requiredPhase in $required) {
        $phaseRecord = $entry.Phases.PSObject.Properties[$requiredPhase].Value
        if ($null -eq $phaseRecord -or [string]$phaseRecord.AttemptId -ne $AttemptId.ToString('D') -or
            [string]$phaseRecord.State -ne 'Completed' -or [string]$phaseRecord.Outcome -ne 'Succeeded') { return $false }
    }
    return $true
}

function Get-LocalGpoAggregatePlanEffectStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PlanStatus)
    switch ($PlanStatus) {
        'Ready' { return 'InProgress' }
        default { return $PlanStatus }
    }
}

function Get-LocalGpoAggregateVerificationStatus {
    [CmdletBinding()]
    param($Result)
    if ($null -eq $Result -or $Result -is [array] -or $null -eq $Result.PSObject.Properties['Status']) { return 'Unresolved' }
    switch ([string]$Result.Status) {
        { $_ -in @('Complete', 'Restored') } { return 'Restored' }
        'AlreadyRestored' { return 'AlreadyRestored' }
        'NoEffect' { return 'NoEffect' }
        'Unsupported' { return 'Unsupported' }
        { $_ -in @('Conflict', 'Uncertain') } { return $_ }
        { $_ -in @('Failed', 'Partial') } { return $_ }
        'ManualRequired' { return 'ManualRequired' }
        'NotRestorable' { return 'NotRestorable' }
        'Unresolved' { return 'Unresolved' }
        default { return 'Unresolved' }
    }
}

function Test-LocalGpoAggregateRecoveryShouldProcess {
    [CmdletBinding()]
    param($Cmdlet, [Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][string]$Action)
    return $Cmdlet.ShouldProcess($Target, $Action)
}

function Get-LocalGpoAggregateRecoverySummaryStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Effects, [switch]$WhatIf)

    if ($WhatIf) { return 'Planned' }
    if (@($Effects | Where-Object { [string]$_.Status -in @('Uncertain', 'Unresolved', 'Conflict', 'Unsupported') }).Count -gt 0) { return 'Uncertain' }
    if (@($Effects | Where-Object { [string]$_.Status -eq 'Failed' }).Count -gt 0) { return 'Failed' }
    if (@($Effects | Where-Object { [string]$_.Status -notin @('Restored', 'AlreadyRestored', 'NoEffect') }).Count -gt 0) { return 'Partial' }
    return 'Complete'
}

function Restore-LocalGpoHardening {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )

    $recoveryId = [guid]::NewGuid().ToString('N')
    $attemptId = [guid]::NewGuid()
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $previousLGPOPath = [string]$script:ConfiguredLGPOPath
    $progress = $null
    try {
        if ($null -ne $script:LocalGpoOwnershipSession) {
            throw 'An ownership session is active in this process; aggregate recovery cannot run concurrently with hardening.'
        }
        if (-not (Test-LocalGpoRegistryRecoveryWindowsHost)) {
            return [pscustomobject]@{ Status = 'Unsupported'; RecoveryId = $recoveryId; Effects = @(); Errors = @('Aggregate recovery requires Windows.') }
        }
        $validated = Assert-LocalGpoRegistryPolicyRecoveryManifest -ManifestPath $ManifestPath -LGPOPath $LGPOPath
        $manifest = $validated.Manifest
        $script:LocalGpoRecoveryOwnershipState = $validated.JournalState
        if (-not [string]::IsNullOrWhiteSpace($LGPOPath)) { $script:ConfiguredLGPOPath = $LGPOPath }
        $effects = @(Get-LocalGpoAggregateRecoveryEffects -OwnershipState $validated.JournalState)
        $dependencyPlan = Get-LocalGpoAggregateRecoveryDependencies -Effects $effects -Manifest $manifest
        $dependencyList = New-Object 'System.Collections.Generic.List[object]'
        foreach ($chain in @($dependencyPlan.Chains)) {
            if ($null -ne $chain) { $dependencyList.Add($chain) }
        }
        $dependencies = $dependencyList.ToArray()
        $dependencyEffectIds = @($dependencyPlan.EffectIds)
        $priorProgress = Read-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Effects $effects -Dependencies $dependencies
        $currentMutationIds = @($effects | Where-Object { [string]$_.Kind -eq 'Mutation' -and -not [string]::IsNullOrWhiteSpace([string]$_.MutationId) } | ForEach-Object { [string]$_.MutationId })
        $ordering = Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $validated.ManifestPath -Manifest $manifest `
            -OwnershipState $validated.JournalState -CurrentMutationIds $currentMutationIds

        if ($null -eq $priorProgress) {
            $progressEffects = New-Object 'System.Collections.Generic.List[object]'
            foreach ($effect in $effects) {
                $progressEffects.Add([pscustomobject]@{
                    EffectId = [string]$effect.EffectId; Kind = [string]$effect.Kind; MutationId = $effect.MutationId
                    Type = [string]$effect.Type; Handler = $null; Status = 'Pending'; Reason = $null; UpdatedAtUtc = $null
                    PlanDecision = $null; PlanHistory = @(); Observation = $null; PhaseHistory = @(); Phases = [pscustomobject]@{}
                })
            }
            $progress = [pscustomobject]@{
                RunId = [string]$manifest.RunId; SessionId = [string]$manifest.Ownership.SessionId
                RecoveryId = $recoveryId; Sequence = 0; StartedAtUtc = [DateTime]::UtcNow.ToString('o')
                UpdatedAtUtc = $null; CurrentAttemptId = $attemptId.ToString('D'); Effects = $progressEffects.ToArray()
                Dependencies = $dependencies; FirewallInstanceMappings = @()
            }
        } else {
            $progress = $priorProgress
            $recoveryId = [string]$progress.RecoveryId
            $progress.CurrentAttemptId = $attemptId.ToString('D')
            if ($null -eq $progress.PSObject.Properties['Dependencies']) { $progress | Add-Member -MemberType NoteProperty -Name Dependencies -Value $dependencies }
            if ($null -eq $progress.PSObject.Properties['FirewallInstanceMappings']) {
                $progress | Add-Member -MemberType NoteProperty -Name FirewallInstanceMappings -Value @()
            }
            foreach ($entry in @($progress.Effects)) {
                if ($null -eq $entry.PSObject.Properties['PlanDecision']) { $entry | Add-Member -MemberType NoteProperty -Name PlanDecision -Value $null }
                if ($null -eq $entry.PSObject.Properties['PlanHistory']) { $entry | Add-Member -MemberType NoteProperty -Name PlanHistory -Value @() }
                if ($null -eq $entry.PSObject.Properties['Observation']) { $entry | Add-Member -MemberType NoteProperty -Name Observation -Value $null }
                if ($null -eq $entry.PSObject.Properties['PhaseHistory']) { $entry | Add-Member -MemberType NoteProperty -Name PhaseHistory -Value @() }
                if ($null -eq $entry.PSObject.Properties['Phases'] -or $null -eq $entry.Phases) { $entry | Add-Member -MemberType NoteProperty -Name Phases -Value ([pscustomobject]@{}) -Force }
            }
        }

        $context = [pscustomobject]@{
            Manifest = $manifest; ManifestPath = [IO.Path]::GetFullPath($ManifestPath); LGPOPath = $LGPOPath
            RefreshTimeoutSeconds = $RefreshTimeoutSeconds; RegistryPreview = $null
            RegistryDefinitionResult = $null; RegistryFinalResult = $null; ServicePolicyRestoreResult = $null
            ServicePolicyRefreshResult = $null; OwnershipState = $validated.JournalState
            DirectRegistryRefreshResult = $null
            RegistryApprovedMutationIds = @(); Effects = $effects; Effect = $null; Progress = $progress
        }
        $approvedRegistryEffects = New-Object 'System.Collections.Generic.List[object]'
        $approvedOtherEffects = New-Object 'System.Collections.Generic.List[object]'
        $approvedDependencyChains = New-Object 'System.Collections.Generic.List[object]'
        $dependencyPreflightByChainId = @{}

        foreach ($chain in $dependencies) {
            $blockedChainMutationIds = New-Object 'System.Collections.Generic.List[string]'
            foreach ($chainEffectId in @($chain.EffectIds)) {
                $chainEffect = @($effects | Where-Object { [string]$_.EffectId -ceq [string]$chainEffectId })
                if ($chainEffect.Count -eq 1 -and $null -ne $chainEffect[0].MutationId -and
                    $ordering.Blockers.ContainsKey([string]$chainEffect[0].MutationId)) {
                    $blockedChainMutationIds.Add([string]$chainEffect[0].MutationId)
                }
            }
            if ($blockedChainMutationIds.Count -gt 0) {
                $chainReasons = New-Object 'System.Collections.Generic.List[string]'
                foreach ($mutationId in $blockedChainMutationIds) {
                    foreach ($blocker in @($ordering.Blockers[[string]$mutationId].ToArray())) {
                        if (-not [string]::IsNullOrWhiteSpace([string]$blocker.Reason)) { $chainReasons.Add([string]$blocker.Reason) }
                        else { $chainReasons.Add("later run '$($blocker.LaterRunId)' mutation '$($blocker.LaterMutationId)' owns '$($blocker.ResourceIdentity)'") }
                    }
                }
                $preflight = [pscustomobject]@{ Status = 'Uncertain'; Reason = ('Recovery ordering is blocked: ' + (@($chainReasons.ToArray() | Sort-Object -Unique) -join '; ')); Observation = $null }
            } else {
                $preflight = Get-LocalGpoAggregateDependencyPreflight -Context $context -Chain $chain
            }
            $dependencyPreflightByChainId[[string]$chain.ChainId] = $preflight
            if ([string]$preflight.Status -in @('Ready', 'AlreadyRestored')) { $approvedDependencyChains.Add($chain) }
        }

        foreach ($effect in $effects) {
            if ($effect.Kind -eq 'Operation') {
                $status = if ([string]$effect.OwnershipStatus -eq 'Uncertain') { 'Uncertain' } else { 'NoEffect' }
                $reason = if ($status -eq 'Uncertain') { 'The operation intent is open or uncertain; its complete result cannot be proved.' }
                    else { 'Operation boundary is recorded; its concrete mutation and snapshot effects are listed separately.' }
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status $status -Reason $reason -Handler 'OperationEvidence'
                continue
            }
            if ($effect.Kind -eq 'Snapshot' -or $effect.Kind -eq 'SnapshotAction') {
                if ($effect.OwnershipStatus -eq 'Uncertain') {
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'Uncertain' `
                        -Reason 'Snapshot creation outcome is open or partial; snapshots are retained and not deleted automatically.' -Handler 'SnapshotEvidence'
                } elseif ($effect.OwnershipStatus -eq 'NoEffect') {
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'NoEffect' `
                        -Reason 'No snapshot was created for this recorded action.' -Handler 'SnapshotEvidence'
                } else {
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'ManualRequired' `
                        -Reason 'Created snapshots are retained; aggregate recovery never deletes snapshots.' -Handler 'SnapshotEvidence'
                }
                continue
            }
            if ($effect.Kind -eq 'Mutation' -and $ordering.Blockers.ContainsKey([string]$effect.MutationId)) {
                $blockerReasons = New-Object 'System.Collections.Generic.List[string]'
                foreach ($blocker in @($ordering.Blockers[[string]$effect.MutationId].ToArray())) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$blocker.Reason)) { $blockerReasons.Add([string]$blocker.Reason) }
                    else { $blockerReasons.Add("later run '$($blocker.LaterRunId)' mutation '$($blocker.LaterMutationId)' ($($blocker.LaterLifecycleStatus)) owns '$($blocker.ResourceIdentity)'") }
                }
                $reason = 'Recovery ordering is blocked: ' + (@($blockerReasons.ToArray() | Sort-Object -Unique) -join '; ')
                $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $progress -EffectId ([string]$effect.EffectId)
                $entry.PlanDecision = 'Uncertain'
                $entry.Observation = [pscustomobject]@{ OrderingBlockers = @($ordering.Blockers[[string]$effect.MutationId].ToArray()) }
                $entry.PlanHistory = @($entry.PlanHistory) + @([pscustomobject]@{
                    AttemptId = $attemptId.ToString('D'); Status = 'Uncertain'; Reason = $reason
                    Observation = $entry.Observation; RecordedAtUtc = [DateTime]::UtcNow.ToString('o')
                })
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'Uncertain' -Reason $reason -Handler 'OwnershipOrdering'
                $errors.Add("$($effect.EntryId) recovery ordering: $reason")
                continue
            }
            if ([string]$effect.EffectId -in $dependencyEffectIds) { continue }

            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]

            if ($null -eq $handler) {
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'Unresolved' `
                    -Reason "No recovery handler is registered for mutation type '$($effect.Type)'." -Handler ''
                continue
            }
            try {
                $planId = [string]$effect.MutationId
                if ($TestPlanOutcomes -and $TestPlanOutcomes.ContainsKey($planId)) {
                    $planResult = $TestPlanOutcomes[$planId]
                } else {
                    $planResult = & $handler.Plan $context $effect

                }
                $decision = ConvertTo-LocalGpoAggregatePlanDecision -Result $planResult

            } catch {
                $decision = [pscustomobject]@{ Status = 'Failed'; Reason = "Recovery plan failed: $($_.Exception.Message)"; Observation = $null }
            }
            $entry = Get-LocalGpoAggregateEffectProgressEntry -Progress $progress -EffectId ([string]$effect.EffectId)
            $entry.PlanDecision = [string]$decision.Status
            $entry.Observation = $decision.Observation
            $entry.PlanHistory = @($entry.PlanHistory) + @([pscustomobject]@{
                AttemptId = $attemptId.ToString('D'); Status = [string]$decision.Status; Reason = [string]$decision.Reason
                Observation = $decision.Observation; RecordedAtUtc = [DateTime]::UtcNow.ToString('o')
            })
            $mappedStatus = Get-LocalGpoAggregatePlanEffectStatus -PlanStatus ([string]$decision.Status)
            Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status $mappedStatus `
                -Reason ([string]$decision.Reason) -Handler ([string]$handler.Type)
            if ($decision.Status -eq 'Failed') { $errors.Add("$($effect.EntryId) recovery plan: $($decision.Reason)") }
            if ($decision.Status -eq 'Ready') {
                if ([string]$effect.Type -eq 'MachineRegistryPolValue') { $approvedRegistryEffects.Add($effect) }
                else { $approvedOtherEffects.Add($effect) }
            }
        }

        $readyCount = $approvedRegistryEffects.Count + $approvedOtherEffects.Count + $approvedDependencyChains.Count
        if ($WhatIfPreference) {
            foreach ($effect in @($approvedRegistryEffects.ToArray()) + @($approvedOtherEffects.ToArray())) {
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'Planned' `
                    -Reason 'Recovery is authorized by its plan and would run if ShouldProcess approves.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
            }
            foreach ($chain in $dependencies) {
                $preflight = $dependencyPreflightByChainId[[string]$chain.ChainId]
                $chainIsEligible = @($approvedDependencyChains | Where-Object { [string]$_.ChainId -ceq [string]$chain.ChainId }).Count -eq 1
                foreach ($effectId in @($chain.EffectIds)) {
                    $chainEffect = @($effects | Where-Object { [string]$_.EffectId -ceq [string]$effectId })[0]
                    $status = if ($chainIsEligible) { 'Planned' } else { [string]$preflight.Status }
                    $reason = if ($chainIsEligible) { 'A validated dependency chain is eligible for successor-first recovery.' } else { [string]$preflight.Reason }
                    $handlerType = if ($null -ne $script:LocalGpoRecoveryHandlers[[string]$chainEffect.Type]) { [string]$script:LocalGpoRecoveryHandlers[[string]$chainEffect.Type].Type } else { 'DependencyPreflight' }
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId ([string]$effectId) -Status $status `
                        -Reason $reason -Handler $handlerType
                }
            }
            $resultEffects = @($progress.Effects)
            return [pscustomobject]@{ Status = Get-LocalGpoAggregateRecoverySummaryStatus -Effects $resultEffects -WhatIf; RecoveryId = $recoveryId; Effects = $resultEffects; Errors = $errors.ToArray() }
        }
        if ($readyCount -gt 0 -and -not (Test-LocalGpoAggregateRecoveryShouldProcess -Cmdlet $PSCmdlet -Target $manifest.BackupPath -Action 'Restore all recoverable Local GPO hardening state')) {
            foreach ($effect in @($approvedRegistryEffects.ToArray()) + @($approvedOtherEffects.ToArray())) {
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status 'Planned' `
                    -Reason 'Recovery was declined by ShouldProcess; no recovery phase was dispatched.' -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$effect.Type].Type)
            }
            foreach ($chain in $approvedDependencyChains) {
                foreach ($effectId in @($chain.EffectIds)) {
                    $chainEffect = @($effects | Where-Object { [string]$_.EffectId -ceq [string]$effectId })[0]
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId ([string]$effectId) -Status 'Planned' `
                        -Reason 'Recovery was declined by ShouldProcess; no dependency phase was dispatched.' `
                        -Handler ([string]$script:LocalGpoRecoveryHandlers[[string]$chainEffect.Type].Type)
                }
            }
            return [pscustomobject]@{ Status = 'Planned'; RecoveryId = $recoveryId; Effects = @($progress.Effects); Errors = $errors.ToArray() }
        }

        Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
        foreach ($chain in $dependencies) {
            $preflight = $dependencyPreflightByChainId[[string]$chain.ChainId]
            $isOrderingBlocked = $false
            foreach ($chainEffectId in @($chain.EffectIds)) {
                $chainEffect = @($effects | Where-Object { [string]$_.EffectId -ceq [string]$chainEffectId })
                if ($chainEffect.Count -eq 1 -and $null -ne $chainEffect[0].MutationId -and
                    $ordering.Blockers.ContainsKey([string]$chainEffect[0].MutationId)) { $isOrderingBlocked = $true; break }
            }
            if ($isOrderingBlocked) {
                foreach ($effectId in @($chain.EffectIds)) {
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId ([string]$effectId) -Status 'Uncertain' `
                        -Reason ([string]$preflight.Reason) -Handler 'OwnershipOrdering'
                }
                foreach ($edge in @($chain.Edges)) {
                    Set-LocalGpoAggregateDependencyEdgeState -Progress $progress -ChainId ([string]$chain.ChainId) `
                        -SuccessorEffectId ([string]$edge.SuccessorEffectId) -Status 'Blocked' -Reason ([string]$preflight.Reason)
                }
                Set-LocalGpoAggregateDependencyChainState -Progress $progress -ChainId ([string]$chain.ChainId) `
                    -Status Blocked -Reason ([string]$preflight.Reason)
                $errors.Add([string]$preflight.Reason)
                Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
                continue
            }
            Invoke-LocalGpoAggregateDependencyChain -Context $context -Chain $chain -AttemptId $attemptId -Errors $errors
        }
        $registryHandler = $script:LocalGpoRecoveryHandlers['MachineRegistryPolValue']
        $context.RegistryApprovedMutationIds = @($approvedRegistryEffects.ToArray() | ForEach-Object { [string]$_.MutationId })

        if ($approvedRegistryEffects.Count -gt 0) {
            foreach ($effect in $approvedRegistryEffects) {
                Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                    -Phase RestoreStoredDefinitions -State Started -Outcome 'InProgress' -Reason 'Registry definition restore started.' -Observation $null
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
            try {
                $definitionResult = & $registryHandler.RestoreStoredDefinitions $context
                $context.RegistryDefinitionResult = $definitionResult
                foreach ($effect in $approvedRegistryEffects) {
                    $entryResults = @($definitionResult.Entries | Where-Object { [string]$_.MutationId -eq [string]$effect.MutationId })
                    $pending = @($definitionResult.PendingLiveRestores | Where-Object { [string]$_.Plan.MutationId -eq [string]$effect.MutationId })
                    if ($pending.Count -eq 1 -and [string]$definitionResult.Status -in @('DefinitionsRestored', 'Complete')) {
                        $outcome = [pscustomobject]@{ Succeeded = $true; Outcome = 'Succeeded'; Reason = 'The captured definition was restored and its policy refresh completed.'; Observation = $pending[0] }
                    } elseif ($entryResults.Count -eq 1) {
                        $outcome = ConvertTo-LocalGpoAggregatePhaseDecision -Result $entryResults[0] -Phase 'RestoreStoredDefinitions'
                    } else {
                        $outcome = [pscustomobject]@{ Succeeded = $false; Outcome = 'Failed'; Reason = "Registry definition handler returned no unique result for mutation '$($effect.MutationId)'."; Observation = $definitionResult }
                    }
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase RestoreStoredDefinitions -State Completed -Outcome ([string]$outcome.Outcome) -Reason ([string]$outcome.Reason) `
                        -Observation $(if ($entryResults.Count -eq 1) { $entryResults[0] } elseif ($pending.Count -eq 1) { $pending[0] } else { $definitionResult })
                    if (-not $outcome.Succeeded) {
                        Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status ([string]$outcome.Outcome) `
                            -Reason ([string]$outcome.Reason) -Handler ([string]$registryHandler.Type)
                        $errors.Add("$($effect.EntryId) stored-definition phase: $($outcome.Reason)")
                    }
                }
            } catch {
                $reason = $_.Exception.Message
                $errors.Add("Registry definition phase: $reason")
                foreach ($effect in $approvedRegistryEffects) {
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase RestoreStoredDefinitions -State Completed -Outcome Failed -Reason $reason -Observation $null
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status Failed -Reason $reason -Handler ([string]$registryHandler.Type)
                }
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
        }

        foreach ($effect in $approvedOtherEffects) {
            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
            $context.Effect = $effect
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $handler -AttemptId $attemptId `
                -Phase RestoreStoredDefinitions -Action $handler.RestoreStoredDefinitions
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) stored-definition phase: $($decision.Reason)") }
        }

        foreach ($effect in $approvedRegistryEffects) {
            if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$effect.EffectId) -AttemptId $attemptId -Phase RefreshPolicy)) { continue }
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $registryHandler -AttemptId $attemptId `
                -Phase RefreshPolicy -Action $registryHandler.RefreshPolicy
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) policy-refresh phase: $($decision.Reason)") }
        }
        foreach ($effect in @($approvedOtherEffects | Where-Object { [string]$_.Type -ne 'MachineRegistryValue' })) {
            if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$effect.EffectId) -AttemptId $attemptId -Phase RefreshPolicy)) { continue }
            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
            $context.Effect = $effect
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $handler -AttemptId $attemptId `
                -Phase RefreshPolicy -Action $handler.RefreshPolicy
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) policy-refresh phase: $($decision.Reason)") }
        }

        # Direct values are the final live-state layer. Their refresh barrier
        # runs only after every selected Registry.pol and service definition
        # has either completed its refresh or proved it was already restored.
        foreach ($effect in @($approvedOtherEffects | Where-Object { [string]$_.Type -eq 'MachineRegistryValue' })) {
            if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$effect.EffectId) -AttemptId $attemptId -Phase RefreshPolicy)) { continue }
            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
            $context.Effect = $effect
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $handler -AttemptId $attemptId `
                -Phase RefreshPolicy -Action $handler.RefreshPolicy
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) policy-refresh phase: $($decision.Reason)") }
        }

        foreach ($effect in $approvedOtherEffects) {
            if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$effect.EffectId) -AttemptId $attemptId -Phase RestoreLiveState)) { continue }
            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
            $context.Effect = $effect
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $handler -AttemptId $attemptId `
                -Phase RestoreLiveState -Action $handler.RestoreLiveState
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) live-state phase: $($decision.Reason)") }
        }

        $registryLiveEffects = @($approvedRegistryEffects | Where-Object {
            Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$_.EffectId) -AttemptId $attemptId -Phase RestoreLiveState
        })
        $blockedServicePolicyEffects = @($approvedOtherEffects | Where-Object {
            [string]$_.Type -eq 'SystemServicePolicy' -and
            ($null -eq $_.PSObject.Properties['EffectId'] -or
                $null -eq (Get-LocalGpoAggregateEffectProgressEntry -Progress $progress -EffectId ([string]$_.EffectId)).Phases.PSObject.Properties['RefreshPolicy'] -or
                $null -eq (Get-LocalGpoAggregateEffectProgressEntry -Progress $progress -EffectId ([string]$_.EffectId)).Phases.RefreshPolicy -or
                [string](Get-LocalGpoAggregateEffectProgressEntry -Progress $progress -EffectId ([string]$_.EffectId)).Phases.RefreshPolicy.Outcome -ne 'Succeeded')
        })
        if ($registryLiveEffects.Count -gt 0 -and $blockedServicePolicyEffects.Count -gt 0) {
            $reason = 'Deferred registry live-state recovery was blocked because a selected System Services definition or final policy refresh did not complete successfully.'
            $blockedRegistryLiveEffects = @($registryLiveEffects)
            foreach ($effect in $blockedRegistryLiveEffects) {
                Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                    -Phase RestoreLiveState -State Started -Outcome 'InProgress' -Reason $reason -Observation $null
                Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                    -Phase RestoreLiveState -State Completed -Outcome Failed -Reason $reason `
                    -Observation ([pscustomobject]@{ BlockedByEffects = @($blockedServicePolicyEffects | ForEach-Object EffectId) })
                Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status Failed `
                    -Reason $reason -Handler ([string]$registryHandler.Type)
                $errors.Add("$($effect.EntryId) live-state phase: $reason")
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
            $registryLiveEffects = @()
        }
        if ($registryLiveEffects.Count -gt 0) {
            foreach ($effect in $registryLiveEffects) {
                Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                    -Phase RestoreLiveState -State Started -Outcome 'InProgress' -Reason 'Deferred registry live-state restore started.' -Observation $null
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
            try {
                $liveResult = & $registryHandler.RestoreLiveState $context
                $context.RegistryFinalResult = $liveResult
                foreach ($effect in $registryLiveEffects) {
                    $entryResults = @($liveResult.Entries | Where-Object { [string]$_.MutationId -eq [string]$effect.MutationId })
                    if ($entryResults.Count -eq 1) {
                        $outcome = ConvertTo-LocalGpoAggregatePhaseDecision -Result $entryResults[0] -Phase 'RestoreLiveState'
                        $observation = $entryResults[0]
                    } else {
                        $outcome = [pscustomobject]@{ Succeeded = $false; Outcome = 'Unresolved'; Reason = "Deferred registry recovery returned no unique live-state result for mutation '$($effect.MutationId)'."; Observation = $liveResult }
                        $observation = $liveResult
                    }
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase RestoreLiveState -State Completed -Outcome ([string]$outcome.Outcome) -Reason ([string]$outcome.Reason) -Observation $observation
                    if (-not $outcome.Succeeded) {
                        Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status ([string]$outcome.Outcome) `
                            -Reason ([string]$outcome.Reason) -Handler ([string]$registryHandler.Type)
                        $errors.Add("$($effect.EntryId) live-state phase: $($outcome.Reason)")
                    }
                }
            } catch {
                $reason = $_.Exception.Message
                $errors.Add("Registry live-state phase: $reason")
                foreach ($effect in $registryLiveEffects) {
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase RestoreLiveState -State Completed -Outcome Failed -Reason $reason -Observation $null
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status Failed -Reason $reason -Handler ([string]$registryHandler.Type)
                }
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
        }

        foreach ($effect in $approvedOtherEffects) {
            if (-not (Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$effect.EffectId) -AttemptId $attemptId -Phase Verify)) { continue }
            $handler = $script:LocalGpoRecoveryHandlers[[string]$effect.Type]
            $context.Effect = $effect
            $decision = Invoke-LocalGpoAggregateEffectPhase -Context $context -Effect $effect -Handler $handler -AttemptId $attemptId `
                -Phase Verify -Action $handler.Verify
            if (-not $decision.Succeeded) { $errors.Add("$($effect.EntryId) verification phase: $($decision.Reason)") }
        }

        $registryVerifyEffects = @($approvedRegistryEffects | Where-Object {
            Test-LocalGpoAggregatePhasePrerequisites -Progress $progress -EffectId ([string]$_.EffectId) -AttemptId $attemptId -Phase Verify
        })
        if ($registryVerifyEffects.Count -gt 0) {
            foreach ($effect in $registryVerifyEffects) {
                Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                    -Phase Verify -State Started -Outcome 'InProgress' -Reason 'Final registry definition and live-state verification started.' -Observation $null
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
            try {
                $verifiedResult = & $registryHandler.Verify $context
                foreach ($effect in $registryVerifyEffects) {
                    $entryResults = @($verifiedResult.Entries | Where-Object { [string]$_.MutationId -eq [string]$effect.MutationId })
                    if ($entryResults.Count -eq 1) {
                        $verifiedStatus = Get-LocalGpoAggregateVerificationStatus -Result $entryResults[0]
                        $reason = [string]$entryResults[0].Reason
                        $observation = $entryResults[0]
                    } else {
                        $verifiedStatus = 'Unresolved'
                        $reason = "Registry verification returned no unique result for mutation '$($effect.MutationId)'."
                        $observation = $verifiedResult
                    }
                    $success = $verifiedStatus -in @('Restored', 'AlreadyRestored', 'NoEffect')
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase Verify -State Completed -Outcome $(if ($success) { 'Succeeded' } else { $verifiedStatus }) -Reason $reason -Observation $observation
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status $verifiedStatus `
                        -Reason $reason -Handler ([string]$registryHandler.Type)
                    if (-not $success) { $errors.Add("$($effect.EntryId) verification phase: $reason") }
                }
            } catch {
                $reason = $_.Exception.Message
                $errors.Add("Registry verification phase: $reason")
                foreach ($effect in $registryVerifyEffects) {
                    Add-LocalGpoAggregatePhaseEvidence -Progress $progress -EffectId $effect.EffectId -AttemptId $attemptId `
                        -Phase Verify -State Completed -Outcome Failed -Reason $reason -Observation $null
                    Set-LocalGpoAggregateEffectResult -Progress $progress -EffectId $effect.EffectId -Status Failed -Reason $reason -Handler ([string]$registryHandler.Type)
                }
            }
            Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
        }

        Write-LocalGpoAggregateRecoveryProgress -Manifest $manifest -Payload $progress
        $resultEffects = @($progress.Effects)
        $status = Get-LocalGpoAggregateRecoverySummaryStatus -Effects $resultEffects
        return [pscustomobject]@{
            Status = $status; RecoveryId = $recoveryId; Effects = $resultEffects
            RestoredCount = @($resultEffects | Where-Object Status -eq 'Restored').Count
            AlreadyRestoredCount = @($resultEffects | Where-Object Status -eq 'AlreadyRestored').Count
            ManualCount = @($resultEffects | Where-Object Status -in @('ManualRequired', 'NotRestorable')).Count
            UnresolvedCount = @($resultEffects | Where-Object Status -in @('Unresolved', 'Uncertain', 'Unsupported', 'Conflict')).Count
            Errors = $errors.ToArray()
        }
    } catch {
        $errors.Add($_.Exception.Message)
        return [pscustomobject]@{
            Status = 'Failed'; RecoveryId = $recoveryId; Effects = if ($null -eq $progress) { @() } else { @($progress.Effects) }
            Errors = $errors.ToArray()
        }
    } finally {
        $script:LocalGpoRecoveryOwnershipState = $null
        $script:ConfiguredLGPOPath = $previousLGPOPath
    }
}
