#Requires -Version 5.1

$script:LocalGpoFirewallRuleWritableProperties = @(
    'DisplayName', 'Description', 'Group', 'Enabled', 'Profile', 'Platform', 'Direction', 'Action',
    'EdgeTraversalPolicy', 'LooseSourceMapping', 'LocalOnlyMapping', 'Owner'
)
$script:LocalGpoFirewallFilterWritableProperties = @{
    PortFilter = @('Protocol', 'LocalPort', 'RemotePort', 'IcmpType', 'DynamicTarget')
    AddressFilter = @('LocalAddress', 'RemoteAddress', 'RemoteDynamicKeywordAddresses')
    ApplicationFilter = @('Program', 'Package', 'PolicyAppId')
    ServiceFilter = @('Service')
    InterfaceTypeFilter = @('InterfaceType')
    InterfaceFilter = @('InterfaceAlias')
    SecurityFilter = @('Authentication', 'Encryption', 'OverrideBlockRules', 'LocalUser', 'RemoteUser', 'RemoteMachine')
}
$script:LocalGpoFirewallFilterCommands = @{
    PortFilter = @{ Get = 'Get-NetFirewallPortFilter'; Set = 'Set-NetFirewallPortFilter' }
    AddressFilter = @{ Get = 'Get-NetFirewallAddressFilter'; Set = 'Set-NetFirewallAddressFilter' }
    ApplicationFilter = @{ Get = 'Get-NetFirewallApplicationFilter'; Set = 'Set-NetFirewallApplicationFilter' }
    ServiceFilter = @{ Get = 'Get-NetFirewallServiceFilter'; Set = 'Set-NetFirewallServiceFilter' }
    InterfaceTypeFilter = @{ Get = 'Get-NetFirewallInterfaceTypeFilter'; Set = 'Set-NetFirewallInterfaceTypeFilter' }
    InterfaceFilter = @{ Get = 'Get-NetFirewallInterfaceFilter'; Set = 'Set-NetFirewallInterfaceFilter' }
    SecurityFilter = @{ Get = 'Get-NetFirewallSecurityFilter'; Set = 'Set-NetFirewallSecurityFilter' }
}

function Get-LocalGpoFirewallRecoveryStore {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PolicyStore)

    foreach ($allowedStore in @('localhost', 'PersistentStore')) {
        if ([string]::Equals($PolicyStore, $allowedStore, [StringComparison]::OrdinalIgnoreCase)) {
            return $allowedStore
        }
    }
    throw "Firewall recovery is restricted to writable localhost or PersistentStore; '$PolicyStore' is not writable."
}

function Get-LocalGpoFirewallRecoveryPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return [pscustomobject]@{ Exists = $false; Value = $null } }
    return [pscustomobject]@{ Exists = $true; Value = $property.Value }
}

function ConvertTo-LocalGpoFirewallProfileOwnedState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Profile,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Description
    )

    if ([string]$Profile.Name -cne $Name) {
        throw "$Description does not identify firewall profile '$Name'."
    }
    foreach ($propertyName in @('Enabled', 'DefaultInboundAction', 'DefaultOutboundAction')) {
        if ($null -eq $Profile.PSObject.Properties[$propertyName]) {
            throw "$Description is missing owned firewall profile field '$propertyName'."
        }
    }
    if ($Profile.Enabled -isnot [bool]) {
        throw "$Description has an invalid Enabled value; expected a Boolean."
    }

    $validActions = @('Allow', 'Block', 'NotConfigured')
    $inbound = [string]$Profile.DefaultInboundAction
    $outbound = [string]$Profile.DefaultOutboundAction
    if (@($validActions | Where-Object { [string]::Equals([string]$_, $inbound, [StringComparison]::OrdinalIgnoreCase) }).Count -ne 1 -or
        @($validActions | Where-Object { [string]::Equals([string]$_, $outbound, [StringComparison]::OrdinalIgnoreCase) }).Count -ne 1) {
        throw "$Description has an unsupported firewall profile default action."
    }
    $canonicalInbound = [string](@($validActions | Where-Object { [string]::Equals([string]$_, $inbound, [StringComparison]::OrdinalIgnoreCase) })[0])
    $canonicalOutbound = [string](@($validActions | Where-Object { [string]::Equals([string]$_, $outbound, [StringComparison]::OrdinalIgnoreCase) })[0])
    return [pscustomobject]@{
        Enabled = [bool]$Profile.Enabled
        DefaultInboundAction = $canonicalInbound
        DefaultOutboundAction = $canonicalOutbound
    }
}

function Test-LocalGpoFirewallProfileOwnedStateEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    return [bool]([bool]$Left.Enabled -eq [bool]$Right.Enabled -and
        [string]::Equals([string]$Left.DefaultInboundAction, [string]$Right.DefaultInboundAction, [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([string]$Left.DefaultOutboundAction, [string]$Right.DefaultOutboundAction, [StringComparison]::OrdinalIgnoreCase))
}

function Test-LocalGpoFirewallProfileOwnedStateCanResume {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Current, [Parameter(Mandatory = $true)]$Prior, [Parameter(Mandatory = $true)]$Forward)

    foreach ($propertyName in @('Enabled', 'DefaultInboundAction', 'DefaultOutboundAction')) {
        $value = $Current.$propertyName
        $priorMatches = if ($propertyName -eq 'Enabled') { [bool]$value -eq [bool]$Prior.$propertyName }
            else { [string]::Equals([string]$value, [string]$Prior.$propertyName, [StringComparison]::OrdinalIgnoreCase) }
        $forwardMatches = if ($propertyName -eq 'Enabled') { [bool]$value -eq [bool]$Forward.$propertyName }
            else { [string]::Equals([string]$value, [string]$Forward.$propertyName, [StringComparison]::OrdinalIgnoreCase) }
        if (-not $priorMatches -and -not $forwardMatches) { return $false }
    }
    return $true
}

function Get-LocalGpoFirewallProfileRecoveryObservationState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Description)

    if ([string]$Observation.ResourceType -cne 'FirewallProfile' -or
        [string]$Observation.PolicyStore -cne 'localhost' -or
        [string]$Observation.Name -cne $Name -or
        -not [string]::IsNullOrWhiteSpace([string]$Observation.InstanceID) -or
        [string]$Observation.Status -cne 'Captured' -or
        [string]::IsNullOrWhiteSpace([string]$Observation.ObservedAtUtc) -or
        $null -eq $Observation.Observed -or $null -eq $Observation.Observed.Profile) {
        throw "$Description is not a complete captured localhost firewall-profile observation for '$Name'."
    }
    return ConvertTo-LocalGpoFirewallProfileOwnedState -Profile $Observation.Observed.Profile -Name $Name -Description $Description
}

function Get-LocalGpoFirewallProfileRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $intent = $Effect.Intent
    $entry = $intent.Entry
    $name = [string]$entry.ResourceName
    if ([string]$Effect.Type -cne 'FirewallProfile' -or
        [string]$Effect.OperationName -cne 'Configure Firewall' -or
        [string]$entry.Type -cne 'FirewallProfile' -or
        [string]$entry.Store -cne 'localhost' -or
        [string]::IsNullOrWhiteSpace($name) -or
        $name -cnotin @('Domain', 'Private', 'Public') -or
        [string]$entry.Identity -cne "FirewallProfile:localhost:$name" -or
        [string]$entry.ResourceInstanceId -ne '' -or
        [string]$entry.EntryId -cne ('Firewall.Profile.' + (ConvertTo-LocalGpoFirewallEntrySegment -Value $name))) {
        throw 'The firewall profile mutation is not an exact package-owned Configure Firewall target in localhost.'
    }

    $profileSource = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
        -Collection 'Profiles' -PolicyStore 'localhost' -Match @{ Name = $name }
    $definition = New-LocalGpoMutationDefinition -EntryId ([string]$entry.EntryId) `
        -Identity ([string]$entry.Identity) -Type FirewallProfile -Store 'localhost' `
        -PriorStateSources @($profileSource) -ResourceName $name -FirewallControlled

    $expectedIntent = [ordered]@{
        Action = 'Configure'; PolicyStore = 'localhost'; Name = $name; Enabled = $true
        DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'
    }
    $actualIntentProperties = @($intent.IntendedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    if (($actualIntentProperties -join '|') -cne ((@($expectedIntent.Keys | Sort-Object)) -join '|') -or
        [string]$intent.IntendedState.Action -cne 'Configure' -or
        [string]$intent.IntendedState.PolicyStore -cne 'localhost' -or
        [string]$intent.IntendedState.Name -cne $name -or
        $intent.IntendedState.Enabled -isnot [bool] -or -not [bool]$intent.IntendedState.Enabled -or
        [string]$intent.IntendedState.DefaultInboundAction -cne 'Block' -or
        [string]$intent.IntendedState.DefaultOutboundAction -cne 'Allow') {
        throw "Firewall profile mutation '$($entry.EntryId)' has an invalid intended state."
    }

    $priorReferences = @($intent.PriorStateReferences)
    if ($priorReferences.Count -ne 1) { throw "Firewall profile mutation '$($entry.EntryId)' has no unique preparation inventory reference." }
    $source = @($definition.PriorStateSources)
    if ($source.Count -ne 1 -or [string]$source[0].SourceType -cne 'FirewallStore' -or
        [string]$source[0].ArtifactName -cne 'FirewallRulesInventory' -or
        [string]$source[0].Collection -cne 'Profiles' -or
        [string]$source[0].PolicyStore -cne 'localhost' -or
        [string]$source[0].Match.Name -cne $name) {
        throw "Firewall profile mutation '$($entry.EntryId)' has an invalid package preparation selector."
    }
    $artifactReference = Get-LocalGpoMutationArtifactReference -Manifest $Context.Manifest -Source $source[0]
    $inventoryPath = Join-Path ([string]$Context.Manifest.BackupPath) ([string]$artifactReference.RelativePath)
    Assert-LocalGpoFirewallInventoryContent -Path $inventoryPath
    $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Context.Manifest -Definition $definition)
    if ($expectedReferences.Count -ne 1) { throw "Firewall profile mutation '$($entry.EntryId)' has no unique hash-verified prior profile record." }
    foreach ($propertyName in @('SchemaVersion', 'ArtifactName', 'RelativePath', 'SHA256', 'ArtifactStatus', 'SelectorType', 'Collection', 'PolicyStore', 'StateStatus')) {
        if ([string]$priorReferences[0].$propertyName -cne [string]$expectedReferences[0].$propertyName) {
            throw "Firewall profile mutation '$($entry.EntryId)' has a preparation reference that does not match its hash-verified inventory."
        }
    }
    if ((ConvertTo-Json -InputObject $priorReferences[0].Match -Compress -Depth 6) -cne
        (ConvertTo-Json -InputObject $expectedReferences[0].Match -Compress -Depth 6) -or
        (ConvertTo-Json -InputObject $priorReferences[0].StoredProfile -Compress -Depth 16) -cne
        (ConvertTo-Json -InputObject $expectedReferences[0].StoredProfile -Compress -Depth 16)) {
        throw "Firewall profile mutation '$($entry.EntryId)' has prior profile data that differs from the hash-verified inventory."
    }
    $storedProfile = $expectedReferences[0].StoredProfile
    if ([string]$storedProfile.SourceIdentity.PolicyStore -cne 'localhost' -or
        [string]$storedProfile.SourceIdentity.Name -cne $name -or
        (-not [string]::IsNullOrWhiteSpace([string]$storedProfile.Identity) -and [string]$storedProfile.Identity -cne "FirewallProfile:localhost:$name") -or
        [string]$storedProfile.Profile.Name -cne $name) {
        throw "Firewall profile mutation '$($entry.EntryId)' has an invalid captured localhost profile record."
    }
    $baseline = ConvertTo-LocalGpoFirewallProfileOwnedState -Profile $storedProfile.Profile -Name $name -Description 'Hash-verified firewall profile baseline'

    $immediate = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $intent.ImmediatePriorState -Name $name -Description 'Immediate prior firewall profile state'
    $terminal = $Effect.Terminal
    if ($null -eq $terminal -or [string]$terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed')) {
        throw "Firewall profile mutation '$($entry.EntryId)' has no supported forward terminal outcome."
    }
    $forward = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $terminal.ObservedState -Name $name -Description 'Forward firewall profile outcome'
    $hardened = [pscustomobject]@{ Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' }
    if ([string]$terminal.Event -eq 'MutationCompleted') {
        if (-not (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $forward -Right $hardened)) {
            throw "Completed firewall profile mutation '$($entry.EntryId)' does not show all intended owned fields."
        }
    } else {
        if (-not (Test-LocalGpoFirewallProfileOwnedStateCanResume -Current $forward -Prior $immediate -Forward $hardened)) {
            throw "Partial firewall profile mutation '$($entry.EntryId)' contains an unrecognized forward field value."
        }
    }

    return [pscustomobject]@{
        Name = $name; Definition = $definition; Baseline = $baseline; ImmediatePrior = $immediate
        Forward = $forward; Hardened = $hardened; TerminalEvent = [string]$terminal.Event
    }
}

function Get-LocalGpoFirewallProfileRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallProfileRecoveryDetails -Context $Context -Effect $Effect
    if (-not (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $details.ImmediatePrior -Right $details.Baseline)) {
        return [pscustomobject]@{
            Status = 'Conflict'; Reason = 'The immediate pre-mutation profile fields differ from the hash-verified preparation baseline.'
            Observation = [pscustomobject]@{ Name = $details.Name; Baseline = $details.Baseline; ImmediatePrior = $details.ImmediatePrior; Forward = $details.Forward }
        }
    }
    $currentObservation = Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name $details.Name
    $current = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $currentObservation -Name $details.Name -Description 'Current firewall profile state'
    if (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $current -Right $details.Baseline) {
        return [pscustomobject]@{
            Status = 'AlreadyRestored'; Reason = 'The three owned localhost firewall profile values already match the hash-verified preparation baseline.'
            Observation = [pscustomobject]@{ Name = $details.Name; Current = $current; Baseline = $details.Baseline; Forward = $details.Forward }
        }
    }
    if (Test-LocalGpoFirewallProfileOwnedStateCanResume -Current $current -Prior $details.Baseline -Forward $details.Hardened) {
        return [pscustomobject]@{
            Status = 'Ready'; Reason = 'Owned localhost firewall profile values match the captured baseline or the journaled hardening values.'
            Observation = [pscustomobject]@{ Name = $details.Name; Current = $current; Baseline = $details.Baseline; Forward = $details.Forward }
        }
    }
    return [pscustomobject]@{
        Status = 'Conflict'; Reason = 'Current owned firewall profile values diverged from both the captured baseline and the journaled hardening state.'
        Observation = [pscustomobject]@{ Name = $details.Name; Current = $current; Baseline = $details.Baseline; Forward = $details.Forward }
    }
}

function Restore-LocalGpoFirewallProfileState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallProfileRecoveryDetails -Context $Context -Effect $Effect
    if (-not (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $details.ImmediatePrior -Right $details.Baseline)) {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Immediate prior profile values differ from the preparation baseline; no firewall write was made.' }
    }
    $beforeObservation = Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name $details.Name
    $before = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $beforeObservation -Name $details.Name -Description 'Pre-restore firewall profile state'
    if (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $before -Right $details.Baseline) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The owned firewall profile values already match the captured preparation baseline.'; Observation = $beforeObservation }
    }
    if (-not (Test-LocalGpoFirewallProfileOwnedStateCanResume -Current $before -Prior $details.Baseline -Forward $details.Hardened)) {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Owned firewall profile values changed after recovery planning; no firewall write was made.'; Observation = $beforeObservation }
    }

    $writeError = $null
    try {
        # NetSecurity writes the selected localhost profile immediately. Only
        # the three fields owned by Configure Firewall are passed here.
        Set-NetFirewallProfile -PolicyStore 'localhost' -Profile $details.Name `
            -Enabled ([bool]$details.Baseline.Enabled) `
            -DefaultInboundAction ([string]$details.Baseline.DefaultInboundAction) `
            -DefaultOutboundAction ([string]$details.Baseline.DefaultOutboundAction) -ErrorAction Stop | Out-Null
    } catch { $writeError = $_.Exception.Message }

    $afterObservation = $null
    $observeError = $null
    try {
        $afterObservation = Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name $details.Name
    } catch { $observeError = $_.Exception.Message }
    if ($null -eq $afterObservation) {
        $failure = if ([string]::IsNullOrWhiteSpace($writeError)) { $observeError } else { "$writeError; post-write observation failed: $observeError" }
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Firewall profile restore could not be verified: $failure"; Before = $beforeObservation }
    }
    $after = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $afterObservation -Name $details.Name -Description 'Restored firewall profile state'
    if (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $after -Right $details.Baseline) {
        return [pscustomobject]@{
            Status = 'Restored'; Reason = if ([string]::IsNullOrWhiteSpace($writeError)) {
                'The three owned localhost firewall profile values were restored and verified.'
            } else { "The firewall setter reported an error, but the owned baseline values were observed after the call: $writeError" }
            Observation = [pscustomobject]@{ Before = $beforeObservation; After = $afterObservation; Baseline = $details.Baseline }
        }
    }
    if (-not (Test-LocalGpoFirewallProfileOwnedStateCanResume -Current $after -Prior $details.Baseline -Forward $details.Hardened)) {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Post-write owned firewall profile values diverged from both the captured baseline and journaled hardening state.'; Observation = $afterObservation }
    }
    $reason = if ([string]::IsNullOrWhiteSpace($writeError)) { 'Firewall profile restoration did not reach the captured owned values.' } else { "Firewall profile restoration was partial: $writeError" }
    return [pscustomobject]@{ Status = 'Partial'; Reason = $reason; Observation = [pscustomobject]@{ Before = $beforeObservation; After = $afterObservation; Baseline = $details.Baseline } }
}

function Test-LocalGpoFirewallProfileStateRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallProfileRecoveryDetails -Context $Context -Effect $Effect
    $currentObservation = Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name $details.Name
    $current = Get-LocalGpoFirewallProfileRecoveryObservationState -Observation $currentObservation -Name $details.Name -Description 'Verified firewall profile state'
    if (Test-LocalGpoFirewallProfileOwnedStateEqual -Left $current -Right $details.Baseline) {
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'Verified localhost Enabled and default inbound/outbound actions against the hash-verified preparation baseline.'; Observation = $currentObservation }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Final localhost firewall profile values do not match the hash-verified preparation baseline.'; Observation = $currentObservation }
}

function Copy-LocalGpoFirewallRecoveryValue {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value -or $Value -is [string] -or $Value.GetType().IsValueType) { return ,$Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object { [string]$_ })) {
            $copy[[string]$key] = Copy-LocalGpoFirewallRecoveryValue -Value $Value[$key]
        }
        return ,([pscustomobject]$copy)
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $copy = [ordered]@{}
        foreach ($property in @($Value.PSObject.Properties | Sort-Object Name)) {
            $copy[[string]$property.Name] = Copy-LocalGpoFirewallRecoveryValue -Value $property.Value
        }
        return ,([pscustomobject]$copy)
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = New-Object 'System.Collections.Generic.List[object]'
        foreach ($item in $Value) { $items.Add((Copy-LocalGpoFirewallRecoveryValue -Value $item)) }
        return ,($items.ToArray())
    }
    return ,$Value
}

function ConvertTo-LocalGpoFirewallWritablePropertySet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [Parameter(Mandatory = $true)][ValidateSet('Rule', 'PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')][string]$Kind
    )

    $allowed = if ($Kind -eq 'Rule') { @($script:LocalGpoFirewallRuleWritableProperties + @('Name', 'InstanceID')) } else { @($script:LocalGpoFirewallFilterWritableProperties[$Kind]) }
    $ignored = @(
        'PolicyStore', 'PolicyStoreSource', 'PolicyStoreSourceType', 'PrimaryStatus', 'Status',
        'EnforcementStatus', 'SystemName', 'CimClass', 'CimInstanceProperties', 'CimSystemProperties',
        'PSComputerName', 'RunspaceId', 'PSShowComputerName', 'AssociatedNetFirewallRule',
        'AssociatedNetFirewallRules', 'PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter',
        'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter'
    )
    $result = [ordered]@{}
    foreach ($property in @($InputObject.PSObject.Properties | Sort-Object Name)) {
        $propertyName = [string]$property.Name
        if ($propertyName -in $ignored) { continue }
        $supported = @($allowed | Where-Object { [string]::Equals([string]$_, $propertyName, [StringComparison]::OrdinalIgnoreCase) })
        if ($supported.Count -ne 1) {
            throw "Firewall recovery cannot preserve unsupported $Kind property '$propertyName'; refusing to mutate the rule."
        }
        $result[$supported[0]] = Copy-LocalGpoFirewallRecoveryValue -Value $property.Value
    }
    return [pscustomobject]$result
}

function ConvertTo-LocalGpoWritableFirewallRuleObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    $requestedStore = [string]$Observation.PolicyStore
    $policyStore = if ([string]::Equals($requestedStore, 'ActiveStore', [StringComparison]::OrdinalIgnoreCase)) {
        'ActiveStore'
    } else {
        Get-LocalGpoFirewallRecoveryStore -PolicyStore $requestedStore
    }
    $name = [string]$Observation.Name
    if ([string]::IsNullOrWhiteSpace($name)) { throw 'A firewall recovery observation requires a literal, non-empty Name.' }
    $status = [string]$Observation.Status
    if ($status -eq 'Absent') {
        if ($null -ne $Observation.Observed) { throw "Absent firewall observation '${policyStore}:$name' unexpectedly contains rule state." }
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'; PolicyStore = $policyStore; Name = $name
            InstanceID = [string]$Observation.InstanceID; Status = 'Absent'; ObservedAtUtc = [string]$Observation.ObservedAtUtc
            Ownership = $Observation.Ownership; Observed = $null
        }
    }
    if ($status -ne 'Captured' -or $null -eq $Observation.Observed) {
        throw "Firewall rule observation '${policyStore}:$name' is neither a complete capture nor a confirmed absence."
    }
    $observed = $Observation.Observed
    if ($null -eq $observed.PSObject.Properties['Rule']) {
        throw "Firewall rule observation '${policyStore}:$name' has no base rule object."
    }
    $rule = ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $observed.Rule -Kind Rule
    $instanceId = [string]$Observation.InstanceID
    if ([string]::IsNullOrWhiteSpace($instanceId)) {
        $instanceId = [string]$observed.Rule.InstanceID
    }
    $ruleInstanceId = if ($null -ne $rule.PSObject.Properties['InstanceID']) { [string]$rule.InstanceID } else { '' }
    $expectedObservedIdentity = "FirewallRule:${policyStore}:${name}:${instanceId}"
    if ([string]$rule.Name -cne $name -or
        (-not [string]::IsNullOrWhiteSpace($ruleInstanceId) -and $ruleInstanceId -cne $instanceId) -or
        (-not [string]::IsNullOrWhiteSpace([string]$observed.Identity) -and [string]$observed.Identity -cne $expectedObservedIdentity) -or
        [string]::IsNullOrWhiteSpace($instanceId)) {
        throw "Firewall rule observation '${policyStore}:$name' does not match its literal Name and InstanceID identity."
    }

    $filters = [ordered]@{}
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if ($null -eq $observed.PSObject.Properties[$filterName]) {
            throw "Firewall rule observation '${policyStore}:$name/$instanceId' is missing '$filterName'."
        }
        $sourceFilters = @($observed.$filterName)
        if ($sourceFilters.Count -eq 0) { throw "Firewall rule observation '${policyStore}:$name/$instanceId' has an empty '$filterName' filter set." }
        $normalizedFilters = New-Object 'System.Collections.Generic.List[object]'
        foreach ($filter in $sourceFilters) {
            $normalizedFilters.Add((ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $filter -Kind $filterName))
        }
        $filters[$filterName] = $normalizedFilters.ToArray()
    }
    return [pscustomobject]@{
        ResourceType = 'FirewallRule'; PolicyStore = $policyStore; Name = $name; InstanceID = $instanceId
        Status = 'Captured'; ObservedAtUtc = [string]$Observation.ObservedAtUtc; Ownership = $Observation.Ownership
        Observed = [pscustomobject]@{
            Identity = "FirewallRule:${policyStore}:${name}:${instanceId}"
            Rule = $rule
            PortFilter = @($filters.PortFilter)
            AddressFilter = @($filters.AddressFilter)
            ApplicationFilter = @($filters.ApplicationFilter)
            ServiceFilter = @($filters.ServiceFilter)
            InterfaceTypeFilter = @($filters.InterfaceTypeFilter)
            InterfaceFilter = @($filters.InterfaceFilter)
            SecurityFilter = @($filters.SecurityFilter)
        }
    }
}

function ConvertTo-LocalGpoFirewallStoredRuleObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$StoredRule
    )

    if ([string]$StoredRule.Status -eq 'Absent') {
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name
            InstanceID = [string]$StoredRule.SourceIdentity.InstanceID; Status = 'Absent'; ObservedAtUtc = ''
            Ownership = $StoredRule.SourceIdentity; Observed = $null
        }
    }
    if ([string]$StoredRule.Status -notin @('', 'Captured') -or $null -eq $StoredRule.Rule -or $null -eq $StoredRule.SourceIdentity) {
        throw "Stored firewall evidence for '${PolicyStore}:$Name' is not a captured rule."
    }
    if ([string]$StoredRule.SourceIdentity.PolicyStore -cne $PolicyStore -or
        [string]$StoredRule.SourceIdentity.Name -cne $Name -or
        [string]$StoredRule.Rule.Name -cne $Name -or
        [string]::IsNullOrWhiteSpace([string]$StoredRule.SourceIdentity.InstanceID) -or
        [string]$StoredRule.Rule.InstanceID -cne [string]$StoredRule.SourceIdentity.InstanceID) {
        throw "Stored firewall evidence for '${PolicyStore}:$Name' has an invalid Name, InstanceID, or store identity."
    }
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if ($null -eq $StoredRule.PSObject.Properties[$filterName] -or @($StoredRule.$filterName).Count -eq 0) {
            throw "Stored firewall evidence for '${PolicyStore}:$Name' is missing '$filterName'."
        }
    }
    return ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation ([pscustomobject]@{
        ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name
        InstanceID = [string]$StoredRule.SourceIdentity.InstanceID; Status = 'Captured'; ObservedAtUtc = ''
        Ownership = $StoredRule.SourceIdentity
        Observed = [pscustomobject]@{
            Rule = $StoredRule.Rule; PortFilter = @($StoredRule.PortFilter); AddressFilter = @($StoredRule.AddressFilter)
            ApplicationFilter = @($StoredRule.ApplicationFilter); ServiceFilter = @($StoredRule.ServiceFilter)
            InterfaceTypeFilter = @($StoredRule.InterfaceTypeFilter); InterfaceFilter = @($StoredRule.InterfaceFilter)
            SecurityFilter = @($StoredRule.SecurityFilter)
        }
    })
}

function Get-LocalGpoFirewallRuleSemanticPayload {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    $normalized = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Observation
    if ([string]$normalized.Status -eq 'Absent') {
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'; PolicyStore = [string]$normalized.PolicyStore
            Name = [string]$normalized.Name; Status = 'Absent'; Observed = $null
        }
    }
    return [pscustomobject]@{
        ResourceType = [string]$normalized.ResourceType
        PolicyStore = [string]$normalized.PolicyStore
        Name = [string]$normalized.Name
        Status = [string]$normalized.Status
        Observed = [pscustomobject]@{
            Rule = [pscustomobject]([ordered]@{
                Name = [string]$normalized.Observed.Rule.Name
                DisplayName = $normalized.Observed.Rule.DisplayName
                Description = $normalized.Observed.Rule.Description
                Group = $normalized.Observed.Rule.Group
                Enabled = $normalized.Observed.Rule.Enabled
                Profile = $normalized.Observed.Rule.Profile
                Platform = $normalized.Observed.Rule.Platform
                Direction = $normalized.Observed.Rule.Direction
                Action = $normalized.Observed.Rule.Action
                EdgeTraversalPolicy = $normalized.Observed.Rule.EdgeTraversalPolicy
                LooseSourceMapping = $normalized.Observed.Rule.LooseSourceMapping
                LocalOnlyMapping = $normalized.Observed.Rule.LocalOnlyMapping
                Owner = $normalized.Observed.Rule.Owner
            })
            PortFilter = $normalized.Observed.PortFilter
            AddressFilter = $normalized.Observed.AddressFilter
            ApplicationFilter = $normalized.Observed.ApplicationFilter
            ServiceFilter = $normalized.Observed.ServiceFilter
            InterfaceTypeFilter = $normalized.Observed.InterfaceTypeFilter
            InterfaceFilter = $normalized.Observed.InterfaceFilter
            SecurityFilter = $normalized.Observed.SecurityFilter
        }
    }
}

function Get-LocalGpoFirewallRuleSemanticHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    $semanticState = Get-LocalGpoFirewallRuleSemanticPayload -Observation $Observation
    $canonical = ConvertTo-Json -InputObject $semanticState -Compress -Depth 32
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Compare-LocalGpoFirewallRuleObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Expected,
        [Parameter(Mandatory = $true)]$Actual,
        [switch]$IgnoreInstanceID
    )

    $expectedState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Expected
    $actualState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Actual
    $identityMatches = [string]::Equals([string]$expectedState.PolicyStore, [string]$actualState.PolicyStore, [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([string]$expectedState.Name, [string]$actualState.Name, [StringComparison]::OrdinalIgnoreCase) -and
        ($IgnoreInstanceID -or [string]::Equals([string]$expectedState.InstanceID, [string]$actualState.InstanceID, [StringComparison]::OrdinalIgnoreCase)) -and
        [string]$expectedState.Status -ceq [string]$actualState.Status
    $expectedSemantic = ConvertTo-Json -InputObject (Get-LocalGpoFirewallRuleSemanticPayload -Observation $expectedState) -Compress -Depth 32
    $actualSemantic = ConvertTo-Json -InputObject (Get-LocalGpoFirewallRuleSemanticPayload -Observation $actualState) -Compress -Depth 32
    $semanticMatches = [string]$expectedSemantic -ceq [string]$actualSemantic
    return [pscustomobject]@{
        Equal = [bool]($identityMatches -and $semanticMatches)
        IdentityEqual = [bool]$identityMatches
        SemanticEqual = [bool]$semanticMatches
        ExpectedSHA256 = Get-LocalGpoFirewallRuleSemanticHash -Observation $expectedState
        ActualSHA256 = Get-LocalGpoFirewallRuleSemanticHash -Observation $actualState
        Expected = $expectedState
        Actual = $actualState
    }
}

function Test-AggregateFirewallRuleObservationEqual {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Left,
        [Parameter(Mandatory = $true)]$Right
    )
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    return [string]$Left.Observed.Rule.DisplayName -ceq [string]$Right.Observed.Rule.DisplayName
}

Export-ModuleMember -Function Test-AggregateFirewallRuleObservationEqual

function Assert-LocalGpoFirewallRecoveryOwner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Owner,
        [Parameter(Mandatory = $true)][string]$Description
    )

    $source = [string]$Owner.PolicyStoreSource
    $sourceType = [string]$Owner.PolicyStoreSourceType
    $knownLocalSource = @('localhost', 'PersistentStore', 'Local') | Where-Object {
        [string]::Equals([string]$_, $source, [StringComparison]::OrdinalIgnoreCase)
    }
    if ($sourceType -match '(?i)GroupPolicy|GPO|Domain' -or
        (-not [string]::IsNullOrWhiteSpace($sourceType) -and -not [string]::Equals($sourceType, 'Local', [StringComparison]::OrdinalIgnoreCase)) -or
        (-not [string]::IsNullOrWhiteSpace($source) -and @($knownLocalSource).Count -eq 0)) {
        throw "$Description has a domain-owned or unsupported source; only rules from the selected writable local store can be changed."
    }
}

function Get-LocalGpoFirewallRecoveryArtifactRuleSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowEmptyString()][string]$InstanceID,
        [switch]$AllowAbsent
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    if ([string]::IsNullOrWhiteSpace($Name) -or [string]$Evidence.Collection -cne 'Rules' -or
        [string]$Evidence.PolicyStore -cne $store -or
        -not [string]::Equals([string]$Evidence.Match.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -or
        [string]$Evidence.SelectorType -notin @('FirewallStore', 'FirewallStageInventory')) {
        throw 'Firewall recovery evidence does not select the exact writable store, literal Name, and Rules collection.'
    }
    $evidenceInstance = [string]$Evidence.Match.InstanceID
    if (-not [string]::IsNullOrWhiteSpace($evidenceInstance) -and
        -not [string]::Equals($evidenceInstance, $InstanceID, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Firewall recovery evidence InstanceID does not match the requested exact rule identity.'
    }
    if ([string]$Evidence.ArtifactStatus -cne 'Captured' -or [string]$Evidence.SHA256 -notmatch '^[0-9A-Fa-f]{64}$') {
        throw 'Firewall recovery requires a captured inventory reference with a SHA-256 digest.'
    }
    if ([string]$Evidence.SelectorType -eq 'FirewallStore' -and [string]$Evidence.ArtifactName -cne 'FirewallRulesInventory') {
        throw 'FirewallStore recovery evidence must reference FirewallRulesInventory.'
    }
    if ([string]$Evidence.SelectorType -eq 'FirewallStageInventory' -and
        [string]$Evidence.ArtifactName -notmatch '^FirewallCleanupStageInventory:[0-9a-fA-F]{32}$') {
        throw 'Firewall stage recovery evidence has an invalid operation-bound artifact name.'
    }

    $artifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq [string]$Evidence.ArtifactName })
    if ($artifacts.Count -ne 1 -or [string]$artifacts[0].Status -cne 'Captured' -or
        [string]$artifacts[0].SHA256 -cne [string]$Evidence.SHA256 -or
        [string]$artifacts[0].RelativePath -cne [string]$Evidence.RelativePath) {
        throw 'Firewall recovery evidence does not match one captured artifact in the recovery manifest.'
    }
    $artifactPath = Join-Path ([string]$Manifest.BackupPath) ([string]$artifacts[0].RelativePath)
    $null = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $artifactPath
    if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) { throw 'The hash-verified firewall recovery artifact is missing.' }
    $actualHash = [string](Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if (-not [string]::Equals($actualHash, [string]$Evidence.SHA256, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Firewall recovery inventory failed SHA-256 validation.'
    }
    $inventory = Read-LocalGpoInventoryJson -Path $artifactPath -Description 'firewall recovery inventory'
    if ([string]$Evidence.SelectorType -eq 'FirewallStore' -and [string]$inventory.SchemaVersion -notin @('1.0.0', '1.1.0')) {
        throw 'Firewall recovery inventory has an unsupported schema version.'
    }
    if ([string]$Evidence.SelectorType -eq 'FirewallStageInventory' -and
        ([string]$inventory.OperationId -cne ([string]$Evidence.Match.OperationId).ToLowerInvariant() -or
         [string]$inventory.OperationName -cne 'Remove Remote Management')) {
        throw 'Firewall stage recovery evidence belongs to a different operation.'
    }
    $stores = @($inventory.Stores | Where-Object { [string]::Equals([string]$_.PolicyStore, $store, [StringComparison]::OrdinalIgnoreCase) })
    if ($stores.Count -ne 1 -or [string]$stores[0].Status -cne 'Captured' -or
        [string]$stores[0].Rules.Status -notin @('Captured', 'Absent') -or
        [int]$stores[0].Rules.Count -ne @($stores[0].Rules.Items).Count) {
        throw "Firewall recovery artifact has no unique, internally consistent '$store' rule collection."
    }
    $artifactSelected = @($stores[0].Rules.Items | Where-Object {
        [string]::Equals([string]$_.SourceIdentity.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and
        ([string]::IsNullOrWhiteSpace($evidenceInstance) -or [string]::Equals([string]$_.SourceIdentity.InstanceID, $evidenceInstance, [StringComparison]::OrdinalIgnoreCase))
    })
    foreach ($record in $artifactSelected) {
        if ([string]$record.SourceIdentity.PolicyStore -cne $store -or
            [string]$record.Rule.Name -cne [string]$record.SourceIdentity.Name -or
            [string]$record.Rule.InstanceID -cne [string]$record.SourceIdentity.InstanceID -or
            [string]$record.Identity -cne "FirewallRule:${store}:$([string]$record.SourceIdentity.Name):$([string]$record.SourceIdentity.InstanceID)") {
            throw 'Firewall recovery artifact contains an inconsistent Name, InstanceID, or store identity.'
        }
        Assert-LocalGpoFirewallRecoveryOwner -Owner $record.SourceIdentity -Description "Captured rule '$store/$Name/$([string]$record.SourceIdentity.InstanceID)'"
        $null = ConvertTo-LocalGpoFirewallStoredRuleObservation -PolicyStore $store -Name ([string]$record.SourceIdentity.Name) -StoredRule $record
    }

    $expectedEvidenceRecords = @()
    if ($null -ne $Evidence.PSObject.Properties['StoredRule'] -and $null -ne $Evidence.StoredRule) {
        if ([string]$Evidence.StoredRule.Status -ne 'Absent') { $expectedEvidenceRecords += $Evidence.StoredRule }
    }
    if ($null -ne $Evidence.PSObject.Properties['StoredRules']) { $expectedEvidenceRecords += @($Evidence.StoredRules) }
    if ($artifactSelected.Count -eq 0) {
        if (-not $AllowAbsent -or [string]$Evidence.StateStatus -cne 'Absent' -or $expectedEvidenceRecords.Count -gt 0) {
            throw "Firewall prior state for '$store/$Name/$InstanceID' is not a hash-verified capture or authorized prior absence."
        }
        if ([bool]$Evidence.Match.AllowAbsent -ne $true) { throw 'Firewall prior absence is missing an explicit AllowAbsent selector.' }
        return [pscustomobject]@{ Status = 'Absent'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID; Rules = @(); ArtifactName = [string]$Evidence.ArtifactName; SHA256 = $actualHash }
    }
    if ([string]$Evidence.StateStatus -cne 'Captured' -or $expectedEvidenceRecords.Count -ne $artifactSelected.Count) {
        throw "Firewall evidence for '$store/$Name' does not contain the complete selected rule or duplicate-name collection."
    }
    $verifiedRules = New-Object 'System.Collections.Generic.List[object]'
    foreach ($selectedRecord in $artifactSelected) {
        $artifactObservation = ConvertTo-LocalGpoFirewallStoredRuleObservation -PolicyStore $store -Name ([string]$selectedRecord.SourceIdentity.Name) -StoredRule $selectedRecord
        $evidenceMatches = @($expectedEvidenceRecords | Where-Object {
            [string]$_.SourceIdentity.Name -ceq [string]$selectedRecord.SourceIdentity.Name -and
            [string]$_.SourceIdentity.InstanceID -ceq [string]$selectedRecord.SourceIdentity.InstanceID
        })
        if ($evidenceMatches.Count -ne 1) { throw 'Firewall evidence omits or duplicates a selected Name/InstanceID record.' }
        $evidenceObservation = ConvertTo-LocalGpoFirewallStoredRuleObservation -PolicyStore $store -Name ([string]$selectedRecord.SourceIdentity.Name) -StoredRule $evidenceMatches[0]
        $comparison = Compare-LocalGpoFirewallRuleObservation -Expected $artifactObservation -Actual $evidenceObservation
        if (-not $comparison.Equal) { throw 'Firewall evidence content differs from its hash-verified inventory record.' }
        $verifiedRules.Add($artifactObservation)
    }
    $rulesForRequest = @($verifiedRules.ToArray() | Where-Object {
        [string]::IsNullOrWhiteSpace($InstanceID) -or [string]::Equals([string]$_.InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase)
    })
    if (-not [string]::IsNullOrWhiteSpace($InstanceID) -and $rulesForRequest.Count -gt 1) {
        throw "Firewall recovery evidence has duplicate InstanceID '$InstanceID' for '$store/$Name'."
    }
    return [pscustomobject]@{
        Status = if ($rulesForRequest.Count -gt 0) { 'Captured' } else { 'Absent' }
        PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
        Rules = $rulesForRequest; CollectionRules = $verifiedRules.ToArray()
        ArtifactName = [string]$Evidence.ArtifactName; SHA256 = $actualHash
    }
}

function Get-LocalGpoFirewallLiveRuleSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    if ([string]::IsNullOrWhiteSpace($Name)) { throw 'A literal, non-empty firewall rule Name is required.' }
    $escapedName = [System.Management.Automation.WildcardPattern]::Escape($Name)
    $rules = @(Get-NetFirewallRule -PolicyStore $store -Name $escapedName -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase)
    })
    $observations = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rule in $rules) {
        $instanceId = [string]$rule.InstanceID
        if ([string]::IsNullOrWhiteSpace($instanceId)) { throw "Firewall rule '$store/$Name' has no stable InstanceID." }
        $observations.Add((Get-LocalGpoFirewallRuleObservation -PolicyStore $store -Name $Name -InstanceID $instanceId))
    }
    return $observations.ToArray()
}

function Get-LocalGpoFirewallEvidenceSingleRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )

    $state = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Manifest -Evidence $Evidence `
        -PolicyStore $PolicyStore -Name $Name -InstanceID $InstanceID
    if ([string]$state.Status -ne 'Captured' -or @($state.Rules).Count -ne 1) {
        throw "Firewall recovery requires exactly one captured rule for '$PolicyStore/$Name/$InstanceID'."
    }
    return $state.Rules[0]
}

function Assert-LocalGpoFirewallRecoveryExpectedObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Expected,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowEmptyString()][string]$InstanceID,
        [switch]$AllowAbsent
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    if ([string]$Expected.ResourceType -cne 'FirewallRule' -or
        [string]$Expected.PolicyStore -cne $store -or
        -not [string]::Equals([string]$Expected.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -or
        ([string]$Expected.Status -eq 'Captured' -and [string]$Expected.InstanceID -cne $InstanceID) -or
        [string]$Expected.Status -notin @('Captured', 'Absent')) {
        throw 'The expected firewall observation does not identify the exact writable store, literal Name, and InstanceID.'
    }
    if ([string]$Expected.Status -eq 'Absent') {
        if (-not $AllowAbsent -or $null -ne $Expected.Observed) { throw 'The recovery operation does not permit this absent-state observation.' }
    } else {
        $normalized = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Expected
        Assert-LocalGpoFirewallRecoveryOwner -Owner $normalized.Ownership -Description "Expected rule '$store/$Name/$InstanceID'"
    }
    return $Expected
}

function Get-LocalGpoFirewallRuleFilterSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [switch]$RequireWritableParameters
    )

    $snapshot = [ordered]@{}
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        $commands = $script:LocalGpoFirewallFilterCommands[$filterName]
        $getCommand = Get-Command -Name $commands.Get -ErrorAction Stop
        $setCommand = Get-Command -Name $commands.Set -ErrorAction Stop
        if (-not $getCommand.Parameters.ContainsKey('AssociatedNetFirewallRule')) {
            throw "The installed $($commands.Get) command cannot select associated filter state."
        }
        $filterRecords = @(& $commands.Get -AssociatedNetFirewallRule $Rule -ErrorAction Stop)
        if ($filterRecords.Count -ne 1) {
            throw "Firewall rule '$($Rule.Name)/$($Rule.InstanceID)' has unsupported $filterName cardinality $($filterRecords.Count); refusing to drop or merge filter state."
        }
        $properties = ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $filterRecords[0] -Kind $filterName
        if ($RequireWritableParameters) {
            foreach ($propertyName in @($properties.PSObject.Properties.Name)) {
                if (-not $setCommand.Parameters.ContainsKey([string]$propertyName)) {
                    throw "The installed $($commands.Set) command cannot write captured $filterName property '$propertyName'; no firewall change was made."
                }
            }
            if (-not $setCommand.Parameters.ContainsKey('InputObject')) {
                throw "The installed $($commands.Set) command cannot target the captured $filterName object; no firewall change was made."
            }
        }
        $snapshot[$filterName] = [pscustomobject]@{ Filter = $filterRecords[0]; Properties = $properties }
    }
    return [pscustomobject]$snapshot
}

function Get-LocalGpoFirewallRuleMutationParameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Properties,
        [Parameter(Mandatory = $true)]$Command,
        [Parameter(Mandatory = $true)][string]$Description,
        [switch]$IncludeName
    )

    $parameters = @{}
    foreach ($property in @($Properties.PSObject.Properties)) {
        if ([string]$property.Name -eq 'Name' -and -not $IncludeName) { continue }
        if ([string]$property.Name -eq 'InstanceID') { continue }
        if (-not $Command.Parameters.ContainsKey([string]$property.Name)) {
            throw "The installed $Description command cannot write captured firewall property '$($property.Name)'; no firewall change was made."
        }
        $parameters[[string]$property.Name] = $property.Value
    }
    return $parameters
}

function Set-LocalGpoFirewallRuleFilters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)]$DesiredObservation,
        [Parameter(Mandatory = $true)]$CompletedStages
    )

    $stageObject = $CompletedStages
    $snapshot = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $Rule -RequireWritableParameters
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        $commands = $script:LocalGpoFirewallFilterCommands[$filterName]
        $desiredFilters = @($DesiredObservation.Observed.$filterName)
        if ($desiredFilters.Count -ne 1) { throw "Firewall recovery supports exactly one $filterName object per rule; captured cardinality was $($desiredFilters.Count)." }
        $properties = ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $desiredFilters[0] -Kind $filterName
        $command = Get-Command -Name $commands.Set -ErrorAction Stop
        $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $properties -Command $command -Description $commands.Set
        $arguments.InputObject = $snapshot.$filterName.Filter
        & $commands.Set @arguments -ErrorAction Stop | Out-Null
        $stageObject.Add("Set:$filterName")
    }
}

function Assert-LocalGpoFirewallRuleDesiredWritable {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$DesiredObservation, [switch]$ForCreate)

    $desired = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $DesiredObservation
    Assert-LocalGpoFirewallRecoveryOwner -Owner $desired.Ownership -Description "Captured rule '$($desired.PolicyStore)/$($desired.Name)/$($desired.InstanceID)'"
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if (@($desired.Observed.$filterName).Count -ne 1) {
            throw "Firewall recovery supports exactly one $filterName object per rule; captured cardinality was $(@($desired.Observed.$filterName).Count)."
        }
        $setCommand = Get-Command -Name $script:LocalGpoFirewallFilterCommands[$filterName].Set -ErrorAction Stop
        $getCommand = Get-Command -Name $script:LocalGpoFirewallFilterCommands[$filterName].Get -ErrorAction Stop
        if (-not $getCommand.Parameters.ContainsKey('AssociatedNetFirewallRule')) {
            throw "The installed $($getCommand.Name) command cannot select associated filter state."
        }
        if (-not $setCommand.Parameters.ContainsKey('InputObject')) { throw "The installed $($setCommand.Name) command cannot update a filter object." }
        foreach ($propertyName in @($desired.Observed.$filterName[0].PSObject.Properties.Name)) {
            if (-not $setCommand.Parameters.ContainsKey([string]$propertyName)) {
                throw "The installed $($setCommand.Name) command cannot preserve captured '$filterName' property '$propertyName'."
            }
        }
    }
    $ruleCommandName = if ($ForCreate) { 'New-NetFirewallRule' } else { 'Set-NetFirewallRule' }
    $ruleCommand = Get-Command -Name $ruleCommandName -ErrorAction Stop
    if (-not $ForCreate -and -not $ruleCommand.Parameters.ContainsKey('InputObject')) {
        throw 'Set-NetFirewallRule cannot target the exact captured rule object; no firewall change was made.'
    }
    foreach ($propertyName in @($desired.Observed.Rule.PSObject.Properties.Name | Where-Object { $_ -notin @('Name', 'InstanceID') })) {
        if (-not $ruleCommand.Parameters.ContainsKey([string]$propertyName)) {
            throw "The installed $ruleCommandName command cannot preserve captured rule property '$propertyName'."
        }
    }
    if ($ForCreate) {
        if (-not $ruleCommand.Parameters.ContainsKey('Name') -or -not $ruleCommand.Parameters.ContainsKey('PolicyStore')) {
            throw 'New-NetFirewallRule cannot target the exact writable store and literal Name.'
        }
        if ($null -eq $desired.Observed.Rule.PSObject.Properties['DisplayName'] -or
            [string]::IsNullOrWhiteSpace([string]$desired.Observed.Rule.DisplayName) -or
            -not $ruleCommand.Parameters.ContainsKey('DisplayName')) {
            throw 'Captured firewall rule evidence has no writable DisplayName required for recreation.'
        }
    }
    return $desired
}

function New-LocalGpoFirewallRuleFromObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)]$ExpectedCurrentObservation,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    $desired = Get-LocalGpoFirewallEvidenceSingleRule -Manifest $Manifest -Evidence $Evidence -PolicyStore $store -Name $Name -InstanceID $InstanceID
    $null = Assert-LocalGpoFirewallRecoveryExpectedObservation -Expected $ExpectedCurrentObservation -PolicyStore $store `
        -Name $Name -InstanceID '' -AllowAbsent
    if ([string]$ExpectedCurrentObservation.Status -ne 'Absent' -or [string]$Evidence.StateStatus -cne 'Captured') {
        throw 'Firewall recreate requires a hash-verified captured prior rule and a confirmed prior absence at the exact literal Name.'
    }
    $currentRules = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name)
    if ($currentRules.Count -gt 0) {
        return [pscustomobject]@{
            Status = 'Conflict'; Operation = 'Recreate'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
            EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
            BeforeObservation = $ExpectedCurrentObservation; AfterObservations = $currentRules
            Reason = 'A rule with the literal Name already exists; no same-name rule was overwritten.'
        }
    }

    $desired = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $desired -ForCreate
    $newCommand = Get-Command -Name 'New-NetFirewallRule' -ErrorAction Stop
    $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desired.Observed.Rule -Command $newCommand `
        -Description 'New-NetFirewallRule' -IncludeName
    $arguments.PolicyStore = $store
    $arguments.Name = $Name
    $completedStages = New-Object 'System.Collections.Generic.List[string]'
    $failure = $null
    try {
        $created = New-NetFirewallRule @arguments -ErrorAction Stop
        $completedStages.Add('CreateRule')
        $createdRules = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name)
        if ($createdRules.Count -ne 1) { throw "New-NetFirewallRule left $($createdRules.Count) rules with literal Name '$Name'; refusing to apply ambiguous filter updates." }
        Assert-LocalGpoFirewallRecoveryOwner -Owner $createdRules[0].Ownership -Description "New rule '$store/$Name/$($createdRules[0].InstanceID)'"
        $liveRule = @(Get-NetFirewallRule -PolicyStore $store -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -ErrorAction Stop |
            Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) })
        if ($liveRule.Count -ne 1) { throw 'The created firewall rule could not be selected uniquely by literal Name.' }
        Set-LocalGpoFirewallRuleFilters -Rule $liveRule[0] -DesiredObservation $desired -CompletedStages $completedStages
    } catch { $failure = $_.Exception.Message }
    $after = @()
    try { $after = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name) }
    catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } else { $failure += "; observation failed: $($_.Exception.Message)" } }
    $verified = $false
    if ($after.Count -eq 1) {
        try { $verified = (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $after[0] -IgnoreInstanceID).Equal }
        catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } }
    }
    return [pscustomobject]@{
        Status = if ($verified) { 'Completed' } else { 'Partial' }
        Operation = 'Recreate'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
        EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
        BeforeObservation = $ExpectedCurrentObservation; DesiredObservation = $desired; AfterObservations = $after
        CreatedInstanceID = if ($after.Count -eq 1) { [string]$after[0].InstanceID } else { '' }
        CompletedStages = $completedStages.ToArray(); Verified = [bool]$verified; Error = $failure
    }
}

function Set-LocalGpoFirewallRuleFromObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)]$ExpectedCurrentObservation,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    $desired = Get-LocalGpoFirewallEvidenceSingleRule -Manifest $Manifest -Evidence $Evidence -PolicyStore $store -Name $Name -InstanceID $InstanceID
    $desired = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $desired
    $null = Assert-LocalGpoFirewallRecoveryExpectedObservation -Expected $ExpectedCurrentObservation -PolicyStore $store -Name $Name -InstanceID $InstanceID
    $before = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name | Where-Object { [string]$_.InstanceID -ceq $InstanceID })
    if ($before.Count -ne 1) {
        return [pscustomobject]@{ Status = 'Conflict'; Operation = 'Update'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID; BeforeObservation = $ExpectedCurrentObservation; AfterObservations = $before; Reason = 'The exact Name/InstanceID rule is no longer present.' }
    }
    Assert-LocalGpoFirewallRecoveryOwner -Owner $before[0].Ownership -Description "Current rule '$store/$Name/$InstanceID'"
    $comparison = Compare-LocalGpoFirewallRuleObservation -Expected $ExpectedCurrentObservation -Actual $before[0]
    if (-not $comparison.Equal) {
        return [pscustomobject]@{
            Status = 'Conflict'; Operation = 'Update'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
            EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
            BeforeObservation = $ExpectedCurrentObservation; AfterObservations = $before
            Reason = 'The current firewall rule changed after the expected observation; no write was made.'
        }
    }

    $rawCurrent = @(Get-NetFirewallRule -PolicyStore $store -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -ErrorAction Stop |
        Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string]$_.InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase) })
    if ($rawCurrent.Count -ne 1) { throw 'The current firewall rule could not be selected uniquely for update preflight.' }
    $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $rawCurrent[0] -RequireWritable

    $setCommand = Get-Command -Name 'Set-NetFirewallRule' -ErrorAction Stop
    $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desired.Observed.Rule -Command $setCommand -Description 'Set-NetFirewallRule'
    $arguments.InputObject = $rawCurrent[0]
    $completedStages = New-Object 'System.Collections.Generic.List[string]'
    $failure = $null
    try {
        Set-NetFirewallRule @arguments -ErrorAction Stop | Out-Null
        $completedStages.Add('Set:Rule')
        Set-LocalGpoFirewallRuleFilters -Rule $arguments.InputObject -DesiredObservation $desired -CompletedStages $completedStages
    } catch { $failure = $_.Exception.Message }
    $after = @()
    try { $after = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name | Where-Object { [string]$_.InstanceID -ceq $InstanceID }) }
    catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } else { $failure += "; observation failed: $($_.Exception.Message)" } }
    $verified = $false
    if ($after.Count -eq 1) {
        try { $verified = (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $after[0]).Equal }
        catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } }
    }
    return [pscustomobject]@{
        Status = if ($verified) { 'Completed' } else { 'Partial' }
        Operation = 'Update'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
        EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
        BeforeObservation = $before[0]; DesiredObservation = $desired; AfterObservations = $after
        CompletedStages = $completedStages.ToArray(); Verified = [bool]$verified; Error = $failure
    }
}

function Remove-LocalGpoFirewallRuleExact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)]$ExpectedCurrentObservation,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID,
        [switch]$AllowCapturedCollectionAbsent
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    if ([string]::IsNullOrWhiteSpace($InstanceID)) { throw 'Exact firewall removal requires a non-empty InstanceID.' }
    $selectedEvidence = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Manifest -Evidence $Evidence `
        -PolicyStore $store -Name $Name -InstanceID $InstanceID -AllowAbsent
    if ([string]$selectedEvidence.Status -ceq 'Captured') {
        if (@($selectedEvidence.Rules).Count -ne 1 -or
            -not [string]::Equals([string]$selectedEvidence.Rules[0].Name, $Name, [StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::Equals([string]$selectedEvidence.Rules[0].InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Firewall removal evidence does not contain exactly the requested captured Name and InstanceID.'
        }
    } elseif ([string]$selectedEvidence.Status -eq 'Absent') {
        $capturedCollectionMiss = $AllowCapturedCollectionAbsent -and
            [string]$Evidence.StateStatus -ceq 'Captured' -and
            [string]::IsNullOrWhiteSpace([string]$Evidence.Match.InstanceID) -and
            [bool]$Evidence.Match.AllowAbsent -eq $true
        if (-not $capturedCollectionMiss -and
            ([string]$Evidence.StateStatus -cne 'Absent' -or [bool]$Evidence.Match.AllowAbsent -ne $true)) {
            throw 'Firewall removal of a newly created rule requires hash-verified explicit prior-absence evidence for its literal Name.'
        }
    } else {
        throw 'Firewall removal evidence does not authorize the requested Name and InstanceID.'
    }
    $null = Assert-LocalGpoFirewallRecoveryExpectedObservation -Expected $ExpectedCurrentObservation -PolicyStore $store -Name $Name -InstanceID $InstanceID
    $before = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name | Where-Object { [string]$_.InstanceID -ceq $InstanceID })
    if ($before.Count -ne 1) {
        return [pscustomobject]@{ Status = 'Conflict'; Operation = 'Remove'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID; BeforeObservation = $ExpectedCurrentObservation; AfterObservations = $before; Reason = 'The exact Name/InstanceID rule is no longer present.' }
    }
    Assert-LocalGpoFirewallRecoveryOwner -Owner $before[0].Ownership -Description "Current rule '$store/$Name/$InstanceID'"
    $comparison = Compare-LocalGpoFirewallRuleObservation -Expected $ExpectedCurrentObservation -Actual $before[0]
    if (-not $comparison.Equal) {
        return [pscustomobject]@{
            Status = 'Conflict'; Operation = 'Remove'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
            EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
            BeforeObservation = $ExpectedCurrentObservation; AfterObservations = $before
            Reason = 'The current firewall rule changed after the expected observation; no removal was made.'
        }
    }
    $rawRule = @(Get-NetFirewallRule -PolicyStore $store -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -ErrorAction Stop |
        Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string]$_.InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase) })
    if ($rawRule.Count -ne 1) { throw 'The exact firewall rule could not be selected for removal by literal Name and InstanceID.' }
    $removeCommand = Get-Command -Name 'Remove-NetFirewallRule' -ErrorAction Stop
    if (-not $removeCommand.Parameters.ContainsKey('InputObject')) {
        throw 'Remove-NetFirewallRule cannot target the exact captured rule object; no firewall change was made.'
    }
    $failure = $null
    try { Remove-NetFirewallRule -InputObject $rawRule[0] -ErrorAction Stop }
    catch { $failure = $_.Exception.Message }
    $after = $null
    try { $after = Get-LocalGpoFirewallRuleObservation -PolicyStore $store -Name $Name -InstanceID $InstanceID }
    catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } else { $failure += "; observation failed: $($_.Exception.Message)" } }
    $verified = $null -ne $after -and [string]$after.Status -ceq 'Absent'
    $sameNameAfter = @()
    try { $sameNameAfter = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $store -Name $Name) }
    catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } else { $failure += "; collection observation failed: $($_.Exception.Message)" } }
    return [pscustomobject]@{
        Status = if ($verified) { 'Completed' } else { 'Partial' }
        Operation = 'Remove'; PolicyStore = $store; Name = $Name; InstanceID = $InstanceID
        EvidenceArtifact = [string]$Evidence.ArtifactName; EvidenceSHA256 = [string]$Evidence.SHA256
        BeforeObservation = $before[0]; AfterObservation = $after; SameNameCollectionAfter = $sameNameAfter
        Verified = [bool]$verified; Error = $failure
    }
}

function ConvertTo-LocalGpoFirewallRecoveryObservationSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Observation,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowEmptyString()][string]$InstanceID = '',
        [Parameter(Mandatory = $true)][string]$Description
    )

    $store = Get-LocalGpoFirewallRecoveryStore -PolicyStore $PolicyStore
    if ([string]$Observation.ResourceType -cne 'FirewallRule' -or
        [string]$Observation.PolicyStore -cne $store -or
        [string]$Observation.Name -cne $Name -or
        [string]$Observation.Status -notin @('Captured', 'Absent') -or
        [string]::IsNullOrWhiteSpace([string]$Observation.ObservedAtUtc)) {
        throw "$Description does not identify the exact writable store and literal firewall Name."
    }
    if ([string]$Observation.Status -eq 'Absent') {
        if ($null -ne $Observation.Observed -or
            (-not [string]::IsNullOrWhiteSpace($InstanceID) -and [string]$Observation.InstanceID -cne $InstanceID) -or
            (-not [string]::IsNullOrWhiteSpace([string]$Observation.InstanceID) -and
                -not [string]::IsNullOrWhiteSpace($InstanceID) -and [string]$Observation.InstanceID -cne $InstanceID)) {
            throw "$Description has an inconsistent absent-state InstanceID."
        }
        return @()
    }
    if ($null -eq $Observation.Observed) { throw "$Description has no captured rule state." }

    $members = @()
    if ($null -ne $Observation.Observed.PSObject.Properties['Rule']) {
        $members = @($Observation)
    } else {
        foreach ($memberProperty in @('Rules', 'Instances', 'Items')) {
            if ($null -ne $Observation.Observed.PSObject.Properties[$memberProperty]) {
                $members = @($Observation.Observed.$memberProperty)
                break
            }
        }
    }
    if ($members.Count -eq 0) { throw "$Description contains no complete firewall rule records." }

    $rules = New-Object 'System.Collections.Generic.List[object]'
    $seenIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($member in $members) {
        $memberObservation = $member
        if ([string]$member.ResourceType -cne 'FirewallRule') {
            if ($null -eq $member.Rule) { throw "$Description contains a member without a rule object." }
            $memberName = [string]$member.Rule.Name
            $memberId = [string]$member.Rule.InstanceID
            $memberOwner = [pscustomobject]@{
                PolicyStoreSource = [string]$member.Rule.PolicyStoreSource
                PolicyStoreSourceType = [string]$member.Rule.PolicyStoreSourceType
            }
            $memberObservation = [pscustomobject]@{
                ResourceType = 'FirewallRule'; PolicyStore = $store; Name = $memberName; InstanceID = $memberId
                Status = 'Captured'; ObservedAtUtc = [string]$Observation.ObservedAtUtc; Ownership = $memberOwner
                Observed = $member
            }
        }
        if ([string]$memberObservation.PolicyStore -cne $store -or [string]$memberObservation.Name -cne $Name -or
            [string]$memberObservation.Status -cne 'Captured' -or [string]::IsNullOrWhiteSpace([string]$memberObservation.InstanceID)) {
            throw "$Description contains a rule with a different literal Name, store, or missing InstanceID."
        }
        if (-not $seenIds.Add([string]$memberObservation.InstanceID)) {
            throw "$Description contains a duplicate InstanceID."
        }
        if (-not [string]::IsNullOrWhiteSpace($InstanceID) -and [string]$memberObservation.InstanceID -cne $InstanceID) {
            throw "$Description contains an InstanceID outside the exact requested identity."
        }
        $normalized = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $memberObservation
        if ($null -ne $memberObservation.Ownership) {
            Assert-LocalGpoFirewallRecoveryOwner -Owner $memberObservation.Ownership -Description $Description
        }
        $rules.Add($normalized)
    }
    if (-not [string]::IsNullOrWhiteSpace($InstanceID) -and $rules.Count -ne 1) {
        throw "$Description does not contain exactly one requested InstanceID."
    }
    return @($rules.ToArray() | Sort-Object { [string]$_.InstanceID })
}

function New-LocalGpoFirewallRecoveryObservationSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rules,
        [AllowEmptyString()][string]$ScopeInstanceID = '',
        [bool]$Complete = $true
    )
    return [pscustomobject]@{
        ResourceType = 'FirewallRuleCollection'; PolicyStore = $PolicyStore; Name = $Name
        Status = if (-not $Complete) { 'Scoped' } elseif (@($Rules).Count -eq 0) { 'Absent' } else { 'Captured' }
        ScopeInstanceID = $ScopeInstanceID; Complete = [bool]$Complete
        Rules = @($Rules | Sort-Object { [string]$_.InstanceID })
    }
}

function Test-LocalGpoFirewallRuleObservationSetEqual {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Left,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Right,
        [switch]$IgnoreInstanceID
    )
    if ($Left.Count -ne $Right.Count) { return $false }
    $used = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($leftRule in $Left) {
        $matches = New-Object 'System.Collections.Generic.List[int]'
        for ($index = 0; $index -lt $Right.Count; $index++) {
            if ($used.Contains($index)) { continue }
            $comparison = Compare-LocalGpoFirewallRuleObservation -Expected $leftRule -Actual $Right[$index] -IgnoreInstanceID:$IgnoreInstanceID
            if ($comparison.Equal) { $matches.Add($index) }
        }
        if ($matches.Count -ne 1) { return $false }
        $null = $used.Add([int]$matches[0])
    }
    return $true
}

function Test-LocalGpoFirewallRuleCanResumeToPrior {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Current, [Parameter(Mandatory = $true)]$Prior, [Parameter(Mandatory = $true)]$Forward)

    $currentState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Current
    $priorState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Prior
    $forwardState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Forward
    if ([string]$currentState.PolicyStore -cne [string]$priorState.PolicyStore -or
        [string]$currentState.Name -cne [string]$priorState.Name -or
        [string]$currentState.InstanceID -cne [string]$priorState.InstanceID -or
        [string]$forwardState.PolicyStore -cne [string]$priorState.PolicyStore -or
        [string]$forwardState.Name -cne [string]$priorState.Name -or
        [string]$forwardState.InstanceID -cne [string]$priorState.InstanceID) { return $false }
    $priorPayload = Get-LocalGpoFirewallRuleSemanticPayload -Observation $priorState
    $forwardPayload = Get-LocalGpoFirewallRuleSemanticPayload -Observation $forwardState
    $currentPayload = Get-LocalGpoFirewallRuleSemanticPayload -Observation $currentState
    if (@($priorPayload.Observed.PortFilter).Count -ne 1 -or @($forwardPayload.Observed.PortFilter).Count -ne 1 -or
        @($currentPayload.Observed.PortFilter).Count -ne 1) { return $false }

    foreach ($section in @('Rule', 'PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        $priorObject = if ($section -eq 'Rule') { $priorPayload.Observed.Rule } else { @($priorPayload.Observed.$section)[0] }
        $forwardObject = if ($section -eq 'Rule') { $forwardPayload.Observed.Rule } else { @($forwardPayload.Observed.$section)[0] }
        $currentObject = if ($section -eq 'Rule') { $currentPayload.Observed.Rule } else { @($currentPayload.Observed.$section)[0] }
        $propertyNames = @(@($priorObject.PSObject.Properties.Name) + @($forwardObject.PSObject.Properties.Name) + @($currentObject.PSObject.Properties.Name) | Sort-Object -Unique)
        foreach ($propertyName in $propertyNames) {
            if ($section -eq 'Rule' -and $propertyName -in @('Name', 'InstanceID')) { continue }
            $priorProperty = $priorObject.PSObject.Properties[$propertyName]
            $forwardProperty = $forwardObject.PSObject.Properties[$propertyName]
            $currentProperty = $currentObject.PSObject.Properties[$propertyName]
            $currentJson = if ($null -eq $currentProperty) { '<missing>' } else { ConvertTo-Json -InputObject $currentProperty.Value -Compress -Depth 24 }
            $priorJson = if ($null -eq $priorProperty) { '<missing>' } else { ConvertTo-Json -InputObject $priorProperty.Value -Compress -Depth 24 }
            $forwardJson = if ($null -eq $forwardProperty) { '<missing>' } else { ConvertTo-Json -InputObject $forwardProperty.Value -Compress -Depth 24 }
            if ($currentJson -cne $priorJson -and $currentJson -cne $forwardJson) { return $false }
        }
    }
    return $true
}

function ConvertTo-LocalGpoFirewallRecoveryLogicalInstance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Observation,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )
    $logical = Copy-LocalGpoFirewallRecoveryValue -Value $Observation
    $logical.InstanceID = $InstanceID
    if ([string]$logical.Status -eq 'Captured') {
        $logical.Observed.Rule.InstanceID = $InstanceID
        $logical.Observed.Identity = "FirewallRule:$([string]$logical.PolicyStore):$([string]$logical.Name):$InstanceID"
    }
    return $logical
}

function Assert-LocalGpoFirewallRecoveryIntentContract {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $intent = $Effect.Intent
    $entry = $intent.Entry
    $store = [string]$entry.Store
    $name = [string]$entry.ResourceName
    $instanceId = [string]$entry.ResourceInstanceId
    $operation = [string]$Effect.OperationName
    if ([string]$Effect.Type -cne 'FirewallRule' -or [string]$entry.Type -cne 'FirewallRule' -or
        [string]$intent.OperationName -cne $operation -or
        $store -notin @('localhost', 'PersistentStore') -or [string]$entry.Store -cne $store -or
        [string]::IsNullOrWhiteSpace($name)) {
        throw 'Firewall rule recovery is limited to an exact writable store and literal Name.'
    }
    $expectedIdentity = if ([string]::IsNullOrWhiteSpace($instanceId)) {
        'FirewallRule:' + $store + ':' + $name
    } else { 'FirewallRule:' + $store + ':' + $name + ':' + $instanceId }
    if ([string]$entry.Identity -cne $expectedIdentity) { throw 'Firewall effect identity does not match its exact store, Name, and InstanceID.' }

    $intended = $intent.IntendedState
    $action = [string]$intended.Action
    if ($operation -eq 'Configure Firewall' -and $action -eq 'Disable') {
        $segment = ConvertTo-LocalGpoFirewallEntrySegment -Value ($name + '|' + $instanceId)
        $properties = @('Action', 'PolicyStore', 'Name', 'InstanceID', 'Enabled')
        if ([string]::IsNullOrWhiteSpace($instanceId) -or [string]$entry.EntryId -cne "Firewall.Cleanup.$store.$segment" -or
            [string]$intended.PolicyStore -cne $store -or [string]$intended.Name -cne $name -or
            [string]$intended.InstanceID -cne $instanceId -or $intended.Enabled -isnot [bool] -or [bool]$intended.Enabled -or
            ((@($intended.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($properties | Sort-Object)) -join '|')) {
            throw 'Firewall disable effect does not match the package-owned exact cleanup contract.'
        }
        return 'Disable'
    }
    if ($operation -eq 'Configure Firewall' -and $action -eq 'Remove') {
        $segment = ConvertTo-LocalGpoFirewallEntrySegment -Value ($name + '|' + $instanceId)
        $properties = @('Action', 'PolicyStore', 'Name', 'InstanceID')
        if ([string]::IsNullOrWhiteSpace($instanceId) -or $store -ne 'localhost' -or
            [string]$entry.EntryId -cne "Firewall.StaleRule.$store.$segment" -or
            [string]$intended.PolicyStore -cne $store -or [string]$intended.Name -cne $name -or
            [string]$intended.InstanceID -cne $instanceId -or
            ((@($intended.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($properties | Sort-Object)) -join '|')) {
            throw 'Firewall stale-rule removal effect does not match the package-owned stale-rule contract.'
        }
        return 'Remove'
    }
    if ($operation -eq 'Remove Remote Management' -and $action -eq 'Remove') {
        $channel = [string]$intended.Channel
        $segment = ConvertTo-LocalGpoFirewallEntrySegment -Value ("${store}|${channel}|${name}|${instanceId}")
        $properties = @('Action', 'Channel', 'PolicyStore', 'Name', 'InstanceID')
        if ([string]::IsNullOrWhiteSpace($instanceId) -or $channel -notin @('RDP', 'WinRM', 'SSH') -or
            [string]$entry.EntryId -cne "Firewall.RemoteManagement.$channel.$store.$segment" -or
            [string]$intended.Channel -cne $channel -or [string]$intended.PolicyStore -cne $store -or
            [string]$intended.Name -cne $name -or [string]$intended.InstanceID -cne $instanceId -or
            ((@($intended.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($properties | Sort-Object)) -join '|')) {
            throw 'Firewall removal effect does not match the package-owned remote-management cleanup contract.'
        }
        return 'Remove'
    }
    if ($operation -in @('Configure Firewall', 'Add Firewall Ports') -and $action -eq 'Allow') {
        $properties = @('Action', 'PolicyStore', 'Name', 'Port', 'Protocol', 'Direction', 'Enabled')
        $port = 0
        if (-not [string]::IsNullOrWhiteSpace($instanceId) -or
            [string]$entry.EntryId -cne ('Firewall.RequestedRule.' + (ConvertTo-LocalGpoFirewallEntrySegment -Value $name)) -or
            [string]$intended.PolicyStore -cne $store -or [string]$intended.Name -cne $name -or
            -not [int]::TryParse([string]$intended.Port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
            [string]$intended.Protocol -notin @('TCP', 'UDP') -or
            $name -cne "LocalGpoHardening-Allow-$($intended.Protocol)-$port" -or
            [string]$intended.Direction -cne 'Inbound' -or $intended.Enabled -isnot [bool] -or -not [bool]$intended.Enabled -or
            ((@($intended.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($properties | Sort-Object)) -join '|')) {
            throw 'Firewall allow effect does not match the package-owned requested-rule contract.'
        }
        return 'Allow'
    }
    throw "Firewall rule operation '$operation' with action '$action' is not supported by automatic recovery."
}

function Get-LocalGpoFirewallRemovalOperationEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Effect,
        [Parameter(Mandatory = $true)][string]$Channel,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )

    $operationMatches = @($Context.Effects | Where-Object {
        [string]$_.Kind -ceq 'Operation' -and [string]$_.OperationId -ceq [string]$Effect.OperationId
    })
    if ($operationMatches.Count -ne 1 -or [string]$operationMatches[0].OperationName -cne 'Remove Remote Management' -or
        [string]$operationMatches[0].OwnershipStatus -ne 'Recorded') {
        throw 'Remote firewall removal has no unique, recorded durable operation intent.'
    }
    $record = $operationMatches[0].Intent
    if ([string]$record.OperationId -cne [string]$Effect.OperationId -or
        [string]$record.OperationName -cne 'Remove Remote Management' -or $null -eq $record.OperationOptions) {
        throw 'Remote firewall removal operation intent has mismatched identity or missing durable options.'
    }
    Assert-LocalGpoRemoteFirewallCleanupOperationIntentRecord -Manifest $Context.Manifest -Record $record `
        -OperationId ([string]$Effect.OperationId)

    $options = @{}
    if ($record.OperationOptions -is [System.Collections.IDictionary]) {
        foreach ($key in $record.OperationOptions.Keys) { $options[[string]$key] = $record.OperationOptions[$key] }
    } else {
        foreach ($property in $record.OperationOptions.PSObject.Properties) { $options[[string]$property.Name] = $property.Value }
    }
    $artifactName = [string]$options.FirewallCleanupStageArtifactName
    $stageInventory = Get-LocalGpoValidatedFirewallCleanupStageInventory -Manifest $Context.Manifest `
        -ArtifactName $artifactName -OperationId ([string]$Effect.OperationId) -OperationOptions $options
    $channelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Context.Manifest.Selection.ChannelSelections
    $expectedRdpSelection = if ([bool]$options.SkipRDP) { 'Preserved' } else { 'TeardownSelected' }
    $expectedWinrmSelection = if ([bool]$options.SkipWinRM -or [bool]$options.PreserveManagementPort) { 'Preserved' } else { 'TeardownSelected' }
    if ([string]$channelSelections.RDP -cne $expectedRdpSelection -or
        [string]$channelSelections.WinRM -cne $expectedWinrmSelection) {
        throw 'Remote firewall cleanup channel selections contradict the durable RDP or WinRM operation options.'
    }
    $channelSelection = [string]$channelSelections.$Channel
    if ($Channel -eq 'SSH') {
        $channelSelection = if ([bool]$options.SkipSSH) { 'Preserved' } else { 'TeardownSelected' }
    }
    if ($channelSelection -cne 'TeardownSelected' -or [bool]$options.SkipFirewall -or
        [bool]$options.SkipFirewallRules -or -not [bool]$Context.Manifest.Selection.FirewallChangesSelected) {
        throw "Remote firewall cleanup for '$Channel' is not enabled by its durable channel and firewall selections."
    }
    $selectedTarget = @($stageInventory.CleanupTargets | Where-Object {
        [string]$_.Channel -ceq $Channel -and [string]$_.PolicyStore -ceq $PolicyStore -and
        [string]$_.Name -ceq $Name -and [string]$_.InstanceID -ceq $InstanceID
    })
    if ($selectedTarget.Count -ne 1) {
        throw 'Remote firewall removal is not one exact target in the validated cleanup-stage inventory.'
    }

    $catalog = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' `
        -Manifest $Context.Manifest -OperationOptions $options)
    $definitions = @($catalog | Where-Object { [string]$_.EntryId -ceq [string]$Effect.EntryId })
    if ($definitions.Count -ne 1) { throw 'Remote firewall removal is missing its selected package mutation definition.' }
    $definition = $definitions[0]
    if ([string]$definition.Type -cne 'FirewallRule' -or [string]$definition.Channel -cne $Channel -or
        [string]$definition.Store -cne $PolicyStore -or [string]$definition.ResourceName -cne $Name -or
        [string]$definition.ResourceInstanceId -cne $InstanceID -or
        [string]$definition.Identity -cne [string]$Effect.Intent.Entry.Identity) {
        throw 'Remote firewall removal differs from its durable selected mutation definition.'
    }
    $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Context.Manifest -Definition $definition `
        -OperationId ([string]$Effect.OperationId) -OperationName 'Remove Remote Management' -OperationOptions $options)
    $actualReferences = @($Effect.Intent.PriorStateReferences)
    if ($expectedReferences.Count -ne 2 -or $actualReferences.Count -ne 2 -or
        (ConvertTo-Json -InputObject $expectedReferences -Compress -Depth 32) -cne
        (ConvertTo-Json -InputObject $actualReferences -Compress -Depth 32)) {
        throw 'Remote firewall preparation and stage evidence do not match the durable selected cleanup target.'
    }
    return [pscustomobject]@{
        OperationIntent = $record; OperationOptions = $options; StageInventory = $stageInventory
        Definition = $definition; PriorStateReferences = $expectedReferences; ChannelSelection = $channelSelection
    }
}

function Get-LocalGpoFirewallRuleRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $action = Assert-LocalGpoFirewallRecoveryIntentContract -Effect $Effect
    $intent = $Effect.Intent
    $entry = $intent.Entry
    $store = [string]$entry.Store
    $name = [string]$entry.ResourceName
    $instanceId = [string]$entry.ResourceInstanceId
    $operationName = [string]$Effect.OperationName
    $references = @($intent.PriorStateReferences)
    $baselineReferences = @($references | Where-Object { [string]$_.SelectorType -ceq 'FirewallStore' })
    $stageReferences = @($references | Where-Object { [string]$_.SelectorType -ceq 'FirewallStageInventory' })
    $isStaleRuleRemoval = ($operationName -eq 'Configure Firewall' -and $action -eq 'Remove')
    $expectedReferenceCount = if ($action -eq 'Remove' -and -not $isStaleRuleRemoval) { 2 } else { 1 }
    if ($baselineReferences.Count -ne 1 -or @($references).Count -ne $expectedReferenceCount) {
        throw "Firewall mutation '$($entry.EntryId)' does not have its unique hash-verified preparation evidence."
    }
    $baselineReference = $baselineReferences[0]
    if ([string]$baselineReference.ArtifactName -cne 'FirewallRulesInventory' -or
        [string]$baselineReference.PolicyStore -cne $store -or [string]$baselineReference.Collection -cne 'Rules' -or
        [string]$baselineReference.Match.Name -cne $name -or
        [string]$baselineReference.Match.InstanceID -cne $instanceId -or
        [bool]$baselineReference.Match.AllowAbsent -ne $true -or
        [string]$baselineReference.StateStatus -notin @('Captured', 'Absent')) {
        throw "Firewall mutation '$($entry.EntryId)' preparation selector does not match its exact resource identity."
    }
    $baselineSet = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Context.Manifest -Evidence $baselineReference `
        -PolicyStore $store -Name $name -InstanceID $instanceId -AllowAbsent
    $baselineRules = @($baselineSet.Rules)

    $immediateRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $intent.ImmediatePriorState `
        -PolicyStore $store -Name $name -InstanceID $instanceId -Description 'Immediate prior firewall rule state')
    if ([string]::IsNullOrWhiteSpace([string]$intent.ImmediatePriorState.ObservedAtUtc)) {
        throw 'Immediate prior firewall state has no capture timestamp.'
    }
    if (-not [string]::IsNullOrWhiteSpace($instanceId) -and $immediateRules.Count -ne 1) {
        throw 'An exact firewall mutation has no unique immediate prior rule instance.'
    }

    $stageRules = @()
    $removalOperation = $null
    $isStaleRuleRemoval = ($operationName -eq 'Configure Firewall' -and $action -eq 'Remove')
    if ($action -eq 'Remove' -and -not $isStaleRuleRemoval) {
        if ($stageReferences.Count -ne 1) { throw 'Remote firewall removal has no unique operation-stage inventory.' }
        $stageReference = $stageReferences[0]
        $channel = [string]$intent.IntendedState.Channel
        if ([string]$stageReference.PolicyStore -cne $store -or [string]$stageReference.Collection -cne 'Rules' -or
            [string]$stageReference.Match.Name -cne $name -or [string]$stageReference.Match.InstanceID -cne $instanceId -or
            [string]$stageReference.Match.Channel -cne $channel -or
            [string]$stageReference.Match.OperationId -cne [string]$intent.OperationId -or
            [string]$stageReference.Match.OperationName -cne 'Remove Remote Management' -or
            [string]$stageReference.StateStatus -cne 'Captured') {
            throw 'Remote firewall operation-stage evidence does not match its exact channel and rule identity.'
        }
        $removalOperation = Get-LocalGpoFirewallRemovalOperationEvidence -Context $Context -Effect $Effect `
            -Channel $channel -PolicyStore $store -Name $name -InstanceID $instanceId
        Assert-LocalGpoRemoteFirewallCleanupIntent -OperationName 'Remove Remote Management' `
            -Definition $removalOperation.Definition -IntendedState $intent.IntendedState `
            -ImmediatePriorState $intent.ImmediatePriorState -PriorStateReferences $references
        $stageSet = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Context.Manifest -Evidence $stageReference `
            -PolicyStore $store -Name $name -InstanceID $instanceId
        $stageRules = @($stageSet.Rules)
        if ($stageRules.Count -ne 1 -or -not (Test-LocalGpoFirewallRuleObservationSetEqual -Left $stageRules -Right $immediateRules)) {
            throw 'Remote firewall immediate prior state differs from the hash-verified operation-stage capture.'
        }
    } elseif ($stageReferences.Count -ne 0) {
        throw 'This firewall operation unexpectedly contains a remote cleanup-stage reference.'
    }

    $terminal = $Effect.Terminal
    if ($null -eq $terminal -or [string]$terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed') -or
        $null -eq $terminal.ObservedState) {
        throw "Firewall mutation '$($entry.EntryId)' has no complete supported terminal observation."
    }
    $forwardRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $terminal.ObservedState `
        -PolicyStore $store -Name $name -InstanceID $instanceId -Description 'Terminal firewall rule state')
    $isStaleRuleRemoval = ($operationName -eq 'Configure Firewall' -and $action -eq 'Remove')
    if ($action -eq 'Remove' -and -not $isStaleRuleRemoval) {
        Assert-LocalGpoRemoteFirewallCleanupObservation -Definition $removalOperation.Definition `
            -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState `
            -ObservedState $terminal.ObservedState -RequireSuccess:([string]$terminal.Event -eq 'MutationCompleted')
    }
    if ($action -eq 'Allow' -and @($forwardRules | ForEach-Object InstanceID | Sort-Object -Unique).Count -ne $forwardRules.Count) {
        throw 'Terminal requested-rule state contains duplicate InstanceIDs.'
    }
    if ($action -eq 'Disable') {
        if ($forwardRules.Count -ne 1 -or $immediateRules.Count -ne 1) { throw 'Firewall disable evidence is not one exact captured rule.' }
        $disabledExpected = Copy-LocalGpoFirewallRecoveryValue -Value $immediateRules[0]
        $disabledExpected.Observed.Rule.Enabled = $false
        $forwardMatchesDisabled = (Compare-LocalGpoFirewallRuleObservation -Expected $disabledExpected -Actual $forwardRules[0]).Equal
        $forwardMatchesImmediate = (Compare-LocalGpoFirewallRuleObservation -Expected $immediateRules[0] -Actual $forwardRules[0]).Equal
        if ([string]$forwardRules[0].InstanceID -cne $instanceId -or
            ([string]$terminal.Event -eq 'MutationCompleted' -and -not $forwardMatchesDisabled) -or
            ([string]$terminal.Event -ne 'MutationCompleted' -and -not $forwardMatchesDisabled -and -not $forwardMatchesImmediate)) {
            throw 'Firewall disable terminal state contains fields outside the exact Enabled transition.'
        }
    }
    if ($action -eq 'Remove' -and [string]$terminal.Event -eq 'MutationCompleted' -and $forwardRules.Count -ne 0) {
        throw 'Completed firewall removal terminal state still contains the removed rule.'
    }
    if ($action -eq 'Allow' -and [string]$terminal.Event -eq 'MutationCompleted') {
        if ($forwardRules.Count -ne 1) { throw 'Completed requested-rule mutation did not leave exactly one literal-name rule.' }
        $rule = $forwardRules[0]
        $portFilters = @($rule.Observed.PortFilter)
        $port = [string]$intent.IntendedState.Port
        if ([string]$rule.Observed.Rule.Direction -cne 'Inbound' -or [string]$rule.Observed.Rule.Action -cne 'Allow' -or
            -not [bool]$rule.Observed.Rule.Enabled -or $portFilters.Count -ne 1 -or
            [string]$portFilters[0].Protocol -notin @([string]$intent.IntendedState.Protocol, '6', '17') -or
            @($portFilters[0].LocalPort | ForEach-Object { [string]$_ } | Where-Object { $_ -ceq $port }).Count -ne 1) {
            throw 'Completed requested-rule terminal state does not match its intended inbound allow rule.'
        }
    }
    foreach ($rule in @($baselineRules) + @($immediateRules) + @($forwardRules)) {
        if ([string]$rule.PolicyStore -cne $store -or [string]$rule.Name -cne $name -or
            [string]::IsNullOrWhiteSpace([string]$rule.InstanceID)) {
            throw 'Firewall preparation, immediate, or terminal evidence has a mismatched store, literal Name, or InstanceID.'
        }
    }
    return [pscustomobject]@{
        Action = $action; PolicyStore = $store; Name = $name; InstanceID = $instanceId
        BaselineRules = $baselineRules; ImmediateRules = $immediateRules; ForwardRules = $forwardRules
        Entry = $entry; Manifest = $Context.Manifest; TerminalEvent = [string]$terminal.Event
        Evidence = $baselineReference; StageRules = $stageRules; RemovalOperation = $removalOperation
        Mapping = if (-not [string]::IsNullOrWhiteSpace($instanceId)) {
            Get-LocalGpoAggregateFirewallInstanceMapping -Context $Context -PolicyStore $store -Name $name -OriginalInstanceID $instanceId
        } else { $null }
    }
}

function Get-LocalGpoFirewallRuleRecoveryCurrentSet {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Details)
    if ([string]::IsNullOrWhiteSpace([string]$Details.InstanceID)) {
        $rules = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $Details.PolicyStore -Name $Details.Name)
    } else {
        $observation = Get-LocalGpoFirewallRuleObservation -PolicyStore $Details.PolicyStore -Name $Details.Name -InstanceID $Details.InstanceID
        $rules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $observation -PolicyStore $Details.PolicyStore `
            -Name $Details.Name -InstanceID $Details.InstanceID -Description 'Current firewall rule state')
        if ([string]$observation.Status -eq 'Captured' -and $null -ne $Details.Mapping) {
            $mappedObservation = Get-LocalGpoFirewallRuleObservation -PolicyStore $Details.PolicyStore -Name $Details.Name `
                -InstanceID ([string]$Details.Mapping.RecreatedInstanceID)
            $mappedRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $mappedObservation -PolicyStore $Details.PolicyStore `
                -Name $Details.Name -InstanceID ([string]$Details.Mapping.RecreatedInstanceID) -Description 'Mapped recreated firewall rule state')
            if ($mappedRules.Count -gt 0) { return @($rules) + @($mappedRules) }
        }
        if ([string]$observation.Status -eq 'Absent' -and $null -ne $Details.Mapping) {
            $mappedObservation = Get-LocalGpoFirewallRuleObservation -PolicyStore $Details.PolicyStore -Name $Details.Name `
                -InstanceID ([string]$Details.Mapping.RecreatedInstanceID)
            $mappedRules = @(ConvertTo-LocalGpoFirewallRecoveryObservationSet -Observation $mappedObservation -PolicyStore $Details.PolicyStore `
                -Name $Details.Name -InstanceID ([string]$Details.Mapping.RecreatedInstanceID) -Description 'Mapped recreated firewall rule state')
            if ($mappedRules.Count -eq 1) { return $mappedRules }
        }
        if ([string]$observation.Status -eq 'Absent') {
            $sameNameRules = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $Details.PolicyStore -Name $Details.Name)
            $ownedStateMatches = New-Object 'System.Collections.Generic.List[object]'
            foreach ($candidate in $sameNameRules) {
                $matchesOwnedState = $false
                foreach ($expected in @($Details.ImmediateRules) + @($Details.ForwardRules)) {
                    if ([string]$expected.Status -eq 'Captured' -and
                        (Compare-LocalGpoFirewallRuleObservation -Expected $expected -Actual $candidate -IgnoreInstanceID).Equal) {
                        $matchesOwnedState = $true
                        break
                    }
                }
                if ($matchesOwnedState) { $ownedStateMatches.Add($candidate) }
            }
            if ($null -eq $Details.Mapping -and $ownedStateMatches.Count -gt 0) { $rules = $ownedStateMatches.ToArray() }
            elseif ($null -ne $Details.Mapping -and $ownedStateMatches.Count -gt 0) {
                $unmappedMatches = @($ownedStateMatches.ToArray() | Where-Object { [string]$_.InstanceID -cne [string]$Details.Mapping.RecreatedInstanceID })
                if ($unmappedMatches.Count -gt 0) { $rules = $unmappedMatches }
            }
        }
    }
    return $rules
}

function Test-LocalGpoFirewallRecoveryLiveSetCanResume {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Details, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Current)
    $mappedInstanceId = ''
    if (-not [string]::IsNullOrWhiteSpace([string]$Details.InstanceID)) {
        $mapping = Get-LocalGpoAggregateFirewallInstanceMapping -Context $Context -PolicyStore $Details.PolicyStore `
            -Name $Details.Name -OriginalInstanceID $Details.InstanceID
        if ($null -ne $mapping) { $mappedInstanceId = [string]$mapping.RecreatedInstanceID }
    }
    $allowForwardCurrent = $Current.Count -eq 1 -and [string]$Details.Action -eq 'Allow' -and
        $Details.ForwardRules.Count -eq 1 -and [string]$Current[0].InstanceID -ceq [string]$Details.ForwardRules[0].InstanceID
    $authorizedCurrent = $Current.Count -eq 1 -and (
        ([string]$Current[0].InstanceID -ceq [string]$Details.InstanceID -or
         (-not [string]::IsNullOrWhiteSpace($mappedInstanceId) -and [string]$Current[0].InstanceID -ceq $mappedInstanceId) -or
         $allowForwardCurrent)
    )
    if ($Current.Count -eq 0 -and $Details.ForwardRules.Count -eq 0) { return $true }
    if ($authorizedCurrent -and (Test-LocalGpoFirewallRuleObservationSetEqual -Left $Current -Right @($Details.ImmediateRules) -IgnoreInstanceID)) { return $true }
    if ($authorizedCurrent -and (Test-LocalGpoFirewallRuleObservationSetEqual -Left $Current -Right @($Details.ForwardRules) -IgnoreInstanceID)) { return $true }
    if ([string]$Details.Action -eq 'Disable' -and $Current.Count -eq 1 -and $Details.ImmediateRules.Count -eq 1 -and $Details.ForwardRules.Count -eq 1) {
        if (-not [string]::IsNullOrWhiteSpace($mappedInstanceId) -and [string]$Current[0].InstanceID -ceq $mappedInstanceId -and
            ((Compare-LocalGpoFirewallRuleObservation -Expected $Details.ImmediateRules[0] -Actual $Current[0] -IgnoreInstanceID).Equal -or
             (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ForwardRules[0] -Actual $Current[0] -IgnoreInstanceID).Equal)) { return $true }
        if (-not [string]::IsNullOrWhiteSpace($mappedInstanceId) -and [string]$Current[0].InstanceID -ceq $mappedInstanceId) {
            $logicalCurrent = ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $Current[0] -InstanceID $Details.InstanceID
            return Test-LocalGpoFirewallRuleCanResumeToPrior -Current $logicalCurrent -Prior $Details.ImmediateRules[0] -Forward $Details.ForwardRules[0]
        }
        return Test-LocalGpoFirewallRuleCanResumeToPrior -Current $Current[0] -Prior $Details.ImmediateRules[0] -Forward $Details.ForwardRules[0]
    }
    if ([string]$Details.Action -eq 'Allow' -and $Current.Count -eq 1 -and $Details.ForwardRules.Count -eq 1 -and
        [string]$Current[0].InstanceID -ceq [string]$Details.ForwardRules[0].InstanceID) {
        if ($Details.ImmediateRules.Count -gt 1) {
            return (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ForwardRules[0] -Actual $Current[0] -IgnoreInstanceID).Equal
        }
        if ($Details.ImmediateRules.Count -ne 1) { return $false }
        return Test-LocalGpoFirewallRuleCanResumeToPrior -Current $Current[0] -Prior $Details.ImmediateRules[0] -Forward $Details.ForwardRules[0]
    }
    if ([string]$Details.Action -eq 'Remove' -and $null -ne $Details.Mapping -and $Current.Count -eq 1 -and
        [string]$Current[0].InstanceID -ceq [string]$Details.Mapping.RecreatedInstanceID -and $Details.ImmediateRules.Count -eq 1) {
        $logicalCurrent = ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $Current[0] -InstanceID $Details.InstanceID
        $logicalCreation = ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $Details.Mapping.CreationObservation -InstanceID $Details.InstanceID
        return Test-LocalGpoFirewallRuleCanResumeToPrior -Current $logicalCurrent -Prior $Details.ImmediateRules[0] -Forward $logicalCreation
    }
    return $false
}

function Get-LocalGpoFirewallRuleRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)
    $details = Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect
    $current = @(Get-LocalGpoFirewallRuleRecoveryCurrentSet -Details $details)
    $ownedInstance = $current.Count -eq 1 -and (
        [string]$current[0].InstanceID -ceq [string]$details.InstanceID -or
        ($null -ne $details.Mapping -and [string]$current[0].InstanceID -ceq [string]$details.Mapping.RecreatedInstanceID)
    )
    if (($ownedInstance -or [string]::IsNullOrWhiteSpace([string]$details.InstanceID)) -and
        (Test-LocalGpoFirewallRuleObservationSetEqual -Left $current -Right @($details.ImmediateRules) -IgnoreInstanceID)) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The exact firewall resource already matches the mutation immediate prior state.'; Observation = $current }
    }
    if (Test-LocalGpoFirewallRecoveryLiveSetCanResume -Context $Context -Details $details -Current $current) {
        return [pscustomobject]@{ Status = 'Ready'; Reason = 'The literal firewall resource matches its recorded forward state or a resumable partial restore.'; Observation = $current }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Current firewall state diverges from both the validated immediate prior state and the journaled terminal state.'; Observation = $current }
}

function Get-LocalGpoFirewallRecoveryRawRule {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PolicyStore, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$InstanceID)
    $escapedName = [System.Management.Automation.WildcardPattern]::Escape($Name)
    $rules = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Name $escapedName -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $Name, [StringComparison]::Ordinal) -and
        [string]::Equals([string]$_.InstanceID, $InstanceID, [StringComparison]::Ordinal)
    })
    if ($rules.Count -ne 1) { throw 'The exact firewall rule could not be selected by writable store, literal Name, and InstanceID.' }
    return $rules[0]
}

function New-LocalGpoFirewallRuleForRecovery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Desired,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        $Context,
        $Effect
    )

    $desired = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $Desired -ForCreate
    $command = Get-Command -Name 'New-NetFirewallRule' -ErrorAction Stop
    $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desired.Observed.Rule -Command $command `
        -Description 'New-NetFirewallRule' -IncludeName
    $arguments.PolicyStore = $PolicyStore
    $arguments.Name = $Name
    $created = New-NetFirewallRule @arguments -ErrorAction Stop
    $createdId = [string]$created.InstanceID
    if ([string]::IsNullOrWhiteSpace($createdId)) { throw 'New-NetFirewallRule returned no stable InstanceID for the restored literal Name.' }
    $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $PolicyStore -Name $Name -InstanceID $createdId
    if ($null -ne $Context -or $null -ne $Effect) {
        if ($null -eq $Context -or $null -eq $Effect) { throw 'Firewall InstanceID mapping requires both recovery context and owning effect.' }
        $entry = $Effect.Intent.Entry
        $shouldPersistInstanceMapping = [string]$Effect.Type -ceq 'FirewallRule' -and
            [string]$Effect.Intent.IntendedState.Action -ceq 'Remove'
        if (-not $shouldPersistInstanceMapping -and [string]$Effect.Type -ceq 'FirewallRpcTransformation' -and
            -not [string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId)) {
            $rpcGeneratedNames = @([string]$Effect.Intent.IntendedState.RpcRuleName, [string]$Effect.Intent.IntendedState.ResidualRuleName)
            $sharedExactEffects = @($Context.Effects | Where-Object {
                [string]$_.EffectId -cne [string]$Effect.EffectId -and [string]$_.Type -ceq 'FirewallRule' -and
                (
                    ([string]$_.Intent.Entry.Store -ceq [string]$entry.Store -and
                     [string]$_.Intent.Entry.ResourceName -ceq [string]$entry.ResourceName -and
                     [string]$_.Intent.Entry.ResourceInstanceId -ceq [string]$entry.ResourceInstanceId) -or
                    ([string]$_.Intent.Entry.Store -ceq 'localhost' -and [string]$_.Intent.Entry.ResourceName -cin $rpcGeneratedNames)
                )
            })
            $shouldPersistInstanceMapping = $sharedExactEffects.Count -gt 0
        }
        if ($shouldPersistInstanceMapping -and -not [string]::IsNullOrWhiteSpace([string]$entry.ResourceInstanceId) -and
            [string]$entry.Store -ceq $PolicyStore -and [string]$entry.ResourceName -ceq $Name) {
            $creationObservation = Get-LocalGpoFirewallRuleObservation -PolicyStore $PolicyStore -Name $Name -InstanceID $createdId
            if ([string]$creationObservation.Status -cne 'Captured') { throw 'The created firewall rule has no complete initial observation for retry tracking.' }
            $null = Set-LocalGpoAggregateFirewallInstanceMapping -Context $Context -Effect $Effect `
                -DesiredObservation $desired -CreationObservation $creationObservation
        }
    }
    $stages = New-Object 'System.Collections.Generic.List[string]'
    $stages.Add('CreateRule')
    Set-LocalGpoFirewallRuleFilters -Rule $raw -DesiredObservation $desired -CompletedStages $stages
    return $createdId
}

function Restore-LocalGpoFirewallRuleState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect
    $before = @(Get-LocalGpoFirewallRuleRecoveryCurrentSet -Details $details)
    $ownedInstance = $before.Count -eq 1 -and (
        [string]$before[0].InstanceID -ceq [string]$details.InstanceID -or
        ($null -ne $details.Mapping -and [string]$before[0].InstanceID -ceq [string]$details.Mapping.RecreatedInstanceID)
    )
    if (($ownedInstance -or [string]::IsNullOrWhiteSpace([string]$details.InstanceID)) -and
        (Test-LocalGpoFirewallRuleObservationSetEqual -Left $before -Right @($details.ImmediateRules) -IgnoreInstanceID)) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Firewall state already matches the immediate prior rule state.'; Observation = $before }
    }
    if (-not (Test-LocalGpoFirewallRecoveryLiveSetCanResume -Context $Context -Details $details -Current $before)) {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Firewall state changed after recovery planning; no firewall write was made.'; Observation = $before }
    }

    $priorRules = @($details.ImmediateRules)
    $completed = New-Object 'System.Collections.Generic.List[string]'
    $failure = $null
    try {
        if ([string]::IsNullOrWhiteSpace([string]$details.InstanceID)) {
            $currentById = @{}
            foreach ($rule in $before) { $currentById[[string]$rule.InstanceID] = $rule }
            $usedCurrentIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            $assignments = New-Object 'System.Collections.Generic.List[object]'
            foreach ($desired in $priorRules) {
                $candidate = $null
                if ($currentById.ContainsKey([string]$desired.InstanceID) -and $usedCurrentIds.Add([string]$desired.InstanceID)) {
                    $candidate = $currentById[[string]$desired.InstanceID]
                } else {
                    $semanticMatches = @($before | Where-Object {
                        -not $usedCurrentIds.Contains([string]$_.InstanceID) -and
                        (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $_ -IgnoreInstanceID).Equal
                    })
                    if ($semanticMatches.Count -eq 1) {
                        $candidate = $semanticMatches[0]
                        $null = $usedCurrentIds.Add([string]$candidate.InstanceID)
                    } else {
                        $forwardCandidates = @($details.ForwardRules | Where-Object {
                            $beforeRule = $_
                            @($before | Where-Object { [string]$_.InstanceID -ceq [string]$beforeRule.InstanceID -and -not $usedCurrentIds.Contains([string]$_.InstanceID) }).Count -eq 1
                        })
                        $availableCurrent = @($before | Where-Object { -not $usedCurrentIds.Contains([string]$_.InstanceID) })
                        if ($availableCurrent.Count -gt 0) {
                            $candidate = $availableCurrent[0]
                            $null = $usedCurrentIds.Add([string]$candidate.InstanceID)
                        }
                    }
                }
                $assignments.Add([pscustomobject]@{ Desired = $desired; Current = $candidate })
            }

            # Preflight every desired rule, current object, and command before the first write.
            foreach ($assignment in $assignments) {
                if ($null -eq $assignment.Current) {
                    $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $assignment.Desired -ForCreate
                } else {
                    $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $assignment.Desired
                    Assert-LocalGpoFirewallRecoveryOwner -Owner $assignment.Current.Ownership -Description 'Current firewall rule selected for collection restore'
                    $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule (Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $assignment.Current.InstanceID) -RequireWritableParameters
                }
            }
            foreach ($rule in $before) {
                if (-not $usedCurrentIds.Contains([string]$rule.InstanceID)) {
                    Assert-LocalGpoFirewallRecoveryOwner -Owner $rule.Ownership -Description 'Current firewall rule selected for removal'
                }
            }
            if (@($before | Where-Object { -not $usedCurrentIds.Contains([string]$_.InstanceID) }).Count -gt 0) {
                $removeCommand = Get-Command -Name 'Remove-NetFirewallRule' -ErrorAction Stop
                if (-not $removeCommand.Parameters.ContainsKey('InputObject')) { throw 'Remove-NetFirewallRule cannot target exact rule objects; no firewall change was made.' }
            }

            foreach ($assignment in $assignments) {
                if ($null -eq $assignment.Current) {
                    $null = New-LocalGpoFirewallRuleForRecovery -Desired $assignment.Desired -PolicyStore $details.PolicyStore `
                        -Name $details.Name -Context $Context -Effect $Effect
                    $completed.Add('CreateRule')
                    continue
                }
                $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $assignment.Current.InstanceID
                $desiredWritable = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $assignment.Desired
                $setCommand = Get-Command -Name 'Set-NetFirewallRule' -ErrorAction Stop
                $setArguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desiredWritable.Observed.Rule -Command $setCommand -Description 'Set-NetFirewallRule'
                $setArguments.InputObject = $raw
                Set-NetFirewallRule @setArguments -ErrorAction Stop | Out-Null
                $completed.Add('Set:Rule')
                Set-LocalGpoFirewallRuleFilters -Rule $raw -DesiredObservation $desiredWritable -CompletedStages $completed
            }
            foreach ($rule in $before) {
                if ($usedCurrentIds.Contains([string]$rule.InstanceID)) { continue }
                $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $rule.InstanceID
                Remove-NetFirewallRule -InputObject $raw -ErrorAction Stop
                $completed.Add('RemoveRule')
            }
        } elseif ($priorRules.Count -eq 0) {
            $current = @($before | Where-Object { [string]$_.InstanceID -ceq [string]$details.InstanceID })
            if ($current.Count -gt 0) {
                $null = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Context.Manifest -Evidence $details.Evidence `
                    -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $details.InstanceID -AllowAbsent
                $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $details.InstanceID
                Assert-LocalGpoFirewallRecoveryOwner -Owner $current[0].Ownership -Description 'Introduced firewall exception selected for removal'
                Remove-NetFirewallRule -InputObject $raw -ErrorAction Stop
                $completed.Add('RemoveRule')
            }
        } else {
            if ($priorRules.Count -ne 1) { throw 'An exact firewall effect has ambiguous prior rule evidence.' }
            $desired = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $priorRules[0]
            $exactCurrent = @($before | Where-Object { [string]$_.InstanceID -ceq [string]$details.InstanceID })
            if ($exactCurrent.Count -eq 1) {
                Assert-LocalGpoFirewallRecoveryOwner -Owner $exactCurrent[0].Ownership -Description 'Current exact firewall rule selected for restore'
                $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $details.InstanceID
                $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $raw -RequireWritableParameters
                $setCommand = Get-Command -Name 'Set-NetFirewallRule' -ErrorAction Stop
                $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desired.Observed.Rule -Command $setCommand -Description 'Set-NetFirewallRule'
                $arguments.InputObject = $raw
                Set-NetFirewallRule @arguments -ErrorAction Stop | Out-Null
                $completed.Add('Set:Rule')
                Set-LocalGpoFirewallRuleFilters -Rule $raw -DesiredObservation $desired -CompletedStages $completed
            } elseif ($before.Count -eq 1 -and [string]$before[0].Status -eq 'Captured') {
                $null = Set-LocalGpoFirewallRpcRuleExact -ExpectedCurrentObservation $before[0] -DesiredObservation $desired
                $completed.Add('Set:Rule')
            } else {
                $null = New-LocalGpoFirewallRuleForRecovery -Desired $desired -PolicyStore $details.PolicyStore `
                    -Name $details.Name -Context $Context -Effect $Effect
                $completed.Add('CreateRule')
            }
        }
    } catch { $failure = $_.Exception.Message }

    $after = @()
    try { $after = @(Get-LocalGpoFirewallRuleRecoveryCurrentSet -Details $details) }
    catch { if ([string]::IsNullOrWhiteSpace($failure)) { $failure = $_.Exception.Message } else { $failure += '; post-restore observation failed: ' + $_.Exception.Message } }
    $verified = if ([string]::IsNullOrWhiteSpace([string]$details.InstanceID)) {
        Test-LocalGpoFirewallRuleObservationSetEqual -Left $after -Right $priorRules -IgnoreInstanceID
    } elseif ($priorRules.Count -eq 0) {
        @($after | Where-Object { [string]$_.InstanceID -ceq [string]$details.InstanceID }).Count -eq 0
    } else {
        Test-LocalGpoFirewallRuleObservationSetEqual -Left $after -Right $priorRules -IgnoreInstanceID
    }
    if ($verified) {
        return [pscustomobject]@{
            Status = 'Restored'; Reason = if ([string]::IsNullOrWhiteSpace($failure)) { 'Firewall rule state was restored and verified across all seven filter sets.' } else { "Firewall setter reported '$failure', but captured prior state was observed." }
            Observation = [pscustomobject]@{ Before = $before; After = $after; Prior = $priorRules; CompletedStages = $completed.ToArray() }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($failure)) {
        return [pscustomobject]@{ Status = 'Partial'; Reason = "Firewall recovery did not reach the captured immediate prior state: $failure"; Observation = [pscustomobject]@{ Before = $before; After = $after; Prior = $priorRules; CompletedStages = $completed.ToArray() } }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Firewall post-write state does not match the captured immediate prior rule collection.'; Observation = [pscustomobject]@{ Before = $before; After = $after; Prior = $priorRules; CompletedStages = $completed.ToArray() } }
}

function Test-LocalGpoFirewallRuleStateRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)
    $details = Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect
    $current = @(Get-LocalGpoFirewallRuleRecoveryCurrentSet -Details $details)
    if ([string]::IsNullOrWhiteSpace([string]$details.InstanceID)) {
        if (Test-LocalGpoFirewallRuleObservationSetEqual -Left $current -Right @($details.ImmediateRules) -IgnoreInstanceID) {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'The complete literal-name firewall collection matches the immediate prior state.'; Observation = $current }
        }
    } elseif (Test-LocalGpoFirewallRuleObservationSetEqual -Left $current -Right @($details.ImmediateRules) -IgnoreInstanceID) {
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'The exact firewall rule matches the immediate prior state across all seven filter sets.'; Observation = $current }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Fresh firewall state does not match the immediate prior state.'; Observation = $current }
}

function Get-LocalGpoFirewallRuleAggregateResourceState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Evidence)
    return Get-LocalGpoFirewallRpcAggregateResourceState -Context $Context -Effect $Effect -Evidence $Evidence
}

function ConvertTo-LocalGpoFirewallRpcRuleSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Observation,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Description,
        [switch]$AllowAbsent
    )

    if ([string]$Observation.ResourceType -cne 'FirewallRule' -or
        [string]$Observation.PolicyStore -cne $PolicyStore -or
        [string]$Observation.Name -cne $Name -or
        [string]$Observation.Status -notin @('Captured', 'Absent')) {
        throw "$Description does not identify the exact RPC firewall resource '$PolicyStore/$Name'."
    }
    if ([string]$Observation.Status -eq 'Absent') {
        if (-not $AllowAbsent -or $null -ne $Observation.Observed) { throw "$Description contains an unauthorized absent RPC firewall resource." }
        return @()
    }
    if ($null -eq $Observation.Observed) { throw "$Description has no captured firewall rules." }

    $members = if ($null -ne $Observation.Observed.PSObject.Properties['Rules']) { @($Observation.Observed.Rules) } else { @($Observation) }
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($member in $members) {
        if ($null -eq $member) { throw "$Description contains an empty rule record." }
        $memberObservation = $member
        if ($null -ne $member.PSObject.Properties['Rule'] -and $null -eq $member.PSObject.Properties['ResourceType']) {
            $memberInstanceId = [string]$member.Rule.InstanceID
            $memberObservation = [pscustomobject]@{
                ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $memberInstanceId
                Status = 'Captured'; ObservedAtUtc = [string]$Observation.ObservedAtUtc
                Ownership = [pscustomobject]@{
                    PolicyStoreSource = [string]$member.Rule.PolicyStoreSource
                    PolicyStoreSourceType = [string]$member.Rule.PolicyStoreSourceType
                }
                Observed = $member
            }
        }
        $normalized = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $memberObservation
        if ([string]$normalized.Status -cne 'Captured' -or [string]$normalized.PolicyStore -cne $PolicyStore -or
            [string]$normalized.Name -cne $Name -or [string]::IsNullOrWhiteSpace([string]$normalized.InstanceID) -or
            -not $ids.Add([string]$normalized.InstanceID)) {
            throw "$Description contains a duplicate or mismatched firewall Name/InstanceID record."
        }
        Assert-LocalGpoFirewallRecoveryOwner -Owner $normalized.Ownership -Description $Description
        $rules.Add($normalized)
    }
    if ($rules.Count -eq 0) { throw "$Description is marked captured but has no rules." }
    return $rules.ToArray()
}

function New-LocalGpoFirewallRpcExpectedGeneratedRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Source,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Protocol,
        [Parameter(Mandatory = $true)][object[]]$LocalPorts,
        [switch]$RestrictRemoteAddress
    )

    $expected = Copy-LocalGpoFirewallRecoveryValue -Value $Source
    $expected.PolicyStore = 'localhost'
    $expected.Name = $Name
    $expected.InstanceID = 'expected-rpc-rule'
    $expected.Observed.Identity = "FirewallRule:localhost:${Name}:expected-rpc-rule"
    $expected.Observed.Rule.Name = $Name
    $expected.Observed.Rule.InstanceID = 'expected-rpc-rule'
    $expected.Observed.PortFilter[0].Protocol = $Protocol
    $expected.Observed.PortFilter[0].LocalPort = @($LocalPorts | ForEach-Object { [string]$_ })
    if ($RestrictRemoteAddress) { $expected.Observed.AddressFilter[0].RemoteAddress = @('LocalSubnet') }
    return $expected
}

function Test-LocalGpoFirewallRpcProtocolEquivalent {
    [CmdletBinding()]
    param([AllowNull()][string]$Expected, [AllowNull()][string]$Actual)

    $expectedProtocol = [string]$Expected
    $actualProtocol = [string]$Actual
    if ($expectedProtocol -in @('6', 'TCP') -and $actualProtocol -in @('6', 'TCP')) { return $true }
    if ($expectedProtocol -in @('Any', '-1', '256') -and $actualProtocol -in @('Any', '-1', '256')) { return $true }
    if ($expectedProtocol -in @('17', 'UDP') -and $actualProtocol -in @('17', 'UDP')) { return $true }
    return [string]::Equals($expectedProtocol, $actualProtocol, [StringComparison]::OrdinalIgnoreCase)
}

function Test-LocalGpoFirewallRpcGeneratedRuleEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Expected, [Parameter(Mandatory = $true)]$Actual)

    try {
        $expectedState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Expected
        $actualState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Actual
        if ([string]$expectedState.Name -cne [string]$actualState.Name -or
            @($expectedState.Observed.PortFilter).Count -ne 1 -or @($actualState.Observed.PortFilter).Count -ne 1 -or
            -not (Test-LocalGpoFirewallRpcProtocolEquivalent -Expected ([string]$expectedState.Observed.PortFilter[0].Protocol) -Actual ([string]$actualState.Observed.PortFilter[0].Protocol))) {
            return $false
        }
        $expectedState.Observed.PortFilter[0].Protocol = [string]$actualState.Observed.PortFilter[0].Protocol
        return (Compare-LocalGpoFirewallRuleObservation -Expected $expectedState -Actual $actualState -IgnoreInstanceID).Equal
    } catch { return $false }
}

function Get-LocalGpoFirewallRpcRecoveryDetails {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $intent = $Effect.Intent
    $entry = $intent.Entry
    $store = [string]$entry.Store
    $name = [string]$entry.ResourceName
    $instanceId = [string]$entry.ResourceInstanceId
    if ([string]$Effect.Type -cne 'FirewallRpcTransformation' -or
        [string]$Effect.OperationName -cne 'Mitigate ZeroLogon' -or
        [string]$intent.OperationName -cne 'Mitigate ZeroLogon' -or
        [string]$entry.Type -cne 'FirewallRpcTransformation' -or
        $store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or
        [string]::IsNullOrWhiteSpace($instanceId) -or
        [string]$entry.Identity -cne "FirewallRpcTransformation:${store}:${name}:${instanceId}") {
        throw 'RPC recovery is limited to an exact writable store, literal Name, and source InstanceID.'
    }
    $names = Get-LocalGpoFirewallRpcTransformNames -PolicyStore $store -Name $name -InstanceID $instanceId
    $entrySegment = ConvertTo-LocalGpoFirewallEntrySegment -Value ("${store}|${name}|${instanceId}")
    if ([string]$entry.EntryId -cne ('Firewall.ZeroLogon.Rule.' + $entrySegment)) {
        throw 'RPC recovery entry identity is not the deterministic package-owned ZeroLogon mutation.'
    }
    Assert-LocalGpoFirewallRpcTransformationIntent -OperationName ([string]$Effect.OperationName) -Definition $entry -IntendedState $intent.IntendedState

    $expectedSources = @(
        (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore $store -Match @{ Name = $name; InstanceID = $instanceId }),
        (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore 'localhost' -Match @{ Name = [string]$names.RpcRuleName; AllowAbsent = $true }),
        (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore 'localhost' -Match @{ Name = [string]$names.ResidualRuleName; AllowAbsent = $true })
    )
    $definition = New-LocalGpoMutationDefinition -EntryId ([string]$entry.EntryId) -Identity ([string]$entry.Identity) `
        -Type FirewallRpcTransformation -Store $store -PriorStateSources $expectedSources -ResourceName $name `
        -ResourceInstanceId $instanceId -FirewallControlled
    $references = @($intent.PriorStateReferences)
    $stageReferences = @($references | Where-Object { [string]$_.SelectorType -ceq 'FirewallStageInventory' })
    if ($references.Count -ne 3 -or $stageReferences.Count -ne 0) {
        throw 'RPC recovery requires exactly three preparation references and has no applicable operation-stage inventory.'
    }
    $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Context.Manifest -Definition $definition)
    if ($expectedReferences.Count -ne 3 -or
        (ConvertTo-Json -InputObject $references -Compress -Depth 32) -cne
        (ConvertTo-Json -InputObject $expectedReferences -Compress -Depth 32)) {
        throw 'RPC preparation evidence does not match the hash-verified source, generated RPC, and residual inventory selectors.'
    }

    $baselineSource = Get-LocalGpoFirewallEvidenceSingleRule -Manifest $Context.Manifest -Evidence $expectedReferences[0] `
        -PolicyStore $store -Name $name -InstanceID $instanceId
    $baselineRpc = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Context.Manifest -Evidence $expectedReferences[1] `
        -PolicyStore 'localhost' -Name ([string]$names.RpcRuleName) -InstanceID '' -AllowAbsent
    $baselineResidual = Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Context.Manifest -Evidence $expectedReferences[2] `
        -PolicyStore 'localhost' -Name ([string]$names.ResidualRuleName) -InstanceID '' -AllowAbsent
    if (-not (Test-LocalGpoFirewallRpcRuleObservation -Observation $baselineSource)) {
        throw 'Hash-verified preparation evidence does not contain the selected inbound Allow RPC source rule.'
    }

    $immediate = $intent.ImmediatePriorState
    if ([string]$immediate.ResourceType -cne 'FirewallRpcTransformation' -or
        [string]$immediate.PolicyStore -cne $store -or [string]$immediate.Name -cne $name -or
        [string]$immediate.InstanceID -cne $instanceId -or [string]$immediate.Status -cne 'Captured' -or
        [string]::IsNullOrWhiteSpace([string]$immediate.ObservedAtUtc) -or $null -eq $immediate.Observed) {
        throw 'RPC immediate prior evidence does not match the exact captured source identity.'
    }
    $immediateOriginal = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $immediate.Observed.Original `
        -PolicyStore $store -Name $name -Description 'RPC immediate original rule')
    if ($immediateOriginal.Count -ne 1 -or [string]$immediateOriginal[0].InstanceID -cne $instanceId -or
        -not (Test-LocalGpoFirewallRpcRuleObservation -Observation $immediateOriginal[0])) {
        throw 'RPC immediate prior evidence has no unique captured inbound Allow RPC source.'
    }
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if (@($immediateOriginal[0].Observed.$filterName).Count -ne 1) {
            throw "RPC immediate source has unsupported $filterName cardinality; automatic recovery would drop captured filters."
        }
    }
    $immediateRpc = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $immediate.Observed.RpcRule -PolicyStore 'localhost' `
        -Name ([string]$names.RpcRuleName) -Description 'RPC immediate generated-rule collection' -AllowAbsent)
    $immediateResidual = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $immediate.Observed.ResidualRule -PolicyStore 'localhost' `
        -Name ([string]$names.ResidualRuleName) -Description 'RPC immediate residual-rule collection' -AllowAbsent)

    $terminal = $Effect.Terminal
    if ($null -eq $terminal -or [string]$terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed') -or
        $null -eq $terminal.ObservedState) {
        throw 'RPC transformation has no complete supported terminal observation.'
    }
    $forward = $terminal.ObservedState
    if ([string]$forward.ResourceType -cne 'FirewallRpcTransformation' -or
        [string]$forward.PolicyStore -cne $store -or [string]$forward.Name -cne $name -or
        [string]$forward.InstanceID -cne $instanceId -or [string]$forward.Status -cne 'Captured' -or
        $null -eq $forward.Observed) {
        throw 'RPC terminal evidence does not match its exact source identity.'
    }
    $forwardOriginal = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $forward.Observed.Original `
        -PolicyStore $store -Name $name -Description 'RPC terminal original rule' -AllowAbsent)
    if ($forwardOriginal.Count -gt 1 -or ($forwardOriginal.Count -eq 1 -and [string]$forwardOriginal[0].InstanceID -cne $instanceId)) {
        throw 'RPC terminal evidence contains an ambiguous or mismatched original source rule.'
    }
    $forwardRpc = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $forward.Observed.RpcRule -PolicyStore 'localhost' `
        -Name ([string]$names.RpcRuleName) -Description 'RPC terminal generated-rule collection' -AllowAbsent)
    $forwardResidual = @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $forward.Observed.ResidualRule -PolicyStore 'localhost' `
        -Name ([string]$names.ResidualRuleName) -Description 'RPC terminal residual-rule collection' -AllowAbsent)

    $source = $immediateOriginal[0]
    $sourcePort = @($source.Observed.PortFilter)[0]
    $rpcExpected = New-LocalGpoFirewallRpcExpectedGeneratedRule -Source $source -Name ([string]$names.RpcRuleName) `
        -Protocol 'TCP' -LocalPorts @('RPC') -RestrictRemoteAddress
    $otherPorts = @($sourcePort.LocalPort | Where-Object { [string]$_ -ine 'RPC' } | ForEach-Object { [string]$_ })
    $residualExpected = @()
    if ($otherPorts.Count -gt 0) {
        $residualExpected = @(New-LocalGpoFirewallRpcExpectedGeneratedRule -Source $source -Name ([string]$names.ResidualRuleName) `
            -Protocol ([string]$sourcePort.Protocol) -LocalPorts $otherPorts)
    }
    if ([string]$terminal.Event -eq 'MutationCompleted') {
        Assert-LocalGpoFirewallRpcTransformationObservation -IntendedState $intent.IntendedState `
            -ImmediatePriorState $immediate -ObservedState $forward -RequireSuccess
        if ($forwardRpc.Count -ne 1 -or -not (Test-LocalGpoFirewallRpcGeneratedRuleEqual -Expected $rpcExpected -Actual $forwardRpc[0]) -or
            $forwardResidual.Count -ne $residualExpected.Count -or
            ($residualExpected.Count -eq 1 -and -not (Test-LocalGpoFirewallRpcGeneratedRuleEqual -Expected $residualExpected[0] -Actual $forwardResidual[0]))) {
            throw 'Completed RPC terminal state differs from the exact transformation of all seven writable filter sets.'
        }
    } else {
        if ($forwardOriginal.Count -eq 1 -and
            -not (Compare-LocalGpoFirewallRuleObservation -Expected $source -Actual $forwardOriginal[0]).Equal) {
            throw 'Partial RPC terminal original source contains fields outside the recorded transformation stages.'
        }
        foreach ($candidate in @($forwardRpc) + @($forwardResidual)) {
            $expectedRule = if ([string]$candidate.Name -ceq [string]$names.RpcRuleName) { $rpcExpected } else { $residualExpected }
            $knownPrior = if ([string]$candidate.Name -ceq [string]$names.RpcRuleName) { @($immediateRpc) } else { @($immediateResidual) }
            $expectedRules = @($expectedRule)
            $matchesGenerated = $false
            if ($expectedRules.Count -eq 1) {
                $matchesGenerated = Test-LocalGpoFirewallRpcGeneratedRuleEqual -Expected $expectedRules[0] -Actual $candidate
            }
            $matchesKnownStage = $matchesGenerated -or
                @($knownPrior | Where-Object { (Compare-LocalGpoFirewallRuleObservation -Expected $_ -Actual $candidate -IgnoreInstanceID).Equal }).Count -gt 0
            if (-not $matchesKnownStage) { throw 'Partial RPC terminal evidence contains an unrecognized generated-rule write.' }
        }
    }

    return [pscustomobject]@{
        PolicyStore = $store; Name = $name; InstanceID = $instanceId; Names = $names
        BaselineOriginal = $baselineSource; BaselineRpcRules = @($baselineRpc.Rules); BaselineResidualRules = @($baselineResidual.Rules)
        ImmediateOriginal = $immediateOriginal[0]; ImmediateRpcRules = $immediateRpc; ImmediateResidualRules = $immediateResidual
        ForwardOriginal = $forwardOriginal; ForwardRpcRules = $forwardRpc; ForwardResidualRules = $forwardResidual
        RpcExpected = $rpcExpected; ResidualExpected = $residualExpected; TerminalEvent = [string]$terminal.Event
        EvidenceReferences = $expectedReferences; Manifest = $Context.Manifest
    }
}

function Test-LocalGpoFirewallRpcPartialCreatedRule {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Current, [Parameter(Mandatory = $true)]$Desired)

    try {
        $currentState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Current
        $desiredState = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Desired
        if ((Compare-LocalGpoFirewallRuleObservation -Expected $desiredState -Actual $currentState -IgnoreInstanceID).Equal) { return $false }
        $currentRule = ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $currentState.Observed.Rule -Kind Rule
        $desiredRule = ConvertTo-LocalGpoFirewallWritablePropertySet -InputObject $desiredState.Observed.Rule -Kind Rule
        $currentRule.PSObject.Properties.Remove('InstanceID')
        $desiredRule.PSObject.Properties.Remove('InstanceID')
        if ((ConvertTo-Json -InputObject $currentRule -Compress -Depth 20) -cne (ConvertTo-Json -InputObject $desiredRule -Compress -Depth 20)) { return $false }

        $defaults = @{
            PortFilter = @{ Protocol = 'Any'; LocalPort = @('Any'); RemotePort = @('Any'); IcmpType = 'Any'; DynamicTarget = 'Any' }
            AddressFilter = @{ LocalAddress = @('Any'); RemoteAddress = @('Any'); RemoteDynamicKeywordAddresses = @() }
            ApplicationFilter = @{ Program = 'Any'; Package = 'Any'; PolicyAppId = 'Any' }
            ServiceFilter = @{ Service = 'Any' }
            InterfaceTypeFilter = @{ InterfaceType = @('Any') }
            InterfaceFilter = @{ InterfaceAlias = @('Any') }
            SecurityFilter = @{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any' }
        }
        foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
            if (@($currentState.Observed.$filterName).Count -ne 1 -or @($desiredState.Observed.$filterName).Count -ne 1) { return $false }
            foreach ($propertyName in @($script:LocalGpoFirewallFilterWritableProperties[$filterName])) {
                $currentValue = Get-LocalGpoFirewallRecoveryPropertyValue -InputObject $currentState.Observed.$filterName[0] -Name $propertyName
                $desiredValue = Get-LocalGpoFirewallRecoveryPropertyValue -InputObject $desiredState.Observed.$filterName[0] -Name $propertyName
                $defaultValue = $defaults[$filterName][$propertyName]
                $currentJson = ConvertTo-Json -InputObject $currentValue.Value -Compress -Depth 20
                $desiredJson = ConvertTo-Json -InputObject $desiredValue.Value -Compress -Depth 20
                $defaultJson = ConvertTo-Json -InputObject $defaultValue -Compress -Depth 20
                if ([string]$currentJson -cne [string]$desiredJson -and [string]$currentJson -cne [string]$defaultJson) {
                    Write-Verbose "Partial RPC rule differs at $filterName.$propertyName (current=$currentJson; prior=$desiredJson; default=$defaultJson)."
                    return $false
                }
            }
        }
        return $true
    } catch {
        Write-Verbose "Partial RPC rule comparison failed: $($_.Exception.Message)"
        return $false
    }
}

function Get-LocalGpoFirewallRpcCollectionRestorePlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Prior,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Forward,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Current
    )

    $usedCurrent = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $usedPrior = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $updates = New-Object 'System.Collections.Generic.List[object]'
    $removals = New-Object 'System.Collections.Generic.List[object]'
    $creates = New-Object 'System.Collections.Generic.List[object]'
    $conflict = $null

    foreach ($desired in $Prior) {
        $exact = @($Current | Where-Object { [string]$_.InstanceID -ceq [string]$desired.InstanceID -and -not $usedCurrent.Contains([string]$_.InstanceID) })
        $matches = @($exact | Where-Object { (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $_).Equal })
        if ($matches.Count -eq 0) {
            $matches = @($Current | Where-Object {
                -not $usedCurrent.Contains([string]$_.InstanceID) -and
                (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $_ -IgnoreInstanceID).Equal
            })
        }
        if ($matches.Count -gt 0) {
            $match = $matches[0]
            $null = $usedCurrent.Add([string]$match.InstanceID)
            $null = $usedPrior.Add([string]$desired.InstanceID)
        }
    }

    foreach ($currentRule in $Current) {
        $currentId = [string]$currentRule.InstanceID
        if ($usedCurrent.Contains($currentId)) { continue }
        $forwardMatches = @($Forward | Where-Object { [string]$_.InstanceID -ceq $currentId })
        if ($forwardMatches.Count -eq 1 -and
            (Compare-LocalGpoFirewallRuleObservation -Expected $forwardMatches[0] -Actual $currentRule).Equal) {
            Assert-LocalGpoFirewallRecoveryOwner -Owner $currentRule.Ownership -Description "Owned generated RPC rule '$PolicyStore/$Name/$currentId'"
            $candidateDesired = @($Prior | Where-Object {
                -not $usedPrior.Contains([string]$_.InstanceID) -and
                (Test-LocalGpoFirewallRuleCanResumeToPrior -Current $currentRule -Prior $_ -Forward $forwardMatches[0])
            })
            if ($candidateDesired.Count -gt 0) {
                $desired = $candidateDesired[0]
                $updates.Add([pscustomobject]@{ Current = $currentRule; Desired = $desired })
                $null = $usedPrior.Add([string]$desired.InstanceID)
            } else {
                $removals.Add($currentRule)
            }
            $null = $usedCurrent.Add($currentId)
            continue
        }

        $createdTarget = $null
        foreach ($desired in @($Prior | Where-Object { -not $usedPrior.Contains([string]$_.InstanceID) })) {
            if (Test-LocalGpoFirewallRpcPartialCreatedRule -Current $currentRule -Desired $desired) { $createdTarget = $desired; break }
        }
        if ($null -ne $createdTarget) {
            Assert-LocalGpoFirewallRecoveryOwner -Owner $currentRule.Ownership -Description "Partially restored RPC rule '$PolicyStore/$Name/$currentId'"
            $updates.Add([pscustomobject]@{ Current = $currentRule; Desired = $createdTarget })
            $null = $usedPrior.Add([string]$createdTarget.InstanceID)
            $null = $usedCurrent.Add($currentId)
            continue
        }
        $conflict = "Current firewall collection '$PolicyStore/$Name' contains a rule outside the immediate, terminal, or resumable restore states."
        break
    }

    if ($null -eq $conflict) {
        foreach ($desired in $Prior) {
            if (-not $usedPrior.Contains([string]$desired.InstanceID)) { $creates.Add($desired) }
        }
    }
    return [pscustomobject]@{
        Safe = [string]::IsNullOrWhiteSpace($conflict); Reason = $conflict; Prior = $Prior; Forward = $Forward; Current = $Current
        Updates = $updates.ToArray(); Removes = $removals.ToArray(); Creates = $creates.ToArray()
    }
}

function ConvertTo-LocalGpoFirewallRpcMappedCurrentSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$ForwardRules,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$CurrentRules
    )

    $logicalRules = New-Object 'System.Collections.Generic.List[object]'
    foreach ($current in $CurrentRules) {
        $mappings = @($Context.Progress.FirewallInstanceMappings | Where-Object {
            [string]$_.PolicyStore -ceq $PolicyStore -and [string]$_.Name -ceq $Name -and
            [string]$_.RecreatedInstanceID -ceq [string]$current.InstanceID
        })
        if ($mappings.Count -gt 1) { throw "Firewall RPC collection '$PolicyStore/$Name' has ambiguous recreated InstanceID mappings." }
        if ($mappings.Count -eq 0) { $logicalRules.Add($current); continue }

        $mapping = $mappings[0]
        $forward = @($ForwardRules | Where-Object { [string]$_.InstanceID -ceq [string]$mapping.OriginalInstanceID })
        if ($forward.Count -ne 1 -or
            -not (Compare-LocalGpoFirewallRuleObservation -Expected $forward[0] -Actual $mapping.DesiredObservation -IgnoreInstanceID).Equal) {
            $logicalRules.Add($current)
            continue
        }
        $logicalCurrent = ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $current -InstanceID ([string]$mapping.OriginalInstanceID)
        $logicalCreation = ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $mapping.CreationObservation -InstanceID ([string]$mapping.OriginalInstanceID)
        if (Test-LocalGpoFirewallRuleCanResumeToPrior -Current $logicalCurrent -Prior $forward[0] -Forward $logicalCreation) {
            $logicalRules.Add($logicalCurrent)
        } else {
            $logicalRules.Add($current)
        }
    }
    return $logicalRules.ToArray()
}

function Resolve-LocalGpoFirewallRpcMappedCurrentRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Observation
    )

    $mapping = Get-LocalGpoAggregateFirewallInstanceMapping -Context $Context -PolicyStore $PolicyStore -Name $Name `
        -OriginalInstanceID ([string]$Observation.InstanceID)
    if ($null -eq $mapping) { return $Observation }
    $current = Get-LocalGpoFirewallRuleObservation -PolicyStore $PolicyStore -Name $Name -InstanceID ([string]$mapping.RecreatedInstanceID)
    if ([string]$current.Status -cne 'Captured' -or
        -not (Compare-LocalGpoFirewallRuleObservation -Expected $Observation -Actual $current -IgnoreInstanceID).Equal) {
        throw "Mapped RPC firewall rule '$PolicyStore/$Name/$($mapping.RecreatedInstanceID)' changed after recovery planning."
    }
    return $current
}

function Get-LocalGpoFirewallRpcCurrentState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Details)

    $sourceSet = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore $Details.PolicyStore -Name $Details.Name)
    $sourceExact = @($sourceSet | Where-Object { [string]$_.InstanceID -ceq [string]$Details.InstanceID })
    if ($sourceExact.Count -gt 1) { throw 'The exact RPC source InstanceID is ambiguous in the writable firewall store.' }
    $sourceRestored = @($sourceSet | Where-Object { (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ImmediateOriginal -Actual $_ -IgnoreInstanceID).Equal })
    $sourcePartial = @($sourceSet | Where-Object {
        [string]$_.InstanceID -cne [string]$Details.InstanceID -and
        (Test-LocalGpoFirewallRpcPartialCreatedRule -Current $_ -Desired $Details.ImmediateOriginal)
    })
    $rpcCurrent = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore 'localhost' -Name ([string]$Details.Names.RpcRuleName))
    $residualCurrent = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore 'localhost' -Name ([string]$Details.Names.ResidualRuleName))
    $rpcLogicalCurrent = @(ConvertTo-LocalGpoFirewallRpcMappedCurrentSet -Context $Context -PolicyStore 'localhost' `
        -Name ([string]$Details.Names.RpcRuleName) -ForwardRules @($Details.ForwardRpcRules) -CurrentRules $rpcCurrent)
    $residualLogicalCurrent = @(ConvertTo-LocalGpoFirewallRpcMappedCurrentSet -Context $Context -PolicyStore 'localhost' `
        -Name ([string]$Details.Names.ResidualRuleName) -ForwardRules @($Details.ForwardResidualRules) -CurrentRules $residualCurrent)
    $rpcPlan = Get-LocalGpoFirewallRpcCollectionRestorePlan -PolicyStore 'localhost' -Name ([string]$Details.Names.RpcRuleName) `
        -Prior @($Details.ImmediateRpcRules) -Forward @($Details.ForwardRpcRules) -Current $rpcLogicalCurrent
    $residualPlan = Get-LocalGpoFirewallRpcCollectionRestorePlan -PolicyStore 'localhost' -Name ([string]$Details.Names.ResidualRuleName) `
        -Prior @($Details.ImmediateResidualRules) -Forward @($Details.ForwardResidualRules) -Current $residualLogicalCurrent
    $sourceReady = $sourceExact.Count -eq 1 -and
        (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ImmediateOriginal -Actual $sourceExact[0]).Equal
    if (-not $sourceReady -and ($sourceRestored.Count -gt 1 -or $sourcePartial.Count -gt 1 -or ($sourceRestored.Count -gt 0 -and $sourcePartial.Count -gt 0))) {
        $sourceReady = $false
    } elseif (-not $sourceReady -and $sourceExact.Count -eq 0 -and $sourceRestored.Count -eq 1) {
        $sourceReady = $true
    } elseif (-not $sourceReady -and $sourceExact.Count -eq 0 -and $sourceRestored.Count -eq 0) {
        $sourceReady = $true
    }
    $sourceConflict = $sourceExact.Count -eq 1 -and -not (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ImmediateOriginal -Actual $sourceExact[0]).Equal
    return [pscustomobject]@{
        SourceSet = $sourceSet; SourceExact = $sourceExact; SourceRestoredMatches = $sourceRestored
        SourcePartialMatches = $sourcePartial
        RpcCurrent = $rpcCurrent; ResidualCurrent = $residualCurrent; RpcPlan = $rpcPlan; ResidualPlan = $residualPlan
        SourceReady = $sourceReady; SourceConflict = $sourceConflict
        SourceAmbiguous = -not $sourceReady -and -not $sourceConflict
    }
}

function Test-LocalGpoFirewallRpcStateRestored {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Details, [Parameter(Mandatory = $true)]$Current)

    $sourceRestored = $Current.SourceExact.Count -eq 1 -and
        (Compare-LocalGpoFirewallRuleObservation -Expected $Details.ImmediateOriginal -Actual $Current.SourceExact[0] -IgnoreInstanceID).Equal
    if (-not $sourceRestored -and $Current.SourceExact.Count -eq 0 -and $Current.SourceRestoredMatches.Count -eq 1 -and $Current.SourcePartialMatches.Count -eq 0) { $sourceRestored = $true }
    $rpcRestored = Test-LocalGpoFirewallRuleObservationSetEqual -Left $Current.RpcCurrent -Right @($Details.ImmediateRpcRules) -IgnoreInstanceID
    $residualRestored = Test-LocalGpoFirewallRuleObservationSetEqual -Left $Current.ResidualCurrent -Right @($Details.ImmediateResidualRules) -IgnoreInstanceID
    return [bool]($sourceRestored -and $rpcRestored -and $residualRestored)
}

function Set-LocalGpoFirewallRpcRuleExact {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$ExpectedCurrentObservation, [Parameter(Mandatory = $true)]$DesiredObservation)

    $expected = ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $ExpectedCurrentObservation
    $desired = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $DesiredObservation
    $before = @(Get-LocalGpoFirewallRuleObservation -PolicyStore $expected.PolicyStore -Name $expected.Name -InstanceID $expected.InstanceID)
    if ($before.Count -ne 1 -or [string]$before[0].Status -ne 'Captured' -or
        -not (Compare-LocalGpoFirewallRuleObservation -Expected $expected -Actual $before[0]).Equal) {
        throw "RPC firewall rule '$($expected.PolicyStore)/$($expected.Name)/$($expected.InstanceID)' changed after recovery planning."
    }
    Assert-LocalGpoFirewallRecoveryOwner -Owner $before[0].Ownership -Description "RPC rule '$($expected.PolicyStore)/$($expected.Name)/$($expected.InstanceID)' selected for restore"
    $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $expected.PolicyStore -Name $expected.Name -InstanceID $expected.InstanceID
    $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $raw -RequireWritableParameters
    $setCommand = Get-Command -Name 'Set-NetFirewallRule' -ErrorAction Stop
    $arguments = Get-LocalGpoFirewallRuleMutationParameters -Properties $desired.Observed.Rule -Command $setCommand -Description 'Set-NetFirewallRule'
    $arguments.InputObject = $raw
    Set-NetFirewallRule @arguments -ErrorAction Stop | Out-Null
    $completed = New-Object 'System.Collections.Generic.List[string]'
    $completed.Add('Set:Rule')
    Set-LocalGpoFirewallRuleFilters -Rule $raw -DesiredObservation $desired -CompletedStages $completed
    $after = @(Get-LocalGpoFirewallRuleObservation -PolicyStore $expected.PolicyStore -Name $expected.Name -InstanceID $expected.InstanceID)
    $ignoreInstanceId = [string]$expected.InstanceID -cne [string]$desired.InstanceID
    if ($after.Count -ne 1 -or -not (Compare-LocalGpoFirewallRuleObservation -Expected $desired -Actual $after[0] -IgnoreInstanceID:$ignoreInstanceId).Equal) {
        throw "RPC firewall rule '$($expected.PolicyStore)/$($expected.Name)/$($expected.InstanceID)' did not verify after update."
    }
    return $after[0]
}

function Get-LocalGpoFirewallRpcRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallRpcRecoveryDetails -Context $Context -Effect $Effect
    $current = Get-LocalGpoFirewallRpcCurrentState -Context $Context -Details $details
    if ($current.SourceConflict -or $current.SourceAmbiguous -or -not $current.RpcPlan.Safe -or -not $current.ResidualPlan.Safe) {
        $reason = if ($current.SourceConflict) { 'The current exact RPC source was externally edited.' }
            elseif ($current.SourceAmbiguous) { 'The current RPC source has ambiguous same-name recovery candidates.' }
            elseif (-not $current.RpcPlan.Safe) { [string]$current.RpcPlan.Reason } else { [string]$current.ResidualPlan.Reason }
        return [pscustomobject]@{ Status = 'Conflict'; Reason = $reason; Observation = $current }
    }
    if (Test-LocalGpoFirewallRpcStateRestored -Details $details -Current $current) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The source and both generated rule collections match the captured immediate prior state.'; Observation = $current }
    }
    return [pscustomobject]@{ Status = 'Ready'; Reason = 'RPC resources match recorded terminal or resumable restoration states.'; Observation = $current }
}

function Invoke-LocalGpoFirewallRpcCollectionRestore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Plan,
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Evidence,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)]$Effect
    )

    foreach ($assignment in @($Plan.Updates)) {
        $actualCurrent = Resolve-LocalGpoFirewallRpcMappedCurrentRule -Context $Context -PolicyStore $PolicyStore `
            -Name $Name -Observation $assignment.Current
        $null = Set-LocalGpoFirewallRpcRuleExact -ExpectedCurrentObservation $actualCurrent -DesiredObservation $assignment.Desired
    }
    foreach ($desired in @($Plan.Creates)) {
        $null = New-LocalGpoFirewallRuleForRecovery -Desired $desired -PolicyStore $PolicyStore -Name $Name `
            -Context $Context -Effect $Effect
    }
    foreach ($rule in @($Plan.Removes)) {
        $actualCurrent = Resolve-LocalGpoFirewallRpcMappedCurrentRule -Context $Context -PolicyStore $PolicyStore `
            -Name $Name -Observation $rule
        $null = Remove-LocalGpoFirewallRuleExact -Manifest $Manifest -Evidence $Evidence -PolicyStore $PolicyStore -Name $Name `
            -InstanceID ([string]$actualCurrent.InstanceID) -ExpectedCurrentObservation $actualCurrent -AllowCapturedCollectionAbsent
    }
}

function Restore-LocalGpoFirewallRpcState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallRpcRecoveryDetails -Context $Context -Effect $Effect
    $current = Get-LocalGpoFirewallRpcCurrentState -Context $Context -Details $details
    if ($current.SourceConflict -or $current.SourceAmbiguous -or -not $current.RpcPlan.Safe -or -not $current.ResidualPlan.Safe) {
        $reason = if ($current.SourceConflict) { 'The current exact RPC source was externally edited; no firewall write was made.' }
            elseif ($current.SourceAmbiguous) { 'The current RPC source has ambiguous same-name recovery candidates; no firewall write was made.' }
            elseif (-not $current.RpcPlan.Safe) { [string]$current.RpcPlan.Reason } else { [string]$current.ResidualPlan.Reason }
        return [pscustomobject]@{ Status = 'Conflict'; Reason = $reason; Observation = $current }
    }
    if (Test-LocalGpoFirewallRpcStateRestored -Details $details -Current $current) {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The source and generated collections already match immediate prior state.'; Observation = $current }
    }

    try {
        foreach ($plan in @($current.ResidualPlan, $current.RpcPlan)) {
            foreach ($assignment in @($plan.Updates)) {
                $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $assignment.Desired
                $actualCurrent = Resolve-LocalGpoFirewallRpcMappedCurrentRule -Context $Context -PolicyStore 'localhost' `
                    -Name ([string]$assignment.Current.Name) -Observation $assignment.Current
                $raw = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore 'localhost' -Name ([string]$actualCurrent.Name) -InstanceID ([string]$actualCurrent.InstanceID)
                $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $raw -RequireWritableParameters
            }
            foreach ($desired in @($plan.Creates)) { $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $desired -ForCreate }
            if (@($plan.Removes).Count -gt 0) {
                $removeCommand = Get-Command -Name 'Remove-NetFirewallRule' -ErrorAction Stop
                if (-not $removeCommand.Parameters.ContainsKey('InputObject')) { throw 'Remove-NetFirewallRule cannot target exact generated RPC instances.' }
            }
        }
        if ($current.SourceExact.Count -eq 1) {
            $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $details.ImmediateOriginal
            $rawSource = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID $details.InstanceID
            $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $rawSource -RequireWritableParameters
        } elseif ($current.SourcePartialMatches.Count -eq 1) {
            $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $details.ImmediateOriginal
            $rawSource = Get-LocalGpoFirewallRecoveryRawRule -PolicyStore $details.PolicyStore -Name $details.Name -InstanceID ([string]$current.SourcePartialMatches[0].InstanceID)
            $null = Get-LocalGpoFirewallRuleFilterSnapshot -Rule $rawSource -RequireWritableParameters
        } elseif ($current.SourceRestoredMatches.Count -eq 0) {
            $null = Assert-LocalGpoFirewallRuleDesiredWritable -DesiredObservation $details.ImmediateOriginal -ForCreate
        }

        Invoke-LocalGpoFirewallRpcCollectionRestore -Plan $current.ResidualPlan -Manifest $details.Manifest `
            -Evidence $details.EvidenceReferences[2] -PolicyStore 'localhost' -Name ([string]$details.Names.ResidualRuleName) `
            -Context $Context -Effect $Effect
        Invoke-LocalGpoFirewallRpcCollectionRestore -Plan $current.RpcPlan -Manifest $details.Manifest `
            -Evidence $details.EvidenceReferences[1] -PolicyStore 'localhost' -Name ([string]$details.Names.RpcRuleName) `
            -Context $Context -Effect $Effect
        if ($current.SourceExact.Count -eq 1) {
            $null = Set-LocalGpoFirewallRpcRuleExact -ExpectedCurrentObservation $current.SourceExact[0] -DesiredObservation $details.ImmediateOriginal
        } elseif ($current.SourcePartialMatches.Count -eq 1) {
            $null = Set-LocalGpoFirewallRpcRuleExact -ExpectedCurrentObservation $current.SourcePartialMatches[0] -DesiredObservation $details.ImmediateOriginal
        } elseif ($current.SourceRestoredMatches.Count -eq 0) {
            $null = New-LocalGpoFirewallRuleForRecovery -Desired $details.ImmediateOriginal -PolicyStore $details.PolicyStore `
                -Name $details.Name -Context $Context -Effect $Effect
        }
    } catch {
        $failure = $_.Exception.Message
    }

    $after = $null
    try { $after = Get-LocalGpoFirewallRpcCurrentState -Context $Context -Details $details }
    catch {
        if ([string]::IsNullOrWhiteSpace([string]$failure)) { $failure = $_.Exception.Message }
        else { $failure += '; post-restore observation failed: ' + $_.Exception.Message }
    }
    if ($null -ne $after -and (Test-LocalGpoFirewallRpcStateRestored -Details $details -Current $after)) {
        return [pscustomobject]@{
            Status = 'Restored'; Reason = if ([string]::IsNullOrWhiteSpace([string]$failure)) { 'Original RPC firewall state and all seven filters were restored and verified.' } else { "A setter reported '$failure', but all captured immediate prior state is present." }
            Observation = $after
        }
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$failure)) {
        return [pscustomobject]@{ Status = 'Partial'; Reason = "RPC firewall recovery did not reach immediate prior state: $failure"; Observation = $after }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Post-write RPC source or generated collections differ from the captured immediate prior state.'; Observation = $after }
}

function Test-LocalGpoFirewallRpcStateRestoredHandler {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $details = Get-LocalGpoFirewallRpcRecoveryDetails -Context $Context -Effect $Effect
    $current = Get-LocalGpoFirewallRpcCurrentState -Context $Context -Details $details
    if (Test-LocalGpoFirewallRpcStateRestored -Details $details -Current $current) {
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'Fresh reads verify the original rule and all seven filters, plus both prior generated-rule collections.'; Observation = $current }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Fresh RPC firewall state does not match the captured immediate prior state.'; Observation = $current }
}

function Get-LocalGpoFirewallRpcAggregateResourceState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Evidence)

    if ([string]$Evidence.ResourceType -eq 'FirewallRuleCollection') {
        $observations = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore ([string]$Evidence.PolicyStore) -Name ([string]$Evidence.Name))
        return New-LocalGpoFirewallRecoveryObservationSet -PolicyStore ([string]$Evidence.PolicyStore) -Name ([string]$Evidence.Name) -Rules $observations
    }
    if ([string]$Evidence.ResourceType -cne 'FirewallRule') { throw 'RPC dependency evidence must identify an exact firewall rule or literal-name collection.' }
    $current = Get-LocalGpoFirewallRuleObservation -PolicyStore ([string]$Evidence.PolicyStore) `
        -Name ([string]$Evidence.Name) -InstanceID ([string]$Evidence.InstanceID)
    $mapping = Get-LocalGpoAggregateFirewallInstanceMapping -Context $Context -PolicyStore ([string]$Evidence.PolicyStore) `
        -Name ([string]$Evidence.Name) -OriginalInstanceID ([string]$Evidence.InstanceID)
    if ($null -eq $mapping) { return $current }

    $mapped = Get-LocalGpoFirewallRuleObservation -PolicyStore ([string]$Evidence.PolicyStore) `
        -Name ([string]$Evidence.Name) -InstanceID ([string]$mapping.RecreatedInstanceID)
    if ([string]$current.Status -eq 'Captured' -and [string]$mapped.Status -eq 'Captured') {
        throw "Firewall dependency resource '$($Evidence.ResourceKey)' exists under both its original and recreated InstanceID."
    }
    if ([string]$mapped.Status -eq 'Captured') {
        return ConvertTo-LocalGpoFirewallRecoveryLogicalInstance -Observation $mapped -InstanceID ([string]$Evidence.InstanceID)
    }
    return $current
}
