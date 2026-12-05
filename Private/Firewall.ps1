#Requires -Version 5.1

function Get-LocalGpoFirewallProfileObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $profiles = @(Get-NetFirewallProfile -PolicyStore $PolicyStore -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($profiles.Count -ne 1) {
        throw "Firewall profile '${PolicyStore}:$Name' was not uniquely observed."
    }
    return [pscustomobject]@{
        ResourceType = 'FirewallProfile'
        PolicyStore = $PolicyStore
        Name = [string]$profiles[0].Name
        InstanceID = ''
        Status = 'Captured'
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        Observed = [pscustomobject]@{ Profile = ($profiles[0] | Select-Object *) }
    }
}

function Get-LocalGpoFirewallRuleObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore', 'ActiveStore')][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$InstanceID
    )

    $escapedName = [System.Management.Automation.WildcardPattern]::Escape($Name)
    $rules = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Name $escapedName -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and
        ([string]::IsNullOrWhiteSpace($InstanceID) -or [string]::Equals([string]$_.InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase))
    })
    if ($rules.Count -gt 1) {
        throw "Firewall rule '${PolicyStore}:$Name' with the selected instance identity was not unique."
    }
    if ($rules.Count -eq 0) {
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'
            PolicyStore = $PolicyStore
            Name = $Name
            InstanceID = $InstanceID
            Status = 'Absent'
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            Ownership = $null
            Observed = $null
        }
    }

    $rule = $rules[0]
    $observation = [pscustomobject]@{
        ResourceType = 'FirewallRule'
        PolicyStore = $PolicyStore
        Name = [string]$rule.Name
        InstanceID = [string]$rule.InstanceID
        Status = 'Captured'
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        Ownership = [pscustomobject]@{
            PolicyStoreSource = [string]$rule.PolicyStoreSource
            PolicyStoreSourceType = [string]$rule.PolicyStoreSourceType
        }
        Observed = [pscustomobject]@{
            Identity = "FirewallRule:${PolicyStore}:$([string]$rule.Name):$([string]$rule.InstanceID)"
            Rule = ($rule | Select-Object *)
            PortFilter = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            AddressFilter = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            ApplicationFilter = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            ServiceFilter = @(Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            InterfaceTypeFilter = @(Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            InterfaceFilter = @(Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            SecurityFilter = @(Get-NetFirewallSecurityFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
        }
    }
    return ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $observation
}

function Get-LocalGpoFirewallRuleCollectionObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore')][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $escapedName = [System.Management.Automation.WildcardPattern]::Escape($Name)
    $rules = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Name $escapedName -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($rules.Count -eq 0) {
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'
            PolicyStore = $PolicyStore
            Name = $Name
            InstanceID = ''
            Status = 'Absent'
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            Observed = $null
        }
    }

    $observations = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rule in $rules) {
        if ([string]::IsNullOrWhiteSpace([string]$rule.InstanceID)) {
            throw "Firewall rule '${PolicyStore}:$Name' has no stable InstanceID identity."
        }
        $observations.Add((Get-LocalGpoFirewallRuleObservation -PolicyStore $PolicyStore -Name $Name -InstanceID ([string]$rule.InstanceID)))
    }
    if ($observations.Count -eq 1) { return $observations[0] }

    return [pscustomobject]@{
        ResourceType = 'FirewallRule'
        PolicyStore = $PolicyStore
        Name = $Name
        InstanceID = ''
        Status = 'Captured'
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        Observed = [pscustomobject]@{ Rules = @($observations.ToArray() | ForEach-Object { $_.Observed }) }
    }
}

function Test-LocalGpoFirewallRpcProtocol {
    [CmdletBinding()]
    param([AllowNull()][string]$Protocol)

    return $Protocol -in @('6', 'TCP', 'Any', '-1', '256')
}

function Test-LocalGpoFirewallRpcRuleObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    if ($null -eq $Observation.Observed -or $null -eq $Observation.Observed.Rule -or
        [string]$Observation.Observed.Rule.Direction -ne 'Inbound' -or
        [string]$Observation.Observed.Rule.Action -ne 'Allow' -or
        @($Observation.Observed.PortFilter).Count -ne 1) {
        return $false
    }
    $portFilter = @($Observation.Observed.PortFilter)[0]
    if (-not (Test-LocalGpoFirewallRpcProtocol -Protocol ([string]$portFilter.Protocol))) { return $false }
    return @($portFilter.LocalPort | Where-Object { [string]$_ -ieq 'RPC' }).Count -gt 0
}

function Test-LocalGpoFirewallRpcRuleCompliant {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    if (-not (Test-LocalGpoFirewallRpcRuleObservation -Observation $Observation)) { return $false }
    $portFilter = @($Observation.Observed.PortFilter)[0]
    $localPorts = @($portFilter.LocalPort | ForEach-Object { [string]$_ })
    $remoteAddresses = @($Observation.Observed.AddressFilter | ForEach-Object { @($_.RemoteAddress | ForEach-Object { [string]$_ }) })
    $flattenedRemoteAddresses = @($remoteAddresses | ForEach-Object { $_ })
    return (Test-LocalGpoFirewallRpcProtocol -Protocol ([string]$portFilter.Protocol)) -and
        [string]$portFilter.Protocol -in @('6', 'TCP') -and $localPorts.Count -eq 1 -and
        $localPorts[0] -ieq 'RPC' -and $flattenedRemoteAddresses.Count -eq 1 -and
        $flattenedRemoteAddresses[0] -ieq 'LocalSubnet'
}

function Get-LocalGpoFirewallObservationHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Observation)

    return Get-LocalGpoFirewallRuleSemanticHash -Observation $Observation
}

function Get-LocalGpoFirewallRpcDiscovery {
    [CmdletBinding()]
    param()

    $targets = New-Object 'System.Collections.Generic.List[object]'
    $domainConflicts = New-Object 'System.Collections.Generic.List[object]'
    foreach ($policyStore in @('localhost', 'PersistentStore')) {
        foreach ($rule in @(Get-NetFirewallRule -PolicyStore $policyStore -Direction Inbound -Action Allow -ErrorAction Stop)) {
            $name = [string]$rule.Name
            $instanceId = [string]$rule.InstanceID
            if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) {
                throw "An inbound Allow rule in '$policyStore' has no stable Name/InstanceID identity."
            }
            $observation = Get-LocalGpoFirewallRuleObservation -PolicyStore $policyStore -Name $name -InstanceID $instanceId
            if (-not (Test-LocalGpoFirewallRpcRuleObservation -Observation $observation) -or
                (Test-LocalGpoFirewallRpcRuleCompliant -Observation $observation)) { continue }
            $names = Get-LocalGpoFirewallRpcTransformNames -PolicyStore $policyStore -Name $name -InstanceID $instanceId
            $targets.Add([pscustomobject]@{
                PolicyStore = $policyStore
                Name = $name
                InstanceID = $instanceId
                ObservationSHA256 = Get-LocalGpoFirewallObservationHash -Observation $observation
                RpcRuleName = [string]$names.RpcRuleName
                ResidualRuleName = [string]$names.ResidualRuleName
            })
        }
    }

    foreach ($rule in @(Get-NetFirewallRule -PolicyStore 'ActiveStore' -Direction Inbound -Action Allow -ErrorAction Stop)) {
        $name = [string]$rule.Name
        $instanceId = [string]$rule.InstanceID
        if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) { continue }
        $observation = Get-LocalGpoFirewallRuleObservation -PolicyStore 'ActiveStore' -Name $name -InstanceID $instanceId
        if (-not (Test-LocalGpoFirewallRpcRuleObservation -Observation $observation)) { continue }
        $sourceType = [string]$rule.PolicyStoreSourceType
        $source = [string]$rule.PolicyStoreSource
        if ([bool]$rule.Enabled -and ($sourceType -match '(?i)GroupPolicy|GPO' -or
            $source -notin @('localhost', 'PersistentStore', 'Local', ''))) {
            $domainConflicts.Add([pscustomobject]@{
                Name = $name
                InstanceID = $instanceId
                PolicyStoreSource = $source
                PolicyStoreSourceType = $sourceType
            })
        }
    }

    return [pscustomobject]@{
        Targets = $targets.ToArray()
        DomainConflicts = $domainConflicts.ToArray()
    }
}

function Get-LocalGpoFirewallRpcTransformationObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore')][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID,
        [Parameter(Mandatory = $true)][string]$RpcRuleName,
        [Parameter(Mandatory = $true)][string]$ResidualRuleName
    )

    return [pscustomobject]@{
        ResourceType = 'FirewallRpcTransformation'
        PolicyStore = $PolicyStore
        Name = $Name
        InstanceID = $InstanceID
        Status = 'Captured'
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        Observed = [pscustomobject]@{
            Original = Get-LocalGpoFirewallRuleObservation -PolicyStore $PolicyStore -Name $Name -InstanceID $InstanceID
            RpcRule = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore 'localhost' -Name $RpcRuleName
            ResidualRule = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore 'localhost' -Name $ResidualRuleName
        }
    }
}

function Test-LocalGpoFirewallOwnedRuleInstance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore')][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID,
        [Parameter(Mandatory = $true)][string[]]$OwnedResourceIdentities
    )

    $primaryIdentity = "FirewallRule:${PolicyStore}:${Name}:${InstanceID}"
    $collectionIdentity = "FirewallRuleCollection:${PolicyStore}:${Name}"
    $ownedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $OwnedResourceIdentities) { if (-not [string]::IsNullOrWhiteSpace([string]$id)) { $null = $ownedSet.Add([string]$id) } }
    return $ownedSet.Contains($primaryIdentity) -and $ownedSet.Contains($collectionIdentity)
}

function Get-LocalGpoFirewallOwnedResourceIdentities {
    [CmdletBinding()]
    param()

    $session = $script:LocalGpoOwnershipSession
    if ($null -eq $session -or $null -eq $session.OwnershipHistoryEffects) { return @() }
    $identities = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($effect in @($session.OwnershipHistoryEffects)) {
        if ([string]$effect.LifecycleStatus -notin @('Completed', 'Partial', 'Interrupted')) { continue }
        foreach ($id in @($effect.ResourceIdentities)) {
            if ([string]::IsNullOrWhiteSpace([string]$id)) { continue }
            if ($id -like 'FirewallRule:*' -or $id -like 'FirewallRuleCollection:*') {
                if ($seen.Add([string]$id)) { $identities.Add([string]$id) }
            }
        }
    }
    return $identities.ToArray()
}

function Get-LocalGpoFirewallOptionFlag {
    [CmdletBinding()]
    param($OperationOptions, [Parameter(Mandatory = $true)][string]$Name)

    if ($null -eq $OperationOptions) { return $false }
    if ($OperationOptions -is [System.Collections.IDictionary]) {
        return $OperationOptions.Contains($Name) -and [bool]$OperationOptions[$Name]
    }
    $property = $OperationOptions.PSObject.Properties[$Name]
    return ($null -ne $property -and [bool]$property.Value)
}

function ConvertTo-LocalGpoFirewallFilterText {
    [CmdletBinding()]
    param($Value)

    $items = @($Value | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -ne '' })
    if ($items.Count -eq 0) { return 'Any' }
    $text = ($items | Sort-Object) -join ','
    if ($text -in @('Any', '*')) { return 'Any' }
    return $text
}

function Get-LocalGpoFirewallGeneratedRuleDeviations {
    <#
    Compares a live rule with the complete filter set LocalGpoHardening generates for
    "Allow <protocol> <port>" exceptions. Scope 'Unmanaged' covers only attributes the
    generator never writes on an existing rule (an external edit there is preserved, not
    overwritten); scope 'All' also covers attributes the generator re-applies.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('TCP', 'UDP')][string]$Protocol,
        [Parameter(Mandatory = $true)][int]$Port,
        [ValidateSet('Unmanaged', 'All')][string]$Scope = 'All'
    )

    $deviations = New-Object 'System.Collections.Generic.List[string]'
    $expect = {
        param([string]$Field, $Actual, [string]$Expected)
        $text = ConvertTo-LocalGpoFirewallFilterText $Actual
        if ($text -ne $Expected) { $deviations.Add("$Field is '$text' (expected '$Expected')") }
    }
    & $expect 'Profile' $Rule.Profile 'Any'
    $filterSpecs = @(
        @{ Cmd = 'Get-NetFirewallAddressFilter'; Fields = @('LocalAddress', 'RemoteAddress') },
        @{ Cmd = 'Get-NetFirewallApplicationFilter'; Fields = @('Program', 'Package') },
        @{ Cmd = 'Get-NetFirewallServiceFilter'; Fields = @('Service') },
        @{ Cmd = 'Get-NetFirewallInterfaceTypeFilter'; Fields = @('InterfaceType') },
        @{ Cmd = 'Get-NetFirewallInterfaceFilter'; Fields = @('InterfaceAlias') },
        @{ Cmd = 'Get-NetFirewallSecurityFilter'; Fields = @('LocalUser', 'RemoteUser', 'RemoteMachine') }
    )
    foreach ($spec in $filterSpecs) {
        $filters = @(& $spec.Cmd -AssociatedNetFirewallRule $Rule -ErrorAction Stop)
        if ($filters.Count -ne 1) { $deviations.Add("$($spec.Cmd) returned $($filters.Count) filter objects"); continue }
        foreach ($field in $spec.Fields) { & $expect $field $filters[0].$field 'Any' }
    }
    $portFilters = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule -ErrorAction Stop)
    if ($portFilters.Count -ne 1) {
        $deviations.Add("Port filter returned $($portFilters.Count) filter objects")
    } else {
        & $expect 'RemotePort' $portFilters[0].RemotePort 'Any'
        if ($Scope -eq 'All') {
            & $expect 'Protocol' $portFilters[0].Protocol $Protocol
            & $expect 'LocalPort' $portFilters[0].LocalPort ([string]$Port)
        }
    }
    if ($Scope -eq 'All') {
        & $expect 'Direction' $Rule.Direction 'Inbound'
        & $expect 'Action' $Rule.Action 'Allow'
        if (-not [bool]$Rule.Enabled) { $deviations.Add('Enabled is false (expected true)') }
    }
    return $deviations.ToArray()
}

function Get-LocalGpoFirewallStaleRuleDecisions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][object[]]$RequestedRules = @(),
        [Parameter(Mandatory = $true)]$OperationOptions
    )

    if ((Get-LocalGpoFirewallOptionFlag $OperationOptions 'SkipFirewall') -or
        (Get-LocalGpoFirewallOptionFlag $OperationOptions 'SkipFirewallRules')) { return @() }

    $requestedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($rule in $RequestedRules) {
        $name = [string]$rule.Name
        if (-not [string]::IsNullOrWhiteSpace($name)) { $null = $requestedNames.Add($name) }
    }

    $ownedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in @(Get-LocalGpoFirewallOwnedResourceIdentities)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$id)) { $null = $ownedSet.Add([string]$id) }
    }
    # Without validated prior-run ownership nothing is eligible: a stable name alone is not ownership.
    if ($ownedSet.Count -eq 0) { return @() }

    $decisions = New-Object 'System.Collections.Generic.List[object]'
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore 'localhost' -ErrorAction Stop)) {
        $name = [string]$rule.Name
        $instanceId = [string]$rule.InstanceID
        if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) { continue }
        # ZeroLogon RPC rules belong to the Mitigate ZeroLogon operation and are hardening results;
        # step 4 reconciliation must never remove them.
        if ($name -notmatch '^LocalGpoHardening-Allow-(TCP|UDP)-(\d+)$') { continue }
        $ruleProtocol = $Matches[1]
        $rulePort = [int]$Matches[2]
        if ($requestedNames.Contains($name)) { continue }
        if (-not (Test-LocalGpoFirewallOwnedRuleInstance -PolicyStore 'localhost' -Name $name -InstanceID $instanceId `
                -OwnedResourceIdentities @($ownedSet))) { continue }
        $deviations = @(Get-LocalGpoFirewallGeneratedRuleDeviations -Rule $rule -Protocol $ruleProtocol -Port $rulePort -Scope All |
            Where-Object { $_ -notlike 'Enabled is false*' })
        $decisions.Add([pscustomobject]@{
            PolicyStore = 'localhost'
            Name = $name
            InstanceID = $instanceId
            Decision = if ($deviations.Count -eq 0) { 'Remove' } else { 'Preserve' }
            Reason = ($deviations -join '; ')
        })
    }
    return $decisions.ToArray()
}

function Get-LocalGpoFirewallStaleRuleTargets {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)][object[]]$RequestedRules = @(),
        [Parameter(Mandatory = $true)]$OperationOptions
    )

    return @(Get-LocalGpoFirewallStaleRuleDecisions -RequestedRules $RequestedRules -OperationOptions $OperationOptions |
        Where-Object { $_.Decision -eq 'Remove' } |
        ForEach-Object { [pscustomobject]@{ PolicyStore = $_.PolicyStore; Name = $_.Name; InstanceID = $_.InstanceID } })
}

function Get-LocalGpoFirewallPreservationReport {
    <#
    Reports earlier owned deny/teardown settings (from validated ownership history) for channels
    the operator chose to preserve. Reporting only: it never enables access or reverts hardening.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('WinRM', 'RDP')][string]$Channel)

    $session = $script:LocalGpoOwnershipSession
    if ($null -eq $session -or $null -eq $session.OwnershipHistoryEffects) { return @() }
    $patterns = if ($Channel -eq 'WinRM') {
        @('*\Windows\WinRM\Service\AllowAutoConfig', 'Service:WinRM', 'Service:WinRM*', 'WinRM:Listeners', 'WinRM:PowerShellSessionConfigurations')
    } else {
        @('*Terminal Services\fDenyTSConnections', '*Terminal Services\UserAuthentication', '*Terminal Server*fDenyTSConnections*')
    }
    $found = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($effect in @($session.OwnershipHistoryEffects)) {
        if ([string]$effect.LifecycleStatus -notin @('Completed', 'Partial', 'Interrupted')) { continue }
        foreach ($id in @($effect.ResourceIdentities)) {
            foreach ($pattern in $patterns) {
                if ([string]$id -like $pattern) { if ($seen.Add([string]$id)) { $found.Add([string]$id) }; break }
            }
        }
    }
    return $found.ToArray()
}

function Get-LocalGpoFirewallRpcRuleParameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$SourceObservation,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][object[]]$LocalPorts,
        [Parameter(Mandatory = $true)][string]$Protocol,
        [switch]$RestrictRemoteAddress
    )

    $source = $SourceObservation.Observed
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if (@($source.$filterName).Count -ne 1) {
            throw "RPC firewall source '$($SourceObservation.Name)' has an unsupported $filterName filter cardinality; refusing to drop filter state."
        }
    }
    $rule = $source.Rule
    $port = @($source.PortFilter)[0]
    $address = @($source.AddressFilter)[0]
    $application = @($source.ApplicationFilter)[0]
    $service = @($source.ServiceFilter)[0]
    $interfaceType = @($source.InterfaceTypeFilter)[0]
    $interface = @($source.InterfaceFilter)[0]
    $security = @($source.SecurityFilter)[0]

    $parameters = @{
        PolicyStore = 'localhost'
        Name = $Name
        DisplayName = [string]$rule.DisplayName
        Group = [string]$rule.Group
        Description = [string]$rule.Description
        Direction = [string]$rule.Direction
        Action = [string]$rule.Action
        Enabled = [bool]$rule.Enabled
        Profile = $rule.Profile
        LocalAddress = @($address.LocalAddress | ForEach-Object { [string]$_ })
        RemoteAddress = if ($RestrictRemoteAddress) { @('LocalSubnet') } else { @($address.RemoteAddress | ForEach-Object { [string]$_ }) }
        LocalPort = @($LocalPorts | ForEach-Object { [string]$_ })
        RemotePort = @($port.RemotePort | ForEach-Object { [string]$_ })
        Protocol = $Protocol
        Program = [string]$application.Program
        Package = [string]$application.Package
        Service = [string]$service.Service
        InterfaceType = @($interfaceType.InterfaceType | ForEach-Object { [string]$_ })
        InterfaceAlias = @($interface.InterfaceAlias | ForEach-Object { [string]$_ })
        Authentication = [string]$security.Authentication
        Encryption = [string]$security.Encryption
        OverrideBlockRules = $security.OverrideBlockRules
        EdgeTraversalPolicy = [string]$rule.EdgeTraversalPolicy
        LooseSourceMapping = [bool]$rule.LooseSourceMapping
        LocalOnlyMapping = [bool]$rule.LocalOnlyMapping
    }
    foreach ($securityName in @('LocalUser', 'RemoteUser', 'RemoteMachine')) {
        $securityValue = $security.PSObject.Properties[$securityName]
        if ($null -ne $securityValue -and -not [string]::IsNullOrWhiteSpace([string]$securityValue.Value)) {
            # NetSecurity binds these three security principals as scalar SDDL strings.
            $parameters[$securityName] = [string]$securityValue.Value
        }
    }
    if ($null -ne $rule.PSObject.Properties['Platform'] -and $null -ne $rule.Platform) { $parameters.Platform = $rule.Platform }
    if ($null -ne $rule.PSObject.Properties['Owner'] -and -not [string]::IsNullOrWhiteSpace([string]$rule.Owner)) { $parameters.Owner = [string]$rule.Owner }
    if ($null -ne $application.PSObject.Properties['PolicyAppId'] -and -not [string]::IsNullOrWhiteSpace([string]$application.PolicyAppId)) {
        $parameters.PolicyAppId = [string]$application.PolicyAppId
    }
    if ($null -ne $port.PSObject.Properties['IcmpType'] -and -not [string]::IsNullOrWhiteSpace([string]$port.IcmpType)) { $parameters.IcmpType = $port.IcmpType }
    if ($null -ne $port.PSObject.Properties['DynamicTarget'] -and -not [string]::IsNullOrWhiteSpace([string]$port.DynamicTarget)) { $parameters.DynamicTarget = $port.DynamicTarget }

    foreach ($optionalName in @('Group', 'Description', 'Program', 'Package', 'Service', 'Authentication', 'Encryption', 'OverrideBlockRules', 'EdgeTraversalPolicy')) {
        if ($null -eq $parameters[$optionalName] -or
            ($parameters[$optionalName] -is [string] -and [string]::IsNullOrWhiteSpace([string]$parameters[$optionalName]))) {
            $parameters.Remove($optionalName)
        }
    }

    $newRuleCommand = Get-Command -Name New-NetFirewallRule -ErrorAction Stop
    $unsupported = @($parameters.Keys | Where-Object { -not $newRuleCommand.Parameters.ContainsKey([string]$_) })
    if ($unsupported.Count -gt 0) {
        throw "The installed NetSecurity module cannot preserve firewall rule properties required for RPC transformation: $($unsupported -join ', ')."
    }
    return $parameters
}

function Get-LocalGpoFirewallCollectionRules {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$CollectionObservation)

    if ([string]$CollectionObservation.Status -eq 'Absent') { return @() }
    if ([string]$CollectionObservation.Status -ne 'Captured' -or $null -eq $CollectionObservation.Observed) {
        throw "Firewall rule collection '$($CollectionObservation.PolicyStore):$($CollectionObservation.Name)' has an invalid observation."
    }
    if ($null -ne $CollectionObservation.Observed.PSObject.Properties['Rules']) {
        return @($CollectionObservation.Observed.Rules)
    }
    return @($CollectionObservation.Observed)
}

function Assert-LocalGpoFirewallRpcPreservedProperties {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$SourceObservation,
        [Parameter(Mandatory = $true)]$TargetObservation,
        [Parameter(Mandatory = $true)][ValidateSet('Rpc', 'Residual')][string]$Kind
    )

    $groups = @(
        [pscustomobject]@{ Source = $SourceObservation.Rule; Target = $TargetObservation.Rule; Names = @(
            'DisplayName', 'Group', 'Description', 'Direction', 'Action', 'Enabled', 'Profile', 'Platform',
            'EdgeTraversalPolicy', 'LooseSourceMapping', 'LocalOnlyMapping', 'Owner'
        ); Label = 'firewall rule' },
        [pscustomobject]@{ Source = @($SourceObservation.PortFilter)[0]; Target = @($TargetObservation.PortFilter)[0]; Names = @(
            'RemotePort', 'IcmpType', 'DynamicTarget'
        ) + $(if ($Kind -eq 'Residual') { @('Protocol') } else { @() }); Label = 'port filter' },
        [pscustomobject]@{ Source = @($SourceObservation.AddressFilter)[0]; Target = @($TargetObservation.AddressFilter)[0]; Names = @(
            'LocalAddress'
        ) + $(if ($Kind -eq 'Residual') { @('RemoteAddress') } else { @() }); Label = 'address filter' },
        [pscustomobject]@{ Source = @($SourceObservation.ApplicationFilter)[0]; Target = @($TargetObservation.ApplicationFilter)[0]; Names = @('Program', 'Package', 'PolicyAppId'); Label = 'application filter' },
        [pscustomobject]@{ Source = @($SourceObservation.ServiceFilter)[0]; Target = @($TargetObservation.ServiceFilter)[0]; Names = @('Service'); Label = 'service filter' },
        [pscustomobject]@{ Source = @($SourceObservation.InterfaceTypeFilter)[0]; Target = @($TargetObservation.InterfaceTypeFilter)[0]; Names = @('InterfaceType'); Label = 'interface-type filter' },
        [pscustomobject]@{ Source = @($SourceObservation.InterfaceFilter)[0]; Target = @($TargetObservation.InterfaceFilter)[0]; Names = @('InterfaceAlias'); Label = 'interface-alias filter' },
        [pscustomobject]@{ Source = @($SourceObservation.SecurityFilter)[0]; Target = @($TargetObservation.SecurityFilter)[0]; Names = @(
            'Authentication', 'Encryption', 'OverrideBlockRules', 'LocalUser', 'RemoteUser', 'RemoteMachine'
        ); Label = 'security filter' }
    )
    foreach ($group in $groups) {
        foreach ($propertyName in @($group.Names)) {
            $sourceValue = if ($null -ne $group.Source -and $null -ne $group.Source.PSObject.Properties[$propertyName]) { $group.Source.PSObject.Properties[$propertyName].Value } else { $null }
            $targetValue = if ($null -ne $group.Target -and $null -ne $group.Target.PSObject.Properties[$propertyName]) { $group.Target.PSObject.Properties[$propertyName].Value } else { $null }
            if ($null -eq $sourceValue -or ($sourceValue -is [string] -and [string]::IsNullOrWhiteSpace([string]$sourceValue))) { $sourceValue = $null }
            if ($null -eq $targetValue -or ($targetValue -is [string] -and [string]::IsNullOrWhiteSpace([string]$targetValue))) { $targetValue = $null }
            $sourceJson = ConvertTo-Json -InputObject $sourceValue -Compress -Depth 20
            $targetJson = ConvertTo-Json -InputObject $targetValue -Compress -Depth 20
            if ([string]$sourceJson -cne [string]$targetJson) {
                throw "RPC transformation did not preserve $($group.Label) property '$propertyName'."
            }
        }
    }
}

function Test-LocalGpoFirewallRpcTransformationPostcondition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState
    )

    try {
        Assert-LocalGpoFirewallRpcTransformationObservation -IntendedState $IntendedState `
            -ImmediatePriorState $ImmediatePriorState -ObservedState $ObservedState -RequireSuccess
        return $true
    } catch { return $false }
}

function Assert-LocalGpoFirewallRpcTransformationObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    if ([string]$ObservedState.ResourceType -cne 'FirewallRpcTransformation' -or
        [string]$ObservedState.PolicyStore -cne [string]$IntendedState.PolicyStore -or
        [string]$ObservedState.Name -cne [string]$IntendedState.Name -or
        [string]$ObservedState.InstanceID -cne [string]$IntendedState.InstanceID -or
        [string]$ObservedState.Status -cne 'Captured' -or $null -eq $ObservedState.Observed) {
        throw 'RPC transformation observation does not identify the intended source rule.'
    }
    if (-not $RequireSuccess) { return }

    if ([string]$ObservedState.Observed.Original.Status -cne 'Absent') {
        throw 'RPC transformation completed while the original writable-store rule still exists.'
    }
    $rpcRules = @(Get-LocalGpoFirewallCollectionRules -CollectionObservation $ObservedState.Observed.RpcRule)
    if ($rpcRules.Count -ne 1) { throw 'RPC transformation did not leave exactly one deterministic RPC rule.' }
    $rpcRule = $rpcRules[0]
    $rpcPort = @($rpcRule.PortFilter)
    $rpcAddress = @($rpcRule.AddressFilter)
    if ($null -eq $rpcRule.Rule -or [string]$rpcRule.Rule.Direction -ne 'Inbound' -or
        [string]$rpcRule.Rule.Action -ne 'Allow' -or [bool]$rpcRule.Rule.Enabled -ne [bool]$ImmediatePriorState.Observed.Original.Observed.Rule.Enabled -or
        $rpcPort.Count -ne 1 -or [string]$rpcPort[0].Protocol -notin @('6', 'TCP') -or
        @($rpcPort[0].LocalPort | ForEach-Object { [string]$_ }).Count -ne 1 -or
        [string](@($rpcPort[0].LocalPort)[0]) -ine 'RPC' -or $rpcAddress.Count -ne 1 -or
        @($rpcAddress[0].RemoteAddress | ForEach-Object { [string]$_ }).Count -ne 1 -or
        [string](@($rpcAddress[0].RemoteAddress)[0]) -ine 'LocalSubnet') {
        throw 'The deterministic RPC rule does not enforce TCP RPC from LocalSubnet while preserving enabled state.'
    }

    $source = $ImmediatePriorState.Observed.Original.Observed
    Assert-LocalGpoFirewallRpcPreservedProperties -SourceObservation $source -TargetObservation $rpcRule -Kind Rpc
    $sourcePort = @($source.PortFilter)[0]
    $residualPorts = @($sourcePort.LocalPort | Where-Object { [string]$_ -ine 'RPC' } | ForEach-Object { [string]$_ })
    $residualRules = @(Get-LocalGpoFirewallCollectionRules -CollectionObservation $ObservedState.Observed.ResidualRule)
    if ($residualPorts.Count -eq 0) {
        if ($residualRules.Count -ne 0) { throw 'RPC transformation created an unnecessary residual-port rule.' }
    } else {
        if ($residualRules.Count -ne 1) { throw 'RPC transformation did not leave exactly one deterministic residual-port rule.' }
        $residual = $residualRules[0]
        $residualPort = @($residual.PortFilter)
        Assert-LocalGpoFirewallRpcPreservedProperties -SourceObservation $source -TargetObservation $residual -Kind Residual
        if ($null -eq $residual.Rule -or [string]$residual.Rule.Direction -ne [string]$source.Rule.Direction -or
            [string]$residual.Rule.Action -ne [string]$source.Rule.Action -or
            [bool]$residual.Rule.Enabled -ne [bool]$source.Rule.Enabled -or $residualPort.Count -ne 1 -or
            [string]$residualPort[0].Protocol -cne [string]$sourcePort.Protocol -or
            (@($residualPort[0].LocalPort | ForEach-Object { [string]$_ }) -join '|') -cne ($residualPorts -join '|')) {
            throw 'The residual rule does not preserve the original non-RPC ports, protocol, action, direction, and enabled state.'
        }
    }
}

function ConvertTo-LocalGpoFirewallPortSelection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Options,
        [Parameter(Mandatory = $true)][bool]$IsDomainController,
        [object]$State = $null,
        [string]$StepLabel
    )

    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $portsToAllow = @()
    $firewallPorts = @($Options.FirewallPorts)
    if ($firewallPorts.Count -gt 0) {
        $portsToAllow = $firewallPorts
        Write-Status "Using firewall ports from parameter: $($portsToAllow -join ', ')" -State $State
    } elseif ([bool]$Options.NonInteractive -or [bool]$Options.Prompt) {
        if ($IsDomainController) {
            $portsToAllow = @(53, 139, 88, 67, 68, 135, 389, 445, 636, 3268, 3269, 464)
            Write-Status "Using common AD ports: $($portsToAllow -join ', ')" -State $State
        } else {
            Write-Status 'No ports specified - applying Deny All Inbound rule only' -State $State
        }
    } else {
        $portOptions = @(Get-FirewallPortOptions -IsDC:$IsDomainController)
        $defaultKeys = @($portOptions | Where-Object { $_.Default } | ForEach-Object { $_.Key })
        Write-Host 'Suggested ports are common scored services and/or ports AD needs.' -ForegroundColor DarkGray
        if (-not $IsDomainController) {
            Write-Host 'AD ports are listed in case this box is joined to a domain later.' -ForegroundColor DarkGray
        }
        $ready = $false
        while ($true) {
            $designatedPorts = Read-Choice -Title 'Firewall Ports' -Prompt 'Ports to allow' -Options $portOptions `
                -Multiple -AllowCustom -AllowEmpty -AllowQuit -Default $defaultKeys `
                -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
            if ($null -eq $designatedPorts) { break }
            Write-Banner 'Designated Ports' -Style Inline
            if (@($designatedPorts).Count -gt 0) { Write-Host ((@($designatedPorts) | Sort-Object) -join ', ') }
            else { Write-Host '(none - Deny All Inbound only)' }
            if ((Read-YesNo -Message 'Are these ports correct (y/n)? ') -eq 'y') {
                $portsToAllow = @($designatedPorts)
                $ready = $true
                break
            }
        }
        if (-not $ready) { throw [System.OperationCanceledException]::new('Firewall configuration cancelled by user') }
    }

    $promptedPorts = @()
    if ([bool]$Options.Prompt) {
        $alreadyAllowed = @(@($portsToAllow) + @($Options.AdditionalPorts) | Where-Object { "$($_)" -ne '' } |
            ForEach-Object { [int]"$_" } | Sort-Object -Unique)
        if ($alreadyAllowed.Count -gt 0) { Write-Status "Already allowed: $($alreadyAllowed -join ', ')" -State $State }
        try {
            $promptedPorts = Read-Choice -Title 'Additional Ports' -Prompt 'Any additional ports to open' -Options @() `
                -Multiple -AllowCustom -AllowEmpty -Hint 'enter port numbers separated by commas' `
                -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
        } catch {
            $promptedPorts = @()
            Write-Status -Level Warning "Cannot ask for extra ports in this session; using the ports above only (pass -NoPrompt to skip the question)" -State $State
                -LogMessage "Extra-port prompt unavailable: $($_.Exception.Message)"
        }
    }

    $extraPorts = @(@($Options.AdditionalPorts) + @($promptedPorts) | Where-Object { $null -ne $_ })
    $allPorts = @((ConvertTo-PortList -Ports (@($portsToAllow) + $extraPorts | ForEach-Object { "$_" })) | Sort-Object -Unique)
    if ($extraPorts.Count -gt 0) {
        Write-Status "Additional ports: $($extraPorts -join ', ')" -LogMessage "Additional firewall ports: $($extraPorts -join ', ')" -State $State
    }
    return $allPorts
}

function New-LocalGpoFirewallRequestedRules {
    [CmdletBinding()]
    param(
        [int[]]$Ports,
        [bool]$IsDomainController,
        [bool]$PreserveManagementPort
    )

    $resolvedPorts = @($Ports | Sort-Object -Unique)
    if ($PreserveManagementPort) {
        $resolvedPorts = @($resolvedPorts | Where-Object { $_ -notin @(5985, 5986) })
    }
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($port in $resolvedPorts) {
        $protocols = if ($IsDomainController) { @('TCP', 'UDP') } else { @('TCP') }
        foreach ($protocol in $protocols) {
            $name = "LocalGpoHardening-Allow-$protocol-$port"
            if ($seen.Add($name)) { $rules.Add([pscustomobject]@{ Name = $name; Port = [int]$port; Protocol = $protocol }) }
        }
    }
    if ($PreserveManagementPort) {
        foreach ($port in @(5985, 5986)) {
            $name = "LocalGpoHardening-Allow-TCP-$port"
            if ($seen.Add($name)) { $rules.Add([pscustomobject]@{ Name = $name; Port = $port; Protocol = 'TCP' }) }
        }
    }
    return $rules.ToArray()
}

function Register-LocalGpoFirewallOperations {
    Register-LocalGpoIntegratedOperationPreparer -OperationName 'Mitigate ZeroLogon' -Preparer {
        param($OperationOptions, $ComponentArguments, $State = $null)
        $resolved = @{}
        foreach ($key in $OperationOptions.Keys) { $resolved[[string]$key] = $OperationOptions[$key] }
        if ([bool]$resolved.SkipFirewall -or [bool]$resolved.SkipFirewallRules) {
            $resolved.RpcTransformTargets = @()
            $resolved.RpcDomainConflicts = @()
        } else {
            $rpcDiscovery = Get-LocalGpoFirewallRpcDiscovery
            $resolved.RpcTransformTargets = @($rpcDiscovery.Targets)
            $resolved.RpcDomainConflicts = @($rpcDiscovery.DomainConflicts)
        }
        return [pscustomobject]@{ OperationOptions = $resolved; ComponentArguments = $ComponentArguments }
    }

    Register-LocalGpoIntegratedOperationPreparer -OperationName 'Configure Firewall' -Preparer {
        param($OperationOptions, $ComponentArguments, $State = $null)
        $resolved = @{}
        foreach ($key in $OperationOptions.Keys) { $resolved[[string]$key] = $OperationOptions[$key] }
        if ([bool]$resolved.SkipFirewall -or [bool]$resolved.SkipFirewallRules) {
            $resolved.RequestedRules = @()
            $resolved.FirewallProfiles = @()
            $resolved.FirewallCleanupTargets = @()
            return [pscustomobject]@{ OperationOptions = $resolved; ComponentArguments = $ComponentArguments }
        }

        $isDomainController = $false
        if ($State -and $State.Context -and $State.Context.OS) {
            $isDomainController = [bool]$State.Context.OS.IsDomainController
        }
        $resolvedPorts = @(ConvertTo-LocalGpoFirewallPortSelection -Options $resolved -IsDomainController $isDomainController `
            -State $State -StepLabel $State.NextStepLabel)
        $preserveWinRMChannel = [bool]$resolved.SkipWinRM
        if (-not $preserveWinRMChannel -and $null -ne $script:LocalGpoOwnershipSession -and
            $null -ne $script:LocalGpoOwnershipSession.ChannelSelections) {
            $preserveWinRMChannel = [string]$script:LocalGpoOwnershipSession.ChannelSelections.WinRM -eq 'Preserved'
        }
        $preserveManagementPort = [bool]$resolved.PreserveManagementPort -or $preserveWinRMChannel
        $profiles = @(Get-NetFirewallProfile -PolicyStore 'localhost' -ErrorAction Stop)
        $profileNames = @($profiles | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
        if ($profileNames.Count -eq 0) { throw 'No localhost firewall profiles were available to configure.' }
        $cleanupTargets = New-Object 'System.Collections.Generic.List[object]'
        foreach ($policyStore in @('localhost', 'PersistentStore')) {
            foreach ($rule in @(Get-NetFirewallRule -PolicyStore $policyStore -ErrorAction Stop)) {
                if (-not [bool]$rule.Enabled) { continue }
                if ([string]::IsNullOrWhiteSpace([string]$rule.Name) -or [string]::IsNullOrWhiteSpace([string]$rule.InstanceID)) {
                    throw "An enabled firewall rule in '$policyStore' has no stable Name/InstanceID identity."
                }
                $cleanupTargets.Add([pscustomobject]@{ PolicyStore = $policyStore; Name = [string]$rule.Name; InstanceID = [string]$rule.InstanceID })
            }
        }

        $resolved.FirewallProfiles = $profileNames
        $resolved.FirewallCleanupTargets = $cleanupTargets.ToArray()
        $resolved.ResolvedPorts = $resolvedPorts
        $resolved.PreserveManagementPort = $preserveManagementPort
        $resolved.RequestedRules = @(New-LocalGpoFirewallRequestedRules -Ports $resolvedPorts -IsDomainController $isDomainController -PreserveManagementPort $preserveManagementPort)
        $resolved.IsDomainController = $isDomainController
        return [pscustomobject]@{ OperationOptions = $resolved; ComponentArguments = $ComponentArguments }
    }

    Register-LocalGpoIntegratedOperationPreparer -OperationName 'Add Firewall Ports' -Preparer {
        param($OperationOptions, $ComponentArguments, $State = $null)
        $resolved = @{}
        foreach ($key in $OperationOptions.Keys) { $resolved[[string]$key] = $OperationOptions[$key] }
        if ([bool]$resolved.SkipFirewall -or [bool]$resolved.SkipFirewallRules) {
            $resolved.RequestedRules = @()
            return [pscustomobject]@{ OperationOptions = $resolved; ComponentArguments = $ComponentArguments }
        }
        $portList = ConvertTo-PortList -Ports @($resolved.Ports)
        if ($portList.Count -eq 0) { throw 'No ports given' }
        $protocol = [string]$resolved.Protocol
        if ([string]::IsNullOrWhiteSpace($protocol)) {
            $isDomainController = $false
            if ($State -and $State.Context -and $State.Context.OS) {
                $isDomainController = [bool]$State.Context.OS.IsDomainController
            }
            $protocol = if ($isDomainController) { 'Both' } else { 'TCP' }
        }
        if ($protocol -notin @('TCP', 'UDP', 'Both')) { throw "Protocol '$protocol' is not valid. Use TCP, UDP, or Both." }
        $protocols = if ($protocol -eq 'Both') { @('TCP', 'UDP') } else { @($protocol) }
        $resolvedPorts = @($portList | Sort-Object -Unique)
        $requestedRules = New-Object 'System.Collections.Generic.List[object]'
        foreach ($port in $resolvedPorts) {
            foreach ($ruleProtocol in $protocols) {
                $requestedRules.Add([pscustomobject]@{
                    Name = "LocalGpoHardening-Allow-$ruleProtocol-$port"
                    Port = [int]$port
                    Protocol = $ruleProtocol
                })
            }
        }
        $resolved.Protocol = $protocol
        $resolved.ResolvedPorts = $resolvedPorts
        $resolved.RequestedRules = $requestedRules.ToArray()
        return [pscustomobject]@{ OperationOptions = $resolved; ComponentArguments = $ComponentArguments }
    }

    Register-LocalGpoIntegratedOperation -OperationName 'Configure Firewall' -Implementation {
        param($OperationContext)
        Invoke-LocalGpoConfigureFirewall -OperationContext $OperationContext
    }
    Register-LocalGpoIntegratedOperation -OperationName 'Add Firewall Ports' -Implementation {
        param($OperationContext)
        Invoke-LocalGpoAddFirewallPorts -OperationContext $OperationContext
    }
    Register-LocalGpoIntegratedOperation -OperationName 'Mitigate ZeroLogon' -Implementation {
        param($OperationContext)
        Invoke-LocalGpoMitigateZeroLogon -OperationContext $OperationContext
    }
}

function Invoke-LocalGpoMitigateZeroLogon {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }
    Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name State -Value $State
    if ([string]::IsNullOrWhiteSpace([string]$OperationContext.StepLabel) -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name StepLabel -Value ([string]$State.NextStepLabel)
    }

    $rpcOptions = $OperationContext.OperationOptions
    if ([bool]$rpcOptions.SkipFirewall -or [bool]$rpcOptions.SkipFirewallRules) {
        Write-Status -Level Skip 'RPC firewall transformation was suppressed by -SkipFirewall.' -State $State
        return
    }
    $rpcManifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName 'Mitigate ZeroLogon' -AllowPendingOperationId ([string]$OperationContext.OperationId)
    $rpcDefinitions = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Mitigate ZeroLogon' `
        -Manifest $rpcManifest -OperationOptions $rpcOptions)
    $rpcFailures = New-Object 'System.Collections.Generic.List[string]'
    $rpcTargets = @(Get-LocalGpoFirewallRpcTargetArray -OperationOptions $rpcOptions -Name 'RpcTransformTargets')

    foreach ($rpcTarget in $rpcTargets) {
        $rpcStore = [string]$rpcTarget.PolicyStore
        $rpcName = [string]$rpcTarget.Name
        $rpcInstanceId = [string]$rpcTarget.InstanceID
        $rpcRuleName = [string]$rpcTarget.RpcRuleName
        $rpcResidualName = [string]$rpcTarget.ResidualRuleName
        $rpcEntrySegment = ConvertTo-LocalGpoFirewallEntrySegment ("${rpcStore}|${rpcName}|${rpcInstanceId}")
        $rpcEntryId = 'Firewall.ZeroLogon.Rule.' + $rpcEntrySegment
        $rpcDefinition = @($rpcDefinitions | Where-Object EntryId -ceq $rpcEntryId)
        if ($rpcDefinition.Count -ne 1) { throw "No unique typed ownership entry exists for RPC rule '${rpcStore}:$rpcName/$rpcInstanceId'." }

        try {
            $rpcImmediatePrior = Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore $rpcStore `
                -Name $rpcName -InstanceID $rpcInstanceId -RpcRuleName $rpcRuleName -ResidualRuleName $rpcResidualName
            if ([string]$rpcImmediatePrior.Observed.Original.Status -ne 'Captured') {
                throw "The selected original rule '${rpcStore}:$rpcName/$rpcInstanceId' disappeared before mutation."
            }
            $rpcDiscoveryHash = Get-LocalGpoFirewallObservationHash -Observation $rpcImmediatePrior.Observed.Original
            if (-not [string]::Equals($rpcDiscoveryHash, [string]$rpcTarget.ObservationSHA256, [StringComparison]::OrdinalIgnoreCase)) {
                throw "The selected original rule '${rpcStore}:$rpcName/$rpcInstanceId' changed after RPC discovery; refusing to transform stale state."
            }

            $rpcIntendedState = [pscustomobject]@{
                Action = 'TransformRpc'
                PolicyStore = $rpcStore
                Name = $rpcName
                InstanceID = $rpcInstanceId
                RpcRuleName = $rpcRuleName
                ResidualRuleName = $rpcResidualName
                Protocol = 'TCP'
                LocalPort = 'RPC'
                RemoteAddress = @('LocalSubnet')
            }
            $rpcTransformStore = $rpcStore
            $rpcTransformName = $rpcName
            $rpcTransformInstance = $rpcInstanceId
            $rpcTransformRpcName = $rpcRuleName
            $rpcTransformResidualName = $rpcResidualName
            $rpcTransformPrior = $rpcImmediatePrior
            $rpcTransformMutation = {
                $currentTransform = Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore $rpcTransformStore `
                    -Name $rpcTransformName -InstanceID $rpcTransformInstance -RpcRuleName $rpcTransformRpcName `
                    -ResidualRuleName $rpcTransformResidualName
                foreach ($observationName in @('Original', 'RpcRule', 'ResidualRule')) {
                    $beforeObservation = $rpcTransformPrior.Observed.$observationName
                    $currentObservation = $currentTransform.Observed.$observationName
                    if ([string]$currentObservation.Status -cne [string]$beforeObservation.Status -or
                        (ConvertTo-Json -InputObject $currentObservation.Observed -Compress -Depth 32) -cne
                        (ConvertTo-Json -InputObject $beforeObservation.Observed -Compress -Depth 32)) {
                        throw "Firewall rule state '$observationName' changed after the ownership intent was prepared."
                    }
                }

                $rpcOriginal = $rpcTransformPrior.Observed.Original.Observed
                $rpcPortFilter = @($rpcOriginal.PortFilter)[0]
                $rpcLocalPorts = @($rpcPortFilter.LocalPort | ForEach-Object { [string]$_ })
                $rpcOtherPorts = @($rpcLocalPorts | Where-Object { $_ -ine 'RPC' })

                foreach ($generatedName in @($rpcTransformRpcName, $rpcTransformResidualName)) {
                    $escapedGeneratedName = [System.Management.Automation.WildcardPattern]::Escape($generatedName)
                    $generatedRules = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedGeneratedName -ErrorAction Stop | Where-Object {
                        [string]::Equals([string]$_.Name, $generatedName, [StringComparison]::OrdinalIgnoreCase)
                    })
                    foreach ($generatedRule in $generatedRules) {
                        $generatedInstance = [string]$generatedRule.InstanceID
                        $exactGenerated = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedGeneratedName -ErrorAction Stop | Where-Object {
                            [string]::Equals([string]$_.Name, $generatedName, [StringComparison]::OrdinalIgnoreCase) -and
                            [string]::Equals([string]$_.InstanceID, $generatedInstance, [StringComparison]::OrdinalIgnoreCase)
                        })
                        if ($exactGenerated.Count -ne 1) { throw "Generated RPC firewall rule '$generatedName/$generatedInstance' changed before reconciliation." }
                        Remove-NetFirewallRule -InputObject $exactGenerated[0] -ErrorAction Stop
                    }
                }

                if ($rpcOtherPorts.Count -gt 0) {
                    $residualParameters = Get-LocalGpoFirewallRpcRuleParameters -SourceObservation $rpcTransformPrior.Observed.Original `
                        -Name $rpcTransformResidualName -LocalPorts $rpcOtherPorts -Protocol ([string]$rpcPortFilter.Protocol)
                    New-NetFirewallRule @residualParameters -ErrorAction Stop | Out-Null
                }
                $rpcParameters = Get-LocalGpoFirewallRpcRuleParameters -SourceObservation $rpcTransformPrior.Observed.Original `
                    -Name $rpcTransformRpcName -LocalPorts @('RPC') -Protocol 'TCP' -RestrictRemoteAddress
                New-NetFirewallRule @rpcParameters -ErrorAction Stop | Out-Null

                $escapedSourceName = [System.Management.Automation.WildcardPattern]::Escape($rpcTransformName)
                $exactSourceRules = @(Get-NetFirewallRule -PolicyStore $rpcTransformStore -Name $escapedSourceName -ErrorAction Stop | Where-Object {
                    [string]::Equals([string]$_.Name, $rpcTransformName, [StringComparison]::OrdinalIgnoreCase) -and
                    [string]::Equals([string]$_.InstanceID, $rpcTransformInstance, [StringComparison]::OrdinalIgnoreCase)
                })
                if ($exactSourceRules.Count -ne 1) {
                    throw "Original firewall rule '$rpcTransformStore/$rpcTransformName/$rpcTransformInstance' changed before removal."
                }
                Remove-NetFirewallRule -InputObject $exactSourceRules[0] -ErrorAction Stop
            }
            $rpcTransformObserver = {
                Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore $rpcTransformStore `
                    -Name $rpcTransformName -InstanceID $rpcTransformInstance -RpcRuleName $rpcTransformRpcName `
                    -ResidualRuleName $rpcTransformResidualName
            }
            $null = Invoke-LocalGpoOwnedMutation -OperationName 'Mitigate ZeroLogon' -EntryId $rpcEntryId `
                -IntendedState $rpcIntendedState -Mutation $rpcTransformMutation -Observe $rpcTransformObserver `
                -ImmediatePriorState $rpcImmediatePrior
            Write-Status -Level Success "Restricted RPC allow rule '$rpcName' in '$rpcStore' to TCP from LocalSubnet." -State $State
        } catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $rpcFailures.Add("${rpcStore}/$rpcName/$rpcInstanceId`: $($_.Exception.Message)")
            Write-Status -Level Warning "RPC rule '$rpcName' in '$rpcStore' was not fully transformed: $($_.Exception.Message)" -State $State
        }
    }

    $domainConflicts = @(Get-LocalGpoFirewallRpcTargetArray -OperationOptions $rpcOptions -Name 'RpcDomainConflicts')
    foreach ($domainConflict in $domainConflicts) {
        $message = "Domain-owned inbound RPC rule '$($domainConflict.Name)' remains in effective policy and cannot be changed through the local firewall store."
        Write-Status -Level Warning $message -LogMessage $message -State $State
    }
    if ($domainConflicts.Count -gt 0) {
        $rpcFailures.Add("$($domainConflicts.Count) domain-owned inbound RPC allow rule(s) remain effective; local policy cannot guarantee the restriction.")
    }
    if ($rpcFailures.Count -gt 0) {
        throw "ZeroLogon RPC firewall transformation completed with $($rpcFailures.Count) issue(s): $($rpcFailures -join '; ')"
    }
    Write-Status -Level Success 'RPC firewall transformation completed.' -LogMessage "Transformed $($rpcTargets.Count) writable inbound RPC rule(s); no domain-owned RPC conflicts remain." -State $State
}

function Mitigate-ZeroLogon {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    $script:LocalGpoOperationPrerequisiteOptions['Mitigate ZeroLogon'] = @{}
    try {
        Invoke-HardeningOperation -OperationName 'Mitigate ZeroLogon' `
            -ProgressMessage 'Restricting inbound RPC firewall rules to the local subnet' -ScriptBlock {} -StepLabel $StepLabel -State $State
    } finally {
        $script:LocalGpoOperationPrerequisiteOptions.Remove('Mitigate ZeroLogon')
    }
}

function Invoke-LocalGpoFirewallMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe,
        [Parameter(Mandatory = $true)]$ImmediatePriorState
    )

    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId ([string]$Definition.EntryId) `
        -IntendedState $IntendedState -Mutation $Mutation -Observe $Observe -ImmediatePriorState $ImmediatePriorState
}

function Invoke-LocalGpoFirewallRequestedRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$RequestedRule,
        [object]$State = $null,
        [string]$StepLabel
    )

    if (-not $State) { $State = Resolve-HardeningState -State $null }
    if ([string]::IsNullOrWhiteSpace($StepLabel) -and -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        $StepLabel = [string]$State.NextStepLabel
    }

    $firewallRequestedPrior = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore 'localhost' -Name ([string]$RequestedRule.Name)
    $firewallRequestedRuleName = [string]$RequestedRule.Name
    $firewallRequestedPort = [int]$RequestedRule.Port
    $firewallRequestedProtocol = [string]$RequestedRule.Protocol
    $firewallRequestedIntended = [pscustomobject]@{
        Action = 'Allow'
        PolicyStore = 'localhost'
        Name = [string]$RequestedRule.Name
        Port = [int]$RequestedRule.Port
        Protocol = [string]$RequestedRule.Protocol
        Direction = 'Inbound'
        Enabled = $true
    }
    $firewallRequestedMutation = {
        $escapedRequestedName = [System.Management.Automation.WildcardPattern]::Escape($firewallRequestedRuleName)
        $existingRequestedRules = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedRequestedName -ErrorAction Stop | Where-Object {
            [string]::Equals([string]$_.Name, $firewallRequestedRuleName, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($existingRequestedRules.Count -gt 1) {
            $duplicateOwnedIdentities = Get-LocalGpoFirewallOwnedResourceIdentities
            foreach ($existingRequestedRule in $existingRequestedRules) {
                $existingRequestedInstance = [string]$existingRequestedRule.InstanceID
                if (-not (Test-LocalGpoFirewallOwnedRuleInstance -PolicyStore 'localhost' -Name $firewallRequestedRuleName -InstanceID $existingRequestedInstance -OwnedResourceIdentities $duplicateOwnedIdentities)) {
                    throw "Firewall rule '$firewallRequestedRuleName' (InstanceID: $existingRequestedInstance) exists but is not owned by a prior hardening run. Refusing to remove unowned duplicate."
                }
                $exactRequestedRule = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedRequestedName -ErrorAction Stop | Where-Object {
                    [string]::Equals([string]$_.Name, $firewallRequestedRuleName, [StringComparison]::OrdinalIgnoreCase) -and
                    [string]::Equals([string]$_.InstanceID, $existingRequestedInstance, [StringComparison]::OrdinalIgnoreCase)
                })
                if ($exactRequestedRule.Count -ne 1) {
                    throw "Generated firewall rule '$firewallRequestedRuleName' instance '$existingRequestedInstance' changed before duplicate cleanup."
                }
                Remove-NetFirewallRule -InputObject $exactRequestedRule[0] -ErrorAction Stop
            }
            $remainingRequestedRules = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedRequestedName -ErrorAction Stop | Where-Object {
                [string]::Equals([string]$_.Name, $firewallRequestedRuleName, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($remainingRequestedRules.Count -gt 0) {
                throw "Duplicate generated firewall rule '$firewallRequestedRuleName' instances remained after exact cleanup."
            }
            $existingRequestedRules = @()
        }
        if ($existingRequestedRules.Count -eq 1) {
            $existingRequestedInstance = [string]$existingRequestedRules[0].InstanceID
            $ownedIdentities = Get-LocalGpoFirewallOwnedResourceIdentities
            if (-not (Test-LocalGpoFirewallOwnedRuleInstance -PolicyStore 'localhost' -Name $firewallRequestedRuleName -InstanceID $existingRequestedInstance -OwnedResourceIdentities $ownedIdentities)) {
                throw "Firewall rule '$firewallRequestedRuleName' (InstanceID: $existingRequestedInstance) exists but is not owned by a prior hardening run. Refusing to modify unowned rule."
            }
            $exactRequestedRule = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedRequestedName -ErrorAction Stop | Where-Object {
                [string]::Equals([string]$_.Name, $firewallRequestedRuleName, [StringComparison]::OrdinalIgnoreCase) -and
                [string]::Equals([string]$_.InstanceID, $existingRequestedInstance, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($exactRequestedRule.Count -ne 1) {
                throw "Generated firewall rule '$firewallRequestedRuleName' instance '$existingRequestedInstance' changed before configuration."
            }
            $unmanagedDeviations = @(Get-LocalGpoFirewallGeneratedRuleDeviations -Rule $exactRequestedRule[0] -Protocol $firewallRequestedProtocol -Port $firewallRequestedPort -Scope Unmanaged)
            if ($unmanagedDeviations.Count -gt 0) {
                throw "Owned firewall rule '$firewallRequestedRuleName' (InstanceID: $existingRequestedInstance) was edited outside LocalGpoHardening and is preserved unchanged: $($unmanagedDeviations -join '; ')."
            }
            Set-NetFirewallRule -InputObject $exactRequestedRule[0] -Direction Inbound -Action Allow -Enabled $true -ErrorAction Stop
            $existingPortFilters = @($exactRequestedRule[0] | Get-NetFirewallPortFilter -ErrorAction Stop)
            $existingPortFilters | Set-NetFirewallPortFilter -Protocol $firewallRequestedProtocol -LocalPort $firewallRequestedPort -ErrorAction Stop
        } else {
            New-NetFirewallRule -PolicyStore 'localhost' -Name $firewallRequestedRuleName `
                -DisplayName "Allow $firewallRequestedProtocol $firewallRequestedPort" `
                -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' `
                -Direction Inbound -LocalPort $firewallRequestedPort -Action Allow -Protocol $firewallRequestedProtocol `
                -Enabled $true -ErrorAction Stop | Out-Null
        }
        $finalRequestedRules = @(Get-NetFirewallRule -PolicyStore 'localhost' -Name $escapedRequestedName -ErrorAction Stop | Where-Object {
            [string]::Equals([string]$_.Name, $firewallRequestedRuleName, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($finalRequestedRules.Count -ne 1) {
            throw "Firewall rule '$firewallRequestedRuleName' was not uniquely present after configuration ($($finalRequestedRules.Count) instances)."
        }
        $finalDeviations = @(Get-LocalGpoFirewallGeneratedRuleDeviations -Rule $finalRequestedRules[0] -Protocol $firewallRequestedProtocol -Port $firewallRequestedPort -Scope All)
        if ($finalDeviations.Count -gt 0) {
            throw "Firewall rule '$firewallRequestedRuleName' does not match its complete intended filters after configuration: $($finalDeviations -join '; ')."
        }
    }
    $firewallRequestedObserver = {
        Get-LocalGpoFirewallRuleObservation -PolicyStore 'localhost' -Name $firewallRequestedRuleName
    }
    $result = Invoke-LocalGpoFirewallMutation -OperationName $OperationName -Definition $Definition `
        -IntendedState $firewallRequestedIntended -Mutation $firewallRequestedMutation `
        -Observe $firewallRequestedObserver -ImmediatePriorState $firewallRequestedPrior
    $observedRules = @($result.ObservedState.Observed.Rule)
    $description = Get-FirewallPortDescription -Port ([int]$RequestedRule.Port) -State $State
    Write-Status -Level Success -Tag 'ADDED' "Allow $($RequestedRule.Protocol) $($RequestedRule.Port) ($description)" `
        -LogMessage "Applied inbound $($RequestedRule.Protocol) firewall rule for port $($RequestedRule.Port) ($description) using stable name '$($RequestedRule.Name)'." `
        -State $State

    $blockingRules = @(Get-NetFirewallRule -PolicyStore 'ActiveStore' -Direction Inbound -Action Block -Enabled $true -ErrorAction Stop)
    foreach ($blockingRule in $blockingRules) {
        $filters = @($blockingRule | Get-NetFirewallPortFilter -ErrorAction Stop)
        foreach ($filter in $filters) {
            $protocolMatches = [string]$filter.Protocol -eq 'Any' -or [string]$filter.Protocol -eq [string]$RequestedRule.Protocol
            $portMatches = $false
            foreach ($localPort in @($filter.LocalPort)) {
                if ([string]$localPort -eq 'Any') { $portMatches = $true; break }
                if ([string]$localPort -match '^(\d+)-(\d+)$') {
                    if ([int]$RequestedRule.Port -ge [int]$Matches[1] -and [int]$RequestedRule.Port -le [int]$Matches[2]) { $portMatches = $true; break }
                } elseif ([string]$localPort -eq [string]$RequestedRule.Port) { $portMatches = $true; break }
            }
            if ($protocolMatches -and $portMatches) {
                $message = "Enabled Block rule '$($blockingRule.DisplayName)' also matches $($RequestedRule.Protocol) $($RequestedRule.Port) and overrides the Allow rule"
Write-Status -Level Warning $message -LogMessage $message -State $State
                break
            }
        }
    }
}

function Invoke-LocalGpoConfigureFirewall {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }
    Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name State -Value $State
    if ([string]::IsNullOrWhiteSpace([string]$OperationContext.StepLabel) -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name StepLabel -Value ([string]$State.NextStepLabel)
    }

    $firewallOptions = $OperationContext.OperationOptions
    if ([bool]$firewallOptions.SkipFirewall -or [bool]$firewallOptions.SkipFirewallRules) {
        Write-Status -Level Skip 'Firewall configuration and rule changes were suppressed.' -State $State
        return
    }
    $firewallManifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName 'Configure Firewall' -AllowPendingOperationId ([string]$OperationContext.OperationId)
    $firewallDefinitions = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Firewall' -Manifest $firewallManifest -OperationOptions $firewallOptions)
    $firewallFailures = New-Object 'System.Collections.Generic.List[string]'

    foreach ($firewallProfileName in @($firewallOptions.FirewallProfiles)) {
        $firewallProfileEntryId = 'Firewall.Profile.' + (ConvertTo-LocalGpoFirewallEntrySegment ([string]$firewallProfileName))
        $firewallProfileDefinition = @($firewallDefinitions | Where-Object EntryId -ceq $firewallProfileEntryId)
        if ($firewallProfileDefinition.Count -ne 1) { throw "No unique concrete firewall profile entry exists for '$firewallProfileName'." }
        try {
            $firewallProfilePrior = Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name ([string]$firewallProfileName)
            $firewallProfileIntended = [pscustomobject]@{
                Action = 'Configure'
                PolicyStore = 'localhost'
                Name = [string]$firewallProfileName
                Enabled = $true
                DefaultInboundAction = 'Block'
                DefaultOutboundAction = 'Allow'
            }
            $firewallProfileMutation = {
                Set-NetFirewallProfile -PolicyStore 'localhost' -Profile $firewallProfileName `
                    -Enabled $true -DefaultInboundAction Block -DefaultOutboundAction Allow -ErrorAction Stop | Out-Null
            }
            $firewallProfileObserver = {
                Get-LocalGpoFirewallProfileObservation -PolicyStore 'localhost' -Name $firewallProfileName
            }
            $null = Invoke-LocalGpoFirewallMutation -OperationName 'Configure Firewall' -Definition $firewallProfileDefinition[0] `
                -IntendedState $firewallProfileIntended -Mutation $firewallProfileMutation `
                -Observe $firewallProfileObserver -ImmediatePriorState $firewallProfilePrior
            Write-Status -Level Success "Configured '$firewallProfileName' firewall profile: enabled, inbound Block, outbound Allow." -State $State
        } catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $firewallFailures.Add("Profile ${firewallProfileName}: $($_.Exception.Message)")
            Write-Status -Level Warning "Firewall profile '$firewallProfileName' failed: $($_.Exception.Message)" -State $State
        }
    }

    $preserveManagementPort = [bool]$firewallOptions.PreserveManagementPort
    $preserveWinRMChannel = [bool]$firewallOptions.SkipWinRM
    $preserveRdpChannel = Get-LocalGpoFirewallOptionFlag $firewallOptions 'SkipRDP'
    if ($null -ne $script:LocalGpoOwnershipSession -and $null -ne $script:LocalGpoOwnershipSession.ChannelSelections) {
        $channelSelections = $script:LocalGpoOwnershipSession.ChannelSelections
        if (-not $preserveWinRMChannel) { $preserveWinRMChannel = [string]$channelSelections.WinRM -eq 'Preserved' }
        if (-not $preserveRdpChannel) { $preserveRdpChannel = [string]$channelSelections.RDP -eq 'Preserved' }
    }
    $recoveryRoute = 'Restore-LocalGpoHardening -ManifestPath <earlier run-manifest.json> restores the earlier owned settings from the recorded backups; this run changes none of them.'
    if ($preserveManagementPort -or $preserveWinRMChannel) {
        $preservedPorts = @(5985, 5986)
        Write-Status "Preservation choice: WinRM/management ports $($preservedPorts -join ', ') keep inbound Allow rules; no WinRM teardown is performed by this choice." -State $State
        $winrmDeny = @(Get-LocalGpoFirewallPreservationReport -Channel WinRM)
        if ($winrmDeny.Count -gt 0) {
            Write-Status -Level Warning "Earlier owned WinRM deny/teardown settings remain in force and were not undone: $($winrmDeny -join '; '). Port exceptions alone do not re-enable WinRM. Recovery route: $recoveryRoute" -State $State
        }
    }
    if ($preserveRdpChannel) {
        Write-Status 'Preservation choice: RDP is preserved; no TCP 3389 exception is added.' -State $State
        $rdpDeny = @(Get-LocalGpoFirewallPreservationReport -Channel RDP)
        if ($rdpDeny.Count -gt 0) {
            Write-Status -Level Warning "Earlier owned RDP deny settings remain in force and were not undone: $($rdpDeny -join '; '). Recovery route: $recoveryRoute" -State $State
        }
    }

    foreach ($firewallCleanupTarget in @($firewallOptions.FirewallCleanupTargets)) {
        $firewallStore = [string]$firewallCleanupTarget.PolicyStore
        $firewallRuleName = [string]$firewallCleanupTarget.Name
        $firewallInstanceId = [string]$firewallCleanupTarget.InstanceID
        $firewallEntrySegment = ConvertTo-LocalGpoFirewallEntrySegment ($firewallRuleName + '|' + $firewallInstanceId)
        $firewallEntryId = "Firewall.Cleanup.${firewallStore}.$firewallEntrySegment"
        $firewallDefinition = @($firewallDefinitions | Where-Object EntryId -ceq $firewallEntryId)
        if ($firewallDefinition.Count -ne 1) { throw "No unique concrete firewall rule entry exists for '${firewallStore}:$firewallRuleName'." }
        try {
            $firewallRulePrior = Get-LocalGpoFirewallRuleObservation -PolicyStore $firewallStore -Name $firewallRuleName -InstanceID $firewallInstanceId
            if ([string]$firewallRulePrior.Status -eq 'Absent' -or -not [bool]$firewallRulePrior.Observed.Rule.Enabled) { continue }
            $firewallRuleIntended = [pscustomobject]@{
                Action = 'Disable'
                PolicyStore = $firewallStore
                Name = $firewallRuleName
                InstanceID = $firewallInstanceId
                Enabled = $false
            }
            $firewallRulePolicyStore = $firewallStore
            $firewallRuleTargetName = $firewallRuleName
            $firewallRuleTargetInstance = $firewallInstanceId
            $firewallRuleMutation = {
                $escapedTargetName = [System.Management.Automation.WildcardPattern]::Escape($firewallRuleTargetName)
                $exactFirewallRule = @(Get-NetFirewallRule -PolicyStore $firewallRulePolicyStore -Name $escapedTargetName -ErrorAction Stop | Where-Object {
                    [string]::Equals([string]$_.Name, $firewallRuleTargetName, [StringComparison]::OrdinalIgnoreCase) -and
                    [string]::Equals([string]$_.InstanceID, $firewallRuleTargetInstance, [StringComparison]::OrdinalIgnoreCase)
                })
                if ($exactFirewallRule.Count -ne 1) {
                    throw "Firewall rule '$firewallRuleTargetName' instance '$firewallRuleTargetInstance' changed before cleanup."
                }
                Set-NetFirewallRule -InputObject $exactFirewallRule[0] -Enabled $false -ErrorAction Stop | Out-Null
            }
            $firewallRuleObserver = {
                Get-LocalGpoFirewallRuleObservation -PolicyStore $firewallRulePolicyStore `
                    -Name $firewallRuleTargetName -InstanceID $firewallRuleTargetInstance
            }
            $null = Invoke-LocalGpoFirewallMutation -OperationName 'Configure Firewall' -Definition $firewallDefinition[0] `
                -IntendedState $firewallRuleIntended -Mutation $firewallRuleMutation `
                -Observe $firewallRuleObserver -ImmediatePriorState $firewallRulePrior
        } catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $firewallFailures.Add("Rule ${firewallStore}/$firewallRuleName`: $($_.Exception.Message)")
            Write-Status -Level Warning "Firewall rule '$firewallRuleName' in '$firewallStore' could not be disabled: $($_.Exception.Message)" -State $State
        }
    }

    foreach ($firewallRequestedRule in @(Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $firewallOptions)) {
        $firewallRequestedEntryId = 'Firewall.RequestedRule.' + (ConvertTo-LocalGpoFirewallEntrySegment ([string]$firewallRequestedRule.Name))
        $firewallRequestedDefinition = @($firewallDefinitions | Where-Object EntryId -ceq $firewallRequestedEntryId)
        if ($firewallRequestedDefinition.Count -ne 1) { throw "No unique requested-rule entry exists for '$($firewallRequestedRule.Name)'." }
        try {
            Invoke-LocalGpoFirewallRequestedRule -OperationName 'Configure Firewall' `
                -Definition $firewallRequestedDefinition[0] -RequestedRule $firewallRequestedRule `
                -State $State -StepLabel $OperationContext.StepLabel
        } catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $firewallFailures.Add("Requested rule $($firewallRequestedRule.Name): $($_.Exception.Message)")
            Write-Status -Level Warning "Requested firewall rule '$($firewallRequestedRule.Name)' failed: $($_.Exception.Message)" -State $State
        }
    }

    $staleDecisions = @(Get-LocalGpoFirewallStaleRuleDecisions -RequestedRules @(Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $firewallOptions) -OperationOptions $firewallOptions)
    foreach ($preservedStale in @($staleDecisions | Where-Object { $_.Decision -ne 'Remove' })) {
        Write-Status -Level Warning "Preserved owned firewall rule '$($preservedStale.Name)' (InstanceID: $($preservedStale.InstanceID)): it no longer matches its generated definition ($($preservedStale.Reason)), so it is treated as externally edited and left in place." -State $State
    }
    $staleTargets = @($staleDecisions | Where-Object { $_.Decision -eq 'Remove' })
    foreach ($staleTarget in $staleTargets) {
        $staleStore = [string]$staleTarget.PolicyStore
        $staleName = [string]$staleTarget.Name
        $staleInstanceId = [string]$staleTarget.InstanceID
        $staleSegment = ConvertTo-LocalGpoFirewallEntrySegment ($staleName + '|' + $staleInstanceId)
        $staleEntryId = "Firewall.StaleRule.${staleStore}.$staleSegment"
        $staleDefinition = @($firewallDefinitions | Where-Object EntryId -ceq $staleEntryId)
        if ($staleDefinition.Count -ne 1) { throw "No unique stale-rule entry exists for '${staleStore}:$staleName'." }
        try {
            $staleRulePrior = Get-LocalGpoFirewallRuleObservation -PolicyStore $staleStore -Name $staleName -InstanceID $staleInstanceId
            if ([string]$staleRulePrior.Status -eq 'Absent') { continue }
            $staleRuleIntended = [pscustomobject]@{
                Action = 'Remove'
                PolicyStore = $staleStore
                Name = $staleName
                InstanceID = $staleInstanceId
            }
            $staleRulePolicyStore = $staleStore
            $staleRuleTargetName = $staleName
            $staleRuleTargetInstance = $staleInstanceId
            $staleRuleMutation = {
                $escapedTargetName = [System.Management.Automation.WildcardPattern]::Escape($staleRuleTargetName)
                $exactStaleRule = @(Get-NetFirewallRule -PolicyStore $staleRulePolicyStore -Name $escapedTargetName -ErrorAction Stop | Where-Object {
                    [string]::Equals([string]$_.Name, $staleRuleTargetName, [StringComparison]::OrdinalIgnoreCase) -and
                    [string]::Equals([string]$_.InstanceID, $staleRuleTargetInstance, [StringComparison]::OrdinalIgnoreCase)
                })
                if ($exactStaleRule.Count -ne 1) {
                    throw "Stale firewall rule '$staleRuleTargetName' instance '$staleRuleTargetInstance' changed before removal."
                }
                Remove-NetFirewallRule -InputObject $exactStaleRule[0] -ErrorAction Stop
            }
            $staleRuleObserver = {
                Get-LocalGpoFirewallRuleObservation -PolicyStore $staleRulePolicyStore `
                    -Name $staleRuleTargetName -InstanceID $staleRuleTargetInstance
            }
            $null = Invoke-LocalGpoFirewallMutation -OperationName 'Configure Firewall' -Definition $staleDefinition[0] `
                -IntendedState $staleRuleIntended -Mutation $staleRuleMutation `
                -Observe $staleRuleObserver -ImmediatePriorState $staleRulePrior
            Write-Status -Level Success -Tag 'REMOVED' "Removed stale firewall rule '$staleName' (InstanceID: $staleInstanceId) from '$staleStore'." -State $State
        } catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $firewallFailures.Add("Stale rule ${staleStore}/${staleName}: $($_.Exception.Message)")
            Write-Status -Level Warning "Stale firewall rule '$staleName' in '$staleStore' could not be removed: $($_.Exception.Message)" -State $State
        }
    }

    if ($firewallFailures.Count -gt 0) {
        throw "Firewall configuration completed with $($firewallFailures.Count) partial failure(s): $($firewallFailures -join '; ')"
    }
    Write-Status -Level Success 'Firewall configuration completed.' -LogMessage 'Firewall profile policy and selected rules were applied.' -State $State
}

function Invoke-LocalGpoAddFirewallPorts {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }
    Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name State -Value $State
    if ([string]::IsNullOrWhiteSpace([string]$OperationContext.StepLabel) -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name StepLabel -Value ([string]$State.NextStepLabel)
    }

    $firewallOptions = $OperationContext.OperationOptions
    if ([bool]$firewallOptions.SkipFirewall -or [bool]$firewallOptions.SkipFirewallRules) {
        Write-Status -Level Skip 'Firewall port changes were suppressed.' -State $State
        return
    }
    $firewallManifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName 'Add Firewall Ports' -AllowPendingOperationId ([string]$OperationContext.OperationId)
    $firewallDefinitions = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Add Firewall Ports' -Manifest $firewallManifest -OperationOptions $firewallOptions)
    foreach ($firewallRequestedRule in @(Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $firewallOptions)) {
        $firewallRequestedEntryId = 'Firewall.RequestedRule.' + (ConvertTo-LocalGpoFirewallEntrySegment ([string]$firewallRequestedRule.Name))
        $firewallRequestedDefinition = @($firewallDefinitions | Where-Object EntryId -ceq $firewallRequestedEntryId)
        if ($firewallRequestedDefinition.Count -ne 1) { throw "No unique requested-rule entry exists for '$($firewallRequestedRule.Name)'." }
        Invoke-LocalGpoFirewallRequestedRule -OperationName 'Add Firewall Ports' `
            -Definition $firewallRequestedDefinition[0] -RequestedRule $firewallRequestedRule `
            -State $State -StepLabel $OperationContext.StepLabel
    }
}

function Set-FirewallConfiguration {
    [CmdletBinding()]
    param(
        [int[]]$FirewallPorts,
        [int[]]$AdditionalPorts,
        [switch]$NonInteractive,
        [switch]$Prompt,
        [switch]$PreserveManagementPort,
        [string]$StepLabel,
        [object]$State = $null
    )

    $script:LocalGpoOperationPrerequisiteOptions['Configure Firewall'] = @{
        FirewallPorts = @($FirewallPorts)
        AdditionalPorts = @($AdditionalPorts)
        NonInteractive = [bool]$NonInteractive
        Prompt = [bool]$Prompt
        PreserveManagementPort = [bool]$PreserveManagementPort
    }
    try {
        Invoke-HardeningOperation -OperationName 'Configure Firewall' -ProgressMessage 'Configuring local firewall profiles and rules' -ScriptBlock {} -StepLabel $StepLabel -State $State
    } finally {
        $script:LocalGpoOperationPrerequisiteOptions.Remove('Configure Firewall')
    }
}

function Add-FirewallPort {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]]$Ports,
        [ValidateSet('TCP', 'UDP', 'Both')][string]$Protocol,
        [string]$StepLabel,
        [object]$State = $null
    )

    $script:LocalGpoOperationPrerequisiteOptions['Add Firewall Ports'] = @{
        Ports = @($Ports)
        Protocol = $Protocol
    }
    try {
        Invoke-HardeningOperation -OperationName 'Add Firewall Ports' -ProgressMessage 'Adding requested inbound firewall ports' -ScriptBlock {} -StepLabel $StepLabel -State $State
    } finally {
        $script:LocalGpoOperationPrerequisiteOptions.Remove('Add Firewall Ports')
    }
}

Register-LocalGpoFirewallOperations
