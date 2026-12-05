#Requires -Version 5.1

$script:LocalGpoWinRMStopTimeoutSeconds = 30
$script:LocalGpoWinRMRemotingRecoveryLimitation = 'Disable-PSRemoting changes registered PowerShell endpoint access; automatic endpoint re-enablement and access-control restoration are unsupported.'
$script:LocalGpoRDPServiceStopTimeoutSeconds = 30
$script:LocalGpoDirectServiceStopTimeoutSeconds = 30

function Get-LocalGpoDirectServiceObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'sshd')][string]$ServiceName)

    $configurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $ServiceName
    $services = @(Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $ServiceName) -ErrorAction Stop)
    if ($services.Count -gt 1) { throw "Win32_Service returned more than one $ServiceName service record." }
    if ($services.Count -eq 0) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Name = $ServiceName
            Identity = 'Service:' + $ServiceName
            ConfigurationPath = $configurationPath
            Status = 'Absent'
            RuntimeState = ''
            StartMode = ''
            DelayedAutoStart = [pscustomobject]@{
                Path = $configurationPath
                Name = 'DelayedAutoStart'
                KeyPresent = $false
                Present = $false
                Type = $null
                Value = $null
                Status = 'Absent'
            }
        }
    }
    $service = $services[0]
    if ([string]$service.Name -cne $ServiceName -or
        [string]$service.State -notin @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
        [string]$service.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw "Win32_Service returned an invalid $ServiceName identity, runtime state, or startup mode."
    }
    $delayedAutoStart = Get-LocalGpoRegistryValueState -Path $configurationPath -Name 'DelayedAutoStart'
    if ([string]$delayedAutoStart.Path -cne $configurationPath -or [string]$delayedAutoStart.Name -cne 'DelayedAutoStart' -or
        [string]$delayedAutoStart.Status -notin @('Captured', 'Absent')) {
        throw "The DelayedAutoStart observation for $ServiceName has an invalid registry identity or status."
    }
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Name = $ServiceName
        Identity = 'Service:' + $ServiceName
        ConfigurationPath = $configurationPath
        Status = 'Captured'
        RuntimeState = [string]$service.State
        StartMode = [string]$service.StartMode
        DelayedAutoStart = $delayedAutoStart
    }
}

function Test-LocalGpoDirectServiceObservationEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    return ([string]$Left.Name -ceq [string]$Right.Name -and
        [string]$Left.Identity -ceq [string]$Right.Identity -and
        [string]$Left.ConfigurationPath -ceq [string]$Right.ConfigurationPath -and
        [string]$Left.Status -ceq [string]$Right.Status -and
        [string]$Left.RuntimeState -ceq [string]$Right.RuntimeState -and
        [string]$Left.StartMode -ceq [string]$Right.StartMode -and
        (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $Left.DelayedAutoStart -Right $Right.DelayedAutoStart))
}

function Get-LocalGpoWinRMListenerIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$ListenerRecord)

    $listener = $ListenerRecord.Listener
    if ($null -eq $listener) { throw 'A WinRM listener record has no listener identity object.' }
    $name = [string]$listener.Name
    if ([string]::IsNullOrWhiteSpace($name)) { $name = [string]$listener.PSChildName }
    $path = [string]$listener.PSPath
    if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($path) -or
        $path -notmatch '(?i)(?:^|[\\:])localhost[\\/]Listener[\\/][^\\/]+$') {
        throw 'A WinRM listener record has no exact WSMan listener path and name.'
    }
    $keys = if ($null -ne $listener.PSObject.Properties['Keys']) { $listener.Keys } else { $null }
    if ($null -eq $keys) { throw "WinRM listener '$name' has no stable provider keys." }
    $keyText = ConvertTo-Json -InputObject $keys -Compress -Depth 8
    return ('WinRMListener:' + $name + ':' + $keyText)
}

function Assert-LocalGpoWinRMListenerInventoryContent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Inventory)

    if ([string]$Inventory.Status -notin @('Captured', 'Absent')) {
        throw "WinRM listener discovery is $($Inventory.Status), not an adequate captured state."
    }
    $listeners = @($Inventory.Listeners)
    if ([string]$Inventory.Status -eq 'Captured' -and
        ([int]$Inventory.ListenerCount -le 0 -or $listeners.Count -ne [int]$Inventory.ListenerCount)) {
        throw 'The captured WinRM listener inventory has an inconsistent listener count.'
    }
    if ([string]$Inventory.Status -eq 'Absent' -and
        ([int]$Inventory.ListenerCount -ne 0 -or $listeners.Count -ne 0)) {
        throw 'The absent WinRM listener inventory has a fabricated listener record.'
    }
    $identities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($listenerRecord in $listeners) {
        if ($null -eq $listenerRecord.PSObject.Properties['Properties']) {
            throw 'A captured WinRM listener is missing its provider property inventory.'
        }
        $identity = Get-LocalGpoWinRMListenerIdentity -ListenerRecord $listenerRecord
        if (-not $identities.Add($identity)) { throw "The WinRM listener inventory repeats '$identity'." }
        $propertyNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($property in @($listenerRecord.Properties)) {
            if ([string]::IsNullOrWhiteSpace([string]$property.Name) -or -not $propertyNames.Add([string]$property.Name)) {
                throw "WinRM listener '$identity' has a missing or repeated provider property."
            }
        }
    }
}

function Get-LocalGpoWinRMListenerState {
    [CmdletBinding()]
    param()

    try {
        $providers = @(Get-PSProvider -PSProvider WSMan -ErrorAction Stop)
    } catch {
        if ($_.Exception -is [System.Management.Automation.ProviderNotFoundException] -or
            [string]$_.FullyQualifiedErrorId -match '^ProviderNotFound(?:,|$)') {
            return [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                Status = 'Unavailable'
                ListenerCount = $null
                Listeners = @()
                Reason = 'The WSMan PowerShell provider is unavailable; listener state was not discoverable.'
            }
        }
        throw
    }
    if ($providers.Count -eq 0) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Status = 'Unavailable'
            ListenerCount = $null
            Listeners = @()
            Reason = 'The WSMan PowerShell provider is unavailable; listener state was not discoverable.'
        }
    }

    $listeners = New-Object 'System.Collections.Generic.List[object]'
    foreach ($listener in @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop)) {
        $listenerProperties = [ordered]@{}
        foreach ($property in $listener.PSObject.Properties) {
            if ($property.MemberType -in @('NoteProperty', 'Property', 'AliasProperty')) {
                $listenerProperties[$property.Name] = $property.Value
            }
        }
        $listenerPath = [string]$listener.PSPath
        $childProperties = @(Get-ChildItem -LiteralPath $listenerPath -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                Value = $_.Value
                Type = [string]$_.Type
                Keys = $_.Keys
            }
        } | Sort-Object Name)
        $listeners.Add([pscustomobject]@{
            Listener = [pscustomobject]$listenerProperties
            Properties = $childProperties
        })
    }
    $listenerArray = $listeners.ToArray()
    $state = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Status = if ($listenerArray.Count -eq 0) { 'Absent' } else { 'Captured' }
        ListenerCount = $listenerArray.Count
        Listeners = $listenerArray
        Reason = $null
    }
    Assert-LocalGpoWinRMListenerInventoryContent -Inventory $state
    return $state
}

function Get-LocalGpoWinRMServiceObservation {
    [CmdletBinding()]
    param()

    $services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop)
    if ($services.Count -gt 1) { throw 'Win32_Service returned more than one WinRM service record.' }
    if ($services.Count -eq 0) {
        $delayedAutoStart = [pscustomobject]@{
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'; Name = 'DelayedAutoStart'
            KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent'
        }
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Name = 'WinRM'
            Status = 'Absent'
            RuntimeState = $null
            StartMode = $null
            DelayedAutoStart = $delayedAutoStart
        }
    }
    $service = $services[0]
    if ([string]$service.Name -cne 'WinRM' -or [string]$service.State -notin @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending')) {
        throw 'Win32_Service returned an invalid WinRM service identity or runtime state.'
    }
    if ([string]$service.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw "Win32_Service returned an unsupported WinRM startup mode '$($service.StartMode)'."
    }
    $configurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'
    $delayedAutoStart = Get-LocalGpoRegistryValueState -Path $configurationPath -Name 'DelayedAutoStart'
    $serviceTarget = [pscustomobject]@{ ConfigurationPath = $configurationPath }
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $delayedAutoStart -Target $serviceTarget -Description 'Current WinRM observation'
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Name = 'WinRM'
        Status = 'Captured'
        RuntimeState = [string]$service.State
        StartMode = [string]$service.StartMode
        DelayedAutoStart = $delayedAutoStart
    }
}

function Get-LocalGpoWinRMPowerShellEndpointState {
    [CmdletBinding()]
    param()

    $providers = @(Get-PSProvider -PSProvider WSMan -ErrorAction Stop)
    if ($providers.Count -eq 0) { throw 'The WSMan PowerShell provider is unavailable; PowerShell endpoint state was not discoverable.' }
    $endpointFields = @('PSVersion', 'StartupScript', 'RunAsUser', 'Permission', 'SecurityDescriptorSddl', 'ConfigFilePath', 'SessionType', 'LanguageMode', 'ThreadOptions', 'ApartmentState', 'ResourceUri')
    $endpoints = New-Object 'System.Collections.Generic.List[object]'
    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($endpoint in @(Get-PSSessionConfiguration -ErrorAction Stop)) {
        $name = [string]$endpoint.Name
        if ([string]::IsNullOrWhiteSpace($name) -or -not $names.Add($name)) {
            throw 'PowerShell endpoint discovery returned an empty or repeated endpoint name.'
        }
        $record = [ordered]@{ Name = $name }
        foreach ($field in $endpointFields) {
            $property = $endpoint.PSObject.Properties[$field]
            $record[$field] = if ($null -eq $property -or $null -eq $property.Value) { $null } else { [string]$property.Value }
        }
        $endpoints.Add([pscustomobject]$record)
    }
    $endpointArray = $endpoints.ToArray()
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Status = 'Captured'
        EndpointCount = $endpointArray.Count
        Endpoints = @($endpointArray | Sort-Object Name)
    }
}

function Get-LocalGpoWinRMEndpointIdentities {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$EndpointState)
    $identities = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($endpoint in @($EndpointState.Endpoints)) {
        $name = [string]$endpoint.Name
        if ([string]::IsNullOrWhiteSpace($name) -or -not $seen.Add($name)) {
            throw 'PowerShell endpoint evidence contains an empty or repeated endpoint identity.'
        }
        $identities.Add($name)
    }
    return $identities.ToArray()
}

function Assert-LocalGpoWinRMActionIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        $ImmediatePriorState,
        [object[]]$PriorStateReferences = @()
    )

    if ($OperationName -cne 'Remove Remote Management' -or [string]$Definition.Channel -cne 'WinRM') {
        throw 'WinRM teardown actions are restricted to the Remove Remote Management WinRM channel.'
    }
    switch ([string]$Definition.Type) {
        'WinRMPowerShellRemoting' {
            $definitionValid = [string]$Definition.EntryId -ceq 'WinRM.PSRemoting' -and
                [string]$Definition.Identity -ceq 'WinRM:PowerShellSessionConfigurations' -and
                [string]$Definition.Store -ceq 'WSMan:\localhost\Plugin' -and [bool]$Definition.FirewallControlled
            $recoveryLimitation = $script:LocalGpoWinRMRemotingRecoveryLimitation
            $expectedNames = @('Action', 'EndpointIdentities', 'RecoveryMode', 'RecoveryLimitation')
            if (-not $definitionValid -or @($PriorStateReferences).Count -ne 1 -or
                [string]$PriorStateReferences[0].SelectorType -cne 'NonRestorableAction' -or
                [string]$PriorStateReferences[0].RecoveryMode -cne 'NotRestorable' -or
                [string]$PriorStateReferences[0].RecoveryLimitation -cne $recoveryLimitation -or
                [string]$IntendedState.Action -cne 'DisablePSRemoting' -or
                [string]$IntendedState.RecoveryMode -cne 'NotRestorable' -or
                [string]$IntendedState.RecoveryLimitation -cne $recoveryLimitation -or
                ($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|' -cne (($expectedNames | Sort-Object) -join '|')) {
                throw 'Disable-PSRemoting intent does not match its nonrestorable endpoint-action contract.'
            }
            if ($null -eq $ImmediatePriorState -or [string]$ImmediatePriorState.Status -cne 'Captured' -or
                [int]$ImmediatePriorState.EndpointCount -ne @($ImmediatePriorState.Endpoints).Count -or
                [string]$ImmediatePriorState.Service.Status -cne 'Captured' -or
                [string]$ImmediatePriorState.Service.RuntimeState -cne 'Running') {
                throw 'Disable-PSRemoting requires a captured endpoint list and a currently running WinRM service.'
            }
            $actualNames = @(Get-LocalGpoWinRMEndpointIdentities -EndpointState $ImmediatePriorState)
            if (($actualNames -join "`n") -cne (@($IntendedState.EndpointIdentities) -join "`n")) {
                throw 'Disable-PSRemoting endpoint identities do not match the immediate prior observation.'
            }
            break
        }
        'WinRMListener' {
            $expectedNames = @('Action', 'ListenerIdentities', 'RecoveryMode', 'RecoveryLimitation')
            $definitionValid = [string]$Definition.EntryId -ceq 'WinRM.Listeners' -and
                [string]$Definition.Identity -ceq 'WinRM:Listeners' -and
                [string]$Definition.Store -ceq 'WSMan:\localhost\Listener' -and -not [bool]$Definition.FirewallControlled
            if (-not $definitionValid -or [string]$IntendedState.Action -cne 'RemoveListeners' -or
                [string]$IntendedState.RecoveryMode -cne 'ManualEvidenceRetained' -or
                [string]$IntendedState.RecoveryLimitation -cne 'WinRM listeners are recorded with exact provider identities and properties; automatic listener recreation is unsupported.' -or
                ($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|' -cne (($expectedNames | Sort-Object) -join '|')) {
                throw 'WinRM listener intent does not match the package listener-removal contract.'
            }
            if ($null -eq $ImmediatePriorState -or [string]$ImmediatePriorState.Status -cne 'Captured' -or
                [int]$ImmediatePriorState.ListenerCount -ne @($ImmediatePriorState.Listeners).Count) {
                throw 'WinRM listener removal requires complete immediate listener evidence.'
            }
            Assert-LocalGpoWinRMListenerInventoryContent -Inventory $ImmediatePriorState
            $priorListener = @($PriorStateReferences | Where-Object { [string]$_.SelectorType -ceq 'WinRMListeners' })
            if ($priorListener.Count -ne 1 -or [string]$priorListener[0].StateStatus -cne 'Captured' -or
                [int]$priorListener[0].StoredListenerCount -ne @($priorListener[0].StoredListeners).Count) {
                throw 'WinRM listener removal has no complete hash-validated baseline listener inventory.'
            }
            $baselineState = [pscustomobject]@{
                Status = 'Captured'
                ListenerCount = [int]$priorListener[0].StoredListenerCount
                Listeners = @($priorListener[0].StoredListeners)
            }
            Assert-LocalGpoWinRMListenerInventoryContent -Inventory $baselineState
            $baselineJson = ConvertTo-Json -InputObject @($baselineState.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ }) -Compress -Depth 20
            $immediateJson = ConvertTo-Json -InputObject @($ImmediatePriorState.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ }) -Compress -Depth 20
            if ($baselineJson -cne $immediateJson) {
                throw 'The current WinRM listeners differ from the hash-validated backup; refusing to delete changed listeners.'
            }
            $identities = @($ImmediatePriorState.Listeners | ForEach-Object { Get-LocalGpoWinRMListenerIdentity $_ } | Sort-Object)
            if (($identities -join "`n") -cne (@($IntendedState.ListenerIdentities | Sort-Object) -join "`n")) {
                throw 'WinRM listener intent identities do not match the exact immediate prior listener records.'
            }
            break
        }
        'WinRMService' {
            $expectedNames = @('Action', 'ServiceName', 'DesiredStartupType', 'StopTimeoutSeconds')
            if ([string]$Definition.EntryId -cne 'Service.WinRM' -or [string]$Definition.Identity -cne 'Service:WinRM' -or
                [string]$Definition.Store -cne 'ServiceControlManager' -or [bool]$Definition.FirewallControlled -or
                [string]$IntendedState.Action -cne 'StopAndDisable' -or [string]$IntendedState.ServiceName -cne 'WinRM' -or
                [string]$IntendedState.DesiredStartupType -cne 'Disabled' -or
                [int]$IntendedState.StopTimeoutSeconds -ne $script:LocalGpoWinRMStopTimeoutSeconds -or
                ($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|' -cne (($expectedNames | Sort-Object) -join '|') -or
                $null -eq $ImmediatePriorState -or [string]$ImmediatePriorState.Name -cne 'WinRM' -or
                [string]$ImmediatePriorState.Status -notin @('Captured', 'Absent')) {
                throw 'WinRM service intent does not match the package bounded stop-and-disable contract.'
            }
            $serviceReference = @($PriorStateReferences | Where-Object { [string]$_.SelectorType -ceq 'Service' -and [string]$_.StoredService.Name -ceq 'WinRM' })
            if ($serviceReference.Count -ne 1 -or [string]$serviceReference[0].StateStatus -notin @('Captured', 'Absent')) {
                throw 'WinRM service shutdown has no adequate hash-validated prior service evidence.'
            }
            if ([string]$ImmediatePriorState.Status -eq 'Captured') {
                $stored = $serviceReference[0].StoredService
                $target = [pscustomobject]@{ ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' }
                if ([string]$stored.Status -ne 'Captured' -or $null -eq $stored.Configuration -or $null -eq $stored.Runtime -or
                    [string]$stored.Runtime.State -cne [string]$ImmediatePriorState.RuntimeState -or
                    [string]$stored.Configuration.StartMode -cne [string]$ImmediatePriorState.StartMode) {
                    throw 'WinRM baseline and immediate service startup/runtime observations differ.'
                }
                $delayed = ConvertTo-LocalGpoServiceRecoveryDelayedState -ServiceRecord $stored -Target $target
                Assert-LocalGpoDirectServiceDelayedAutoStartState -State $ImmediatePriorState.DelayedAutoStart -Target $target -Description 'Immediate WinRM observation'
                if (-not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $delayed -Right $ImmediatePriorState.DelayedAutoStart)) {
                    throw 'WinRM DelayedAutoStart changed after backup; refusing service teardown.'
                }
            }
            break
        }
        default { throw "Mutation '$($Definition.EntryId)' is not a package-owned WinRM teardown action." }
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'WinRM.IntendedState'
    Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'WinRM.ImmediatePriorState'
}

function Assert-LocalGpoWinRMActionObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        $ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    switch ([string]$Definition.Type) {
        'WinRMPowerShellRemoting' {
            if ([string]$ObservedState.Action -cne 'DisablePSRemoting' -or
                [string]$ObservedState.CommandStatus -notin @('Returned', 'Failed', 'Unknown') -or
                [string]$ObservedState.EndpointStatus -notin @('Captured', 'Unavailable') -or
                [string]$ObservedState.Outcome -notin @('Disabled', 'Failed', 'Unknown') -or
                [int]$ObservedState.EndpointCount -ne @($ObservedState.Endpoints).Count) {
                throw 'Disable-PSRemoting outcome has an invalid command, endpoint, or result status.'
            }
            if ($RequireSuccess -and ([string]$ObservedState.CommandStatus -ne 'Returned' -or
                [string]$ObservedState.EndpointStatus -ne 'Captured' -or [string]$ObservedState.Outcome -ne 'Disabled')) {
                throw 'Disable-PSRemoting cannot complete without a returned command and readable endpoint evidence.'
            }
            if ([string]$ObservedState.EndpointStatus -eq 'Captured') {
                $actual = @(Get-LocalGpoWinRMEndpointIdentities -EndpointState $ObservedState)
                if ([int]$ObservedState.EndpointCount -ne $actual.Count) { throw 'Disable-PSRemoting endpoint outcome count is inconsistent.' }
            }
            break
        }
        'WinRMListener' {
            $results = @($ObservedState.Results)
            $targetIdentities = @($IntendedState.ListenerIdentities | Sort-Object)
            if ([string]$ObservedState.Action -cne 'RemoveListeners' -or
                [int]$ObservedState.ListenerCount -ne $targetIdentities.Count -or $results.Count -ne $targetIdentities.Count) {
                throw 'WinRM listener outcome does not contain one result for every exact target.'
            }
            for ($index = 0; $index -lt $targetIdentities.Count; $index++) {
                $result = @($results | Where-Object { [string]$_.Identity -ceq [string]$targetIdentities[$index] })
                if ($result.Count -ne 1 -or [string]$result[0].DeleteStatus -notin @('Succeeded', 'Failed', 'NotAttempted') -or
                    [string]$result[0].PresenceAfter -notin @('Absent', 'Present', 'Unknown')) {
                    throw "WinRM listener outcome for '$($targetIdentities[$index])' is incomplete or invalid."
                }
                if ($RequireSuccess -and ([string]$result[0].DeleteStatus -ne 'Succeeded' -or [string]$result[0].PresenceAfter -ne 'Absent')) {
                    throw "WinRM listener '$($targetIdentities[$index])' was not verified absent after deletion."
                }
            }
            break
        }
        'WinRMService' {
            if ([string]$ObservedState.Name -cne 'WinRM' -or
                [string]$ObservedState.Outcome -notin @('Absent', 'AlreadyDisabled', 'Disabled', 'TimedOut', 'Failed', 'Partial') -or
                [string]$ObservedState.StopStatus -notin @('NotNeeded', 'Requested', 'Stopped', 'TimedOut', 'Failed', 'Unknown') -or
                [string]$ObservedState.DisableStatus -notin @('NotNeeded', 'Succeeded', 'Failed', 'NotAttempted') -or
                [string]$ObservedState.RuntimeState -notin @('', 'Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
                [string]$ObservedState.StartMode -notin @('', 'Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
                throw 'WinRM service outcome has an invalid stop, disable, or observed service state.'
            }
            if ($RequireSuccess -and -not ([string]$ObservedState.Outcome -in @('Absent', 'AlreadyDisabled', 'Disabled') -and
                ([string]$ObservedState.Outcome -eq 'Absent' -or
                    ([string]$ObservedState.RuntimeState -eq 'Stopped' -and [string]$ObservedState.StartMode -eq 'Disabled')))) {
                throw 'WinRM service shutdown cannot complete without a stopped service configured as Disabled.'
            }
            $target = [pscustomobject]@{ ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' }
            Assert-LocalGpoDirectServiceDelayedAutoStartState -State $ObservedState.DelayedAutoStart -Target $target -Description 'Observed WinRM service state'
            break
        }
        default { throw "Mutation '$($Definition.EntryId)' is not a package-owned WinRM teardown action." }
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $ObservedState -Path 'WinRM.ObservedState'
}

function Invoke-LocalGpoWinRMDisablePSRemoting {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    Assert-LocalGpoRemoteManagementActionPrerequisites -ActionName 'WinRM.PSRemoting' `
        -OperationOptions $OperationContext.OperationOptions | Out-Null
    $serviceState = Get-LocalGpoWinRMServiceObservation
    if ([string]$serviceState.Status -ne 'Captured' -or [string]$serviceState.RuntimeState -ne 'Running') {
        throw "Disable-PSRemoting requires a running WinRM service; current state is '$($serviceState.RuntimeState)'."
    }
    $endpointState = Get-LocalGpoWinRMPowerShellEndpointState
    $endpointIdentities = @(Get-LocalGpoWinRMEndpointIdentities -EndpointState $endpointState)
    $immediatePriorState = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Status = 'Captured'
        EndpointCount = [int]$endpointState.EndpointCount
        Endpoints = @($endpointState.Endpoints)
        Service = $serviceState
    }
    $intendedState = [pscustomobject]@{
        Action = 'DisablePSRemoting'
        EndpointIdentities = $endpointIdentities
        RecoveryMode = 'NotRestorable'
        RecoveryLimitation = $script:LocalGpoWinRMRemotingRecoveryLimitation
    }
    $winRMRemotingCommandStatus = [pscustomobject]@{ Value = 'NotStarted' }
    $mutation = {
        $currentService = Get-LocalGpoWinRMServiceObservation
        $currentEndpoints = Get-LocalGpoWinRMPowerShellEndpointState
        if ([string]$currentService.Status -ne 'Captured' -or [string]$currentService.RuntimeState -ne 'Running' -or
            (ConvertTo-Json -InputObject $currentEndpoints.Endpoints -Compress -Depth 16) -cne
                (ConvertTo-Json -InputObject $endpointState.Endpoints -Compress -Depth 16)) {
            throw 'WinRM service or PowerShell endpoint evidence changed before Disable-PSRemoting.'
        }
        $oldProgressPreference = $ProgressPreference
        try {
            $ProgressPreference = 'SilentlyContinue'
            $winRMRemotingCommandStatus.Value = 'Running'
            Disable-PSRemoting -Force -ErrorAction Stop
            $winRMRemotingCommandStatus.Value = 'Returned'
        } catch {
            $winRMRemotingCommandStatus.Value = 'Failed'
            throw
        } finally {
            $ProgressPreference = $oldProgressPreference
        }
    }
    $observe = {
        $observedEndpoints = @()
        $endpointStatus = 'Unavailable'
        try {
            $afterEndpoints = Get-LocalGpoWinRMPowerShellEndpointState
            $observedEndpoints = @($afterEndpoints.Endpoints)
            $endpointStatus = 'Captured'
        } catch { }
        [pscustomobject]@{
            Action = 'DisablePSRemoting'
            CommandStatus = if ($winRMRemotingCommandStatus.Value -eq 'NotStarted') { 'Unknown' } else { $winRMRemotingCommandStatus.Value }
            EndpointStatus = $endpointStatus
            EndpointCount = $observedEndpoints.Count
            Endpoints = $observedEndpoints
            Outcome = if ($winRMRemotingCommandStatus.Value -eq 'Returned' -and $endpointStatus -eq 'Captured') { 'Disabled' } elseif ($winRMRemotingCommandStatus.Value -eq 'Failed') { 'Failed' } else { 'Unknown' }
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        }
    }
    Write-Status -Tag WinRM 'Disabling PowerShell remoting endpoints with Disable-PSRemoting...' -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId 'WinRM.PSRemoting' `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag WinRM 'Disable-PSRemoting returned and endpoint state remained readable.' -State $State
}

function Invoke-LocalGpoWinRMListenerRemoval {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName $OperationContext.OperationName -AllowPendingOperationId $OperationContext.OperationId
    $baseline = Get-LocalGpoManifestInventory -Manifest $manifest -Name 'WinRMListenerInventory'
    if ([string]$baseline.Status -eq 'Absent') {
        Write-Status -Level Skip -Tag WinRM 'No WinRM listeners were captured; listener deletion is not required.' -State $State
        return
    }
    Assert-LocalGpoWinRMListenerInventoryContent -Inventory $baseline
    $current = Get-LocalGpoWinRMListenerState
    if ([string]$current.Status -notin @('Captured', 'Absent')) {
        throw "WinRM listener deletion is prohibited because current listener discovery is $($current.Status)."
    }
    if ([string]$current.Status -ne 'Captured') {
        throw 'The captured WinRM listeners disappeared or became unavailable before deletion; refusing a stale mutation.'
    }
    $identities = @($current.Listeners | ForEach-Object { Get-LocalGpoWinRMListenerIdentity $_ } | Sort-Object)
    $immediatePriorState = [pscustomobject]@{
        CapturedAtUtc = [string]$current.CapturedAtUtc
        Status = [string]$current.Status
        ListenerCount = [int]$current.ListenerCount
        Listeners = @($current.Listeners)
    }
    $intendedState = [pscustomobject]@{
        Action = 'RemoveListeners'
        ListenerIdentities = $identities
        RecoveryMode = 'ManualEvidenceRetained'
        RecoveryLimitation = 'WinRM listeners are recorded with exact provider identities and properties; automatic listener recreation is unsupported.'
    }
    $winRMListenerResults = New-Object 'System.Collections.Generic.List[object]'
    foreach ($listenerRecord in @($current.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ })) {
        $winRMListenerResults.Add([pscustomobject]@{
            Identity = Get-LocalGpoWinRMListenerIdentity -ListenerRecord $listenerRecord
            Path = [string]$listenerRecord.Listener.PSPath
            DeleteStatus = 'NotAttempted'
            PresenceAfter = 'Unknown'
            ErrorType = $null
        })
    }
    $mutation = {
        $latest = Get-LocalGpoWinRMListenerState
        $latestJson = ConvertTo-Json -InputObject @($latest.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ }) -Compress -Depth 20
        $priorJson = ConvertTo-Json -InputObject @($current.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ }) -Compress -Depth 20
        if ([string]$latest.Status -ne 'Captured' -or $latestJson -cne $priorJson) {
            throw 'The exact WinRM listener collection changed before deletion.'
        }
        foreach ($listenerRecord in @($current.Listeners | Sort-Object { Get-LocalGpoWinRMListenerIdentity $_ })) {
            $identity = Get-LocalGpoWinRMListenerIdentity -ListenerRecord $listenerRecord
            $path = [string]$listenerRecord.Listener.PSPath
            $targetResult = @($winRMListenerResults | Where-Object Identity -ceq $identity)[0]
            $deleteStatus = 'NotAttempted'
            $errorType = $null
            try {
                Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
                $deleteStatus = 'Succeeded'
            } catch {
                $deleteStatus = 'Failed'
                $errorType = $_.Exception.GetType().FullName
            }
            $targetResult.DeleteStatus = $deleteStatus
            $targetResult.ErrorType = $errorType
        }
        if (@($winRMListenerResults | Where-Object DeleteStatus -ne 'Succeeded').Count -gt 0) {
            throw 'One or more exact WinRM listener deletions failed.'
        }
    }
    $observe = {
        $afterState = Get-LocalGpoWinRMListenerState
        $observedResults = New-Object 'System.Collections.Generic.List[object]'
        foreach ($priorResult in $winRMListenerResults) {
            $isPresent = $false
            if ([string]$afterState.Status -eq 'Captured') {
                $isPresent = @($afterState.Listeners | Where-Object {
                    [string](Get-LocalGpoWinRMListenerIdentity -ListenerRecord $_) -ceq [string]$priorResult.Identity
                }).Count -gt 0
            } elseif ([string]$afterState.Status -ne 'Absent') {
                $priorResult.PresenceAfter = 'Unknown'
                $observedResults.Add($priorResult)
                continue
            }
            $priorResult.PresenceAfter = if ($isPresent) { 'Present' } else { 'Absent' }
            $observedResults.Add($priorResult)
        }
        [pscustomobject]@{
            Action = 'RemoveListeners'
            ListenerCount = $identities.Count
            Results = $observedResults.ToArray()
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        }
    }
    Write-Status -Tag WinRM "Removing $($identities.Count) exact WinRM listener(s)..." -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId 'WinRM.Listeners' `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag WinRM "Removed and verified $($identities.Count) captured WinRM listener(s)." -State $State
}

function Wait-LocalGpoWinRMServiceStoppedBounded {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Service, [Parameter(Mandatory = $true)][int]$TimeoutSeconds)
    $Service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds($TimeoutSeconds))
}

function Invoke-LocalGpoWinRMServiceShutdown {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $immediatePriorState = Get-LocalGpoWinRMServiceObservation
    if ([string]$immediatePriorState.Status -eq 'Absent') {
        Write-Status -Level Skip -Tag WinRM 'WinRM service is absent; no service teardown is required.' -State $State
        return
    }
    if ([string]$immediatePriorState.RuntimeState -eq 'Stopped' -and [string]$immediatePriorState.StartMode -eq 'Disabled') {
        Write-Status -Level Skip -Tag WinRM 'WinRM is already stopped and disabled.' -State $State
        return
    }
    $intendedState = [pscustomobject]@{
        Action = 'StopAndDisable'
        ServiceName = 'WinRM'
        DesiredStartupType = 'Disabled'
        StopTimeoutSeconds = $script:LocalGpoWinRMStopTimeoutSeconds
    }
    $winRMServiceProgress = [pscustomobject]@{ StopStatus = 'NotNeeded'; DisableStatus = 'NotAttempted' }
    $mutation = {
        $current = Get-LocalGpoWinRMServiceObservation
        if ([string]$current.Status -ne [string]$immediatePriorState.Status -or
            [string]$current.RuntimeState -ne [string]$immediatePriorState.RuntimeState -or
            [string]$current.StartMode -ne [string]$immediatePriorState.StartMode -or
            -not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $current.DelayedAutoStart -Right $immediatePriorState.DelayedAutoStart)) {
            throw 'The WinRM service state changed after its immediate prior observation.'
        }
        if ([string]$current.RuntimeState -eq 'Running') {
            $serviceObjects = @(Get-Service -Name 'WinRM' -ErrorAction Stop)
            if ($serviceObjects.Count -ne 1 -or [string]$serviceObjects[0].Name -cne 'WinRM') {
                throw 'The WinRM service-control object could not be uniquely identified.'
            }
            $winRMServiceProgress.StopStatus = 'Requested'
            try {
                $serviceObjects[0].Stop()
                Wait-LocalGpoWinRMServiceStoppedBounded -Service $serviceObjects[0] -TimeoutSeconds $script:LocalGpoWinRMStopTimeoutSeconds
                $winRMServiceProgress.StopStatus = 'Stopped'
            } catch {
                $stopFailure = $_.Exception.GetBaseException()
                if ($_.Exception -is [System.TimeoutException] -or
                    $_.Exception -is [System.ServiceProcess.TimeoutException] -or
                    $stopFailure -is [System.TimeoutException] -or
                    $stopFailure -is [System.ServiceProcess.TimeoutException]) {
                    $winRMServiceProgress.StopStatus = 'TimedOut'
                    throw 'WinRM did not reach Stopped within the bounded 30 second wait.'
                }
                $winRMServiceProgress.StopStatus = 'Failed'
                throw
            }
        }
        $winRMServiceProgress.DisableStatus = 'Attempted'
        try {
            Set-Service -Name 'WinRM' -StartupType Disabled -ErrorAction Stop
            $winRMServiceProgress.DisableStatus = 'Succeeded'
        } catch {
            $winRMServiceProgress.DisableStatus = 'Failed'
            throw
        }
    }
    $observe = {
        $after = Get-LocalGpoWinRMServiceObservation
        $outcome = if ([string]$after.Status -eq 'Absent') { 'Absent' }
            elseif ($winRMServiceProgress.StopStatus -eq 'TimedOut') { 'TimedOut' }
            elseif ($winRMServiceProgress.StopStatus -eq 'Failed' -or $winRMServiceProgress.DisableStatus -eq 'Failed') { 'Failed' }
            elseif ([string]$after.RuntimeState -eq 'Stopped' -and [string]$after.StartMode -eq 'Disabled') {
                if ($winRMServiceProgress.StopStatus -eq 'NotNeeded' -and $winRMServiceProgress.DisableStatus -eq 'NotAttempted') { 'AlreadyDisabled' } else { 'Disabled' }
            } else { 'Partial' }
        [pscustomobject]@{
            Name = 'WinRM'
            Outcome = $outcome
            StopStatus = if ($winRMServiceProgress.StopStatus -eq 'Requested') { 'Unknown' } else { $winRMServiceProgress.StopStatus }
            DisableStatus = if ($winRMServiceProgress.DisableStatus -eq 'Attempted') { 'Unknown' } else { $winRMServiceProgress.DisableStatus }
            RuntimeState = [string]$after.RuntimeState
            StartMode = [string]$after.StartMode
            DelayedAutoStart = $after.DelayedAutoStart
            ObservedAtUtc = [string]$after.CapturedAtUtc
        }
    }
    Write-Status -Tag WinRM 'Stopping and disabling the WinRM service with a bounded 30 second stop wait...' -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId 'Service.WinRM' `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag WinRM 'WinRM service is stopped and configured as Disabled.' -State $State
}

function Wait-LocalGpoDirectServiceStoppedBounded {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Service, [Parameter(Mandatory = $true)][int]$TimeoutSeconds)

    $Service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds($TimeoutSeconds))
}

function Invoke-LocalGpoDirectServiceShutdown {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'sshd')][string]$ServiceName
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ($null -eq $script:LocalGpoOwnershipSession) { throw "$ServiceName teardown requires an active durable ownership session." }
    $tag = if ($ServiceName -ceq 'sshd') { 'SSH' } else { 'RemoteRegistry' }
    $entryId = 'Service.' + $ServiceName
    $immediatePriorState = Get-LocalGpoDirectServiceObservation -ServiceName $ServiceName
    if ([string]$immediatePriorState.Status -eq 'Absent') {
        Write-Status -Level Skip -Tag $tag "$ServiceName service is absent; no direct service change is required." -State $State
        return
    }
    if ([string]$immediatePriorState.RuntimeState -eq 'Stopped' -and [string]$immediatePriorState.StartMode -eq 'Disabled') {
        Write-Status -Level Skip -Tag $tag "$ServiceName is already stopped and disabled." -State $State
        return
    }
    if ([string]$immediatePriorState.RuntimeState -notin @('Running', 'Stopped')) {
        throw "$ServiceName cannot be stopped from runtime state '$($immediatePriorState.RuntimeState)'."
    }

    $intendedState = [pscustomobject]@{
        Action = 'StopAndDisable'
        ServiceName = $ServiceName
        ServiceIdentity = 'Service:' + $ServiceName
        ConfigurationPath = [string]$immediatePriorState.ConfigurationPath
        DesiredRuntimeState = 'Stopped'
        DesiredStartupType = 'Disabled'
        DelayedAutoStartAction = 'Preserve'
        StopTimeoutSeconds = $script:LocalGpoDirectServiceStopTimeoutSeconds
    }
    $progress = [pscustomobject]@{ StopStatus = 'NotAttempted'; DisableStatus = 'NotAttempted' }
    $mutation = {
        $current = Get-LocalGpoDirectServiceObservation -ServiceName $ServiceName
        if (-not (Test-LocalGpoDirectServiceObservationEqual -Left $current -Right $immediatePriorState)) {
            throw "$ServiceName state changed after its immediate prior observation."
        }
        if ([string]$current.RuntimeState -eq 'Running') {
            $serviceObjects = @(Get-Service -Name $ServiceName -ErrorAction Stop)
            if ($serviceObjects.Count -ne 1 -or [string]$serviceObjects[0].Name -cne $ServiceName) {
                throw "The $ServiceName service-control object could not be uniquely identified."
            }
            $progress.StopStatus = 'Requested'
            try {
                $serviceObjects[0].Stop()
                Wait-LocalGpoDirectServiceStoppedBounded -Service $serviceObjects[0] -TimeoutSeconds $script:LocalGpoDirectServiceStopTimeoutSeconds
                $progress.StopStatus = 'Stopped'
            } catch {
                $stopFailure = $_.Exception.GetBaseException()
                if ($_.Exception -is [System.TimeoutException] -or
                    $_.Exception -is [System.ServiceProcess.TimeoutException] -or
                    $stopFailure -is [System.TimeoutException] -or
                    $stopFailure -is [System.ServiceProcess.TimeoutException]) {
                    $progress.StopStatus = 'TimedOut'
                    throw "$ServiceName did not reach Stopped within the bounded $($script:LocalGpoDirectServiceStopTimeoutSeconds) second wait."
                }
                $progress.StopStatus = 'Failed'
                throw
            }
        } else {
            $progress.StopStatus = 'NotNeeded'
        }

        $progress.DisableStatus = 'Attempted'
        try {
            Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction Stop
            $progress.DisableStatus = 'Succeeded'
        } catch {
            $progress.DisableStatus = 'Failed'
            throw
        }
    }
    $observe = {
        $after = Get-LocalGpoDirectServiceObservation -ServiceName $ServiceName
        $outcome = if ([string]$after.Status -eq 'Absent') { 'Absent' }
            elseif ($progress.StopStatus -eq 'TimedOut') { 'TimedOut' }
            elseif ($progress.StopStatus -eq 'Failed' -or $progress.DisableStatus -eq 'Failed') { 'Failed' }
            elseif ([string]$after.RuntimeState -eq 'Stopped' -and [string]$after.StartMode -eq 'Disabled') { 'Disabled' }
            else { 'Partial' }
        [pscustomobject]@{
            Action = 'StopAndDisable'
            Name = [string]$after.Name
            Identity = [string]$after.Identity
            ConfigurationPath = [string]$after.ConfigurationPath
            Status = [string]$after.Status
            StopStatus = if ($progress.StopStatus -eq 'Requested') { 'Unknown' } else { [string]$progress.StopStatus }
            DisableStatus = if ($progress.DisableStatus -eq 'Attempted') { 'Unknown' } else { [string]$progress.DisableStatus }
            Outcome = $outcome
            RuntimeState = [string]$after.RuntimeState
            StartMode = [string]$after.StartMode
            DelayedAutoStart = $after.DelayedAutoStart
            ObservedAtUtc = [string]$after.CapturedAtUtc
        }
    }

    Write-Status -Tag $tag "Stopping and disabling $ServiceName with a bounded $($script:LocalGpoDirectServiceStopTimeoutSeconds) second stop wait..." -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId $entryId `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag $tag "$ServiceName is stopped and configured as Disabled." -State $State
}

function Invoke-LocalGpoRemoteRegistryDirectTeardown {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    Invoke-LocalGpoDirectServiceShutdown -OperationContext $OperationContext -ServiceName 'RemoteRegistry'
}

function Invoke-LocalGpoSshdDirectTeardown {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ([bool]$OperationContext.OperationOptions.SkipSSH) {
        Write-Status -Level Skip -Tag SSH 'sshd service is preserved by -SkipSSH.' -State $State
        return
    }
    Invoke-LocalGpoDirectServiceShutdown -OperationContext $OperationContext -ServiceName 'sshd'
}

function Get-LocalGpoTermServiceObservation {
    [CmdletBinding()]
    param()

    $services = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop)
    if ($services.Count -gt 1) { throw 'Win32_Service returned more than one TermService record.' }
    if ($services.Count -eq 0) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Name = 'TermService'
            Status = 'Absent'
            RuntimeState = $null
            StartMode = $null
        }
    }
    $service = $services[0]
    if ([string]$service.Name -cne 'TermService' -or
        [string]$service.State -notin @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
        [string]$service.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw 'Win32_Service returned an invalid TermService identity, runtime state, or startup mode.'
    }
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Name = 'TermService'
        Status = 'Captured'
        RuntimeState = [string]$service.State
        StartMode = [string]$service.StartMode
    }
}

function Wait-LocalGpoTermServiceStoppedBounded {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Service, [Parameter(Mandatory = $true)][int]$TimeoutSeconds)
    $Service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds($TimeoutSeconds))
}

function Invoke-LocalGpoRDPDirectRegistryMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('RDP.Direct.fDenyTSConnections', 'RDP.Direct.UserAuthentication')][string]$EntryId
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $target = Get-LocalGpoRDPDirectRegistryTarget -EntryId $EntryId
    $immediatePriorState = Get-LocalGpoRegistryValueState -Path $target.Path -Name $target.Name
    $intendedState = [pscustomobject]@{
        Action = 'Set'
        Path = [string]$target.Path
        Name = [string]$target.Name
        ValueType = 'DWord'
        Value = 1
    }
    $progress = [pscustomobject]@{ WriteStatus = 'NotAttempted' }
    $mutation = {
        $current = Get-LocalGpoRegistryValueState -Path $target.Path -Name $target.Name
        Assert-LocalGpoRDPDirectRegistryValueState -State $current -Target $target -Description 'Current registry value'
        if (-not (Test-LocalGpoRDPRegistryValueStateEqual -Left $current -Right $immediatePriorState)) {
            throw "Direct RDP registry value '$($target.Path)\$($target.Name)' changed after its immediate prior observation."
        }
        $progress.WriteStatus = 'Requested'
        try {
            New-ItemProperty -LiteralPath $target.Path -Name $target.Name -Value ([int]1) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            $progress.WriteStatus = 'Succeeded'
        } catch {
            $progress.WriteStatus = 'Failed'
            throw
        }
    }
    $observe = {
        $state = Get-LocalGpoRegistryValueState -Path $target.Path -Name $target.Name
        $outcome = if ($progress.WriteStatus -eq 'Failed') { 'Failed' }
            elseif ($progress.WriteStatus -eq 'Succeeded' -and [string]$state.Status -eq 'Captured' -and
                [string]$state.Type -ceq 'DWord' -and [int]$state.Value -eq 1) { 'Set' }
            else { 'Partial' }
        [pscustomobject]@{
            Action = 'Set'
            Path = [string]$target.Path
            Name = [string]$target.Name
            ValueType = 'DWord'
            Value = 1
            WriteStatus = if ($progress.WriteStatus -eq 'Requested') { 'Unknown' } else { [string]$progress.WriteStatus }
            Outcome = $outcome
            State = $state
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        }
    }

    Write-Status -Tag RDP "Setting direct RDP value $($target.Name)=1..." -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId $EntryId `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag RDP "Direct RDP value $($target.Name)=1 was verified." -State $State
}

function Invoke-LocalGpoTermServiceStop {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $immediatePriorState = Get-LocalGpoTermServiceObservation
    if ([string]$immediatePriorState.Status -eq 'Absent') {
        Write-Status -Level Skip -Tag RDP 'TermService is absent; no service stop is required.' -State $State
        return
    }
    if ([string]$immediatePriorState.RuntimeState -eq 'Stopped') {
        Write-Status -Level Skip -Tag RDP 'TermService is already stopped; its startup configuration was left unchanged.' -State $State
        return
    }
    if ([string]$immediatePriorState.RuntimeState -ne 'Running') {
        throw "TermService cannot be stopped from runtime state '$($immediatePriorState.RuntimeState)'."
    }
    $intendedState = [pscustomobject]@{
        Action = 'Stop'
        ServiceName = 'TermService'
        StopTimeoutSeconds = $script:LocalGpoRDPServiceStopTimeoutSeconds
    }
    $progress = [pscustomobject]@{ StopStatus = 'NotAttempted' }
    $mutation = {
        $current = Get-LocalGpoTermServiceObservation
        if ([string]$current.Status -ne [string]$immediatePriorState.Status -or
            [string]$current.RuntimeState -ne [string]$immediatePriorState.RuntimeState -or
            [string]$current.StartMode -ne [string]$immediatePriorState.StartMode) {
            throw 'TermService runtime or startup state changed after its immediate prior observation.'
        }
        $serviceObjects = @(Get-Service -Name 'TermService' -ErrorAction Stop)
        if ($serviceObjects.Count -ne 1 -or [string]$serviceObjects[0].Name -cne 'TermService') {
            throw 'The TermService service-control object could not be uniquely identified.'
        }
        $progress.StopStatus = 'Requested'
        try {
            $serviceObjects[0].Stop()
            Wait-LocalGpoTermServiceStoppedBounded -Service $serviceObjects[0] -TimeoutSeconds $script:LocalGpoRDPServiceStopTimeoutSeconds
            $progress.StopStatus = 'Stopped'
        } catch {
            $stopFailure = $_.Exception.GetBaseException()
            if ($_.Exception -is [System.TimeoutException] -or
                $_.Exception -is [System.ServiceProcess.TimeoutException] -or
                $stopFailure -is [System.TimeoutException] -or
                $stopFailure -is [System.ServiceProcess.TimeoutException]) {
                $progress.StopStatus = 'TimedOut'
                throw 'TermService did not reach Stopped within the bounded 30 second wait.'
            }
            $progress.StopStatus = 'Failed'
            throw
        }
    }
    $observe = {
        $after = Get-LocalGpoTermServiceObservation
        $outcome = if ([string]$after.Status -eq 'Absent') { 'Absent' }
            elseif ($progress.StopStatus -eq 'TimedOut') { 'TimedOut' }
            elseif ($progress.StopStatus -eq 'Failed') { 'Failed' }
            elseif ([string]$after.RuntimeState -eq 'Stopped' -and $progress.StopStatus -eq 'Stopped') { 'Stopped' }
            else { 'Partial' }
        [pscustomobject]@{
            Action = 'Stop'
            Name = 'TermService'
            Status = [string]$after.Status
            StopStatus = if ($progress.StopStatus -eq 'Requested') { 'Unknown' } else { [string]$progress.StopStatus }
            Outcome = $outcome
            RuntimeState = if ([string]$after.Status -eq 'Captured') { [string]$after.RuntimeState } else { '' }
            StartMode = if ([string]$after.Status -eq 'Captured') { [string]$after.StartMode } else { '' }
            ObservedAtUtc = [string]$after.CapturedAtUtc
        }
    }

    Write-Status -Tag RDP 'Stopping TermService with a bounded 30 second wait; startup configuration will remain unchanged...' -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId 'Service.TermService' `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag RDP 'TermService is stopped and its startup configuration is unchanged.' -State $State
}

function Invoke-LocalGpoRDPDirectTeardown {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'RDP teardown requires an active durable ownership session.' }
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName $OperationContext.OperationName -AllowPendingOperationId $OperationContext.OperationId
    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
    if ($selections.RDP -ne 'TeardownSelected') {
        Write-Status -Level Skip -Tag RDP 'Every direct RDP teardown action was skipped because the channel is preserved.' -State $State
        return
    }
    $errors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($entryId in @('RDP.Direct.fDenyTSConnections', 'RDP.Direct.UserAuthentication')) {
        try { Invoke-LocalGpoRDPDirectRegistryMutation -OperationContext $OperationContext -EntryId $entryId }
        catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $errors.Add("$entryId`: $($_.Exception.Message)")
            Write-Status -Level Warning -Tag RDP "Direct RDP value update '$entryId' did not complete: $($_.Exception.Message)" -State $State
        }
    }
    try { Invoke-LocalGpoTermServiceStop -OperationContext $OperationContext }
    catch {
        if ($script:LocalGpoOwnershipSession.Faulted) { throw }
        $errors.Add("TermService: $($_.Exception.Message)")
        Write-Status -Level Warning -Tag RDP "TermService stop did not complete: $($_.Exception.Message)" -State $State
    }
    if ($errors.Count -gt 0) { throw ('RDP teardown subaction(s) failed: ' + ($errors -join '; ')) }
}

function Invoke-LocalGpoWinRMDirectTeardown {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'WinRM teardown requires an active durable ownership session.' }
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName $OperationContext.OperationName -AllowPendingOperationId $OperationContext.OperationId
    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
    if ($selections.WinRM -ne 'TeardownSelected') {
        Write-Status -Level Skip -Tag WinRM 'Every WinRM teardown action was skipped because the channel is preserved.' -State $State
        return
    }
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $skipFirewall = [bool]$OperationContext.OperationOptions.SkipFirewallRules -or [bool]$OperationContext.OperationOptions.SkipFirewall
    if ($skipFirewall) {
        Write-Status -Level Skip -Tag WinRM 'Disable-PSRemoting was skipped because firewall changes were suppressed.' -State $State
    } else {
        try { Invoke-LocalGpoWinRMDisablePSRemoting -OperationContext $OperationContext }
        catch {
            if ($script:LocalGpoOwnershipSession.Faulted) { throw }
            $errors.Add("Disable-PSRemoting: $($_.Exception.Message)")
            Write-Status -Level Warning -Tag WinRM "Disable-PSRemoting did not complete: $($_.Exception.Message)" -State $State
        }
    }
    try { Invoke-LocalGpoWinRMListenerRemoval -OperationContext $OperationContext }
    catch {
        if ($script:LocalGpoOwnershipSession.Faulted) { throw }
        $errors.Add("Listener removal: $($_.Exception.Message)")
        Write-Status -Level Warning -Tag WinRM "Listener removal did not complete: $($_.Exception.Message)" -State $State
    }
    try { Invoke-LocalGpoWinRMServiceShutdown -OperationContext $OperationContext }
    catch {
        if ($script:LocalGpoOwnershipSession.Faulted) { throw }
        $errors.Add("Service shutdown: $($_.Exception.Message)")
        Write-Status -Level Warning -Tag WinRM "WinRM service shutdown did not complete: $($_.Exception.Message)" -State $State
    }
    if ($errors.Count -gt 0) { throw ('WinRM teardown subaction(s) failed: ' + ($errors -join '; ')) }
}

function Assert-LocalGpoTelnetDisablePrerequisites {
    [CmdletBinding()]
    param()

    $disableCommand = @(Get-LocalGpoAvailableCommandNames -Name @('Disable-WindowsOptionalFeature'))
    if ($disableCommand.Count -eq 0) {
        $dismModule = @(Get-LocalGpoAvailableModuleNames -Name @('Dism'))
        if ($dismModule.Count -eq 0) {
            throw 'Disable-WindowsOptionalFeature and the DISM module are unavailable; TelnetClient was not changed.'
        }
        try { Import-Module Dism -ErrorAction Stop }
        catch { throw "The DISM module could not be loaded for TelnetClient cleanup: $($_.Exception.Message)" }
        $disableCommand = @(Get-LocalGpoAvailableCommandNames -Name @('Disable-WindowsOptionalFeature'))
        if ($disableCommand.Count -eq 0) {
            throw 'The DISM module did not provide Disable-WindowsOptionalFeature; TelnetClient was not changed.'
        }
    }
}

function Test-LocalGpoTelnetFeatureObservationEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ($null -eq $Left.RestartRequired -and $null -eq $Right.RestartRequired) {
        $leftRestartRequirement = $null
        $rightRestartRequirement = $null
    } else {
        try {
            $leftRestartRequirement = ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $Left.RestartRequired
            $rightRestartRequirement = ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $Right.RestartRequired
        } catch { return $false }
    }
    return ([string]$Left.Name -ceq [string]$Right.Name -and
        [string]$Left.Status -ceq [string]$Right.Status -and
        [string]$Left.State -ceq [string]$Right.State -and
        $leftRestartRequirement -ceq $rightRestartRequirement)
}

function Invoke-LocalGpoTelnetClientDisable {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'TelnetClient cleanup requires an active durable ownership session.' }
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName $OperationContext.OperationName -AllowPendingOperationId $OperationContext.OperationId
    if ($OperationContext.OperationName -cne 'Remove Remote Management') {
        throw 'The package-owned TelnetClient action is only authorized within Remove Remote Management.'
    }

    $baselineSource = New-LocalGpoMutationPriorStateSource -ArtifactName 'OptionalFeatureInventory' `
        -SourceType OptionalFeature -Collection 'Features' -Match @{ Name = 'TelnetClient' } -AcceptedStatuses @('Captured')
    $null = Get-LocalGpoMutationArtifactReference -Manifest $manifest -Source $baselineSource
    $baselineInventory = Read-LocalGpoInventoryJson -Path (Join-Path $manifest.BackupPath `
        ([string](@($manifest.Artifacts | Where-Object Name -eq 'OptionalFeatureInventory')[0].RelativePath))) `
        -Description 'optional-feature inventory'
    Assert-LocalGpoOptionalFeatureInventoryContent -Inventory $baselineInventory
    $baselineRecords = @($baselineInventory.Features | Where-Object { [string]$_.Name -ceq 'TelnetClient' })
    if ($baselineRecords.Count -ne 1) { throw 'The prepared TelnetClient baseline is missing or duplicated.' }
    $baseline = $baselineRecords[0]
    if ([string]$baseline.Status -notin @('Captured', 'Absent', 'Unavailable')) {
        throw "The prepared TelnetClient state has unsupported status '$($baseline.Status)'."
    }

    $firstObservation = Get-LocalGpoOptionalFeatureObservation
    if ([string]$firstObservation.Status -eq 'Unavailable') {
        throw 'TelnetClient state discovery is unavailable at Step 9; no feature mutation was attempted.'
    }
    $stageArtifactName = ''
    $capturedState = $baseline
    if ([string]$baseline.Status -eq 'Unavailable') {
        try {
            $stageArtifactName = Write-LocalGpoOptionalFeatureStageInventory -OperationId $OperationContext.OperationId `
                -OperationName $OperationContext.OperationName -Feature $firstObservation
        } catch {
            $script:LocalGpoOwnershipSession.Faulted = $true
            throw "The unavailable TelnetClient baseline could not be supplemented with a durable stage capture; no feature mutation was attempted. $($_.Exception.Message)"
        }
        $capturedState = [pscustomobject]@{
            Name = 'TelnetClient'
            Status = [string]$firstObservation.Status
            State = $firstObservation.State
            RestartRequired = $firstObservation.RestartRequired
            Reason = $firstObservation.Reason
        }
    } elseif (-not (Test-LocalGpoTelnetFeatureObservationEqual -Left $baseline -Right $firstObservation)) {
        throw 'TelnetClient state changed after backup; refusing to disable a feature whose captured prior state no longer matches.'
    }

    if ([string]$capturedState.Status -eq 'Absent') {
        Write-Status -Level Skip -Tag Telnet 'TelnetClient is absent; no optional feature change is needed.' -State $State
        return
    }
    if ([string]$capturedState.Status -ne 'Captured') {
        throw 'TelnetClient prior state is unavailable; no feature mutation is authorized.'
    }
    if ([string]$capturedState.State -in @('Disabled', 'DisabledWithPayloadRemoved')) {
        Write-Status -Level Skip -Tag Telnet "TelnetClient is already $($capturedState.State); no optional feature change is needed." -State $State
        return
    }
    if ([string]$capturedState.State -ne 'Enabled') {
        throw "TelnetClient is in pending state '$($capturedState.State)'; no feature mutation is authorized."
    }

    $immediateObservation = Get-LocalGpoOptionalFeatureObservation
    if ([string]$immediateObservation.Status -ne 'Captured' -or
        -not (Test-LocalGpoTelnetFeatureObservationEqual -Left $capturedState -Right $immediateObservation) -or
        [string]$immediateObservation.State -ne 'Enabled') {
        throw 'TelnetClient state changed after its staged prior-state capture; refusing to disable it.'
    }
    $immediatePriorState = [pscustomobject]@{
        FeatureName = 'TelnetClient'
        Status = 'Captured'
        State = [string]$immediateObservation.State
            RestartRequired = [string]$immediateObservation.RestartRequired
        CapturedAtUtc = [string]$immediateObservation.CapturedAtUtc
    }
    Assert-LocalGpoTelnetDisablePrerequisites

    $intendedState = [pscustomobject]@{
        Action = 'Disable'
        FeatureName = 'TelnetClient'
        DesiredState = 'Disabled'
        RestartPolicy = 'NoRestart'
        StageInventoryArtifactName = $stageArtifactName
        CapturedState = [pscustomobject]@{
            Name = 'TelnetClient'
            Status = [string]$capturedState.Status
            State = [string]$capturedState.State
            RestartRequired = [string](ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $capturedState.RestartRequired)
        }
        RecoveryMode = 'NotRestorable'
        RecoveryLimitation = Get-LocalGpoTelnetRecoveryLimitation
    }
    $progress = [pscustomobject]@{ DisableStatus = 'NotAttempted'; NativeRestartRequired = $null }
    $mutation = {
        $current = Get-LocalGpoOptionalFeatureObservation
        if ([string]$current.Status -ne 'Captured' -or
            -not (Test-LocalGpoTelnetFeatureObservationEqual -Left $immediateObservation -Right $current) -or
            [string]$current.State -ne 'Enabled') {
            throw 'TelnetClient changed after its immediate prior observation; the disable command was not run.'
        }
        $progress.DisableStatus = 'Requested'
        try {
            $nativeResult = @(Disable-WindowsOptionalFeature -Online -FeatureName 'TelnetClient' -NoRestart -ErrorAction Stop)
            if ($nativeResult.Count -gt 1) { throw 'Disable-WindowsOptionalFeature returned multiple results for the exact TelnetClient request.' }
            if ($nativeResult.Count -eq 1) {
                if ($null -ne $nativeResult[0].PSObject.Properties['FeatureName'] -and
                    [string]$nativeResult[0].FeatureName -cne 'TelnetClient') {
                    throw 'Disable-WindowsOptionalFeature returned a different optional feature identity.'
                }
                if ($null -ne $nativeResult[0].PSObject.Properties['RestartNeeded'] -and $nativeResult[0].RestartNeeded -is [bool]) {
                    $progress.NativeRestartRequired = [bool]$nativeResult[0].RestartNeeded
                } elseif ($null -ne $nativeResult[0].PSObject.Properties['RestartRequired'] -and $nativeResult[0].RestartRequired -is [bool]) {
                    $progress.NativeRestartRequired = [bool]$nativeResult[0].RestartRequired
                }
            }
            $progress.DisableStatus = 'Succeeded'
        } catch {
            $progress.DisableStatus = 'Failed'
            throw
        }
    }
    $observe = {
        $after = Get-LocalGpoOptionalFeatureObservation
        $restartCategory = if ([string]$after.Status -eq 'Captured') {
            ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $after.RestartRequired
        } else { $null }
        $restartRequired = if ($progress.NativeRestartRequired -is [bool]) { [bool]$progress.NativeRestartRequired }
            elseif ([string]$after.State -eq 'DisablePending' -or $restartCategory -eq 'Required') { $true }
            elseif ($restartCategory -eq 'No') { $false }
            else { $null }
        $outcome = if ($progress.DisableStatus -eq 'Failed') { 'Failed' }
            elseif ($progress.DisableStatus -eq 'Succeeded' -and [string]$after.State -eq 'DisablePending') { 'DisablePending' }
            elseif ($progress.DisableStatus -eq 'Succeeded' -and [string]$after.State -eq 'Disabled') { 'Disabled' }
            else { 'Partial' }
        [pscustomobject]@{
            Action = 'Disable'
            FeatureName = 'TelnetClient'
            DesiredState = 'Disabled'
            FeatureStatus = [string]$after.Status
            State = $after.State
            DisableStatus = [string]$progress.DisableStatus
            RestartPolicy = 'NoRestart'
            RestartRequired = $restartRequired
            ObservedFeatureRestartRequired = $restartCategory
            RestartInitiated = $false
            Outcome = $outcome
            RecoveryMode = 'NotRestorable'
            RecoveryLimitation = Get-LocalGpoTelnetRecoveryLimitation
            ObservedAtUtc = [string]$after.CapturedAtUtc
        }
    }

    Write-Status -Tag Telnet 'Disabling the TelnetClient Windows optional feature without restarting Windows...' -State $State
    $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId 'TelnetClient.Feature' `
        -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
    Write-Status -Level Success -Tag Telnet 'TelnetClient disable state was verified; no restart was initiated.' -State $State
}

function Invoke-LocalGpoRemoteFirewallChannelCleanup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('WinRM', 'RDP', 'SSH')][string]$Channel
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $operationOptions = $OperationContext.OperationOptions
    if ([bool]$operationOptions.SkipFirewall -or [bool]$operationOptions.SkipFirewallRules) { return }
    $targets = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $operationOptions -Name 'FirewallCleanupTargets' |
        Where-Object { [string]$_.Channel -ceq $Channel } | Sort-Object PolicyStore, Name, InstanceID)
    if ($targets.Count -eq 0) { return }

    foreach ($target in $targets) {
        $policyStore = [string]$target.PolicyStore
        $ruleName = [string]$target.Name
        $instanceId = [string]$target.InstanceID
        $entrySegment = ConvertTo-LocalGpoFirewallEntrySegment ("${policyStore}|${Channel}|${ruleName}|${instanceId}")
        $entryId = "Firewall.RemoteManagement.${Channel}.${policyStore}.${entrySegment}"
        $immediatePriorState = Get-LocalGpoFirewallRuleObservation -PolicyStore $policyStore -Name $ruleName -InstanceID $instanceId
        if ([string]$immediatePriorState.Status -cne 'Captured' -or $null -eq $immediatePriorState.Observed) {
            throw "Selected $Channel firewall rule '$policyStore/$ruleName/$instanceId' changed or disappeared before its removal intent."
        }

        $intendedState = [pscustomobject]@{
            Action = 'Remove'
            Channel = $Channel
            PolicyStore = $policyStore
            Name = $ruleName
            InstanceID = $instanceId
        }
        $cleanupStore = $policyStore
        $cleanupName = $ruleName
        $cleanupInstanceId = $instanceId
        $cleanupPrior = $immediatePriorState
        $mutation = {
            $beforeRemoval = Get-LocalGpoFirewallRuleObservation -PolicyStore $cleanupStore -Name $cleanupName -InstanceID $cleanupInstanceId
            if ([string]$beforeRemoval.Status -cne 'Captured' -or $null -eq $beforeRemoval.Observed -or
                [string](Get-LocalGpoFirewallObservationHash -Observation $beforeRemoval) -cne
                    [string](Get-LocalGpoFirewallObservationHash -Observation $cleanupPrior)) {
                throw "Firewall rule '$cleanupStore/$cleanupName/$cleanupInstanceId' changed after its immediate prior-state observation."
            }
            $escapedName = [System.Management.Automation.WildcardPattern]::Escape($cleanupName)
            $exactRules = @(Get-NetFirewallRule -PolicyStore $cleanupStore -Name $escapedName -ErrorAction Stop | Where-Object {
                [string]::Equals([string]$_.Name, $cleanupName, [StringComparison]::OrdinalIgnoreCase) -and
                [string]::Equals([string]$_.InstanceID, $cleanupInstanceId, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($exactRules.Count -ne 1) {
                throw "Firewall rule '$cleanupStore/$cleanupName/$cleanupInstanceId' is no longer a unique exact instance."
            }
            Remove-NetFirewallRule -InputObject $exactRules[0] -ErrorAction Stop
        }
        $observeStore = $policyStore
        $observeName = $ruleName
        $observeInstanceId = $instanceId
        $observePrior = $immediatePriorState
        $observe = {
            $observation = Get-LocalGpoFirewallRuleObservation -PolicyStore $observeStore -Name $observeName -InstanceID $observeInstanceId
            $outcome = if ([string]$observation.Status -eq 'Absent') {
                'Removed'
            } elseif ([string](Get-LocalGpoFirewallObservationHash -Observation $observation) -ceq
                [string](Get-LocalGpoFirewallObservationHash -Observation $observePrior)) {
                'StillPresent'
            } else {
                'Changed'
            }
            return [pscustomobject]@{
                ResourceType = 'FirewallRule'
                PolicyStore = $observeStore
                Name = $observeName
                InstanceID = $observeInstanceId
                Status = [string]$observation.Status
                ObservedAtUtc = [string]$observation.ObservedAtUtc
                Observed = $observation.Observed
                Outcome = $outcome
            }
        }

        $null = Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName -EntryId $entryId `
            -IntendedState $intendedState -ImmediatePriorState $immediatePriorState -Mutation $mutation -Observe $observe
        Write-Status -Level Success -Tag $Channel "Removed exact firewall rule '$ruleName' instance '$instanceId' from '$policyStore'." -State $State
    }
}

function Invoke-LocalGpoRemoteManagementGuardedAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][string]$ActionName,
        [Parameter(Mandatory = $true)][string]$Tag,
        [Parameter(Mandatory = $true)][scriptblock]$Action,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Errors
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }
    Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name State -Value $State
    if ([string]::IsNullOrWhiteSpace([string]$OperationContext.StepLabel) -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name StepLabel -Value ([string]$State.NextStepLabel)
    }

    try {
        if ($ActionName -match '^(WinRM|RemoteRegistry|RDP|SSH)\.Direct$' -or $ActionName -like 'Firewall.*') {
            Assert-LocalGpoRemoteManagementActionPrerequisites -ActionName $ActionName `
                -OperationOptions $OperationContext.OperationOptions | Out-Null
        }
        & $Action $OperationContext
    } catch {
        if ($null -ne $script:LocalGpoOwnershipSession -and $script:LocalGpoOwnershipSession.Faulted) { throw }
        $Errors.Add("$ActionName`: $($_.Exception.Message)")
        Write-Status -Level Warning -Tag $Tag "$ActionName did not complete: $($_.Exception.Message)" -State $State
    }
}

function Invoke-LocalGpoRemoteManagementComponents {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }
    Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name State -Value $State
    if ([string]::IsNullOrWhiteSpace([string]$OperationContext.StepLabel) -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        Set-LocalGpoOperationContextField -OperationContext $OperationContext -Name StepLabel -Value ([string]$State.NextStepLabel)
    }

    $errors = New-Object 'System.Collections.Generic.List[string]'
    $actions = @(
        [pscustomobject]@{ Name = 'WinRM.Direct'; Tag = 'WinRM'; Body = { param($Context) Invoke-LocalGpoWinRMDirectTeardown -OperationContext $Context } },
        [pscustomobject]@{ Name = 'WinRM.Policy'; Tag = 'WinRM'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'WinRM.Policy.AllowAutoConfig' } },
        [pscustomobject]@{ Name = 'WinRM.ServicePolicy'; Tag = 'WinRM'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'ServicePolicy.WinRM' } },
        [pscustomobject]@{ Name = 'Firewall.WinRM'; Tag = 'WinRM'; Body = { param($Context) Invoke-LocalGpoRemoteFirewallChannelCleanup -OperationContext $Context -Channel WinRM } },
        [pscustomobject]@{ Name = 'RemoteRegistry.Direct'; Tag = 'RemoteRegistry'; Body = { param($Context) Invoke-LocalGpoRemoteRegistryDirectTeardown -OperationContext $Context } },
        [pscustomobject]@{ Name = 'RemoteRegistry.ServicePolicy'; Tag = 'RemoteRegistry'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'ServicePolicy.RemoteRegistry' } },
        [pscustomobject]@{ Name = 'RDP.Direct'; Tag = 'RDP'; Body = { param($Context) Invoke-LocalGpoRDPDirectTeardown -OperationContext $Context } },
        [pscustomobject]@{ Name = 'RDP.Policy.fDenyTSConnections'; Tag = 'RDP'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'RDP.Policy.fDenyTSConnections' } },
        [pscustomobject]@{ Name = 'RDP.Policy.UserAuthentication'; Tag = 'RDP'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'RDP.Policy.UserAuthentication' } },
        [pscustomobject]@{ Name = 'Firewall.RDP'; Tag = 'RDP'; Body = { param($Context) Invoke-LocalGpoRemoteFirewallChannelCleanup -OperationContext $Context -Channel RDP } },
        [pscustomobject]@{ Name = 'SSH.Direct'; Tag = 'SSH'; Body = { param($Context) Invoke-LocalGpoSshdDirectTeardown -OperationContext $Context } },
        [pscustomobject]@{ Name = 'SSH.ServicePolicy'; Tag = 'SSH'; Body = { param($Context) Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $Context -ActionName 'ServicePolicy.sshd' } },
        [pscustomobject]@{ Name = 'Firewall.SSH'; Tag = 'SSH'; Body = { param($Context) Invoke-LocalGpoRemoteFirewallChannelCleanup -OperationContext $Context -Channel SSH } }
    )
    foreach ($action in $actions) {
        Invoke-LocalGpoRemoteManagementGuardedAction -OperationContext $OperationContext -ActionName $action.Name `
            -Tag $action.Tag -Action $action.Body -Errors $errors
    }
    try { Invoke-LocalGpoTelnetClientDisable -OperationContext $OperationContext }
    catch {
        if ($null -ne $script:LocalGpoOwnershipSession -and $script:LocalGpoOwnershipSession.Faulted) { throw }
        $errors.Add("TelnetClient: $($_.Exception.Message)")
        Write-Status -Level Warning -Tag Telnet "TelnetClient cleanup did not complete: $($_.Exception.Message)" -State $State
    }
    if ($errors.Count -gt 0) { throw ('Remote-management subaction(s) failed: ' + ($errors -join '; ')) }
}
