function ConvertTo-LocalGpoStableAdapterIdentity {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    $candidate = [guid]::Empty
    if ($null -eq $Value -or -not [guid]::TryParse([string]$Value, [ref]$candidate)) {
        return $null
    }
    return $candidate.ToString('D').ToUpperInvariant()
}

function Get-LocalGpoNetworkProtocolInventory {
    [CmdletBinding()]
    param()

    $adapters = New-Object 'System.Collections.Generic.List[object]'
    foreach ($adapter in @(Get-NetAdapter -ErrorAction Stop)) {
        $identityValue = $null
        if ($null -ne $adapter.PSObject.Properties['InterfaceGuid']) { $identityValue = $adapter.InterfaceGuid }
        $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $identityValue
        $adapterStatus = [string]$adapter.Status
        $binding = [pscustomobject]@{ Status = 'NotSelected'; ComponentID = 'ms_tcpip6'; Enabled = $null; Reason = $null }

        if ($null -ne $identity) {
            try {
                $bindingRecord = @(Get-NetAdapterBinding -Name ([string]$adapter.Name) -ComponentID 'ms_tcpip6' -ErrorAction Stop | Select-Object -First 1)
                if ($bindingRecord.Count -eq 0) {
                    $binding = [pscustomobject]@{ Status = 'Absent'; ComponentID = 'ms_tcpip6'; Enabled = $null; Reason = 'No ms_tcpip6 binding was returned for this adapter.' }
                } elseif ($null -eq $bindingRecord[0].PSObject.Properties['Enabled']) {
                    $binding = [pscustomobject]@{ Status = 'Unavailable'; ComponentID = 'ms_tcpip6'; Enabled = $null; Reason = 'The binding record has no Enabled state.' }
                } else {
                    $binding = [pscustomobject]@{ Status = 'Captured'; ComponentID = 'ms_tcpip6'; Enabled = [bool]$bindingRecord[0].Enabled; Reason = $null }
                }
            } catch {
                $binding = [pscustomobject]@{ Status = 'Unavailable'; ComponentID = 'ms_tcpip6'; Enabled = $null; Reason = $_.Exception.Message }
            }
        }

        $adapters.Add([pscustomobject]@{
            AdapterIdentity = $identity
            Name = [string]$adapter.Name
            InterfaceDescription = [string]$adapter.InterfaceDescription
            InterfaceIndex = if ($null -ne $adapter.PSObject.Properties['ifIndex']) { [int]$adapter.ifIndex } elseif ($null -ne $adapter.PSObject.Properties['InterfaceIndex']) { [int]$adapter.InterfaceIndex } else { $null }
            Status = if ($null -eq $identity) { 'Unidentified' } elseif ($adapterStatus -eq 'Up') { 'Up' } else { 'Down' }
            IPv6Binding = $binding
        })
    }

    $netbiosConfigurations = New-Object 'System.Collections.Generic.List[object]'
    $netbiosDiscoveryStatus = 'Captured'
    $netbiosDiscoveryError = $null
    try {
        $configurations = @(Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)
        foreach ($configuration in $configurations) {
            $settingId = if ($null -ne $configuration.PSObject.Properties['SettingID']) { [string]$configuration.SettingID } else { $null }
            $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $settingId
            [int]$options = 0
            $optionsValid = $null -ne $configuration.PSObject.Properties['TcpipNetbiosOptions'] -and
                $null -ne $configuration.TcpipNetbiosOptions -and [int]::TryParse([string]$configuration.TcpipNetbiosOptions, [ref]$options)
            $status = if ($null -eq $identity) { 'Unidentified' } elseif (-not $optionsValid) { 'Unavailable' } else { 'Captured' }
            $netbiosConfigurations.Add([pscustomobject]@{
                AdapterIdentity = $identity
                SettingID = $settingId
                Index = if ($null -ne $configuration.PSObject.Properties['Index']) { [int]$configuration.Index } else { $null }
                Description = if ($null -ne $configuration.PSObject.Properties['Description']) { [string]$configuration.Description } else { $null }
                IPEnabled = if ($null -ne $configuration.PSObject.Properties['IPEnabled']) { [bool]$configuration.IPEnabled } else { $false }
                Status = $status
                TcpipNetbiosOptions = if ($optionsValid) { [int]$options } else { $null }
                Reason = if ($status -eq 'Unidentified') { 'SettingID is not a stable GUID identity.' } elseif ($status -eq 'Unavailable') { 'TcpipNetbiosOptions is unavailable.' } else { $null }
            })
        }
    } catch {
        $netbiosDiscoveryStatus = 'Unavailable'
        $netbiosDiscoveryError = $_.Exception.Message
    }

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Status = 'Captured'
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        OperationId = $null
        OperationName = $null
        Adapters = @($adapters.ToArray() | Sort-Object @{ Expression = { [string]$_.AdapterIdentity } }, Name)
        NetbiosDiscoveryStatus = $netbiosDiscoveryStatus
        NetbiosDiscoveryError = $netbiosDiscoveryError
        NetbiosConfigurations = @($netbiosConfigurations.ToArray() | Sort-Object @{ Expression = { [string]$_.AdapterIdentity } }, SettingID)
    }
}

function Assert-LocalGpoNetworkProtocolInventoryContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Inventory,
        [string]$OperationId,
        [string]$OperationName
    )

    if ([string]$Inventory.SchemaVersion -ne '1.0.0' -or [string]$Inventory.Status -ne 'Captured' -or
        [string]$Inventory.NetbiosDiscoveryStatus -notin @('Captured', 'Unavailable')) {
        throw 'The durable network-protocol inventory has an invalid schema or discovery status.'
    }
    $capturedAt = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Inventory.CapturedAtUtc, [ref]$capturedAt)) {
        throw 'The durable network-protocol inventory has an invalid capture timestamp.'
    }
    if (-not [string]::IsNullOrWhiteSpace($OperationId)) {
        if ([string]$Inventory.OperationId -cne $OperationId.ToLowerInvariant() -or
            [string]$Inventory.OperationName -cne $OperationName) {
            throw 'The durable network-protocol stage inventory is bound to a different operation.'
        }
    } elseif ($null -ne $Inventory.OperationId -or $null -ne $Inventory.OperationName) {
        throw 'The baseline network-protocol inventory contains an unexpected operation binding.'
    }

    $adapterIdentities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($adapter in @($Inventory.Adapters)) {
        if ([string]$adapter.Status -notin @('Up', 'Down', 'Unidentified') -or
            [string]$adapter.IPv6Binding.Status -notin @('Captured', 'Absent', 'Unavailable', 'NotSelected') -or
            [string]$adapter.IPv6Binding.ComponentID -cne 'ms_tcpip6' -or
            [string]::IsNullOrWhiteSpace([string]$adapter.Name)) {
            throw 'The durable network-protocol inventory contains an invalid adapter or IPv6 binding record.'
        }
        $identity = [string]$adapter.AdapterIdentity
        if ([string]$adapter.Status -eq 'Unidentified') {
            if (-not [string]::IsNullOrWhiteSpace($identity) -or [string]$adapter.IPv6Binding.Status -ne 'NotSelected') {
                throw 'An unidentified adapter contains a fabricated stable identity or binding state.'
            }
        } else {
            $parsedIdentity = ConvertTo-LocalGpoStableAdapterIdentity -Value $identity
            if ([string]::IsNullOrWhiteSpace($identity) -or $parsedIdentity -cne $identity -or -not $adapterIdentities.Add($identity)) {
                throw 'The durable network-protocol inventory contains an invalid or duplicate adapter GUID.'
            }
        }
        if ([string]$adapter.IPv6Binding.Status -eq 'Captured') {
            if ($null -eq $adapter.IPv6Binding.PSObject.Properties['Enabled'] -or $null -eq $adapter.IPv6Binding.Enabled -or
                [string]$adapter.Status -notin @('Up', 'Down')) {
                throw 'A captured IPv6 binding is missing its Enabled value or has an invalid adapter status.'
            }
        } elseif ($null -ne $adapter.IPv6Binding.Enabled) {
            throw 'An unavailable, absent, or unselected IPv6 binding contains a fabricated Enabled value.'
        }
    }

    if ([string]$Inventory.NetbiosDiscoveryStatus -eq 'Unavailable') {
        if ([string]::IsNullOrWhiteSpace([string]$Inventory.NetbiosDiscoveryError) -or @($Inventory.NetbiosConfigurations).Count -ne 0) {
            throw 'Unavailable NetBIOS discovery has an invalid error or fabricated configuration records.'
        }
        return
    }
    if ($null -ne $Inventory.NetbiosDiscoveryError) {
        throw 'Captured NetBIOS discovery contains an unexpected discovery error.'
    }
    $netbiosIdentities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($configuration in @($Inventory.NetbiosConfigurations)) {
        if ($null -ne $configuration.PSObject.Properties['IPEnabled'] -and -not [bool]$configuration.IPEnabled) {
            throw 'The NetBIOS inventory contains a configuration that was not IP-enabled.'
        }
        if ([string]$configuration.Status -notin @('Captured', 'Unavailable', 'Unidentified')) {
            throw 'The NetBIOS inventory contains an unsupported configuration status.'
        }
        if ([string]$configuration.Status -eq 'Unidentified') {
            if (-not [string]::IsNullOrWhiteSpace([string]$configuration.AdapterIdentity) -or
                [string]::IsNullOrWhiteSpace([string]$configuration.Reason)) {
                throw 'An unidentified NetBIOS configuration contains a fabricated identity or no reason.'
            }
            continue
        }
        $identity = [string]$configuration.AdapterIdentity
        $parsedIdentity = ConvertTo-LocalGpoStableAdapterIdentity -Value $identity
        if ([string]::IsNullOrWhiteSpace($identity) -or $parsedIdentity -cne $identity -or -not $netbiosIdentities.Add($identity) -or
            (ConvertTo-LocalGpoStableAdapterIdentity -Value $configuration.SettingID) -cne $identity) {
            throw 'The NetBIOS inventory contains an invalid, duplicate, or mismatched SettingID.'
        }
        if ([string]$configuration.Status -eq 'Captured') {
            if ($null -eq $configuration.TcpipNetbiosOptions -or [int]$configuration.TcpipNetbiosOptions -notin @(0, 1, 2) -or
                $null -ne $configuration.Reason) {
                throw 'A captured NetBIOS configuration contains an invalid TcpipNetbiosOptions value.'
            }
        } elseif ($null -ne $configuration.TcpipNetbiosOptions -or [string]::IsNullOrWhiteSpace([string]$configuration.Reason)) {
            throw 'An unavailable NetBIOS configuration contains a fabricated options value or no reason.'
        }
    }
}

function Write-LocalGpoNetworkProtocolStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)]$Inventory
    )

    if ([string]$OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
        $null -eq $script:LocalGpoOwnershipSession -or $script:LocalGpoOwnershipSession.Faulted) {
        throw 'No healthy durable ownership operation is available for network-protocol stage capture.'
    }
    $operationName = 'Disable Unused Network Protocols'
    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $operationName
    $artifactName = 'NetworkProtocolStageInventory:' + $OperationId.ToLowerInvariant()
    if (@($manifest.Artifacts | Where-Object Name -eq $artifactName).Count -gt 0) {
        throw "A network-protocol stage inventory already exists for operation '$OperationId'."
    }
    $Inventory.OperationId = $OperationId.ToLowerInvariant()
    $Inventory.OperationName = $operationName
    Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $Inventory -OperationId $OperationId -OperationName $operationName

    $inventoryDirectory = Join-Path $manifest.BackupPath 'Inventories/network-protocol-stages'
    New-Item -ItemType Directory -Path $inventoryDirectory -Force -ErrorAction Stop | Out-Null
    $inventoryPath = Join-Path $inventoryDirectory ($OperationId.ToLowerInvariant() + '.json')
    if (Test-Path -LiteralPath $inventoryPath) { throw "Network-protocol stage inventory path already exists: '$inventoryPath'." }
    $json = ConvertTo-Json -InputObject $Inventory -Depth 12
    Write-LocalGpoDurableText -Path $inventoryPath -Text ($json + [Environment]::NewLine)
    $persisted = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'network-protocol stage inventory'
    Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $persisted -OperationId $OperationId -OperationName $operationName
    $metadata = Get-LocalGpoBackupFileMetadata -Path $inventoryPath -BackupRoot $manifest.BackupPath
    Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'Inventory' -Required $true -Status 'Captured' `
        -Path $inventoryPath -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc | Out-Null
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $operationName
    return $artifactName
}

function Get-LocalGpoValidatedNetworkProtocolStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$OperationId
    )

    $artifactName = 'NetworkProtocolStageInventory:' + $OperationId.ToLowerInvariant()
    $artifact = @($Manifest.Artifacts | Where-Object Name -ceq $artifactName)
    if ($artifact.Count -ne 1 -or $artifact[0].Kind -ne 'Inventory' -or -not [bool]$artifact[0].Required -or
        $artifact[0].Status -ne 'Captured' -or ([string]$artifact[0].RelativePath).Replace('\', '/') -ne
        ('Inventories/network-protocol-stages/' + $OperationId.ToLowerInvariant() + '.json')) {
        throw 'The durable network-protocol operation-stage artifact is missing or invalid.'
    }
    $reference = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source ([pscustomobject]@{
        ArtifactName = $artifactName
        AcceptedStatuses = @('Captured')
    })
    $inventory = Read-LocalGpoInventoryJson -Path (Join-Path $Manifest.BackupPath $artifact[0].RelativePath) -Description 'network-protocol stage inventory'
    Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $inventory -OperationId $OperationId -OperationName 'Disable Unused Network Protocols'
    return $inventory
}

function Get-LocalGpoCurrentIPv6Binding {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$AdapterIdentity)

    try {
        $matches = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
            (ConvertTo-LocalGpoStableAdapterIdentity -Value $_.InterfaceGuid) -ceq $AdapterIdentity
        })
        if ($matches.Count -eq 0) { return [pscustomobject]@{ Status = 'Absent'; AdapterIdentity = $AdapterIdentity; Name = $null; AdapterStatus = $null; Enabled = $null; Reason = 'Adapter is no longer present.' } }
        if ($matches.Count -ne 1) { return [pscustomobject]@{ Status = 'Ambiguous'; AdapterIdentity = $AdapterIdentity; Name = $null; AdapterStatus = $null; Enabled = $null; Reason = 'More than one adapter has this interface GUID.' } }
        $adapter = $matches[0]
        if ([string]$adapter.Status -ne 'Up') { return [pscustomobject]@{ Status = 'NotUp'; AdapterIdentity = $AdapterIdentity; Name = [string]$adapter.Name; AdapterStatus = [string]$adapter.Status; Enabled = $null; Reason = 'Adapter is not currently Up.' } }
        $binding = @(Get-NetAdapterBinding -Name ([string]$adapter.Name) -ComponentID 'ms_tcpip6' -ErrorAction Stop | Select-Object -First 1)
        if ($binding.Count -eq 0) { return [pscustomobject]@{ Status = 'Absent'; AdapterIdentity = $AdapterIdentity; Name = [string]$adapter.Name; AdapterStatus = 'Up'; Enabled = $null; Reason = 'No ms_tcpip6 binding was returned.' } }
        if ($null -eq $binding[0].PSObject.Properties['Enabled']) { throw 'The ms_tcpip6 binding has no Enabled state.' }
        return [pscustomobject]@{ Status = 'Captured'; AdapterIdentity = $AdapterIdentity; Name = [string]$adapter.Name; AdapterStatus = 'Up'; Enabled = [bool]$binding[0].Enabled; Reason = $null }
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; AdapterIdentity = $AdapterIdentity; Name = $null; AdapterStatus = $null; Enabled = $null; Reason = $_.Exception.Message }
    }
}

function Get-LocalGpoCurrentNetbiosConfiguration {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$AdapterIdentity)

    try {
        $matches = @(Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop | Where-Object {
            (ConvertTo-LocalGpoStableAdapterIdentity -Value $_.SettingID) -ceq $AdapterIdentity -and [bool]$_.IPEnabled
        })
        if ($matches.Count -eq 0) { return [pscustomobject]@{ Status = 'Absent'; AdapterIdentity = $AdapterIdentity; SettingID = $null; Description = $null; IPEnabled = $false; TcpipNetbiosOptions = $null; Configuration = $null; Reason = 'The IP-enabled configuration is no longer present.' } }
        if ($matches.Count -ne 1) { return [pscustomobject]@{ Status = 'Ambiguous'; AdapterIdentity = $AdapterIdentity; SettingID = $null; Description = $null; IPEnabled = $false; TcpipNetbiosOptions = $null; Configuration = $null; Reason = 'More than one IP-enabled configuration has this SettingID.' } }
        $configuration = $matches[0]
        [int]$options = 0
        if ($null -eq $configuration.PSObject.Properties['TcpipNetbiosOptions'] -or
            -not [int]::TryParse([string]$configuration.TcpipNetbiosOptions, [ref]$options) -or $options -notin @(0, 1, 2)) {
            throw 'TcpipNetbiosOptions is unavailable or outside its supported values.'
        }
        return [pscustomobject]@{
            Status = 'Captured'
            AdapterIdentity = $AdapterIdentity
            SettingID = [string]$configuration.SettingID
            Description = [string]$configuration.Description
            IPEnabled = [bool]$configuration.IPEnabled
            TcpipNetbiosOptions = [int]$options
            Configuration = $configuration
            Reason = $null
        }
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; AdapterIdentity = $AdapterIdentity; SettingID = $null; Description = $null; IPEnabled = $false; TcpipNetbiosOptions = $null; Configuration = $null; Reason = $_.Exception.Message }
    }
}

function Invoke-LocalGpoDisableUnusedNetworkProtocols {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $operationName = 'Disable Unused Network Protocols'
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName $operationName -AllowPendingOperationId ([string]$OperationContext.OperationId)
    $stage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $manifest -OperationId ([string]$OperationContext.OperationId)
    $problems = 0
    $changed = 0
    $unchanged = 0

    foreach ($adapter in @($stage.Adapters)) {
        if ([string]$adapter.Status -eq 'Unidentified') {
            $problems++
            Write-Status -Level Warning -State $State "Could not safely identify adapter '$($adapter.Name)' by interface GUID; IPv6 binding was left unchanged."
            continue
        }
        if ([string]$adapter.Status -ne 'Up') { continue }
        if ([string]$adapter.IPv6Binding.Status -eq 'Unavailable') {
            $problems++
            Write-Status -Level Warning -State $State "Could not capture the IPv6 binding on adapter $($adapter.Name): $($adapter.IPv6Binding.Reason)"
            continue
        }
        if ([string]$adapter.IPv6Binding.Status -eq 'Absent') { continue }
        if ([string]$adapter.IPv6Binding.Status -ne 'Captured') { continue }
        if (-not [bool]$adapter.IPv6Binding.Enabled) {
            $unchanged++
            Write-Status -Level Info -State $State "IPv6 was already disabled on adapter: $($adapter.Name)"
            continue
        }

        $identity = [string]$adapter.AdapterIdentity
        $entryId = 'NetworkAdapter.IPv6.' + $identity
        $current = Get-LocalGpoCurrentIPv6Binding -AdapterIdentity $identity
        if ([string]$current.Status -ne 'Captured' -or [string]$current.AdapterStatus -ne 'Up') {
            if ([string]$current.Status -eq 'Unavailable') { $problems++; Write-Status -Level Warning -State $State "Could not recheck IPv6 on adapter $($adapter.Name): $($current.Reason)" }
            else { $unchanged++; Write-Status -Level Warning -State $State "Adapter $($adapter.Name) disappeared, changed identity, or is no longer Up; its IPv6 binding was left unchanged." }
            continue
        }
        if (-not [bool]$current.Enabled) {
            $unchanged++
            Write-Status -Level Info -State $State "IPv6 was already disabled on adapter: $($current.Name)"
            continue
        }

        try {
            $mutation = Invoke-LocalGpoOwnedMutation -OperationName $operationName -EntryId $entryId `
                -IntendedState ([pscustomobject]@{ AdapterIdentity = $identity; Setting = 'IPv6Binding'; Value = $false }) `
                -ImmediatePriorState ([pscustomobject]@{
                    Status = 'Captured'; AdapterIdentity = $identity; Setting = 'IPv6Binding'
                    AdapterStatus = [string]$current.AdapterStatus; Value = [bool]$current.Enabled; Reason = $null
                }) `
                -Mutation {
                    $live = Get-LocalGpoCurrentIPv6Binding -AdapterIdentity $identity
                    if ($live.Status -ne 'Captured' -or $live.AdapterStatus -ne 'Up') { throw 'Adapter identity or Up state changed immediately before IPv6 unbinding.' }
                    if ([bool]$live.Enabled -ne [bool]$current.Enabled) { throw 'The IPv6 binding changed immediately before unbinding.' }
                    Disable-NetAdapterBinding -Name $live.Name -ComponentID 'ms_tcpip6' -Confirm:$false -ErrorAction Stop
                } `
                -Observe {
                    $live = Get-LocalGpoCurrentIPv6Binding -AdapterIdentity $identity
                    [pscustomobject]@{
                        Status = [string]$live.Status
                        AdapterIdentity = $identity
                        Setting = 'IPv6Binding'
                        AdapterStatus = [string]$live.AdapterStatus
                        Value = $live.Enabled
                        Reason = [string]$live.Reason
                    }
                }
            $observed = $mutation.ObservedState
            $changed++
            Write-Status -Level Success -State $State "Disabled IPv6 on adapter: $($adapter.Name)"
        } catch {
            if ($null -ne $script:LocalGpoOwnershipSession -and $script:LocalGpoOwnershipSession.Faulted) { throw }
            $problems++
            Write-Status -Level Warning -State $State "Could not disable IPv6 on adapter $($adapter.Name): $($_.Exception.Message)"
        }
    }

    if ([string]$stage.NetbiosDiscoveryStatus -eq 'Unavailable') {
        $problems++
        Write-Status -Level Warning -State $State "Could not get IP-enabled network adapter configurations for NetBIOS: $($stage.NetbiosDiscoveryError)"
    } else {
        foreach ($configuration in @($stage.NetbiosConfigurations)) {
            if ([string]$configuration.Status -eq 'Unidentified') {
                $problems++
                Write-Status -Level Warning -State $State "Could not safely identify an IP-enabled configuration '$($configuration.Description)' by SettingID; NetBIOS was left unchanged."
                continue
            }
            if ([string]$configuration.Status -eq 'Unavailable') {
                $problems++
                Write-Status -Level Warning -State $State "Could not capture NetBIOS configuration for $($configuration.Description): $($configuration.Reason)"
                continue
            }
            if (-not [bool]$configuration.IPEnabled -or [int]$configuration.TcpipNetbiosOptions -eq 2) {
                $unchanged++
                continue
            }

            $identity = [string]$configuration.AdapterIdentity
            $entryId = 'NetworkAdapter.NetBIOS.' + $identity
            $current = Get-LocalGpoCurrentNetbiosConfiguration -AdapterIdentity $identity
            if ([string]$current.Status -ne 'Captured' -or -not [bool]$current.IPEnabled) {
                if ([string]$current.Status -eq 'Unavailable') { $problems++; Write-Status -Level Warning -State $State "Could not recheck NetBIOS for $($configuration.Description): $($current.Reason)" }
                else { $unchanged++; Write-Status -Level Warning -State $State "IP-enabled configuration $($configuration.Description) disappeared or changed identity; NetBIOS was left unchanged." }
                continue
            }
            if ([int]$current.TcpipNetbiosOptions -eq 2) { $unchanged++; continue }

            $script:LocalGpoNetbiosReturnValues = @{}
            try {
                $mutation = Invoke-LocalGpoOwnedMutation -OperationName $operationName -EntryId $entryId `
                    -IntendedState ([pscustomobject]@{ AdapterIdentity = $identity; Setting = 'NetBIOS'; Value = 2 }) `
                    -ImmediatePriorState ([pscustomobject]@{
                        Status = 'Captured'; AdapterIdentity = $identity; Setting = 'NetBIOS'
                        IPEnabled = [bool]$current.IPEnabled; Value = [int]$current.TcpipNetbiosOptions; Reason = $null
                    }) `
                    -Mutation {
                        $live = Get-LocalGpoCurrentNetbiosConfiguration -AdapterIdentity $identity
                        if ($live.Status -ne 'Captured' -or -not $live.IPEnabled) { throw 'The IP-enabled configuration identity changed immediately before the NetBIOS update.' }
                        if ([int]$live.TcpipNetbiosOptions -ne [int]$current.TcpipNetbiosOptions) { throw 'TcpipNetbiosOptions changed immediately before the NetBIOS update.' }
                        $methodResult = $live.Configuration.SetTcpipNetbios(2)
                        if ($null -eq $methodResult -or $null -eq $methodResult.PSObject.Properties['ReturnValue']) { throw 'SetTcpipNetbios returned no WMI return value.' }
                        $returnValue = [int]$methodResult.ReturnValue
                        $script:LocalGpoNetbiosReturnValues[$identity] = $returnValue
                        if ($returnValue -notin @(0, 1)) { throw "SetTcpipNetbios returned failure code $returnValue." }
                    } `
                    -Observe {
                        $live = Get-LocalGpoCurrentNetbiosConfiguration -AdapterIdentity $identity
                        [pscustomobject]@{
                            Status = [string]$live.Status
                            AdapterIdentity = $identity
                            Setting = 'NetBIOS'
                            IPEnabled = [bool]$live.IPEnabled
                            Value = $live.TcpipNetbiosOptions
                            ReturnValue = if ($script:LocalGpoNetbiosReturnValues.ContainsKey($identity)) { [int]$script:LocalGpoNetbiosReturnValues[$identity] } else { $null }
                            RestartRequired = if ($script:LocalGpoNetbiosReturnValues.ContainsKey($identity)) { [int]$script:LocalGpoNetbiosReturnValues[$identity] -eq 1 } else { $null }
                            Reason = [string]$live.Reason
                        }
                    }
                $observed = $mutation.ObservedState
                $changed++
                if ([int]$observed.ReturnValue -eq 1) {
                    Write-Status -Level Success -State $State "Disabled NetBIOS over TCP/IP on adapter: $($configuration.Description). Restart required for the change to take effect." -LogMessage "SetTcpipNetbios returned 1 for adapter $($configuration.Description); restart required."
                } else {
                    Write-Status -Level Success -State $State "Disabled NetBIOS over TCP/IP on adapter: $($configuration.Description). No restart was reported."
                }
            } catch {
                if ($null -ne $script:LocalGpoOwnershipSession -and $script:LocalGpoOwnershipSession.Faulted) { throw }
                $problems++
                Write-Status -Level Warning -State $State "Could not disable NetBIOS on adapter $($configuration.Description): $($_.Exception.Message)"
            } finally {
                $script:LocalGpoNetbiosReturnValues.Remove($identity)
            }
        }
    }

    if ($problems -eq 0) {
        Write-Status -Level Success -State $State "Unused network protocols disabled (IPv6, NetBIOS); $changed setting(s) changed and $unchanged already matched."
    } else {
        Write-Status -Level Warning -State $State "Unused network protocols partly disabled: $problems problem(s) above; $changed setting(s) changed and $unchanged already matched."
    }
}
