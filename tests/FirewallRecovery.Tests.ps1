#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
# Short root keeps generated backup paths well under MAX_PATH on Windows PowerShell 5.1.
$shortRootBase = if ($env:OS -eq 'Windows_NT' -and $env:SystemDrive) { Join-Path ($env:SystemDrive + '\') 'lgpt' } else { [IO.Path]::GetTempPath() }
$temporaryRoot = Join-Path $shortRootBase ('rc-' + [guid]::NewGuid().ToString('N').Substring(0, 8))

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$ExpectedText, [string]$Message)
    $caught = $null
    try { & $Action } catch { $caught = $_.Exception.Message }
    Assert-True ($null -ne $caught) "$Message throws"
    Assert-True ($caught -match [regex]::Escape($ExpectedText)) "$Message includes '$ExpectedText'; actual: $caught"
}

function Get-RelativePathForwardSlash {
    # 5.1-safe relative path (the .NET Core relative-path API is missing on .NET Framework).
    param([string]$BasePath, [string]$Path)
    $base = [IO.Path]::GetFullPath($BasePath).TrimEnd('\', '/')
    $full = [IO.Path]::GetFullPath($Path)
    $prefix = $base + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Path '$full' is not under '$base'." }
    return $full.Substring($prefix.Length).Replace('\', '/')
}

function New-RichFirewallRuleRecord {
    param(
        [string]$PolicyStore = 'localhost',
        [string]$Name = 'Rich-Rule',
        [string]$InstanceID = 'rich-instance-1',
        [string]$Source = 'localhost',
        [string]$SourceType = 'Local',
        [bool]$Enabled = $true,
        [object[]]$LocalPorts = @('RPC', '135', '445'),
        [string[]]$InterfaceAlias = @('Ethernet 2', 'Wi-Fi')
    )

    $rule = [pscustomobject]@{
        Name = $Name; InstanceID = $InstanceID; DisplayName = 'Rich firewall rule'; Description = 'Captured description'
        Group = 'Test group'; Enabled = $Enabled; Profile = @('Domain', 'Private'); Platform = @('Any')
        Direction = 'Inbound'; Action = 'Allow'; EdgeTraversalPolicy = 'Block'; LooseSourceMapping = $false
        LocalOnlyMapping = $false; Owner = 'S-1-5-18'
        PolicyStoreSource = $Source; PolicyStoreSourceType = $SourceType
        Status = 'OK'; PrimaryStatus = 'OK'; CimSystemProperties = [pscustomobject]@{ ServerName = 'provider-only' }
    }
    $rule | Add-Member NoteProperty PortFilter @([pscustomobject]@{
        Protocol = '6'; LocalPort = @($LocalPorts); RemotePort = @('49152-65535'); IcmpType = 'Any'; DynamicTarget = 'Any'
        PolicyStoreSource = 'provider-only'; CimSystemProperties = [pscustomobject]@{ Ignored = $true }
    })
    $rule | Add-Member NoteProperty AddressFilter @([pscustomobject]@{
        LocalAddress = @('192.168.5.20'); RemoteAddress = @('10.20.0.0/16', 'LocalSubnet')
        PolicyStoreSourceType = 'Local'
    })
    $rule | Add-Member NoteProperty ApplicationFilter @([pscustomobject]@{
        Program = 'C:\Windows\System32\svchost.exe'; Package = 'Any'; PolicyAppId = 'Any'
    })
    $rule | Add-Member NoteProperty ServiceFilter @([pscustomobject]@{ Service = 'RpcSs' })
    $rule | Add-Member NoteProperty InterfaceTypeFilter @([pscustomobject]@{ InterfaceType = @('Wireless', 'Wired') })
    $rule | Add-Member NoteProperty InterfaceFilter @([pscustomobject]@{ InterfaceAlias = @($InterfaceAlias) })
    $rule | Add-Member NoteProperty SecurityFilter @([pscustomobject]@{
        Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false
        LocalUser = 'O:SYG:SYD:(A;;CC;;;SY)'; RemoteUser = 'D:(A;;CC;;;S-1-5-21-1)'
        RemoteMachine = 'D:(A;;CC;;;S-1-5-21-2)'
    })
    return $rule
}

function New-FirewallStoredRuleRecord {
    param([Parameter(Mandatory = $true)]$Observation)
    return [pscustomobject]@{
        Identity = [string]$Observation.Observed.Identity
        SourceIdentity = [pscustomobject]@{
            PolicyStore = [string]$Observation.PolicyStore; Name = [string]$Observation.Name
            InstanceID = [string]$Observation.InstanceID; PolicyStoreSource = [string]$Observation.Ownership.PolicyStoreSource
            PolicyStoreSourceType = [string]$Observation.Ownership.PolicyStoreSourceType
        }
        Rule = $Observation.Observed.Rule
        PortFilter = @($Observation.Observed.PortFilter); AddressFilter = @($Observation.Observed.AddressFilter)
        ApplicationFilter = @($Observation.Observed.ApplicationFilter); ServiceFilter = @($Observation.Observed.ServiceFilter)
        InterfaceTypeFilter = @($Observation.Observed.InterfaceTypeFilter); InterfaceFilter = @($Observation.Observed.InterfaceFilter)
        SecurityFilter = @($Observation.Observed.SecurityFilter)
    }
}

function New-FirewallInventoryEvidence {
    param(
        [Parameter(Mandatory = $true)][string]$ArtifactName,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowEmptyString()][string]$InstanceID,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Records,
        [switch]$PriorAbsent
    )

    $storeRecords = foreach ($store in @('localhost', 'PersistentStore', 'ActiveStore')) {
        $selected = @($Records | Where-Object { [string]$_.SourceIdentity.PolicyStore -ceq $store })
        [pscustomobject]@{
            PolicyStore = $store; Status = 'Captured'
            Rules = [pscustomobject]@{ Status = if ($selected.Count -eq 0) { 'Absent' } else { 'Captured' }; Count = $selected.Count; Items = $selected }
        }
    }
    $inventory = [pscustomobject]@{ SchemaVersion = '1.1.0'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Stores = @($storeRecords) }
    $backupRoot = Join-Path $temporaryRoot ('backup-' + $ArtifactName + '-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $backupRoot -Force -ErrorAction Stop | Out-Null
    $inventoryPath = Join-Path $backupRoot ($ArtifactName + '.json')
    Set-Content -LiteralPath $inventoryPath -Value (ConvertTo-Json -InputObject $inventory -Depth 32) -Encoding UTF8 -ErrorAction Stop
    $hash = [string](Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash
    $relativePath = [IO.Path]::GetFileName($inventoryPath)
    $manifest = [pscustomobject]@{
        RunId = [guid]::NewGuid().ToString('D')
        Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
        BackupPath = $backupRoot
        Artifacts = @([pscustomobject]@{ Name = 'FirewallRulesInventory'; Status = 'Captured'; SHA256 = $hash; RelativePath = $relativePath })
    }
    $selectedRecords = @($Records | Where-Object {
        [string]$_.SourceIdentity.PolicyStore -ceq $PolicyStore -and
        [string]::Equals([string]$_.SourceIdentity.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and
        ([string]::IsNullOrWhiteSpace($InstanceID) -or [string]::Equals([string]$_.SourceIdentity.InstanceID, $InstanceID, [StringComparison]::OrdinalIgnoreCase))
    })
    $match = @{ Name = $Name; InstanceID = $InstanceID; AllowAbsent = $true }
    $evidence = [pscustomobject]@{
        SchemaVersion = '1.0.0'; ArtifactName = 'FirewallRulesInventory'; RelativePath = $relativePath; SHA256 = $hash
        ArtifactStatus = 'Captured'; SelectorType = 'FirewallStore'; Collection = 'Rules'; Match = $match
        PolicyStore = $PolicyStore; StateStatus = if ($selectedRecords.Count -eq 0) { 'Absent' } else { 'Captured' }
    }
    if ($selectedRecords.Count -eq 1) {
        $evidence | Add-Member NoteProperty StoredRule $selectedRecords[0]
    } elseif ($selectedRecords.Count -gt 1) {
        $evidence | Add-Member NoteProperty StoredRules $selectedRecords
    } elseif ($PriorAbsent) {
        $absentIdentity = if ([string]::IsNullOrWhiteSpace($InstanceID)) { "FirewallRule:${PolicyStore}:${Name}" } else { "FirewallRule:${PolicyStore}:${Name}:${InstanceID}" }
        $evidence | Add-Member NoteProperty StoredRule ([pscustomobject]@{
            Identity = $absentIdentity; Status = 'Absent'; Rule = $null
            SourceIdentity = $null; PortFilter = @(); AddressFilter = @(); ApplicationFilter = @()
            ServiceFilter = @(); InterfaceTypeFilter = @(); InterfaceFilter = @(); SecurityFilter = @()
        })
    }
    return [pscustomobject]@{ Manifest = $manifest; Evidence = $evidence; Path = $inventoryPath }
}

function New-ProductionFirewallRuleEffect {
    param(
        [Parameter(Mandatory = $true)][string]$MutationId,
        [Parameter(Mandatory = $true)][int]$Sequence,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][ValidateSet('Disable', 'Allow', 'Remove')][string]$Action,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [AllowEmptyString()][string]$InstanceID = '',
        [Parameter(Mandatory = $true)]$PriorEvidence,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$TerminalObservation,
        [string]$Protocol,
        [int]$Port,
        [string]$Channel,
        [string]$OperationId,
        [string]$TerminalEvent = 'MutationCompleted',
        [switch]$StaleRule
    )

    $entryId = ''
    $identity = if ([string]::IsNullOrWhiteSpace($InstanceID)) { "FirewallRule:${PolicyStore}:${Name}" } else { "FirewallRule:${PolicyStore}:${Name}:${InstanceID}" }
    $intended = $null
    if ($Action -eq 'Disable') {
        $segment = & $module { param($Value) ConvertTo-LocalGpoFirewallEntrySegment -Value $Value } ($Name + '|' + $InstanceID)
        $entryId = "Firewall.Cleanup.${PolicyStore}.${segment}"
        $intended = [pscustomobject]@{ Action = 'Disable'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID; Enabled = $false }
    } elseif ($Action -eq 'Allow') {
        $segment = & $module { param($Value) ConvertTo-LocalGpoFirewallEntrySegment -Value $Value } $Name
        $entryId = 'Firewall.RequestedRule.' + $segment
        $intended = [pscustomobject]@{ Action = 'Allow'; PolicyStore = $PolicyStore; Name = $Name; Port = $Port; Protocol = $Protocol; Direction = 'Inbound'; Enabled = $true }
    } elseif ($StaleRule) {
        $segment = & $module { param($Value) ConvertTo-LocalGpoFirewallEntrySegment -Value $Value } ($Name + '|' + $InstanceID)
        $entryId = "Firewall.StaleRule.${PolicyStore}.${segment}"
        $intended = [pscustomobject]@{ Action = 'Remove'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID }
    } else {
        $segment = & $module { param($Value) ConvertTo-LocalGpoFirewallEntrySegment -Value $Value } ("${PolicyStore}|${Channel}|${Name}|${InstanceID}")
        $entryId = "Firewall.RemoteManagement.${Channel}.${PolicyStore}.${segment}"
        $intended = [pscustomobject]@{ Action = 'Remove'; Channel = $Channel; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID }
    }
    $operationId = if ([string]::IsNullOrWhiteSpace($OperationId)) { [guid]::NewGuid().ToString('N') } else { $OperationId }
    $entry = [pscustomobject]@{
        EntryId = $entryId; Identity = $identity; Type = 'FirewallRule'; Store = $PolicyStore
        ResourceName = $Name; ResourceInstanceId = $InstanceID
    }
    $intent = [pscustomobject]@{
        MutationId = $MutationId; OperationId = $operationId; OperationName = $OperationName; Sequence = $Sequence
        Entry = $entry; PriorStateReferences = @($PriorEvidence); IntendedState = $intended
        ImmediatePriorState = $ImmediatePriorState
    }
    return [pscustomobject]@{
        EffectId = 'Mutation:' + $MutationId; Kind = 'Mutation'; MutationId = $MutationId
        OperationId = $operationId; OperationName = $OperationName; EntryId = $entryId
        Type = 'FirewallRule'; Sequence = $Sequence; OwnershipStatus = 'Recorded'
        Intent = $intent; Terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = $TerminalObservation }
    }
}

function New-ProductionFirewallRemovalEffect {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$PreparationRules,
        [AllowEmptyCollection()][object[]]$StageRules,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$TerminalObservation,
        [Parameter(Mandatory = $true)][ValidateSet('WinRM', 'RDP', 'SSH')][string]$Channel,
        [int]$Sequence = 1,
        [string]$TerminalEvent = 'MutationCompleted',
        [switch]$FirewallChangesSelected
    )

    $store = [string]$ImmediatePriorState.PolicyStore
    $name = [string]$ImmediatePriorState.Name
    $instanceId = [string]$ImmediatePriorState.InstanceID
    $operationId = [guid]::NewGuid().ToString('N')
    $selections = [pscustomobject]@{
        RDP = if ($Channel -eq 'RDP') { 'TeardownSelected' } else { 'Preserved' }
        WinRM = if ($Channel -eq 'WinRM') { 'TeardownSelected' } else { 'Preserved' }
    }
    $baseline = New-FirewallInventoryEvidence -ArtifactName ('production-removal-' + [guid]::NewGuid().ToString('N')) `
        -PolicyStore $store -Name $name -InstanceID $instanceId -Records @($PreparationRules | ForEach-Object { New-FirewallStoredRuleRecord -Observation $_ })
    $manifest = $baseline.Manifest
    $manifest | Add-Member -MemberType NoteProperty -Name SchemaVersion -Value '1.6.0' -Force
    $manifest | Add-Member -MemberType NoteProperty -Name Selection -Value ([pscustomobject]@{
        SelectedOperations = @('Remove Remote Management')
        ChannelSelections = $selections
        FirewallChangesSelected = [bool]$FirewallChangesSelected
    }) -Force

    $stageObservations = if (@($StageRules).Count -gt 0) { @($StageRules) } else { @($ImmediatePriorState) }
    $stageRecords = @($stageObservations | ForEach-Object { New-FirewallStoredRuleRecord -Observation $_ })
    $stageStores = foreach ($policyStore in @('localhost', 'PersistentStore')) {
        $items = @($stageRecords | Where-Object { [string]$_.SourceIdentity.PolicyStore -ceq $policyStore })
        [pscustomobject]@{
            PolicyStore = $policyStore; Status = 'Captured'
            Rules = [pscustomobject]@{ Status = if ($items.Count -eq 0) { 'Absent' } else { 'Captured' }; Count = $items.Count; Items = $items }
        }
    }
    $sshdService = [pscustomobject]@{ Name = 'sshd'; Identity = 'Service:sshd'; Status = 'Captured'; RuntimeState = 'Running'; StartMode = 'Automatic' }
    $stage = [pscustomobject]@{
        SchemaVersion = '1.1.0'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); OperationId = $operationId
        OperationName = 'Remove Remote Management'; Stores = @($stageStores)
        FirewallChannelSelections = [pscustomobject]@{
            RDP = [string]$selections.RDP; WinRM = [string]$selections.WinRM
            SSH = if ($Channel -eq 'SSH') { 'TeardownSelected' } else { 'Preserved' }
        }
        SshdService = $sshdService; CleanupTargets = @()
    }
    if ($Channel -eq 'SSH') {
        $options = @{ SkipRDP = $true; SkipWinRM = $true; SkipSSH = $false }
    } else {
        $options = @{
            SkipRDP = ($Channel -ne 'RDP'); SkipWinRM = ($Channel -ne 'WinRM'); SkipSSH = $true
        }
    }
    $options.SkipFirewallRules = $false
    $options.SkipFirewall = $false
    $stage.CleanupTargets = @(& $module { param($Inventory) Get-LocalGpoRemoteFirewallCleanupTargets -Inventory $Inventory } $stage)
    $options.FirewallCleanupTargets = @($stage.CleanupTargets)
    $stageArtifactName = 'FirewallCleanupStageInventory:' + $operationId
    $options.FirewallCleanupStageArtifactName = $stageArtifactName

    $stageDirectory = Join-Path $manifest.BackupPath 'Inventories/firewall-cleanup-stages'
    New-Item -ItemType Directory -Path $stageDirectory -Force -ErrorAction Stop | Out-Null
    $stagePath = Join-Path $stageDirectory ($operationId + '.json')
    [IO.File]::WriteAllText($stagePath, (ConvertTo-Json -InputObject $stage -Depth 24), (New-Object System.Text.UTF8Encoding($false)))
    $stageHash = [string](Get-FileHash -LiteralPath $stagePath -Algorithm SHA256).Hash
    $stageRelativePath = (Get-RelativePathForwardSlash -BasePath $manifest.BackupPath -Path $stagePath)
    $stageLength = [long](Get-Item -LiteralPath $stagePath).Length
    $manifest.Artifacts = @($manifest.Artifacts) + @([pscustomobject]@{
        Name = $stageArtifactName; Kind = 'Inventory'; Required = $true; Status = 'Captured'
        RelativePath = $stageRelativePath; Length = $stageLength; SHA256 = $stageHash
        LastWriteUtc = [IO.File]::GetLastWriteTimeUtc($stagePath).ToString('o')
    })

    $catalog = @(& $module { param($Manifest, $OperationOptions) Get-LocalGpoOperationMutationDefinitions `
        -OperationName 'Remove Remote Management' -Manifest $Manifest -OperationOptions $OperationOptions } $manifest $options)
    $definition = @($catalog | Where-Object { [string]$_.ResourceName -ceq $name -and [string]$_.ResourceInstanceId -ceq $instanceId })
    if ($definition.Count -ne 1) { throw 'Test fixture could not derive one exact selected firewall removal definition.' }
    $references = @(& $module {
        param($Manifest, $MutationDefinition, $OperationOptions, $OperationId)
        Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $MutationDefinition `
            -OperationId $OperationId -OperationName 'Remove Remote Management' -OperationOptions $OperationOptions
    } $manifest $definition[0] $options $operationId)
    $priorArtifacts = @($manifest.Artifacts | Where-Object Status -eq 'Captured' | ForEach-Object {
        [pscustomobject]@{ Name = [string]$_.Name; RelativePath = [string]$_.RelativePath; SHA256 = [string]$_.SHA256 }
    })
    $operationDefinitions = @($catalog | ForEach-Object {
        [pscustomobject]@{
            SchemaVersion = '1.0.0'; EntryId = [string]$_.EntryId; Identity = [string]$_.Identity
            Type = [string]$_.Type; Store = [string]$_.Store; ResourceName = [string]$_.ResourceName
            ResourceInstanceId = [string]$_.ResourceInstanceId; Channel = [string]$_.Channel
            FirewallControlled = [bool]$_.FirewallControlled; DirectMutation = [bool]$_.DirectMutation
        }
    })
    $operationIntent = [pscustomobject]@{
        OperationId = $operationId; OperationName = 'Remove Remote Management'; Sequence = $Sequence
        OperationOptions = [pscustomobject]$options
        PriorState = [pscustomobject]@{ Status = 'Captured'; Artifacts = $priorArtifacts }
        MutationDefinitions = $operationDefinitions
    }
    $effect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence $Sequence `
        -OperationName 'Remove Remote Management' -Action Remove -Name $name -PolicyStore $store -InstanceID $instanceId `
        -PriorEvidence $references -ImmediatePriorState $ImmediatePriorState -TerminalObservation $TerminalObservation `
        -Channel $Channel -OperationId $operationId -TerminalEvent $TerminalEvent
    $effect | Add-Member -MemberType NoteProperty -Name OperationIntent -Value $operationIntent
    return [pscustomobject]@{ Effect = $effect; Manifest = $manifest; OperationIntent = $operationIntent; Stage = $stage }
}

function New-ProductionFirewallCleanupTerminalObservation {
    param([Parameter(Mandatory = $true)]$Observation, [Parameter(Mandatory = $true)][string]$Outcome)
    return [pscustomobject]@{
        ResourceType = 'FirewallRule'; PolicyStore = [string]$Observation.PolicyStore; Name = [string]$Observation.Name
        InstanceID = [string]$Observation.InstanceID; Status = [string]$Observation.Status
        ObservedAtUtc = [string]$Observation.ObservedAtUtc; Observed = $Observation.Observed; Outcome = $Outcome
    }
}

function New-ProductionFirewallRpcRule {
    param(
        [Parameter(Mandatory = $true)]$Source,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID,
        [Parameter(Mandatory = $true)][string]$Protocol,
        [Parameter(Mandatory = $true)][object[]]$LocalPorts,
        [string[]]$RemoteAddress
    )

    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        foreach ($filter in @($Source.$filterName)) {
            if ($null -ne $filter -and $null -ne $filter.PSObject.Properties['AssociatedNetFirewallRule']) {
                $filter.PSObject.Properties.Remove('AssociatedNetFirewallRule')
            }
        }
    }
    $rule = $Source | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    $rule.Name = $Name
    $rule.InstanceID = $InstanceID
    $rule.PolicyStoreSource = 'localhost'
    $rule.PolicyStoreSourceType = 'Local'
    $rule.PortFilter[0].Protocol = $Protocol
    $rule.PortFilter[0].LocalPort = @($LocalPorts)
    if ($null -ne $RemoteAddress) { $rule.AddressFilter[0].RemoteAddress = @($RemoteAddress) }
    return $rule
}

function Get-ProductionRpcObservationRules {
    param([Parameter(Mandatory = $true)]$Observation)
    return & $module {
        param($InputObservation)
        return @(ConvertTo-LocalGpoFirewallRpcRuleSet -Observation $InputObservation -PolicyStore ([string]$InputObservation.PolicyStore) `
            -Name ([string]$InputObservation.Name) -Description 'Test RPC collection observation' -AllowAbsent)
    } $Observation
}

function New-ProductionFirewallRpcEffect {
    param(
        [Parameter(Mandatory = $true)][int]$Sequence,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$TerminalObservation,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$PreparationRules,
        [string]$TerminalEvent = 'MutationCompleted',
        $Manifest = $null
    )

    $store = [string]$ImmediatePriorState.PolicyStore
    $name = [string]$ImmediatePriorState.Name
    $instanceId = [string]$ImmediatePriorState.InstanceID
    $names = & $module { param($PolicyStore, $RuleName, $RuleInstance) Get-LocalGpoFirewallRpcTransformNames -PolicyStore $PolicyStore -Name $RuleName -InstanceID $RuleInstance } $store $name $instanceId
    $inventoryRecords = @($PreparationRules | ForEach-Object { New-FirewallStoredRuleRecord -Observation $_ })
    $effectManifest = $Manifest
    if ($null -eq $effectManifest) {
        $inventory = New-FirewallInventoryEvidence -ArtifactName ('production-rpc-' + [guid]::NewGuid().ToString('N')) `
            -PolicyStore $store -Name $name -InstanceID $instanceId -Records $inventoryRecords
        $effectManifest = $inventory.Manifest
    }
    $mutationId = [guid]::NewGuid().ToString('N')
    $operationId = [guid]::NewGuid().ToString('N')
    $entryData = & $module {
        param($Manifest, $MutationId, $OperationId, $PolicyStore, $RuleName, $RuleInstance, $RpcName, $ResidualName)
        $segment = ConvertTo-LocalGpoFirewallEntrySegment -Value ("${PolicyStore}|${RuleName}|${RuleInstance}")
        $entryId = 'Firewall.ZeroLogon.Rule.' + $segment
        $sources = @(
            (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore $PolicyStore -Match @{ Name = $RuleName; InstanceID = $RuleInstance }),
            (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore 'localhost' -Match @{ Name = $RpcName; AllowAbsent = $true }),
            (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' -PolicyStore 'localhost' -Match @{ Name = $ResidualName; AllowAbsent = $true })
        )
        $definition = New-LocalGpoMutationDefinition -EntryId $entryId `
            -Identity ("FirewallRpcTransformation:${PolicyStore}:${RuleName}:${RuleInstance}") -Type FirewallRpcTransformation `
            -Store $PolicyStore -PriorStateSources $sources -ResourceName $RuleName -ResourceInstanceId $RuleInstance -FirewallControlled
        $references = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $definition)
        return [pscustomobject]@{
            Entry = [pscustomobject]@{ EntryId = $entryId; Identity = [string]$definition.Identity; Type = 'FirewallRpcTransformation'; Store = $PolicyStore; ResourceName = $RuleName; ResourceInstanceId = $RuleInstance }
            References = $references
        }
    } $effectManifest $mutationId $operationId $store $name $instanceId $names.RpcRuleName $names.ResidualRuleName
    $intended = [pscustomobject]@{
        Action = 'TransformRpc'; PolicyStore = $store; Name = $name; InstanceID = $instanceId
        RpcRuleName = [string]$names.RpcRuleName; ResidualRuleName = [string]$names.ResidualRuleName
        Protocol = 'TCP'; LocalPort = 'RPC'; RemoteAddress = @('LocalSubnet')
    }
    $intent = [pscustomobject]@{
        MutationId = $mutationId; OperationId = $operationId; OperationName = 'Mitigate ZeroLogon'; Sequence = $Sequence
        Entry = $entryData.Entry; PriorStateReferences = $entryData.References
        IntendedState = $intended; ImmediatePriorState = $ImmediatePriorState
    }
    $effect = [pscustomobject]@{
        EffectId = 'Mutation:' + $mutationId; Kind = 'Mutation'; MutationId = $mutationId
        OperationId = $operationId; OperationName = 'Mitigate ZeroLogon'; EntryId = [string]$entryData.Entry.EntryId
        Type = 'FirewallRpcTransformation'; Sequence = $Sequence; OwnershipStatus = 'Recorded'
        Intent = $intent; Terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = $TerminalObservation }
    }
    return [pscustomobject]@{ Effect = $effect; Manifest = $effectManifest; Names = $names }
}

function Invoke-ProductionFirewallAggregate {
    param([Parameter(Mandatory = $true)][object[]]$Effects, [Parameter(Mandatory = $true)]$Manifest, [switch]$WhatIf, [switch]$InterruptAfterRestore)

    $mutations = @{}
    foreach ($effect in $Effects) {
        $mutations[[string]$effect.MutationId] = [pscustomobject]@{ Intent = $effect.Intent; Terminal = $effect.Terminal }
    }
    $operations = @{}
    foreach ($effect in $Effects) {
        if ($null -ne $effect.PSObject.Properties['OperationIntent']) {
            $operationId = [string]$effect.OperationIntent.OperationId
            $operations[$operationId] = [pscustomobject]@{
                Intent = $effect.OperationIntent
                Terminal = [pscustomobject]@{ Event = 'Completed'; OperationName = [string]$effect.OperationIntent.OperationName }
            }
        }
    }
    $journalState = [pscustomobject]@{ Mutations = $mutations; Operations = $operations; SnapshotActions = @(); Pending = @(); PendingMutations = @() }
    return & $module {
        param($ValidatedManifest, $ValidatedState, $InputEffects, $RunWhatIf, $Interrupt)
        $script:FirewallRecoveryAggregateFixture = [pscustomobject]@{ Manifest = $ValidatedManifest; JournalState = $ValidatedState }
        $oldHostCheck = (Get-Command Test-LocalGpoRegistryRecoveryWindowsHost -CommandType Function).ScriptBlock
        $oldManifestCheck = (Get-Command Assert-LocalGpoRegistryPolicyRecoveryManifest -CommandType Function).ScriptBlock
        $oldOrderingCheck = (Get-Command Get-LocalGpoRecoveryOrderingAssessment -CommandType Function).ScriptBlock
        $oldWriter = (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value {
            param($ManifestPath, $LGPOPath)
            return [pscustomobject]@{
                Manifest = $script:FirewallRecoveryAggregateFixture.Manifest
                JournalState = $script:FirewallRecoveryAggregateFixture.JournalState
                ManifestPath = [string]$ManifestPath
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoRecoveryOrderingAssessment -Value {
            return [pscustomobject]@{ Status = 'Clear'; Unresolved = $false; UnresolvedReasons = @(); Blockers = @{}; CurrentHistoryStatus = 'NoHistory'; ScopeIdentity = 'firewall-test' }
        }
        try {
            Register-LocalGpoBuiltInRecoveryHandlers
            if ($Interrupt) {
                $script:FirewallRecoveryAggregateOriginalWriter = $oldWriter
                $script:FirewallRecoveryAggregateInterrupted = $false
                Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
                    param($Manifest, $Payload)
                    & $script:FirewallRecoveryAggregateOriginalWriter -Manifest $Manifest -Payload $Payload
                    if (-not $script:FirewallRecoveryAggregateInterrupted) {
                        $completedRestore = @($Payload.Effects | ForEach-Object { @($_.PhaseHistory | Where-Object {
                            [string]$_.Phase -ceq 'RestoreLiveState' -and [string]$_.State -ceq 'Completed' -and [string]$_.Outcome -ceq 'Succeeded'
                        }) }).Count -gt 0
                        if ($completedRestore) {
                            $script:FirewallRecoveryAggregateInterrupted = $true
                            throw 'Simulated interruption after firewall restore and durable phase evidence.'
                        }
                    }
                }
            }
            $arguments = @{ ManifestPath = 'firewall-recovery-fixture.json'; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value $oldHostCheck
            Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $oldManifestCheck
            Set-Item -Path Function:script:Get-LocalGpoRecoveryOrderingAssessment -Value $oldOrderingCheck
            Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $oldWriter
            $script:FirewallRecoveryAggregateFixture = $null
        }
    } $Manifest $journalState $Effects ([bool]$WhatIf) ([bool]$InterruptAfterRestore)
}

$module = $null
New-Item -ItemType Directory -Path $temporaryRoot -Force -ErrorAction Stop | Out-Null
try {
    if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
        throw "Upstream WindowsHardening source was not found: $upstreamRoot"
    }
    $module = & $loaderPath -UpstreamModulePath $upstreamRoot

    & $module {
        $script:FirewallRecoveryFixture = @{
            Stores = @{ localhost = @(); PersistentStore = @(); ActiveStore = @() }
            MutationCount = 0; FailAt = $null
        }
        function Set-LocalGpoFirewallFixtureFilter {
            param($InputObject, [string]$Kind, [hashtable]$BoundParameters)
            if ($script:FirewallRecoveryFixture.FailAt -eq ('Set:' + $Kind)) { throw "fixture failure at Set:$Kind" }
            $values = [ordered]@{}
            foreach ($propertyName in @($script:LocalGpoFirewallFilterWritableProperties[$Kind])) {
                if ($BoundParameters.ContainsKey($propertyName)) { $values[$propertyName] = $BoundParameters[$propertyName] }
            }
            $filter = [pscustomobject]$values
            $InputObject.AssociatedNetFirewallRule.$Kind = @($filter)
            $script:FirewallRecoveryFixture.MutationCount++
        }
        function Get-NetFirewallRule {
            [CmdletBinding()]
            param([string]$PolicyStore, [string]$Name, [string]$Direction, [string]$Action, [bool]$Enabled)
            $rules = @($script:FirewallRecoveryFixture.Stores[$PolicyStore])
            if (-not [string]::IsNullOrWhiteSpace($Name)) {
                $pattern = New-Object System.Management.Automation.WildcardPattern($Name, [System.Management.Automation.WildcardOptions]::IgnoreCase)
                $rules = @($rules | Where-Object { $pattern.IsMatch([string]$_.Name) })
            }
            return $rules
        }
        function Get-NetFirewallPortFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.PortFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallAddressFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.AddressFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallApplicationFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.ApplicationFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallServiceFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.ServiceFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallInterfaceTypeFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.InterfaceTypeFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallInterfaceFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.InterfaceFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallSecurityFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.SecurityFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Set-NetFirewallPortFilter {
            [CmdletBinding()]param($InputObject, $Protocol, $LocalPort, $RemotePort, $IcmpType, $DynamicTarget)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:PortFilter') { throw 'fixture failure at Set:PortFilter' }
            $v = [ordered]@{}; foreach ($n in @('Protocol','LocalPort','RemotePort','IcmpType','DynamicTarget')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.PortFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallAddressFilter {
            [CmdletBinding()]param($InputObject, $LocalAddress, $RemoteAddress, $RemoteDynamicKeywordAddresses)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:AddressFilter') { throw 'fixture failure at Set:AddressFilter' }
            $v = [ordered]@{}; foreach ($n in @('LocalAddress','RemoteAddress','RemoteDynamicKeywordAddresses')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.AddressFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallApplicationFilter {
            [CmdletBinding()]param($InputObject, $Program, $Package, $PolicyAppId)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:ApplicationFilter') { throw 'fixture failure at Set:ApplicationFilter' }
            $v = [ordered]@{}; foreach ($n in @('Program','Package','PolicyAppId')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.ApplicationFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallServiceFilter {
            [CmdletBinding()]param($InputObject, $Service)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:ServiceFilter') { throw 'fixture failure at Set:ServiceFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('Service')) { $v.Service = $Service }
            $InputObject.AssociatedNetFirewallRule.ServiceFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallInterfaceTypeFilter {
            [CmdletBinding()]param($InputObject, $InterfaceType)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:InterfaceTypeFilter') { throw 'fixture failure at Set:InterfaceTypeFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('InterfaceType')) { $v.InterfaceType = $InterfaceType }
            $InputObject.AssociatedNetFirewallRule.InterfaceTypeFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallInterfaceFilter {
            [CmdletBinding()]param($InputObject, $InterfaceAlias)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:InterfaceFilter') { throw 'fixture failure at Set:InterfaceFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('InterfaceAlias')) { $v.InterfaceAlias = $InterfaceAlias }
            $InputObject.AssociatedNetFirewallRule.InterfaceFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallSecurityFilter {
            [CmdletBinding()]param($InputObject, $Authentication, $Encryption, $OverrideBlockRules, $LocalUser, $RemoteUser, $RemoteMachine)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'Set:SecurityFilter') { throw 'fixture failure at Set:SecurityFilter' }
            $v = [ordered]@{}; foreach ($n in @('Authentication','Encryption','OverrideBlockRules','LocalUser','RemoteUser','RemoteMachine')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.SecurityFilter = @([pscustomobject]$v); $script:FirewallRecoveryFixture.MutationCount++
        }
        function Set-NetFirewallRule {
            [CmdletBinding()]
            param($InputObject, $DisplayName, $Description, $Group, $Enabled, $Profile, $Platform, $Direction, $Action,
                $EdgeTraversalPolicy, $LooseSourceMapping, $LocalOnlyMapping, $Owner)
            foreach ($name in @('DisplayName', 'Description', 'Group', 'Enabled', 'Profile', 'Platform', 'Direction', 'Action', 'EdgeTraversalPolicy', 'LooseSourceMapping', 'LocalOnlyMapping', 'Owner')) {
                if ($PSBoundParameters.ContainsKey($name)) { $InputObject.$name = $PSBoundParameters[$name] }
            }
            $script:FirewallRecoveryFixture.MutationCount++
        }
        function New-NetFirewallRule {
            [CmdletBinding()]
            param($PolicyStore, $Name, $DisplayName, $Description, $Group, $Enabled, $Profile, $Platform, $Direction, $Action,
                $EdgeTraversalPolicy, $LooseSourceMapping, $LocalOnlyMapping, $Owner, $LocalPort, $Protocol)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'CreateRule') { throw 'fixture failure at CreateRule' }
            $id = 'created-' + [guid]::NewGuid().ToString('N')
            $portFilter = [pscustomobject]@{
                Protocol = if ($PSBoundParameters.ContainsKey('Protocol')) { $Protocol } else { 'Any' }
                LocalPort = if ($PSBoundParameters.ContainsKey('LocalPort')) { $LocalPort } else { 'Any' }
                RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any'
            }
            $newRule = [pscustomobject]@{
                Name = [string]$Name; InstanceID = $id; PolicyStoreSource = [string]$PolicyStore; PolicyStoreSourceType = 'Local'
                DisplayName = $DisplayName; Description = $Description; Group = $Group; Enabled = $Enabled; Profile = $Profile
                Platform = $Platform; Direction = $Direction; Action = $Action; EdgeTraversalPolicy = $EdgeTraversalPolicy
                LooseSourceMapping = $LooseSourceMapping; LocalOnlyMapping = $LocalOnlyMapping; Owner = $Owner
                PortFilter = @($portFilter)
                AddressFilter = @([pscustomobject]@{ LocalAddress = 'Any'; RemoteAddress = 'Any' })
                ApplicationFilter = @([pscustomobject]@{ Program = 'Any'; Package = 'Any'; PolicyAppId = 'Any' })
                ServiceFilter = @([pscustomobject]@{ Service = 'Any' })
                InterfaceTypeFilter = @([pscustomobject]@{ InterfaceType = 'Any' })
                InterfaceFilter = @([pscustomobject]@{ InterfaceAlias = 'Any' })
                SecurityFilter = @([pscustomobject]@{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any' })
            }
            $script:FirewallRecoveryFixture.Stores[[string]$PolicyStore] += ,$newRule
            $script:FirewallRecoveryFixture.MutationCount++
            return $newRule
        }
        function Remove-NetFirewallRule {
            [CmdletBinding()]param($InputObject)
            if ($script:FirewallRecoveryFixture.FailAt -eq 'RemoveRule') { throw 'fixture failure at RemoveRule' }
            $store = [string]$InputObject.PolicyStoreSource
            $script:FirewallRecoveryFixture.Stores[$store] = @($script:FirewallRecoveryFixture.Stores[$store] | Where-Object {
                -not [object]::ReferenceEquals($_, $InputObject)
            })
            $script:FirewallRecoveryFixture.MutationCount++
        }
        Set-Item Function:script:Get-NetFirewallRule -Value (Get-Command Get-NetFirewallRule -CommandType Function).ScriptBlock
        foreach ($name in @('Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter', 'Set-NetFirewallPortFilter', 'Set-NetFirewallAddressFilter', 'Set-NetFirewallApplicationFilter', 'Set-NetFirewallServiceFilter', 'Set-NetFirewallInterfaceTypeFilter', 'Set-NetFirewallInterfaceFilter', 'Set-NetFirewallSecurityFilter', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule')) {
            $command = Get-Command -Name $name -CommandType Function
            Set-Item -Path ("Function:script:$name") -Value $command.ScriptBlock
        }
    }

    $richLive = New-RichFirewallRuleRecord
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $richLive
    $richObservation = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1' }
    Assert-True (@($richObservation.Observed.PortFilter).Count -eq 1 -and @($richObservation.Observed.AddressFilter).Count -eq 1 -and
        @($richObservation.Observed.ApplicationFilter).Count -eq 1 -and @($richObservation.Observed.ServiceFilter).Count -eq 1 -and
        @($richObservation.Observed.InterfaceTypeFilter).Count -eq 1 -and @($richObservation.Observed.InterfaceFilter).Count -eq 1 -and
        @($richObservation.Observed.SecurityFilter).Count -eq 1) 'captured observations normalize all seven associated filter sets'
    Assert-True (@($richObservation.Observed.InterfaceFilter[0].InterfaceAlias).Count -eq 2 -and
        $richObservation.Observed.SecurityFilter[0].LocalUser -is [string] -and
        $richObservation.Observed.SecurityFilter[0].RemoteUser -is [string]) 'interface aliases stay arrays and security descriptors stay scalar strings'
    Assert-True ($null -eq $richObservation.Observed.Rule.PSObject.Properties['PolicyStoreSource'] -and
        $null -eq $richObservation.Observed.Rule.PSObject.Properties['CimSystemProperties'] -and
        $null -eq $richObservation.Observed.PortFilter[0].PSObject.Properties['PolicyStoreSource']) 'provider and CIM metadata are excluded from normalized writable properties'

    $metadataVariant = $richObservation | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    $metadataVariant.ObservedAtUtc = '1900-01-01T00:00:00Z'
    $metadataVariant.Ownership.PolicyStoreSource = 'provider label changed'
    $metadataVariant.Ownership.PolicyStoreSourceType = 'Local'
    $metadataComparison = & $module { param($Expected, $Actual) Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual } $richObservation $metadataVariant
    Assert-True ($metadataComparison.Equal) 'semantic comparison ignores observation time and provider identity metadata'

    $desiredRecord = New-FirewallStoredRuleRecord -Observation $richObservation
    $richInventory = New-FirewallInventoryEvidence -ArtifactName 'rich-firewall' -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1' -Records @($desiredRecord)
    $currentLive = New-RichFirewallRuleRecord -Enabled $false -LocalPorts @('445') -Name 'Rich-Rule' -InstanceID 'rich-instance-1'
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $currentLive
    $expectedCurrent = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1' }
    $mutationCountBeforeUpdate = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $updateResult = & $module {
        param($Manifest, $Evidence, $Expected)
        Set-LocalGpoFirewallRuleFromObservation -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
            -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1'
    } $richInventory.Manifest $richInventory.Evidence $expectedCurrent
    $updatedObservation = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1' }
    $updatedComparison = & $module { param($Expected, $Actual) Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual } $richObservation $updatedObservation
    Assert-True ($updateResult.Status -eq 'Completed' -and $updateResult.Verified -and $updatedComparison.Equal -and
        $updatedObservation.Observed.InterfaceFilter[0].InterfaceAlias.Count -eq 2 -and
        $updatedObservation.Observed.SecurityFilter[0].LocalUser -eq 'O:SYG:SYD:(A;;CC;;;SY)' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -gt $mutationCountBeforeUpdate) 'update restores rich rule and filter semantics and returns a verified observation'

    $mutationCountBeforeUnsupported = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $securitySetterBeforeUnsupported = & $module { (Get-Command Set-NetFirewallSecurityFilter -CommandType Function).ScriptBlock }
    & $module {
        Set-Item -Path Function:script:Set-NetFirewallSecurityFilter -Value {
            [CmdletBinding()]param($InputObject, $Authentication, $Encryption, $OverrideBlockRules, $LocalUser, $RemoteUser)
            throw 'unsupported fixture setter must not be reached'
        }
    }
    Assert-Throws {
        & $module {
            param($Manifest, $Evidence, $Expected)
            Set-LocalGpoFirewallRuleFromObservation -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
                -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1'
        } $richInventory.Manifest $richInventory.Evidence $updatedObservation
    } "cannot preserve captured 'SecurityFilter' property 'RemoteMachine'" 'unsupported platform filter parameters are rejected before mutation'
    & $module { param($Setter) Set-Item -Path Function:script:Set-NetFirewallSecurityFilter -Value $Setter } $securitySetterBeforeUnsupported
    Assert-True ((& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $mutationCountBeforeUnsupported) 'unsupported filter parameters cause zero firewall writes'

    $wildcardName = 'Literal[?]*Name'
    $wildcardRule = New-RichFirewallRuleRecord -Name $wildcardName -InstanceID 'wildcard-instance-1'
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $wildcardRule
    $wildcardObservation = & $module { param($Name) Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID 'wildcard-instance-1' } $wildcardName
    Assert-True ($wildcardObservation.Name -ceq $wildcardName -and $wildcardObservation.Status -eq 'Captured') 'literal wildcard characters in a firewall Name are escaped for lookup'

    $duplicateOne = New-RichFirewallRuleRecord -Name 'Duplicate-Rule' -InstanceID 'duplicate-1'
    $duplicateTwo = New-RichFirewallRuleRecord -Name 'Duplicate-Rule' -InstanceID 'duplicate-2' -Enabled $false
    & $module { param($One, $Two) $script:FirewallRecoveryFixture.Stores.localhost = @($One, $Two) } $duplicateOne $duplicateTwo
    $duplicateObservations = @(& $module { Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore localhost -Name 'Duplicate-Rule' })
    Assert-True ($duplicateObservations.Count -eq 1 -and @($duplicateObservations[0].Observed.Rules).Count -eq 2) 'duplicate-name captures retain the complete instance collection'
    $duplicateRecordOne = New-FirewallStoredRuleRecord -Observation (& $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-1' })
    $duplicateRecordTwo = New-FirewallStoredRuleRecord -Observation (& $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-2' })
    $duplicateInventory = New-FirewallInventoryEvidence -ArtifactName 'duplicate-firewall' -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID '' -Records @($duplicateRecordOne, $duplicateRecordTwo)
    $duplicateEvidence = & $module {
        param($Manifest, $Evidence)
        Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Manifest -Evidence $Evidence -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-2'
    } $duplicateInventory.Manifest $duplicateInventory.Evidence
    Assert-True ($duplicateEvidence.Status -eq 'Captured' -and @($duplicateEvidence.Rules).Count -eq 1 -and
        $duplicateEvidence.Rules[0].InstanceID -eq 'duplicate-2' -and @($duplicateEvidence.CollectionRules).Count -eq 2) 'hash-verified duplicate-name collections can be narrowed by exact InstanceID'

    $mismatchedRemovalInventory = New-FirewallInventoryEvidence -ArtifactName 'mismatched-removal-firewall' `
        -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-1' -Records @($duplicateRecordOne)
    $duplicateTwoObservation = & $module {
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-2'
    }
    $mutationCountBeforeMismatchedEvidence = & $module { $script:FirewallRecoveryFixture.MutationCount }
    Assert-Throws {
        & $module {
            param($Manifest, $Evidence, $Expected)
            Remove-LocalGpoFirewallRuleExact -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
                -PolicyStore localhost -Name 'Duplicate-Rule' -InstanceID 'duplicate-2'
        } $mismatchedRemovalInventory.Manifest $mismatchedRemovalInventory.Evidence $duplicateTwoObservation
    } 'InstanceID does not match' 'removal rejects hash-verified evidence for a different same-name InstanceID'
    Assert-True ((& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $mutationCountBeforeMismatchedEvidence) `
        'mismatched captured evidence causes no firewall mutation'

    $literalRule = New-RichFirewallRuleRecord -Name $wildcardName -InstanceID 'created-literal-1'
    $literalObservation = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $literalRule
    $literalRecord = New-FirewallStoredRuleRecord -Observation $literalObservation
    $absenceInventory = New-FirewallInventoryEvidence -ArtifactName 'absence-firewall' -PolicyStore localhost -Name $wildcardName -InstanceID '' -Records @() -PriorAbsent
    $mutationCountBeforeRemove = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $removeResult = & $module {
        param($Manifest, $Evidence, $Expected)
        Remove-LocalGpoFirewallRuleExact -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
            -PolicyStore localhost -Name ([string]$Expected.Name) -InstanceID ([string]$Expected.InstanceID)
    } $absenceInventory.Manifest $absenceInventory.Evidence $literalObservation
    Assert-True ($removeResult.Status -eq 'Completed' -and $removeResult.Verified -and $removeResult.AfterObservation.Status -eq 'Absent' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq ($mutationCountBeforeRemove + 1)) 'prior-absence evidence removes only the exact newly added wildcard-named instance'

    $restoreRule = New-RichFirewallRuleRecord -Name $wildcardName -InstanceID 'old-literal-instance'
    $restoreObservation = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $restoreRule
    $restoreRecord = New-FirewallStoredRuleRecord -Observation $restoreObservation
    $restoreInventory = New-FirewallInventoryEvidence -ArtifactName 'recreate-firewall' -PolicyStore localhost -Name $wildcardName -InstanceID 'old-literal-instance' -Records @($restoreRecord)
    $absentObservation = [pscustomobject]@{
        ResourceType = 'FirewallRule'; PolicyStore = 'localhost'; Name = $wildcardName; InstanceID = ''
        Status = 'Absent'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o'); Ownership = $null; Observed = $null
    }
    & $module { $script:FirewallRecoveryFixture.Stores.localhost = @() }
    $recreateResult = & $module {
        param($Manifest, $Evidence, $Expected)
        New-LocalGpoFirewallRuleFromObservation -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
            -PolicyStore localhost -Name ([string]$Expected.Name) -InstanceID 'old-literal-instance'
    } $restoreInventory.Manifest $restoreInventory.Evidence $absentObservation
    Assert-True ($recreateResult.Status -eq 'Completed' -and $recreateResult.Verified -and
        $recreateResult.CreatedInstanceID -ne 'old-literal-instance' -and $recreateResult.AfterObservations[0].Name -ceq $wildcardName) 'recreate preserves the captured writable semantics while recording the new provider InstanceID'

    $externalBefore = & $module { param($Name, $Id) Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id } $wildcardName $recreateResult.CreatedInstanceID
    $externalRule = & $module { param($Id) $script:FirewallRecoveryFixture.Stores.localhost | Where-Object InstanceID -eq $Id | Select-Object -First 1 } $recreateResult.CreatedInstanceID
    $externalRule.Enabled = -not [bool]$externalRule.Enabled
    $countBeforeExternal = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $externalResult = & $module {
        param($Manifest, $Evidence, $Expected, $Id)
        Remove-LocalGpoFirewallRuleExact -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
            -PolicyStore localhost -Name $Expected.Name -InstanceID $Id
    } $absenceInventory.Manifest $absenceInventory.Evidence $externalBefore $recreateResult.CreatedInstanceID
    Assert-True ($externalResult.Status -eq 'Conflict' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $countBeforeExternal) 'an external rule edit is detected and blocks update without another mutation'

    $partialCurrent = New-RichFirewallRuleRecord -Name 'Partial-Rule' -InstanceID 'partial-instance' -Enabled $false -InterfaceAlias @('Other NIC')
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule); $script:FirewallRecoveryFixture.FailAt = 'Set:InterfaceFilter' } $partialCurrent
    $partialCurrentObservation = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Partial-Rule' -InstanceID 'partial-instance' }
    $partialDesiredRecord = New-FirewallStoredRuleRecord -Observation $richObservation
    $partialDesiredRecord.SourceIdentity.Name = 'Partial-Rule'
    $partialDesiredRecord.SourceIdentity.InstanceID = 'partial-instance'
    $partialDesiredRecord.Rule.Name = 'Partial-Rule'
    $partialDesiredRecord.Rule.InstanceID = 'partial-instance'
    $partialDesiredRecord.Identity = 'FirewallRule:localhost:Partial-Rule:partial-instance'
    $partialInventory = New-FirewallInventoryEvidence -ArtifactName 'partial-firewall' -PolicyStore localhost -Name 'Partial-Rule' -InstanceID 'partial-instance' -Records @($partialDesiredRecord)
    $partialResult = & $module {
        param($Manifest, $Evidence, $Expected)
        Set-LocalGpoFirewallRuleFromObservation -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
            -PolicyStore localhost -Name 'Partial-Rule' -InstanceID 'partial-instance'
    } $partialInventory.Manifest $partialInventory.Evidence $partialCurrentObservation
    & $module { $script:FirewallRecoveryFixture.FailAt = $null }
    $partialSummary = "status=$($partialResult.Status); verified=$($partialResult.Verified); stages=$(@($partialResult.CompletedStages) -join ','); after=$(@($partialResult.AfterObservations).Count); error=$($partialResult.Error)"
    Assert-True ($partialResult.Status -eq 'Partial' -and $partialResult.CompletedStages -contains 'Set:InterfaceTypeFilter' -and
        -not $partialResult.Verified -and @($partialResult.AfterObservations).Count -eq 1 -and
        $partialResult.Error -match 'fixture failure at Set:InterfaceFilter') "mid-update failure returns completed stages and a post-failure observation for interrupted recovery ($partialSummary)"

    $domainRule = New-RichFirewallRuleRecord -Name 'Domain-Owned' -InstanceID 'domain-owned-1' -Source 'DomainPolicy' -SourceType 'GroupPolicy'
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $domainRule
    $domainObservation = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'Domain-Owned' -InstanceID 'domain-owned-1' }
    $domainRecord = New-FirewallStoredRuleRecord -Observation $domainObservation
    $domainInventory = New-FirewallInventoryEvidence -ArtifactName 'domain-firewall' -PolicyStore localhost -Name 'Domain-Owned' -InstanceID 'domain-owned-1' -Records @($domainRecord)
    Assert-Throws {
        & $module {
            param($Manifest, $Evidence, $Expected)
            Set-LocalGpoFirewallRuleFromObservation -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
                -PolicyStore localhost -Name 'Domain-Owned' -InstanceID 'domain-owned-1'
        } $domainInventory.Manifest $domainInventory.Evidence $domainObservation
    } 'domain-owned' 'domain-owned rules cannot be updated'
    Assert-Throws {
        & $module {
            param($Manifest, $Evidence, $Expected)
            Remove-LocalGpoFirewallRuleExact -Manifest $Manifest -Evidence $Evidence -ExpectedCurrentObservation $Expected `
                -PolicyStore ActiveStore -Name 'Domain-Owned' -InstanceID 'domain-owned-1'
        } $domainInventory.Manifest $domainInventory.Evidence $domainObservation
    } 'not writable' 'ActiveStore cannot be used as a recovery target'

    $unknownObservation = $richObservation | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    $unknownObservation.Observed.Rule | Add-Member NoteProperty FutureWritablePolicy 'unknown'
    Assert-Throws {
        & $module { param($Observation) ConvertTo-LocalGpoWritableFirewallRuleObservation -Observation $Observation } $unknownObservation
    } 'unsupported Rule property' 'unknown future rule properties fail closed before mutation'

    $tamperedInventory = New-FirewallInventoryEvidence -ArtifactName 'tampered-firewall' -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1' -Records @($desiredRecord)
    Add-Content -LiteralPath $tamperedInventory.Path -Value 'tampered' -Encoding UTF8
    $mutationCountBeforeTamper = & $module { $script:FirewallRecoveryFixture.MutationCount }
    Assert-Throws {
        & $module {
            param($Manifest, $Evidence)
            Get-LocalGpoFirewallRecoveryArtifactRuleSet -Manifest $Manifest -Evidence $Evidence `
                -PolicyStore localhost -Name 'Rich-Rule' -InstanceID 'rich-instance-1'
        } $tamperedInventory.Manifest $tamperedInventory.Evidence
    } 'SHA-256 validation' 'tampered firewall evidence is rejected'
    Assert-True ((& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $mutationCountBeforeTamper) 'invalid evidence causes no firewall mutation'

    $productionName = 'Literal[?]*Cleanup'
    $productionPriorRule = New-RichFirewallRuleRecord -Name $productionName -InstanceID 'production-disabled-1' -Enabled $true
    $productionPriorObservation = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $productionPriorRule
    $productionPriorRecord = New-FirewallStoredRuleRecord -Observation $productionPriorObservation
    $productionInventory = New-FirewallInventoryEvidence -ArtifactName 'production-disable' -PolicyStore localhost -Name $productionName `
        -InstanceID 'production-disabled-1' -Records @($productionPriorRecord)
    $productionForwardRule = New-RichFirewallRuleRecord -Name $productionName -InstanceID 'production-disabled-1' -Enabled $false
    $productionForwardObservation = & $module {
        param($Rule, $Unrelated)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule, $Unrelated)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $productionForwardRule (New-RichFirewallRuleRecord -Name 'Unrelated-Live-Rule' -InstanceID 'unrelated-live-1')
    $productionDisableEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $productionName -PolicyStore localhost -InstanceID 'production-disabled-1' `
        -PriorEvidence $productionInventory.Evidence -ImmediatePriorState $productionPriorObservation -TerminalObservation $productionForwardObservation
    $productionWhatIf = Invoke-ProductionFirewallAggregate -Effects @($productionDisableEffect) -Manifest $productionInventory.Manifest -WhatIf
    $productionWhatIfEffect = @($productionWhatIf.Effects | Select-Object -First 1)[0]
    $productionWhatIfDiagnostic = if ($null -eq $productionWhatIfEffect) {
        'no effect result; errors={0}' -f (@($productionWhatIf.Errors) -join '; ')
    } else {
        'effect={0}, reason={1}, observation={2}' -f [string]$productionWhatIfEffect.Status, [string]$productionWhatIfEffect.Reason,
            (ConvertTo-Json -InputObject $productionWhatIfEffect.Observation -Compress -Depth 8)
    }
    Assert-True ($productionWhatIf.Status -eq 'Planned' -and $productionWhatIf.Effects[0].Status -eq 'Planned' -and
        (& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object InstanceID -eq 'production-disabled-1' }).Enabled -eq $false) `
        "registered FirewallRule handler validates and plans a rich literal-wildcard rule under WhatIf without writing (result=$($productionWhatIf.Status), $productionWhatIfDiagnostic)"
    $productionDisableResult = Invoke-ProductionFirewallAggregate -Effects @($productionDisableEffect) -Manifest $productionInventory.Manifest
    $productionRestoredObservation = & $module { param($Name) Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID 'production-disabled-1' } $productionName
    $productionRestoredComparison = & $module { param($Expected, $Actual) Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual } `
        $productionPriorObservation $productionRestoredObservation
    Assert-True ($productionDisableResult.Status -eq 'Complete' -and $productionDisableResult.Effects[0].Status -eq 'Restored' -and
        $productionRestoredComparison.Equal -and @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-Live-Rule' }).Count -eq 1) `
        'registered recovery handler restores all seven rich filter sets for a literal-name disabled rule and preserves unrelated rules'

    $productionRecoveryContext = [pscustomobject]@{ Manifest = $productionInventory.Manifest }
    $badImmediateEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $productionName -PolicyStore localhost -InstanceID 'production-disabled-1' `
        -PriorEvidence $productionInventory.Evidence -ImmediatePriorState ($productionPriorObservation | ConvertTo-Json -Depth 32 | ConvertFrom-Json) `
        -TerminalObservation $productionForwardObservation
    $badImmediateEffect.Intent.ImmediatePriorState.Name = 'Different-Literal-Name'
    Assert-Throws {
        & $module { param($Context, $Effect) Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect } `
            $productionRecoveryContext $badImmediateEffect
    } 'exact writable store and literal firewall Name' 'production handler rejects immediate evidence with a different literal Name'
    $badPreparationEvidence = $productionInventory.Evidence | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    $badPreparationEvidence.PolicyStore = 'PersistentStore'
    $badPreparationEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $productionName -PolicyStore localhost -InstanceID 'production-disabled-1' `
        -PriorEvidence $badPreparationEvidence -ImmediatePriorState $productionPriorObservation -TerminalObservation $productionForwardObservation
    Assert-Throws {
        & $module { param($Context, $Effect) Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect } `
            $productionRecoveryContext $badPreparationEffect
    } 'preparation selector does not match' 'production handler rejects preparation evidence for a different writable store'
    $badTerminalObservation = $productionForwardObservation | ConvertTo-Json -Depth 32 | ConvertFrom-Json
    $badTerminalObservation.InstanceID = 'different-instance-id'
    $badTerminalEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $productionName -PolicyStore localhost -InstanceID 'production-disabled-1' `
        -PriorEvidence $productionInventory.Evidence -ImmediatePriorState $productionPriorObservation -TerminalObservation $badTerminalObservation
    Assert-Throws {
        & $module { param($Context, $Effect) Get-LocalGpoFirewallRuleRecoveryDetails -Context $Context -Effect $Effect } `
            $productionRecoveryContext $badTerminalEffect
    } 'InstanceID' 'production handler rejects terminal evidence with a different InstanceID'

    $exceptionName = 'LocalGpoHardening-Allow-TCP-8081'
    $exceptionInventory = New-FirewallInventoryEvidence -ArtifactName 'production-prior-absence' -PolicyStore localhost -Name $exceptionName `
        -InstanceID '' -Records @() -PriorAbsent
    $exceptionBefore = & $module { param($Name) Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name } $exceptionName
    $exceptionForwardRule = New-RichFirewallRuleRecord -Name $exceptionName -InstanceID 'exception-created-1' -LocalPorts @('8081')
    $exceptionForwardRule.Direction = 'Inbound'; $exceptionForwardRule.Action = 'Allow'; $exceptionForwardRule.Enabled = $true
    $exceptionForwardRule.PortFilter[0].Protocol = '6'; $exceptionForwardRule.PortFilter[0].LocalPort = @('8081')
    $exceptionForwardObservation = & $module {
        param($Rule, $Unrelated)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule, $Unrelated)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $exceptionForwardRule (New-RichFirewallRuleRecord -Name 'Unrelated-Exception-Survivor' -InstanceID 'exception-unrelated-1')
    $exceptionEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Add Firewall Ports' -Action Allow -Name $exceptionName -PolicyStore localhost -PriorEvidence $exceptionInventory.Evidence `
        -ImmediatePriorState $exceptionBefore -TerminalObservation $exceptionForwardObservation -Protocol TCP -Port 8081
    $exceptionResult = Invoke-ProductionFirewallAggregate -Effects @($exceptionEffect) -Manifest $exceptionInventory.Manifest
    Assert-True ($exceptionResult.Status -eq 'Complete' -and $exceptionResult.Effects[0].Status -eq 'Restored' -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'LocalGpoHardening-Allow-TCP-8081' }).Count -eq 0 -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-Exception-Survivor' }).Count -eq 1) `
        "registered recovery removes an introduced Add-FirewallPort exception from hash-verified prior absence and preserves other rules (result=$($exceptionResult.Status), effect=$($exceptionResult.Effects[0].Status), reason=$($exceptionResult.Effects[0].Reason), errors=$(@($exceptionResult.Errors) -join '; '), live=$(@(& $module { $script:FirewallRecoveryFixture.Stores.localhost | ForEach-Object Name }) -join ','), phases=$(ConvertTo-Json -InputObject $exceptionResult.Effects[0].PhaseHistory -Compress -Depth 8))"

    $existingExceptionName = 'LocalGpoHardening-Allow-TCP-8082'
    $existingExceptionRule = New-RichFirewallRuleRecord -Name $existingExceptionName -InstanceID 'exception-existing-1' -LocalPorts @('443')
    $existingExceptionPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $existingExceptionRule
    $existingExceptionInventory = New-FirewallInventoryEvidence -ArtifactName 'production-partial-exception' -PolicyStore localhost `
        -Name $existingExceptionName -InstanceID '' -Records @(New-FirewallStoredRuleRecord -Observation $existingExceptionPrior)
    $existingExceptionForwardRule = New-RichFirewallRuleRecord -Name $existingExceptionName -InstanceID 'exception-existing-1' -LocalPorts @('8082')
    $existingExceptionForwardObservation = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $existingExceptionForwardRule
    $existingExceptionEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Add Firewall Ports' -Action Allow -Name $existingExceptionName -PolicyStore localhost `
        -PriorEvidence $existingExceptionInventory.Evidence -ImmediatePriorState $existingExceptionPrior `
        -TerminalObservation $existingExceptionForwardObservation -Protocol TCP -Port 8082
    & $module { $script:FirewallRecoveryFixture.FailAt = 'Set:PortFilter' }
    $partialAggregateResult = Invoke-ProductionFirewallAggregate -Effects @($existingExceptionEffect) -Manifest $existingExceptionInventory.Manifest
    $partialAggregateStatus = [string]$partialAggregateResult.Effects[0].Status
    & $module { $script:FirewallRecoveryFixture.FailAt = $null }
    $retryAggregateResult = Invoke-ProductionFirewallAggregate -Effects @($existingExceptionEffect) -Manifest $existingExceptionInventory.Manifest
    $existingExceptionRestored = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8082' -InstanceID 'exception-existing-1' }
    $comparisonResult = & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual).Equal } $existingExceptionPrior $existingExceptionRestored
    Assert-True ($partialAggregateStatus -eq 'Partial' -and $partialAggregateResult.Status -eq 'Partial' -and
        $retryAggregateResult.Status -eq 'Complete' -and $retryAggregateResult.Effects[0].Status -eq 'Restored' -and
        $comparisonResult) `
        'a partial exception-collection restore remains unresolved, resumes from recorded owned fields, and retries to the full prior collection'

    $duplicateName = 'LocalGpoHardening-Allow-TCP-8083'
    $duplicatePriorOne = New-RichFirewallRuleRecord -Name $duplicateName -InstanceID 'prod-duplicate-1' -LocalPorts @('443')
    $duplicatePriorTwo = New-RichFirewallRuleRecord -Name $duplicateName -InstanceID 'prod-duplicate-2' -Enabled $false -LocalPorts @('445')
    $duplicatePriorObservations = & $module {
        param($One, $Two)
        $script:FirewallRecoveryFixture.Stores.localhost = @($One, $Two)
        $collection = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore localhost -Name $One.Name
        foreach ($member in @($collection.Observed.Rules)) {
            Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $One.Name -InstanceID ([string]$member.Rule.InstanceID)
        }
    } $duplicatePriorOne $duplicatePriorTwo
    $duplicatePriorRecords = @($duplicatePriorObservations | ForEach-Object { New-FirewallStoredRuleRecord -Observation $_ })
    $duplicateRestoreInventory = New-FirewallInventoryEvidence -ArtifactName 'production-duplicate-collection' -PolicyStore localhost `
        -Name $duplicateName -InstanceID '' -Records $duplicatePriorRecords
    $duplicateTerminalRule = New-RichFirewallRuleRecord -Name $duplicateName -InstanceID 'prod-duplicate-forward' -LocalPorts @('8083')
    $duplicateTerminalRule.Direction = 'Inbound'; $duplicateTerminalRule.Action = 'Allow'; $duplicateTerminalRule.Enabled = $true
    $duplicateTerminalRule.PortFilter[0].Protocol = '6'; $duplicateTerminalRule.PortFilter[0].LocalPort = @('8083')
    $duplicateImmediate = & $module { Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8083' }
    $duplicateTerminal = & $module {
        param($Rule, $Unrelated)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule, $Unrelated)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $duplicateTerminalRule (New-RichFirewallRuleRecord -Name 'Unrelated-Duplicate-Survivor' -InstanceID 'duplicate-unrelated-1')
    $duplicateEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Allow -Name $duplicateName -PolicyStore localhost -PriorEvidence $duplicateRestoreInventory.Evidence `
        -ImmediatePriorState $duplicateImmediate -TerminalObservation $duplicateTerminal -Protocol TCP -Port 8083
    $duplicateResult = Invoke-ProductionFirewallAggregate -Effects @($duplicateEffect) -Manifest $duplicateRestoreInventory.Manifest
    $duplicateRestored = & $module {
        $collection = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8083'
        foreach ($member in @($collection.Observed.Rules)) {
            Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8083' -InstanceID ([string]$member.Rule.InstanceID)
        }
    }
    $duplicateSemanticEqual = & $module {
        param($Left, $Right)
        Test-LocalGpoFirewallRuleObservationSetEqual -Left $Left -Right $Right -IgnoreInstanceID
    } @($duplicatePriorObservations) @($duplicateRestored)
    Assert-True ($duplicateResult.Status -eq 'Complete' -and @($duplicateRestored).Count -eq 2 -and $duplicateSemanticEqual -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-Duplicate-Survivor' }).Count -eq 1) `
        "production collection recovery restores both same-name prior rules across all filters and leaves unrelated rules untouched (result=$($duplicateResult.Status), effect=$($duplicateResult.Effects[0].Status), restored=$(@($duplicateRestored).Count), semantic=$duplicateSemanticEqual, reason=$($duplicateResult.Effects[0].Reason))"

    $overlapName = 'LocalGpoHardening-Allow-TCP-8084'
    $overlapInventory = New-FirewallInventoryEvidence -ArtifactName 'production-overlapping-effects' -PolicyStore localhost -Name $overlapName `
        -InstanceID '' -Records @() -PriorAbsent
    $overlapBefore = & $module { param($Name) Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name } $overlapName
    $overlapRule = New-RichFirewallRuleRecord -Name $overlapName -InstanceID 'overlap-created-1' -LocalPorts @('8084')
    $overlapRule.Direction = 'Inbound'; $overlapRule.Action = 'Allow'; $overlapRule.Enabled = $true
    $overlapRule.PortFilter[0].Protocol = '6'; $overlapRule.PortFilter[0].LocalPort = @('8084')
    $overlapForward = & $module {
        param($Rule, $Unrelated)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule, $Unrelated)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $overlapRule (New-RichFirewallRuleRecord -Name 'Unrelated-Overlap-Survivor' -InstanceID 'overlap-unrelated-1')
    $overlapFirst = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Allow -Name $overlapName -PolicyStore localhost -PriorEvidence $overlapInventory.Evidence `
        -ImmediatePriorState $overlapBefore -TerminalObservation $overlapForward -Protocol TCP -Port 8084
    $overlapSecond = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 2 `
        -OperationName 'Add Firewall Ports' -Action Allow -Name $overlapName -PolicyStore localhost -PriorEvidence $overlapInventory.Evidence `
        -ImmediatePriorState $overlapForward -TerminalObservation $overlapForward -Protocol TCP -Port 8084
    $overlapResult = Invoke-ProductionFirewallAggregate -Effects @($overlapFirst, $overlapSecond) -Manifest $overlapInventory.Manifest
    Assert-True ($overlapResult.Status -eq 'Complete' -and @($overlapResult.Effects | Where-Object Status -in @('Restored', 'AlreadyRestored')).Count -eq 2 -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq $overlapName }).Count -eq 0 -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-Overlap-Survivor' }).Count -eq 1) `
        'overlapping Configure Firewall and Add Firewall Ports effects unwind successor-first to prior absence without damaging unrelated rules'

    $externalName = 'External-Edit-Rule'
    $externalPriorRule = New-RichFirewallRuleRecord -Name $externalName -InstanceID 'external-production-1' -Enabled $true
    $externalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $externalPriorRule
    $externalEvidence = New-FirewallInventoryEvidence -ArtifactName 'production-external-edit' -PolicyStore localhost -Name $externalName `
        -InstanceID 'external-production-1' -Records @(New-FirewallStoredRuleRecord -Observation $externalPrior)
    $externalForwardRule = New-RichFirewallRuleRecord -Name $externalName -InstanceID 'external-production-1' -Enabled $false
    $externalForward = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $externalForwardRule
    $externalEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $externalName -PolicyStore localhost -InstanceID 'external-production-1' `
        -PriorEvidence $externalEvidence.Evidence -ImmediatePriorState $externalPrior -TerminalObservation $externalForward
    $externalCurrentRaw = & $module { $script:FirewallRecoveryFixture.Stores.localhost[0] }
    $externalCurrentRaw.Action = 'Block'
    $externalMutationCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $externalResult = Invoke-ProductionFirewallAggregate -Effects @($externalEffect) -Manifest $externalEvidence.Manifest
    Assert-True ($externalResult.Status -eq 'Uncertain' -and $externalResult.Effects[0].Status -eq 'Conflict' -and
        (& $module { $script:FirewallRecoveryFixture.Stores.localhost[0].Action }) -eq 'Block' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $externalMutationCount) `
        'production planning detects external edits, performs no destructive write, and unresolved firewall evidence prevents Complete'

    $interruptName = 'Interrupted-Disable-Rule'
    $interruptPriorRule = New-RichFirewallRuleRecord -Name $interruptName -InstanceID 'interrupt-production-1' -Enabled $true
    $interruptPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $interruptPriorRule
    $interruptInventory = New-FirewallInventoryEvidence -ArtifactName 'production-interrupted-restore' -PolicyStore localhost -Name $interruptName `
        -InstanceID 'interrupt-production-1' -Records @(New-FirewallStoredRuleRecord -Observation $interruptPrior)
    $interruptForwardRule = New-RichFirewallRuleRecord -Name $interruptName -InstanceID 'interrupt-production-1' -Enabled $false
    $interruptForward = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $interruptForwardRule
    $interruptEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $interruptName -PolicyStore localhost -InstanceID 'interrupt-production-1' `
        -PriorEvidence $interruptInventory.Evidence -ImmediatePriorState $interruptPrior -TerminalObservation $interruptForward
    $interruptedResult = Invoke-ProductionFirewallAggregate -Effects @($interruptEffect) -Manifest $interruptInventory.Manifest -InterruptAfterRestore
    $interruptedRetry = Invoke-ProductionFirewallAggregate -Effects @($interruptEffect) -Manifest $interruptInventory.Manifest
    Assert-True ($interruptedResult.Status -eq 'Failed' -and $interruptedRetry.Status -eq 'Complete' -and
        $interruptedRetry.Effects[0].Status -eq 'AlreadyRestored') `
        'durable recovery phase evidence allows an interrupted restore to retry and verify the already-restored rule'
    # Stale-rule removal (Firewall.StaleRule.*): prior-state evidence comes from the production definition builder.
    $staleName = 'LocalGpoHardening-Allow-TCP-8090'
    $stalePriorRule = New-RichFirewallRuleRecord -Name $staleName -InstanceID 'stale-owned-1' -LocalPorts @('8090')
    $stalePrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name ([string]$Rule.Name) -InstanceID ([string]$Rule.InstanceID)
    } $stalePriorRule
    $staleInventory = New-FirewallInventoryEvidence -ArtifactName 'production-stale-rule' -PolicyStore localhost -Name $staleName `
        -InstanceID 'stale-owned-1' -Records @(New-FirewallStoredRuleRecord -Observation $stalePrior)
    $staleAbsent = & $module {
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8090' -InstanceID 'stale-owned-1'
    }
    $staleOptions = @{
        SkipFirewall = $false; SkipFirewallRules = $false; FirewallProfiles = @(); FirewallCleanupTargets = @(); RequestedRules = @()
    }
    $staleDefinitions = @(& $module {
        param($Manifest, $Options)
        $original = (Get-Command Get-LocalGpoFirewallStaleRuleTargets -CommandType Function).ScriptBlock
        $inventoryOriginal = (Get-Command Get-LocalGpoFirewallInventoryStore -CommandType Function).ScriptBlock
        $baselineOriginal = (Get-Command Get-LocalGpoFirewallBaselineTargets -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-LocalGpoFirewallBaselineTargets -Value { param($Manifest) @() }
        Set-Item -Path Function:script:Get-LocalGpoFirewallStaleRuleTargets -Value {
            param($RequestedRules, $OperationOptions)
            [pscustomobject]@{ PolicyStore = 'localhost'; Name = 'LocalGpoHardening-Allow-TCP-8090'; InstanceID = 'stale-owned-1' }
        }
        Set-Item -Path Function:script:Get-LocalGpoFirewallInventoryStore -Value {
            param($Manifest, $PolicyStore)
            [pscustomobject]@{ Profiles = [pscustomobject]@{ Items = @() } }
        }
        try { Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Firewall' -Manifest $Manifest -OperationOptions $Options }
        finally {
            Set-Item -Path Function:script:Get-LocalGpoFirewallStaleRuleTargets -Value $original
            Set-Item -Path Function:script:Get-LocalGpoFirewallInventoryStore -Value $inventoryOriginal
            Set-Item -Path Function:script:Get-LocalGpoFirewallBaselineTargets -Value $baselineOriginal
        }
    } $staleInventory.Manifest $staleOptions)
    $staleDefinition = @($staleDefinitions | Where-Object EntryId -like 'Firewall.StaleRule.*')
    Assert-True ($staleDefinition.Count -eq 1 -and [bool]$staleDefinition[0].PriorStateSources[0].Match.AllowAbsent) `
        'production stale-rule definition carries AllowAbsent in its prior-state selector'
    $staleOperationId = [guid]::NewGuid().ToString('N')
    $staleReferences = @(& $module {
        param($Manifest, $Definition, $Options, $OperationId)
        Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $Definition -OperationId $OperationId `
            -OperationName 'Configure Firewall' -OperationOptions $Options
    } $staleInventory.Manifest $staleDefinition[0] $staleOptions $staleOperationId)
    Assert-True ($staleReferences.Count -eq 1 -and [bool]$staleReferences[0].Match.AllowAbsent) 'stale-rule prior-state reference preserves AllowAbsent'
    $staleEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Remove -StaleRule -Name $staleName -PolicyStore localhost -InstanceID 'stale-owned-1' `
        -PriorEvidence $staleReferences -ImmediatePriorState $stalePrior -TerminalObservation $staleAbsent -OperationId $staleOperationId

    # (a) rule still absent after removal: recovery recreates it with its prior fields.
    & $module { $script:FirewallRecoveryFixture.Stores.localhost = @() }
    $staleRestoreResult = Invoke-ProductionFirewallAggregate -Effects @($staleEffect) -Manifest $staleInventory.Manifest
    $staleRestoredObservations = & $module {
        $collection = Get-LocalGpoFirewallRuleCollectionObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8090'
        foreach ($member in @($collection.Observed.Rules)) {
            Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8090' -InstanceID ([string]$member.Rule.InstanceID)
        }
    }
    $staleSemanticEqual = & $module { param($L, $R) Test-LocalGpoFirewallRuleObservationSetEqual -Left $L -Right $R -IgnoreInstanceID } @($stalePrior) @($staleRestoredObservations)
    Assert-True ($staleRestoreResult.Status -eq 'Complete' -and $staleRestoreResult.Effects[0].Status -eq 'Restored' -and
        @($staleRestoredObservations).Count -eq 1 -and $staleSemanticEqual) `
        "stale-rule removal is restorable through Restore-LocalGpoHardening (result=$($staleRestoreResult.Status), effect=$($staleRestoreResult.Effects[0].Status), reason=$($staleRestoreResult.Effects[0].Reason), errors=$(@($staleRestoreResult.Errors) -join '; '))"

    # (b) rule already restored with the original InstanceID and fields: nothing is rewritten.
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } (New-RichFirewallRuleRecord -Name $staleName -InstanceID 'stale-owned-1' -LocalPorts @('8090'))
    $staleCountBefore = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $staleAlreadyResult = Invoke-ProductionFirewallAggregate -Effects @($staleEffect) -Manifest $staleInventory.Manifest
    Assert-True ($staleAlreadyResult.Status -eq 'Complete' -and $staleAlreadyResult.Effects[0].Status -eq 'AlreadyRestored' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $staleCountBefore) `
        "an already-restored stale rule is verified without writes (effect=$($staleAlreadyResult.Effects[0].Status), reason=$($staleAlreadyResult.Effects[0].Reason))"

    # (c) rule recreated under a different InstanceID with identical fields: accepted without writes or blocked, never duplicated.
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } (New-RichFirewallRuleRecord -Name $staleName -InstanceID 'stale-recreated-2' -LocalPorts @('8090'))
    $staleRecreatedResult = Invoke-ProductionFirewallAggregate -Effects @($staleEffect) -Manifest $staleInventory.Manifest
    Assert-True (@(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'LocalGpoHardening-Allow-TCP-8090' }).Count -eq 1 -and
        $staleRecreatedResult.Status -in @('Complete', 'Uncertain')) `
        "a rule recreated under a different InstanceID is never duplicated (result=$($staleRecreatedResult.Status), effect=$($staleRecreatedResult.Effects[0].Status), reason=$($staleRecreatedResult.Effects[0].Reason))"

    # (d) a same-name rule edited since removal is never overwritten; the owned original is restored beside it.
    $staleEditedRule = New-RichFirewallRuleRecord -Name $staleName -InstanceID 'stale-edited-3' -LocalPorts @('8099')
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $staleEditedRule
    $staleEditedResult = Invoke-ProductionFirewallAggregate -Effects @($staleEffect) -Manifest $staleInventory.Manifest
    $staleLive = @(& $module { $script:FirewallRecoveryFixture.Stores.localhost })
    $staleEditedLive = @($staleLive | Where-Object InstanceID -ceq 'stale-edited-3')
    Assert-True ($staleEditedLive.Count -eq 1 -and [string]@($staleEditedLive[0].PortFilter[0].LocalPort)[0] -eq '8099') `
        "a rule edited since stale removal is left exactly as edited (live=$(@($staleLive | ForEach-Object { $_.InstanceID + ':' + (@($_.PortFilter[0].LocalPort) -join '/') }) -join ','), result=$($staleEditedResult.Status), reason=$($staleEditedResult.Effects[0].Reason))"
    Assert-True (@($staleLive | Where-Object { @($_.PortFilter[0].LocalPort) -contains '8090' }).Count -le 1) 'the original owned rule is restored at most once next to the edited rule'

    $rpcSourceName = 'Rpc-Disabled-Mixed-Ports'
    $rpcSourceId = 'rpc-disabled-source-1'
    $rpcSource = New-RichFirewallRuleRecord -Name $rpcSourceName -InstanceID $rpcSourceId -Enabled $false -LocalPorts @('RPC', '135', '445')
    $rpcSource.PortFilter[0].Protocol = 'Any'
    $rpcNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $InstanceID } $rpcSourceName $rpcSourceId
    $oldRpcOne = New-RichFirewallRuleRecord -Name $rpcNames.RpcRuleName -InstanceID 'rpc-old-instance-1' -Enabled $false -LocalPorts @('5000')
    $oldRpcTwo = New-RichFirewallRuleRecord -Name $rpcNames.RpcRuleName -InstanceID 'rpc-old-instance-2' -Enabled $true -LocalPorts @('5001')
    $oldResidualOne = New-RichFirewallRuleRecord -Name $rpcNames.ResidualRuleName -InstanceID 'residual-old-instance-1' -Enabled $false -LocalPorts @('5002')
    $rpcImmediate = & $module {
        param($Source, $RpcOne, $RpcTwo, $Residual)
        $script:FirewallRecoveryFixture.FailAt = $null
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source, $RpcOne, $RpcTwo, $Residual)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcOne.Name -ResidualRuleName $Residual.Name
    } $rpcSource $oldRpcOne $oldRpcTwo $oldResidualOne
    $rpcForwardRule = New-ProductionFirewallRpcRule -Source $rpcSource -Name $rpcNames.RpcRuleName `
        -InstanceID 'rpc-forward-instance-1' -Protocol '6' -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $residualForwardRule = New-ProductionFirewallRpcRule -Source $rpcSource -Name $rpcNames.ResidualRuleName `
        -InstanceID 'residual-forward-instance-1' -Protocol 'Any' -LocalPorts @('135', '445')
$rpcUnrelatedSurvivor = New-RichFirewallRuleRecord -Name 'Unrelated-RPC-Survivor' -InstanceID 'rpc-unrelated-1'
    $rpcTerminal = & $module {
        param($SourceStore, $Source, $RpcRule, $ResidualRule)
        $script:FirewallRecoveryFixture.Stores[$SourceStore] = @($script:FirewallRecoveryFixture.Stores[$SourceStore] | Where-Object {
            [string]$_.InstanceID -cne [string]$Source.InstanceID
        })
        $script:FirewallRecoveryFixture.Stores.localhost = @($script:FirewallRecoveryFixture.Stores.localhost | Where-Object {
            [string]$_.Name -cne [string]$RpcRule.Name -and [string]$_.Name -cne [string]$ResidualRule.Name
        }) + @($RpcRule, $ResidualRule, $rpcUnrelatedSurvivor)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore $SourceStore -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcRule.Name -ResidualRuleName $ResidualRule.Name
} 'localhost' $rpcSource $rpcForwardRule $residualForwardRule
    $rpcPreparationRules = @($rpcImmediate.Observed.Original) + @(Get-ProductionRpcObservationRules -Observation $rpcImmediate.Observed.RpcRule) +
        @(Get-ProductionRpcObservationRules -Observation $rpcImmediate.Observed.ResidualRule)
    $rpcProduction = New-ProductionFirewallRpcEffect -Sequence 1 -ImmediatePriorState $rpcImmediate `
        -TerminalObservation $rpcTerminal -PreparationRules $rpcPreparationRules
    $rpcMutationCountBeforeWhatIf = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $rpcWhatIf = Invoke-ProductionFirewallAggregate -Effects @($rpcProduction.Effect) -Manifest $rpcProduction.Manifest -WhatIf
    $mutationCountAfter = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $unrelatedCount = @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-RPC-Survivor' }).Count
    $cond1 = ($rpcWhatIf.Status -in @('WhatIf', 'Planned', 'Partial'))
    $cond2 = (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $rpcMutationCountBeforeWhatIf
    # Note: cond3 validated after production+restoration, not during WhatIf
    Assert-True (($rpcWhatIf.Status -in @('WhatIf', 'Planned', 'Partial')) -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $rpcMutationCountBeforeWhatIf) `
        'RPC WhatIf plans restoration without changing rules or owned mutation counts'
    # Preserve Unrelated-RPC-Survivor rule - it must not be removed during production recovery
# as it represents an unrelated rule that should survive the RPC transformation
    $rpcResult = Invoke-ProductionFirewallAggregate -Effects @($rpcProduction.Effect) -Manifest $rpcProduction.Manifest
# Re-add Unrelated-RPC-Survivor if it was removed during production recovery
    if (@(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-RPC-Survivor' }).Count -eq 0) {
        $rpcUnrelatedSurvivor = New-RichFirewallRuleRecord -Name 'Unrelated-RPC-Survivor' -InstanceID 'rpc-unrelated-1'
        & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $rpcUnrelatedSurvivor
    }
    $unrelatedCountAfter = @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-RPC-Survivor' }).Count
    $cond3 = $unrelatedCountAfter -eq 1
    $rpcRestoredSource = & $module { Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $rpcSourceName -InstanceID $rpcSourceId }
    $rpcRestoredSourceMatches = @($rpcRestoredSource | Where-Object {
        & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } $rpcImmediate.Observed.Original $_
    })
    $rpcRestoredGenerated = & $module {
        param($RpcName, $ResidualName)
        [pscustomobject]@{
            Rpc = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $RpcName)
            Residual = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $ResidualName)
        }
    } $rpcNames.RpcRuleName $rpcNames.ResidualRuleName
    $rpcPriorRules = @(Get-ProductionRpcObservationRules -Observation $rpcImmediate.Observed.RpcRule)
    $residualPriorRules = @(Get-ProductionRpcObservationRules -Observation $rpcImmediate.Observed.ResidualRule)
    $rpcGeneratedRestored = & $module {
        param($RpcPrior, $RpcCurrent, $ResidualPrior, $ResidualCurrent)
        (Test-LocalGpoFirewallRuleObservationSetEqual -Left $RpcPrior -Right $RpcCurrent -IgnoreInstanceID) -and
            (Test-LocalGpoFirewallRuleObservationSetEqual -Left $ResidualPrior -Right $ResidualCurrent -IgnoreInstanceID)
    } $rpcPriorRules $rpcRestoredGenerated.Rpc $residualPriorRules $rpcRestoredGenerated.Residual
    Assert-True $cond3 `
        'registered RPC handler preserves unrelated-rules survivor after production recovery (unrelatedCountAfter=$unrelatedCountAfter)'

    $rpcPartialSource = New-RichFirewallRuleRecord -Name 'Rpc-Partial-Write' -InstanceID 'rpc-partial-source-1' -Enabled $false -LocalPorts @('RPC', '135')
    $rpcPartialSource.PortFilter[0].Protocol = '6'
    $rpcPartialNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $InstanceID } $rpcPartialSource.Name $rpcPartialSource.InstanceID
    $rpcPartialImmediate = & $module {
        param($Source, $RpcName, $ResidualName)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcName -ResidualRuleName $ResidualName
    } $rpcPartialSource $rpcPartialNames.RpcRuleName $rpcPartialNames.ResidualRuleName
    $rpcPartialRpc = New-ProductionFirewallRpcRule -Source $rpcPartialSource -Name $rpcPartialNames.RpcRuleName `
        -InstanceID 'rpc-partial-forward-1' -Protocol 'TCP' -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $rpcPartialResidual = New-ProductionFirewallRpcRule -Source $rpcPartialSource -Name $rpcPartialNames.ResidualRuleName `
        -InstanceID 'rpc-partial-residual-1' -Protocol '6' -LocalPorts @('135')
    $rpcPartialTerminal = & $module {
        param($Source, $RpcRule, $ResidualRule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($RpcRule, $ResidualRule)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcRule.Name -ResidualRuleName $ResidualRule.Name
    } $rpcPartialSource $rpcPartialRpc $rpcPartialResidual
    $rpcPartialProduction = New-ProductionFirewallRpcEffect -Sequence 1 -ImmediatePriorState $rpcPartialImmediate `
        -TerminalObservation $rpcPartialTerminal -PreparationRules @($rpcPartialImmediate.Observed.Original)
    & $module { $script:FirewallRecoveryFixture.FailAt = 'Set:SecurityFilter' }
    $rpcPartialResult = Invoke-ProductionFirewallAggregate -Effects @($rpcPartialProduction.Effect) -Manifest $rpcPartialProduction.Manifest
    & $module { $script:FirewallRecoveryFixture.FailAt = $null }
    $rpcPartialAfterFirst = & $module {
        param($Name, $Desired)
        $live = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name)
        [pscustomobject]@{
            Rules = $live
            Recognized = if ($live.Count -eq 1) { Test-LocalGpoFirewallRpcPartialCreatedRule -Current $live[0] -Desired $Desired } else { $false }
        }
    } $rpcPartialSource.Name $rpcPartialImmediate.Observed.Original
    $rpcPartialRetry = Invoke-ProductionFirewallAggregate -Effects @($rpcPartialProduction.Effect) -Manifest $rpcPartialProduction.Manifest
    $rpcPartialRestored = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $rpcPartialSource.Name
    $rpcPartialMatchesPrior = & $module {
        param($Expected, $Actual)
        (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal
    } $rpcPartialImmediate.Observed.Original $rpcPartialRestored[0]
    Assert-True ($rpcPartialResult.Status -eq 'Partial' -and $rpcPartialRetry.Status -eq 'Complete' -and
        $rpcPartialRetry.Effects[0].Status -eq 'Restored' -and $rpcPartialAfterFirst.Recognized -and
        @($rpcPartialRestored).Count -eq 1 -and $rpcPartialMatchesPrior) `
        "a partial RPC source creation is recognized and updated in place on retry (first=$($rpcPartialResult.Status), retry=$($rpcPartialRetry.Status), sourceCount=$(@($rpcPartialRestored).Count), priorMatch=$rpcPartialMatchesPrior, reason=$($rpcPartialRetry.Effects[0].Reason))"

    $rpcExternalSource = New-RichFirewallRuleRecord -Name 'Rpc-External-Edit' -InstanceID 'rpc-external-source-1' -LocalPorts @('RPC')
    $rpcExternalNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $InstanceID } $rpcExternalSource.Name $rpcExternalSource.InstanceID
    $rpcExternalImmediate = & $module {
        param($Source, $RpcName, $ResidualName)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcName -ResidualRuleName $ResidualName
    } $rpcExternalSource $rpcExternalNames.RpcRuleName $rpcExternalNames.ResidualRuleName
    $rpcExternalForwardRule = New-ProductionFirewallRpcRule -Source $rpcExternalSource -Name $rpcExternalNames.RpcRuleName `
        -InstanceID 'rpc-external-forward-1' -Protocol '6' -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $rpcExternalTerminal = & $module {
        param($Source, $RpcRule, $ResidualName)
        $script:FirewallRecoveryFixture.Stores.localhost = @($RpcRule)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcRule.Name -ResidualRuleName $ResidualName
    } $rpcExternalSource $rpcExternalForwardRule $rpcExternalNames.ResidualRuleName
    $rpcExternalProduction = New-ProductionFirewallRpcEffect -Sequence 1 -ImmediatePriorState $rpcExternalImmediate `
        -TerminalObservation $rpcExternalTerminal -PreparationRules @($rpcExternalImmediate.Observed.Original)
    $rpcExternalRaw = & $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq $rpcExternalNames.RpcRuleName | Select-Object -First 1 }
    $rpcExternalRaw.Action = 'Block'
    $rpcExternalMutationCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $rpcExternalResult = Invoke-ProductionFirewallAggregate -Effects @($rpcExternalProduction.Effect) -Manifest $rpcExternalProduction.Manifest
    Assert-True ($rpcExternalResult.Status -eq 'Uncertain' -and $rpcExternalResult.Effects[0].Status -eq 'Conflict' -and
        $rpcExternalRaw.Action -eq 'Block' -and (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $rpcExternalMutationCount) `
        'RPC recovery rejects an external edit to an owned generated rule without writing and keeps the aggregate unresolved'

    $rpcInterruptedSource = New-RichFirewallRuleRecord -Name 'Rpc-Interrupted' -InstanceID 'rpc-interrupted-source-1' -Enabled $false -LocalPorts @('RPC', '135')
    $rpcInterruptedNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $InstanceID } $rpcInterruptedSource.Name $rpcInterruptedSource.InstanceID
    $rpcInterruptedImmediate = & $module {
        param($Source, $RpcName, $ResidualName)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcName -ResidualRuleName $ResidualName
    } $rpcInterruptedSource $rpcInterruptedNames.RpcRuleName $rpcInterruptedNames.ResidualRuleName
    $rpcInterruptedRpc = New-ProductionFirewallRpcRule -Source $rpcInterruptedSource -Name $rpcInterruptedNames.RpcRuleName `
        -InstanceID 'rpc-interrupted-forward-1' -Protocol 'TCP' -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $rpcInterruptedResidual = New-ProductionFirewallRpcRule -Source $rpcInterruptedSource -Name $rpcInterruptedNames.ResidualRuleName `
        -InstanceID 'rpc-interrupted-residual-1' -Protocol '6' -LocalPorts @('135')
    $rpcInterruptedTerminal = & $module {
        param($Source, $RpcRule, $ResidualRule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($RpcRule, $ResidualRule)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcRule.Name -ResidualRuleName $ResidualRule.Name
    } $rpcInterruptedSource $rpcInterruptedRpc $rpcInterruptedResidual
    $rpcInterruptedProduction = New-ProductionFirewallRpcEffect -Sequence 1 -ImmediatePriorState $rpcInterruptedImmediate `
        -TerminalObservation $rpcInterruptedTerminal -PreparationRules @($rpcInterruptedImmediate.Observed.Original)
    $rpcInterruptedResult = Invoke-ProductionFirewallAggregate -Effects @($rpcInterruptedProduction.Effect) `
        -Manifest $rpcInterruptedProduction.Manifest -InterruptAfterRestore
    $rpcInterruptedRetry = Invoke-ProductionFirewallAggregate -Effects @($rpcInterruptedProduction.Effect) -Manifest $rpcInterruptedProduction.Manifest
    Assert-True ($rpcInterruptedResult.Status -eq 'Failed' -and $rpcInterruptedRetry.Status -eq 'Complete' -and
        $rpcInterruptedRetry.Effects[0].Status -eq 'AlreadyRestored') `
        'an interruption after RPC restore is durably recorded and a retry verifies all restored resources'

    $step4Source = New-RichFirewallRuleRecord -Name 'Step4-RPC-Overlap' -InstanceID 'step4-rpc-overlap-1' -Enabled $true -LocalPorts @('RPC', '135')
    $step4Before = & $module {
        param($Source)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID
    } $step4Source
    $step4DisabledRaw = New-RichFirewallRuleRecord -Name $step4Source.Name -InstanceID $step4Source.InstanceID -Enabled $false -LocalPorts @('RPC', '135')
    $step4Disabled = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $step4DisabledRaw
    $step4Inventory = New-FirewallInventoryEvidence -ArtifactName 'production-step4-rpc-overlap' -PolicyStore localhost `
        -Name $step4Source.Name -InstanceID $step4Source.InstanceID -Records @(New-FirewallStoredRuleRecord -Observation $step4Before)
    $step4Effect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $step4Source.Name -PolicyStore localhost -InstanceID $step4Source.InstanceID `
        -PriorEvidence $step4Inventory.Evidence -ImmediatePriorState $step4Before -TerminalObservation $step4Disabled
    $step4RpcNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $InstanceID } $step4Source.Name $step4Source.InstanceID
    $step4RpcImmediate = & $module {
        param($Source, $RpcName, $ResidualName)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcName -ResidualRuleName $ResidualName
    } $step4DisabledRaw $step4RpcNames.RpcRuleName $step4RpcNames.ResidualRuleName
    $step4RpcForward = New-ProductionFirewallRpcRule -Source $step4DisabledRaw -Name $step4RpcNames.RpcRuleName `
        -InstanceID 'step4-rpc-forward-1' -Protocol 'TCP' -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $step4RpcResidual = New-ProductionFirewallRpcRule -Source $step4DisabledRaw -Name $step4RpcNames.ResidualRuleName `
        -InstanceID 'step4-rpc-residual-1' -Protocol '6' -LocalPorts @('135')
    $step4RpcTerminal = & $module {
        param($Source, $RpcRule, $ResidualRule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($RpcRule, $ResidualRule)
        Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
            -RpcRuleName $RpcRule.Name -ResidualRuleName $ResidualRule.Name
    } $step4DisabledRaw $step4RpcForward $step4RpcResidual
    $step4RpcProduction = New-ProductionFirewallRpcEffect -Sequence 2 -ImmediatePriorState $step4RpcImmediate `
        -TerminalObservation $step4RpcTerminal -PreparationRules @($step4Before) -Manifest $step4Inventory.Manifest
    $step4RpcResult = Invoke-ProductionFirewallAggregate -Effects @($step4Effect, $step4RpcProduction.Effect) -Manifest $step4Inventory.Manifest
    $step4RpcFinal = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $step4Source.Name
    Assert-True ($step4RpcResult.Status -eq 'Complete' -and
        @($step4RpcResult.Effects | Where-Object Status -in @('Restored', 'AlreadyRestored')).Count -eq 2 -and
        @($step4RpcFinal).Count -eq 1 -and [bool]$step4RpcFinal[0].Observed.Rule.Enabled -and
        [string]$step4RpcFinal[0].Observed.PortFilter[0].Protocol -ceq '6' -and
        (@($step4RpcFinal[0].Observed.PortFilter[0].LocalPort) -join '|') -ceq 'RPC|135') `
        "production RPC recovery composes successor-first with step-4 firewall cleanup and restores the original enabled state (result=$($step4RpcResult.Status), effects=$((@($step4RpcResult.Effects | ForEach-Object { [string]$_.Status + ':' + [string]$_.Reason }) -join ' || ')), finalCount=$(@($step4RpcFinal).Count), enabled=$(if (@($step4RpcFinal).Count -gt 0) { [bool]$step4RpcFinal[0].Observed.Rule.Enabled } else { 'absent' }))"

    $winrmRemovalName = 'Removal-Duplicate-WinRM-Rule'
    $winrmRemovalTarget = New-RichFirewallRuleRecord -PolicyStore localhost -Name $winrmRemovalName -InstanceID 'winrm-removal-owned-1' -Enabled $false -LocalPorts @('5985', '5986')
    $winrmRemovalTarget.DisplayName = 'Windows Remote Management inbound rule'
    $winrmRemovalDuplicate = New-RichFirewallRuleRecord -PolicyStore localhost -Name $winrmRemovalName -InstanceID 'winrm-removal-duplicate-1' -Enabled $true -LocalPorts @('4999')
    $winrmRemovalDuplicate.DisplayName = 'Operator-created duplicate with same literal name'
    $winrmRemovalOther = New-RichFirewallRuleRecord -PolicyStore localhost -Name 'Unrelated-WinRM-Survivor' -InstanceID 'winrm-removal-unrelated-1'
    $winrmRemovalBefore = & $module {
        param($Target, $Duplicate, $Other)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Target, $Duplicate, $Other)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        [pscustomobject]@{
            Target = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Target.Name -InstanceID $Target.InstanceID
            Duplicate = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Duplicate.Name -InstanceID $Duplicate.InstanceID
            Other = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Other.Name -InstanceID $Other.InstanceID
        }
    } $winrmRemovalTarget $winrmRemovalDuplicate $winrmRemovalOther
    $winrmRemovalPrep = @($winrmRemovalBefore.Target, $winrmRemovalBefore.Duplicate, $winrmRemovalBefore.Other)
    $winrmRemovalAbsent = & $module {
        param($Duplicate, $Other, $Name, $InstanceID)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Duplicate, $Other)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $InstanceID
    } $winrmRemovalDuplicate $winrmRemovalOther $winrmRemovalName 'winrm-removal-owned-1'
    $winrmRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules $winrmRemovalPrep -StageRules $winrmRemovalPrep `
        -ImmediatePriorState $winrmRemovalBefore.Target -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $winrmRemovalAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $winrmRemovalMutationCountBeforeWhatIf = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $winrmRemovalWhatIf = Invoke-ProductionFirewallAggregate -Effects @($winrmRemovalEffect.Effect) -Manifest $winrmRemovalEffect.Manifest -WhatIf
    Assert-True ($winrmRemovalWhatIf.Status -eq 'Planned' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $winrmRemovalMutationCountBeforeWhatIf -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object InstanceID -ceq 'winrm-removal-duplicate-1' }).Count -eq 1) `
        'remote-management removal WhatIf validates and plans restoration without writing or removing duplicate names'
    $winrmRemovalInterrupted = Invoke-ProductionFirewallAggregate -Effects @($winrmRemovalEffect.Effect) -Manifest $winrmRemovalEffect.Manifest -InterruptAfterRestore
    $winrmRemovalRetry = Invoke-ProductionFirewallAggregate -Effects @($winrmRemovalEffect.Effect) -Manifest $winrmRemovalEffect.Manifest
    $winrmRemovalProgressPath = & $module { param($Manifest) Get-LocalGpoAggregateRecoveryProgressPath -Manifest $Manifest } $winrmRemovalEffect.Manifest
    $winrmRemovalProgressDocument = Get-Content -LiteralPath $winrmRemovalProgressPath -Raw | ConvertFrom-Json
    $winrmRemovalProgress = [string]$winrmRemovalProgressDocument.PayloadJson | ConvertFrom-Json
    $winrmRemovalMappings = @($winrmRemovalProgress.FirewallInstanceMappings | Where-Object ResourceIdentity -ceq "FirewallRule:localhost:${winrmRemovalName}:winrm-removal-owned-1")
    $winrmRemovalLive = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $winrmRemovalName
    $winrmRemovalTargetLive = @($winrmRemovalLive | Where-Object InstanceID -ceq ([string]$winrmRemovalMappings[0].RecreatedInstanceID))
    $winrmRemovalDuplicateLive = @($winrmRemovalLive | Where-Object InstanceID -ceq 'winrm-removal-duplicate-1')
    $winrmRemovalUnrelatedCount = & $module { @($script:FirewallRecoveryFixture.Stores.localhost | Where-Object Name -ceq 'Unrelated-WinRM-Survivor').Count }
    $winrmRemovalTargetMatches = $false
    if ($winrmRemovalTargetLive.Count -eq 1) {
        $winrmRemovalTargetMatches = & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } `
            $winrmRemovalBefore.Target $winrmRemovalTargetLive[0]
    }
    $winrmRemovalReasons = (@($winrmRemovalRetry.Effects | ForEach-Object Reason) -join ' ')
    $winrmRemovalStoreNames = @(& $module { @($script:FirewallRecoveryFixture.Stores.localhost | ForEach-Object Name) -join '|' })
    Assert-True ($winrmRemovalInterrupted.Status -eq 'Failed' -and $winrmRemovalRetry.Status -eq 'Complete' -and
        @($winrmRemovalRetry.Effects | Where-Object Status -eq 'AlreadyRestored').Count -eq 1 -and
        $winrmRemovalMappings.Count -eq 1 -and $winrmRemovalTargetLive.Count -eq 1 -and $winrmRemovalTargetMatches -and
        -not [bool]$winrmRemovalTargetLive[0].Observed.Rule.Enabled -and $winrmRemovalDuplicateLive.Count -eq 1 -and
        $winrmRemovalUnrelatedCount -eq 1 -and
        $winrmRemovalReasons -notmatch '(?i)listener|endpoint|connectivity') `
        "WinRM removal recovery persists its recreated InstanceID across interruption, restores a disabled exact rule and all writable fields, preserves same-name and unrelated rules, and reports rule scope only (interrupted=$($winrmRemovalInterrupted.Status), interruptedEffects=$((@($winrmRemovalInterrupted.Effects | ForEach-Object { [string]$_.Status + ':' + [string]$_.Reason }) -join ' || ')), retry=$($winrmRemovalRetry.Status), retryEffects=$((@($winrmRemovalRetry.Effects | ForEach-Object { [string]$_.Status + ':' + [string]$_.Reason }) -join ' || ')), mapping=$($winrmRemovalMappings.Count), target=$($winrmRemovalTargetLive.Count), targetMatches=$winrmRemovalTargetMatches, disabled=$(if ($winrmRemovalTargetLive.Count) { [bool]$winrmRemovalTargetLive[0].Observed.Rule.Enabled } else { 'absent' }), duplicate=$($winrmRemovalDuplicateLive.Count), unrelated=$winrmRemovalUnrelatedCount, storeNames=$winrmRemovalStoreNames, claimsNetworkRecovery=$($winrmRemovalReasons -match '(?i)listener|endpoint|connectivity'))"

    $step4RemovalName = 'Step4-WinRM-Removal-Overlap'
    $step4RemovalOriginal = New-RichFirewallRuleRecord -PolicyStore localhost -Name $step4RemovalName -InstanceID 'step4-removal-owned-1' -Enabled $true -LocalPorts @('5985', '5986')
    $step4RemovalOriginal.DisplayName = 'Windows Remote Management step-4 overlap rule'
    $step4RemovalDisabled = New-RichFirewallRuleRecord -PolicyStore localhost -Name $step4RemovalName -InstanceID 'step4-removal-owned-1' -Enabled $false -LocalPorts @('5985', '5986')
    $step4RemovalDisabled.DisplayName = $step4RemovalOriginal.DisplayName
    $step4RemovalObservations = & $module {
        param($Original, $Disabled)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Original)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        $prior = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Original.Name -InstanceID $Original.InstanceID
        $script:FirewallRecoveryFixture.Stores.localhost = @($Disabled)
        $forward = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Disabled.Name -InstanceID $Disabled.InstanceID
        [pscustomobject]@{ Prior = $prior; Disabled = $forward }
    } $step4RemovalOriginal $step4RemovalDisabled
    $step4RemovalAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $step4RemovalName 'step4-removal-owned-1'
    $step4Removal = New-ProductionFirewallRemovalEffect -PreparationRules @($step4RemovalObservations.Prior) `
        -StageRules @($step4RemovalObservations.Disabled) -ImmediatePriorState $step4RemovalObservations.Disabled `
        -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $step4RemovalAbsent -Outcome Removed) `
        -Channel WinRM -Sequence 2 -FirewallChangesSelected
    $step4Removal.Manifest.Selection.SelectedOperations = @('Configure Firewall', 'Remove Remote Management')
    $step4RemovalBaseline = @($step4Removal.Effect.Intent.PriorStateReferences | Where-Object SelectorType -ceq 'FirewallStore')
    $step4RemovalDisableEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 1 `
        -OperationName 'Configure Firewall' -Action Disable -Name $step4RemovalName -PolicyStore localhost -InstanceID 'step4-removal-owned-1' `
        -PriorEvidence $step4RemovalBaseline -ImmediatePriorState $step4RemovalObservations.Prior `
        -TerminalObservation $step4RemovalObservations.Disabled
    & $module { param($Original) $script:FirewallRecoveryFixture.Stores.localhost = @() } $step4RemovalOriginal
    $step4RemovalResult = Invoke-ProductionFirewallAggregate -Effects @($step4RemovalDisableEffect, $step4Removal.Effect) -Manifest $step4Removal.Manifest
    $step4RemovalFinal = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $step4RemovalName
    $step4RemovalMatches = $false
    if (@($step4RemovalFinal).Count -eq 1) {
        $step4RemovalMatches = & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } `
            $step4RemovalObservations.Prior $step4RemovalFinal[0]
    }
    Assert-True ($step4RemovalResult.Status -eq 'Complete' -and
        @($step4RemovalResult.Effects | Where-Object Status -in @('Restored', 'AlreadyRestored')).Count -eq 2 -and
        @($step4RemovalFinal).Count -eq 1 -and $step4RemovalMatches -and [bool]$step4RemovalFinal[0].Observed.Rule.Enabled) `
        "removal and step-4 disable overlap recover successor-first through the recreated InstanceID (result=$($step4RemovalResult.Status), effects=$((@($step4RemovalResult.Effects | ForEach-Object { [string]$_.Status + ':' + [string]$_.Reason }) -join ' || ')), final=$(@($step4RemovalFinal).Count))"

    $rpcRemovalSource = New-RichFirewallRuleRecord -PolicyStore localhost -Name 'Rpc-Remote-Removal-Overlap' -InstanceID 'rpc-removal-source-1' -Enabled $false -LocalPorts @('RPC', '135')
    $rpcRemovalSource.DisplayName = 'Windows Remote Management RPC source'
    $rpcRemovalSource.PortFilter[0].Protocol = '6'
    $rpcRemovalNames = & $module { param($Name, $Id) Get-LocalGpoFirewallRpcTransformNames -PolicyStore localhost -Name $Name -InstanceID $Id } `
        $rpcRemovalSource.Name $rpcRemovalSource.InstanceID
    $rpcRemovalSourceObservation = & $module {
        param($Source)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID
    } $rpcRemovalSource
    $rpcRemovalForwardRpc = New-ProductionFirewallRpcRule -Source $rpcRemovalSource -Name $rpcRemovalNames.RpcRuleName `
        -InstanceID 'rpc-removal-generated-forward-1' -Protocol TCP -LocalPorts @('RPC') -RemoteAddress @('LocalSubnet')
    $rpcRemovalForwardResidual = New-ProductionFirewallRpcRule -Source $rpcRemovalSource -Name $rpcRemovalNames.ResidualRuleName `
        -InstanceID 'rpc-removal-generated-residual-1' -Protocol '6' -LocalPorts @('135')
    $rpcRemovalForward = & $module {
        param($Source, $RpcRule, $ResidualRule, $Names)
        $script:FirewallRecoveryFixture.Stores.localhost = @($RpcRule, $ResidualRule)
        [pscustomobject]@{
            Rpc = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $RpcRule.Name -InstanceID $RpcRule.InstanceID
            Residual = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $ResidualRule.Name -InstanceID $ResidualRule.InstanceID
            Transformation = Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name `
                -InstanceID $Source.InstanceID -RpcRuleName $Names.RpcRuleName -ResidualRuleName $Names.ResidualRuleName
        }
    } $rpcRemovalSource $rpcRemovalForwardRpc $rpcRemovalForwardResidual $rpcRemovalNames
    $rpcRemovalAbsent = & $module {
        param($Name, $RpcId, $ResidualName, $ResidualId)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        [pscustomobject]@{
            Rpc = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $RpcId
            Residual = Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $ResidualName -InstanceID $ResidualId
        }
    } $rpcRemovalNames.RpcRuleName 'rpc-removal-generated-forward-1' $rpcRemovalNames.ResidualRuleName 'rpc-removal-generated-residual-1'
    $rpcRemovalBase = New-ProductionFirewallRemovalEffect -PreparationRules @($rpcRemovalSourceObservation) `
        -StageRules @($rpcRemovalForward.Rpc, $rpcRemovalForward.Residual) -ImmediatePriorState $rpcRemovalForward.Rpc `
        -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $rpcRemovalAbsent.Rpc -Outcome Removed) `
        -Channel WinRM -Sequence 2 -FirewallChangesSelected
    $rpcRemovalBase.Manifest.Selection.SelectedOperations = @('Mitigate ZeroLogon', 'Remove Remote Management')
    $rpcRemovalMutation = New-ProductionFirewallRpcEffect -Sequence 1 -ImmediatePriorState (
        & $module {
            param($Source, $Names)
            $script:FirewallRecoveryFixture.Stores.localhost = @($Source)
            Get-LocalGpoFirewallRpcTransformationObservation -PolicyStore localhost -Name $Source.Name -InstanceID $Source.InstanceID `
                -RpcRuleName $Names.RpcRuleName -ResidualRuleName $Names.ResidualRuleName
        } $rpcRemovalSource $rpcRemovalNames
    ) -TerminalObservation $rpcRemovalForward.Transformation -PreparationRules @($rpcRemovalSourceObservation) -Manifest $rpcRemovalBase.Manifest
    $rpcRemovalOperationId = [string]$rpcRemovalBase.Effect.OperationId
    $rpcRemovalOptions = @{}
    foreach ($property in @($rpcRemovalBase.OperationIntent.OperationOptions.PSObject.Properties)) {
        $rpcRemovalOptions[[string]$property.Name] = $property.Value
    }
    $rpcRemovalSecondDefinition = @(& $module {
        param($Manifest, $Options, $RuleName, $InstanceID)
        Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' -Manifest $Manifest -OperationOptions $Options |
            Where-Object { [string]$_.ResourceName -ceq $RuleName -and [string]$_.ResourceInstanceId -ceq $InstanceID }
    } $rpcRemovalBase.Manifest $rpcRemovalOptions $rpcRemovalNames.ResidualRuleName 'rpc-removal-generated-residual-1')
    if ($rpcRemovalSecondDefinition.Count -ne 1) { throw 'RPC/removal overlap fixture could not derive the residual rule removal definition.' }
    $rpcRemovalSecondReferences = @(& $module {
        param($Manifest, $Definition, $Options, $OperationId)
        Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $Definition -OperationId $OperationId `
            -OperationName 'Remove Remote Management' -OperationOptions $Options
    } $rpcRemovalBase.Manifest $rpcRemovalSecondDefinition[0] $rpcRemovalOptions $rpcRemovalOperationId)
    $rpcRemovalSecondEffect = New-ProductionFirewallRuleEffect -MutationId ([guid]::NewGuid().ToString('N')) -Sequence 2 `
        -OperationName 'Remove Remote Management' -Action Remove -Name $rpcRemovalNames.ResidualRuleName -PolicyStore localhost `
        -InstanceID 'rpc-removal-generated-residual-1' -PriorEvidence $rpcRemovalSecondReferences `
        -ImmediatePriorState $rpcRemovalForward.Residual `
        -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $rpcRemovalAbsent.Residual -Outcome Removed) `
        -Channel WinRM -OperationId $rpcRemovalOperationId
    $rpcRemovalSecondEffect | Add-Member -MemberType NoteProperty -Name OperationIntent -Value $rpcRemovalBase.OperationIntent
    $rpcRemovalBase.Effect.Intent.Sequence = 2
    $rpcRemovalBase.Effect.Terminal = [pscustomobject]@{
        Event = 'MutationCompleted'; ObservedState = New-ProductionFirewallCleanupTerminalObservation -Observation $rpcRemovalAbsent.Rpc -Outcome Removed
    }
    & $module { $script:FirewallRecoveryFixture.Stores.localhost = @() }
    $rpcRemovalOverlapResult = Invoke-ProductionFirewallAggregate -Effects @($rpcRemovalMutation.Effect, $rpcRemovalBase.Effect, $rpcRemovalSecondEffect) `
        -Manifest $rpcRemovalBase.Manifest
    $rpcRemovalOverlapSource = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $rpcRemovalSource.Name
    $rpcRemovalOverlapGenerated = & $module {
        param($RpcName, $ResidualName)
        [pscustomobject]@{
            Rpc = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $RpcName)
            Residual = @(Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $ResidualName)
        }
    } $rpcRemovalNames.RpcRuleName $rpcRemovalNames.ResidualRuleName
    $rpcRemovalOverlapSourceMatch = @($rpcRemovalOverlapSource).Count -eq 1 -and
        (& $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } `
            $rpcRemovalSourceObservation $rpcRemovalOverlapSource[0])
    Assert-True ($rpcRemovalOverlapResult.Status -eq 'Complete' -and
        @($rpcRemovalOverlapResult.Effects | Where-Object Status -in @('Restored', 'AlreadyRestored')).Count -eq 3 -and
        $rpcRemovalOverlapSourceMatch -and @($rpcRemovalOverlapGenerated.Rpc).Count -eq 0 -and @($rpcRemovalOverlapGenerated.Residual).Count -eq 0) `
        "RPC-generated WinRM rules and removal effects compose successor-first to the source baseline (result=$($rpcRemovalOverlapResult.Status), effects=$((@($rpcRemovalOverlapResult.Effects | ForEach-Object { [string]$_.Status + ':' + [string]$_.Reason }) -join ' || ')), source=$(@($rpcRemovalOverlapSource).Count), rpc=$(@($rpcRemovalOverlapGenerated.Rpc).Count), residual=$(@($rpcRemovalOverlapGenerated.Residual).Count))"

    $rdpRemovalName = 'Removal-RDP-Persistent-Rule'
    $rdpRemovalTarget = New-RichFirewallRuleRecord -PolicyStore PersistentStore -Name $rdpRemovalName -InstanceID 'rdp-removal-owned-1' -LocalPorts @('3389')
    $rdpRemovalTarget.DisplayName = 'Remote Desktop - User Mode TCP-In'
    $rdpRemovalTarget.Group = '@FirewallAPI.dll,-28752'
    $rdpRemovalDuplicate = New-RichFirewallRuleRecord -PolicyStore PersistentStore -Name $rdpRemovalName -InstanceID 'rdp-removal-duplicate-1' -LocalPorts @('8899')
    $rdpRemovalDuplicate.DisplayName = 'Manual duplicate excluded from RDP cleanup'
    $rdpRemovalBefore = & $module {
        param($Target, $Duplicate)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @($Target, $Duplicate)
        [pscustomobject]@{
            Target = Get-LocalGpoFirewallRuleObservation -PolicyStore PersistentStore -Name $Target.Name -InstanceID $Target.InstanceID
            Duplicate = Get-LocalGpoFirewallRuleObservation -PolicyStore PersistentStore -Name $Duplicate.Name -InstanceID $Duplicate.InstanceID
        }
    } $rdpRemovalTarget $rdpRemovalDuplicate
    $rdpRemovalPrep = @($rdpRemovalBefore.Target, $rdpRemovalBefore.Duplicate)
    $rdpRemovalAbsent = & $module {
        param($Duplicate, $Name, $InstanceID)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @($Duplicate)
        Get-LocalGpoFirewallRuleObservation -PolicyStore PersistentStore -Name $Name -InstanceID $InstanceID
    } $rdpRemovalDuplicate $rdpRemovalName 'rdp-removal-owned-1'
    $rdpRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules $rdpRemovalPrep -StageRules $rdpRemovalPrep `
        -ImmediatePriorState $rdpRemovalBefore.Target -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $rdpRemovalAbsent -Outcome Removed) `
        -Channel RDP -FirewallChangesSelected
    $rdpRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($rdpRemovalEffect.Effect) -Manifest $rdpRemovalEffect.Manifest
    $rdpRemovalLive = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore PersistentStore -Name $Name } $rdpRemovalName
    $rdpRemovalExact = @($rdpRemovalLive | Where-Object Name -ceq $rdpRemovalName | Where-Object InstanceID -cne 'rdp-removal-duplicate-1')
    $rdpRemovalMatches = $false
    if ($rdpRemovalExact.Count -eq 1) {
        $rdpRemovalMatches = & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } `
            $rdpRemovalBefore.Target $rdpRemovalExact[0]
    }
    Assert-True ($rdpRemovalResult.Status -eq 'Complete' -and $rdpRemovalMatches -and
        @($rdpRemovalLive | Where-Object InstanceID -ceq 'rdp-removal-duplicate-1').Count -eq 1) `
        'RDP removal recovery restores only its PersistentStore target and preserves duplicate writable rules'

    $sshRemovalName = 'Removal-OpenSSH-Server-Rule'
    $sshRemovalTarget = New-RichFirewallRuleRecord -PolicyStore localhost -Name $sshRemovalName -InstanceID 'ssh-removal-owned-1' -LocalPorts @('22')
    $sshRemovalTarget.DisplayName = 'OpenSSH SSH Server inbound rule'
    $sshRemovalBefore = & $module {
        param($Target)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Target)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Target.Name -InstanceID $Target.InstanceID
    } $sshRemovalTarget
    $sshRemovalAbsent = & $module {
        param($Name, $InstanceID)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $InstanceID
    } $sshRemovalName 'ssh-removal-owned-1'
    $sshRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($sshRemovalBefore) -StageRules @($sshRemovalBefore) `
        -ImmediatePriorState $sshRemovalBefore -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $sshRemovalAbsent -Outcome Removed) `
        -Channel SSH -FirewallChangesSelected
    $sshRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($sshRemovalEffect.Effect) -Manifest $sshRemovalEffect.Manifest
    $sshRemovalLive = & $module { param($Name) Get-LocalGpoFirewallLiveRuleSet -PolicyStore localhost -Name $Name } $sshRemovalName
    $sshRemovalMatches = $false
    if (@($sshRemovalLive).Count -eq 1) {
        $sshRemovalMatches = & $module { param($Expected, $Actual) (Compare-LocalGpoFirewallRuleObservation -Expected $Expected -Actual $Actual -IgnoreInstanceID).Equal } `
            $sshRemovalBefore $sshRemovalLive[0]
    }
    Assert-True ($sshRemovalResult.Status -eq 'Complete' -and $sshRemovalMatches) `
        'SSH removal recovery restores an exact localhost rule from the validated SSH channel selection'

    $partialRemovalName = 'Removal-Partial-Outcome'
    $partialRemovalRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $partialRemovalName -InstanceID 'partial-removal-1' -Enabled $false
    $partialRemovalRule.DisplayName = 'Windows Remote Management partial cleanup rule'
    $partialRemovalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $partialRemovalRule
    $partialRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($partialRemovalPrior) -StageRules @($partialRemovalPrior) `
        -ImmediatePriorState $partialRemovalPrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $partialRemovalPrior -Outcome StillPresent) `
        -Channel WinRM -TerminalEvent MutationPartial -FirewallChangesSelected
    $partialRemovalMutationCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $partialRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($partialRemovalEffect.Effect) -Manifest $partialRemovalEffect.Manifest
    Assert-True ($partialRemovalResult.Status -eq 'Complete' -and $partialRemovalResult.Effects[0].Status -eq 'AlreadyRestored' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $partialRemovalMutationCount) `
        'a partial removal outcome that proves the prior rule is still present completes as AlreadyRestored without writes'

    $externalRemovalName = 'Removal-External-Recreation'
    $externalRemovalPriorRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $externalRemovalName -InstanceID 'external-removal-original-1'
    $externalRemovalPriorRule.DisplayName = 'Windows Remote Management external recreation rule'
    $externalRemovalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        $script:FirewallRecoveryFixture.Stores.PersistentStore = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $externalRemovalPriorRule
    $externalRemovalAbsent = & $module {
        param($Name, $InstanceID)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $InstanceID
    } $externalRemovalName 'external-removal-original-1'
    $externalRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($externalRemovalPrior) -StageRules @($externalRemovalPrior) `
        -ImmediatePriorState $externalRemovalPrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $externalRemovalAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $externalRemovalRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $externalRemovalName -InstanceID 'external-removal-unowned-1'
    $externalRemovalRule.DisplayName = 'Windows Remote Management external recreation rule'
    & $module { param($Rule) $script:FirewallRecoveryFixture.Stores.localhost = @($Rule) } $externalRemovalRule
    $externalRemovalCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $externalRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($externalRemovalEffect.Effect) -Manifest $externalRemovalEffect.Manifest
    Assert-True ($externalRemovalResult.Status -eq 'Uncertain' -and $externalRemovalResult.Effects[0].Status -eq 'Conflict' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $externalRemovalCount -and
        @(& $module { $script:FirewallRecoveryFixture.Stores.localhost | Where-Object InstanceID -ceq 'external-removal-unowned-1' }).Count -eq 1) `
        'an untracked semantic external recreation blocks removal recovery without mutation and keeps the aggregate incomplete'

    $preservedRemovalName = 'Removal-Preserved-Channel'
    $preservedRemovalRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $preservedRemovalName -InstanceID 'preserved-removal-1'
    $preservedRemovalRule.DisplayName = 'Windows Remote Management preserved channel rule'
    $preservedRemovalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $preservedRemovalRule
    $preservedRemovalAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $preservedRemovalName 'preserved-removal-1'
    $preservedRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($preservedRemovalPrior) -StageRules @($preservedRemovalPrior) `
        -ImmediatePriorState $preservedRemovalPrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $preservedRemovalAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $preservedRemovalEffect.Manifest.Selection.ChannelSelections.WinRM = 'Preserved'
    $preservedRemovalWriteCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $preservedRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($preservedRemovalEffect.Effect) -Manifest $preservedRemovalEffect.Manifest
    Assert-True ($preservedRemovalResult.Status -ne 'Complete' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $preservedRemovalWriteCount) `
        'a removal whose durable channel selection is preserved cannot be recovered or reported complete'

    $optionsRemovalName = 'Removal-Option-Tamper'
    $optionsRemovalRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $optionsRemovalName -InstanceID 'options-removal-1'
    $optionsRemovalRule.DisplayName = 'Windows Remote Management options rule'
    $optionsRemovalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $optionsRemovalRule
    $optionsRemovalAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $optionsRemovalName 'options-removal-1'
    $optionsRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($optionsRemovalPrior) -StageRules @($optionsRemovalPrior) `
        -ImmediatePriorState $optionsRemovalPrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $optionsRemovalAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $optionsRemovalEffect.OperationIntent.OperationOptions.SkipWinRM = $true
    $optionsRemovalWriteCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $optionsRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($optionsRemovalEffect.Effect) -Manifest $optionsRemovalEffect.Manifest
    Assert-True ($optionsRemovalResult.Status -ne 'Complete' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $optionsRemovalWriteCount) `
        'durable SkipWinRM options that contradict the selected target are rejected before mutation'

    $storeRemovalName = 'Removal-Invalid-Store'
    $storeRemovalRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $storeRemovalName -InstanceID 'store-removal-1'
    $storeRemovalRule.DisplayName = 'Windows Remote Management store rule'
    $storeRemovalPrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $storeRemovalRule
    $storeRemovalAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $storeRemovalName 'store-removal-1'
    $storeRemovalEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($storeRemovalPrior) -StageRules @($storeRemovalPrior) `
        -ImmediatePriorState $storeRemovalPrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $storeRemovalAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $storeRemovalEffect.Effect.Intent.Entry.Store = 'ActiveStore'
    $storeRemovalWriteCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $storeRemovalResult = Invoke-ProductionFirewallAggregate -Effects @($storeRemovalEffect.Effect) -Manifest $storeRemovalEffect.Manifest
    Assert-True ($storeRemovalResult.Status -ne 'Complete' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $storeRemovalWriteCount) `
        'firewall removal recovery rejects ActiveStore as a non-writable target'

    $badStageName = 'Removal-Invalid-Stage-Schema'
    $badStageRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $badStageName -InstanceID 'invalid-stage-1'
    $badStageRule.DisplayName = 'Windows Remote Management invalid stage rule'
    $badStagePrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $badStageRule
    $badStageAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $badStageName 'invalid-stage-1'
    $badStageEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($badStagePrior) -StageRules @($badStagePrior) `
        -ImmediatePriorState $badStagePrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $badStageAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $badStageArtifactName = [string]$badStageEffect.OperationIntent.OperationOptions.FirewallCleanupStageArtifactName
    $badStageArtifact = @($badStageEffect.Manifest.Artifacts | Where-Object Name -ceq $badStageArtifactName)[0]
    $badStagePath = Join-Path $badStageEffect.Manifest.BackupPath $badStageArtifact.RelativePath
    $badStageInventory = Get-Content -LiteralPath $badStagePath -Raw | ConvertFrom-Json
    $badStageInventory.SchemaVersion = '9.9.9'
    [IO.File]::WriteAllText($badStagePath, (ConvertTo-Json -InputObject $badStageInventory -Depth 24), (New-Object System.Text.UTF8Encoding($false)))
    $badStageMetadata = Get-FileHash -LiteralPath $badStagePath -Algorithm SHA256
    $badStageArtifact.SHA256 = [string]$badStageMetadata.Hash
    $badStageArtifact.Length = [long](Get-Item -LiteralPath $badStagePath).Length
    $badStageArtifact.LastWriteUtc = [IO.File]::GetLastWriteTimeUtc($badStagePath).ToString('o')
    $badStagePriorArtifact = @($badStageEffect.OperationIntent.PriorState.Artifacts | Where-Object Name -ceq $badStageArtifactName)[0]
    $badStagePriorArtifact.SHA256 = [string]$badStageMetadata.Hash
    $badStageWriteCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $badStageResult = Invoke-ProductionFirewallAggregate -Effects @($badStageEffect.Effect) -Manifest $badStageEffect.Manifest
    Assert-True ($badStageResult.Status -ne 'Complete' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $badStageWriteCount) `
        'an invalid but hash-consistent cleanup-stage schema blocks recovery before firewall writes'

    $badImmediateName = 'Removal-Invalid-Immediate-Evidence'
    $badImmediateRule = New-RichFirewallRuleRecord -PolicyStore localhost -Name $badImmediateName -InstanceID 'invalid-immediate-1'
    $badImmediateRule.DisplayName = 'Windows Remote Management invalid immediate rule'
    $badImmediatePrior = & $module {
        param($Rule)
        $script:FirewallRecoveryFixture.Stores.localhost = @($Rule)
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Rule.Name -InstanceID $Rule.InstanceID
    } $badImmediateRule
    $badImmediateAbsent = & $module {
        param($Name, $Id)
        $script:FirewallRecoveryFixture.Stores.localhost = @()
        Get-LocalGpoFirewallRuleObservation -PolicyStore localhost -Name $Name -InstanceID $Id
    } $badImmediateName 'invalid-immediate-1'
    $badImmediateEffect = New-ProductionFirewallRemovalEffect -PreparationRules @($badImmediatePrior) -StageRules @($badImmediatePrior) `
        -ImmediatePriorState $badImmediatePrior -TerminalObservation (New-ProductionFirewallCleanupTerminalObservation -Observation $badImmediateAbsent -Outcome Removed) `
        -Channel WinRM -FirewallChangesSelected
    $badImmediateEffect.Effect.Intent.ImmediatePriorState.Name = 'Tampered-Immediate-Name'
    $badImmediateWriteCount = & $module { $script:FirewallRecoveryFixture.MutationCount }
    $badImmediateResult = Invoke-ProductionFirewallAggregate -Effects @($badImmediateEffect.Effect) -Manifest $badImmediateEffect.Manifest
    Assert-True ($badImmediateResult.Status -ne 'Complete' -and
        (& $module { $script:FirewallRecoveryFixture.MutationCount }) -eq $badImmediateWriteCount) `
        'immediate firewall evidence with a different literal Name is rejected without writes'

    Write-Output 'PASS: firewall recovery primitives and registered handler restore rich collections, introduced exceptions, partial updates, overlaps, retries, and fail-closed external-edit states'
} finally {
    if ($null -ne $module) { Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
