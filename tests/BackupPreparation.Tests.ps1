#Requires -Version 5.1

[CmdletBinding()]
param([switch]$GroupMembershipOnly, [switch]$SplunkOnly, [switch]$RpcFirewallOnly, [switch]$RemoteManagementOnly, [switch]$RemoteManagementTimeoutOnly, [switch]$RemoteFirewallOnly, [switch]$RemoteFirewallJournalOnly, [switch]$TelnetOnly, [switch]$OwnershipHistoryOnly, [string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$testRootSuffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$isWindowsHost = if ($null -ne (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue)) { [bool]$IsWindows } else { $env:OS -eq 'Windows_NT' }
$temporaryRoot = if ($isWindowsHost -and -not [string]::IsNullOrWhiteSpace($env:SystemDrive)) {
    Join-Path (Join-Path $env:SystemDrive 'lgpt') ('bp-' + $testRootSuffix)
} else {
    Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoBackupPreparation-' + $testRootSuffix)
}
$script:TestScopeByName = @{}
$script:TestScopeCounter = 0
$previousWindowsRoot = $env:windir

# Each scenario gets its own recovery-scope directory (siblings under one scope are
# revalidated by every later run, which is O(N^2)). Pass -SharedScope <name> only for
# scenarios that test cross-run history, ownership linking, sibling discovery or ordering.
function Get-TestRunPath {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$SharedScope)
    if (-not [string]::IsNullOrWhiteSpace($SharedScope)) {
        return (Join-Path (Join-Path $temporaryRoot ('shared-' + $SharedScope)) $Name)
    }
    if (-not $script:TestScopeByName.ContainsKey($Name)) {
        $script:TestScopeCounter++
        $script:TestScopeByName[$Name] = Join-Path $temporaryRoot ('s' + $script:TestScopeCounter)
    }
    return (Join-Path $script:TestScopeByName[$Name] $Name)
}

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

function Set-TestMode {
    param(
        [string]$FailOn,
        [string]$MissingOn,
        [string]$InvalidOn,
        [switch]$CopyFailure,
        [switch]$PermissionFailure,
        [switch]$SourceInspectionFailure,
        [string]$InventoryFailure
    )
    & $module {
        param($Failure, $Missing, $Invalid, $CopyFails, $PermissionFails, $SourceInspectionFails, $InventoryFails)
        $script:BackupPreparationTestState.FailOn = $Failure
        $script:BackupPreparationTestState.MissingOn = $Missing
        $script:BackupPreparationTestState.InvalidOn = $Invalid
        $script:BackupPreparationTestState.CopyFailure = [bool]$CopyFails
        $script:BackupPreparationTestState.PermissionFailure = [bool]$PermissionFails
        $script:BackupPreparationTestState.SourceInspectionFailure = [bool]$SourceInspectionFails
        $script:BackupPreparationTestState.InventoryFailure = $InventoryFails
    } $FailOn $MissingOn $InvalidOn $CopyFailure $PermissionFailure $SourceInspectionFailure $InventoryFailure
}

function Invoke-TestPrepare {
    param([string]$Name, [string[]]$SelectedOperations = @(), [hashtable]$ChannelSelections = @{}, [switch]$SkipFirewall, [string]$SharedScope)
    $path = Get-TestRunPath -Name $Name -SharedScope $SharedScope
    return (& $module {
        param($Executable, $BackupDirectory, [string[]]$SelectedOperations, [hashtable]$ChannelSelections, [switch]$SkipFirewall)
        Prepare-LocalGpoBackup -LGPOPath $Executable -BackupPath $BackupDirectory -SelectedOperations $SelectedOperations -ChannelSelections $ChannelSelections -SkipFirewall:$SkipFirewall
    } 'C:\Tools with spaces\LGPO.exe' $path $SelectedOperations $ChannelSelections -SkipFirewall:$SkipFirewall)
}

function Get-RunManifest {
    param([string]$Name, [string]$SharedScope)
    $manifestPath = Join-Path (Get-TestRunPath -Name $Name -SharedScope $SharedScope) 'run-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return $null }
    return (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json)
}

function New-NetworkAdapterFixture {
    param([string]$Identity, [string]$Name, [string]$Status = 'Up', [int]$Index = 10)
    [pscustomobject]@{ InterfaceGuid = $Identity; Name = $Name; InterfaceDescription = $Name; Status = $Status; ifIndex = $Index }
}

function New-NetbiosConfigurationFixture {
    param([string]$Identity, [string]$Description, [int]$Options, [bool]$IPEnabled = $true, [int]$Index = 10)
    [pscustomobject]@{ SettingID = $Identity; Description = $Description; TcpipNetbiosOptions = $Options; IPEnabled = $IPEnabled; Index = $Index }
}

function Set-NetworkProtocolScenario {
    param(
        [object[]]$Adapters = @(),
        [hashtable]$Bindings = @{},
        [object[]]$Configurations = @(),
        [hashtable]$ReturnValues = @{},
        [string[]]$DisableFailures = @()
    )
    & $module {
        param($AdapterValues, $BindingValues, $ConfigurationValues, $NetbiosReturnValues, $FailureIdentities)
        $state = $script:BackupPreparationTestState
        $state.NetworkAdapters = @($AdapterValues)
        $state.NetworkBindings = @{}
        foreach ($identity in $BindingValues.Keys) {
            $state.NetworkBindings[$identity] = [pscustomobject]@{ Enabled = [bool]$BindingValues[$identity] }
        }
        $state.NetbiosConfigurations = @($ConfigurationValues)
        $state.NetbiosReturnValues = @{}
        foreach ($identity in $NetbiosReturnValues.Keys) { $state.NetbiosReturnValues[$identity] = [int]$NetbiosReturnValues[$identity] }
        $state.NetworkDisableFailures = @($FailureIdentities)
        $state.NetworkMutationCalls = @()
        $state.NetworkAfterIntentState = $null
        $state.NetworkJournalFailEvent = $null
        $state.NetworkStatusWrites = @()
    } $Adapters $Bindings $Configurations $ReturnValues $DisableFailures
}

function Set-NetworkAfterOperationIntent {
    param([object[]]$Adapters, [hashtable]$Bindings, [object[]]$Configurations)
    & $module {
        param($AdapterValues, $BindingValues, $ConfigurationValues)
        $script:BackupPreparationTestState.NetworkAfterIntentState = [pscustomobject]@{
            Adapters = @($AdapterValues)
            Bindings = $BindingValues
            Configurations = @($ConfigurationValues)
        }
    } $Adapters $Bindings $Configurations
}

function Invoke-DirectNetworkProtocolScenario {
    param([string]$Name, [string]$RecoveryRoot)
    $path = if ([string]::IsNullOrWhiteSpace($RecoveryRoot)) { Get-TestRunPath -Name $Name } else { Join-Path $RecoveryRoot $Name }
    $runState = & $module { Resolve-HardeningState -State $null }
    $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
    $runState.NextStepLabel = 'Step 10/13'
    $rootToken = & $module {
        param($BackupPath, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Disable Unused Network Protocols') -BackupPath $BackupPath -State $State `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $path $runState
    $manifestPath = [string]$rootToken.Session.ManifestPath
    try {
        $runResult = & $module {
            param([object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            Disable-UnusedNetworkProtocols -State $State -StepLabel $State.NextStepLabel
            $State.OperationResults
        } $runState
    } finally {
        & $module { param($Token, [object]$State) Exit-LocalGpoOwnershipSession -SessionToken $Token -State $State } $rootToken $runState
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $journal = & $module { param($Value) Get-LocalGpoOwnershipJournalRecords -Manifest $Value } $manifest
    $state = & $module { $script:BackupPreparationTestState }
    [pscustomobject]@{ Run = $runResult; State = $runState; Manifest = $manifest; Journal = @($journal); MutationCalls = @($state.NetworkMutationCalls); StatusWrites = @($state.NetworkStatusWrites); HistoryStatus = [string]$rootToken.Session.OwnershipHistoryStatus; ManifestPath = $manifestPath }
}

function Set-FirewallScenario {
    param(
        [object[]]$LocalProfiles = @(),
        [object[]]$LocalRules = @(),
        [object[]]$PersistentProfiles = @(),
        [object[]]$PersistentRules = @(),
        [object[]]$ActiveProfiles = @(),
        [object[]]$ActiveRules = @()
    )
    & $module {
        param($ProfilesLocal, $RulesLocal, $ProfilesPersistent, $RulesPersistent, $ProfilesActive, $RulesActive)
        $state = $script:BackupPreparationTestState
        $state.FirewallStoreData = @{
            localhost = [pscustomobject]@{ Profiles = @($ProfilesLocal); Rules = @($RulesLocal) }
            PersistentStore = [pscustomobject]@{ Profiles = @($ProfilesPersistent); Rules = @($RulesPersistent) }
            ActiveStore = [pscustomobject]@{ Profiles = @($ProfilesActive); Rules = @($RulesActive) }
        }
        $state.FirewallMutationCalls = @()
        $state.FirewallMutationFailure = $null
        $state.FirewallJournalFailEvent = $null
        $state.FirewallJournalFailEntryId = $null
        $state.NetworkStatusWrites = @()
    } $LocalProfiles $LocalRules $PersistentProfiles $PersistentRules $ActiveProfiles $ActiveRules
}

function New-FirewallProfileFixture {
    param([string]$Name = 'Domain', [string]$Store = 'localhost', [bool]$Enabled = $false, [string]$Inbound = 'Allow', [string]$Outbound = 'Block')
    [pscustomobject]@{
        Name = $Name; Enabled = $Enabled; DefaultInboundAction = $Inbound; DefaultOutboundAction = $Outbound
        PolicyStoreSource = $Store; PolicyStoreSourceType = 'Local'
    }
}

function New-FirewallRuleFixture {
    param(
        [string]$Name, [string]$InstanceID, [string]$Store, [bool]$Enabled,
        [string]$Direction = 'Inbound', [string]$Action = 'Allow',
        $PortFilter, $AddressFilter, $ApplicationFilter, $ServiceFilter,
        $InterfaceTypeFilter, $InterfaceFilter, $SecurityFilter,
        [string]$Profile = 'Domain', [string]$Description = '', [string]$Group = '',
        [string]$EdgeTraversalPolicy = 'Block', [bool]$LooseSourceMapping = $false,
        [bool]$LocalOnlyMapping = $false, [string]$Platform = 'Any'
    )
    [pscustomobject]@{
        Name = $Name; InstanceID = $InstanceID; DisplayName = $Name; Enabled = $Enabled; Direction = $Direction; Action = $Action
        Profile = $Profile; Description = $Description; Group = $Group; EdgeTraversalPolicy = $EdgeTraversalPolicy
        LooseSourceMapping = $LooseSourceMapping; LocalOnlyMapping = $LocalOnlyMapping; Platform = $Platform
        PolicyStoreSource = $Store; PolicyStoreSourceType = if ($Store -eq 'DomainPolicy') { 'GroupPolicy' } else { 'Local' }
        PortFilter = $PortFilter; AddressFilter = $AddressFilter; ApplicationFilter = $ApplicationFilter
        ServiceFilter = $ServiceFilter; InterfaceTypeFilter = $InterfaceTypeFilter; InterfaceFilter = $InterfaceFilter
        SecurityFilter = $SecurityFilter
    }
}

function Invoke-DirectFirewallScenario {
    param(
        [string]$Name,
        [ValidateSet('Configure Firewall', 'Add Firewall Ports')][string]$Operation,
        [hashtable]$Options,
        [hashtable]$ChannelSelections = @{}
    )
    $path = Get-TestRunPath -Name $Name
    $runState = & $module { Resolve-HardeningState -State $null }
    $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
    $runState.NextStepLabel = 'Step 4/13'
    $rootToken = & $module {
        param([string]$BackupPath, [string]$SelectedOperation, [hashtable]$ResolvedChannels, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @($SelectedOperation) -BackupPath $BackupPath -ChannelSelections $ResolvedChannels -State $State `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $path $Operation $ChannelSelections $runState
    $manifestPath = [string]$rootToken.Session.ManifestPath
    & $module { $script:BackupPreparationTestState.NetworkStatusWrites = @() }
    try {
        $runResult = & $module {
            param([string]$SelectedOperation, [hashtable]$OptionSet, [object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            if ($SelectedOperation -eq 'Configure Firewall') {
                Set-FirewallConfiguration -NonInteractive -FirewallPorts @($OptionSet.FirewallPorts) `
                    -AdditionalPorts @($OptionSet.AdditionalPorts) -PreserveManagementPort:([bool]$OptionSet.PreserveManagementPort) `
                    -State $State -StepLabel $State.NextStepLabel
            } else {
                Add-FirewallPort -Ports @($OptionSet.Ports) -Protocol ([string]$OptionSet.Protocol) -State $State -StepLabel $State.NextStepLabel
            }
            $State.OperationResults
        } $Operation $Options $runState
    } finally {
        & $module { param($Token, [object]$State) Exit-LocalGpoOwnershipSession -SessionToken $Token -State $State } $rootToken $runState
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $journal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $manifest
    $state = & $module { $script:BackupPreparationTestState }
    [pscustomobject]@{
        Run = $runResult; State = $runState; Manifest = $manifest; Journal = @($journal)
        MutationCalls = @($state.FirewallMutationCalls); StoreData = $state.FirewallStoreData
        StatusWrites = @($state.NetworkStatusWrites); LGPOCalls = @($state.LGPOCalls)
        StatusWritesUseRunState = @($state.NetworkStatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $runState) }).Count -eq 0
    }
}

function Invoke-DirectZeroLogonScenario {
    param([string]$Name)
    $path = Get-TestRunPath -Name $Name
    $runState = & $module { Resolve-HardeningState -State $null }
    $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
    $runState.NextStepLabel = 'Step 5/13'
    $rootToken = & $module {
        param([string]$BackupPath, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Mitigate ZeroLogon') -BackupPath $BackupPath -State $State `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $path $runState
    $manifestPath = [string]$rootToken.Session.ManifestPath
    try {
        $runResult = & $module {
            param([object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            $script:BackupPreparationTestState.NetworkStatusWrites = @()
            Mitigate-ZeroLogon -State $State -StepLabel $State.NextStepLabel
            $State.OperationResults
        } $runState
    } finally {
        & $module { param($Token, [object]$State) Exit-LocalGpoOwnershipSession -SessionToken $Token -State $State } $rootToken $runState
    }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $journal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $manifest
    $state = & $module { $script:BackupPreparationTestState }
    [pscustomobject]@{
        Run = $runResult; State = $runState; Manifest = $manifest; Journal = @($journal)
        MutationCalls = @($state.FirewallMutationCalls); StoreData = $state.FirewallStoreData
        StatusWrites = @($state.NetworkStatusWrites); LGPOCalls = @($state.LGPOCalls)
        StatusWritesUseRunState = @($state.NetworkStatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $runState) }).Count -eq 0
    }
}

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = & $loaderPath -UpstreamModulePath $upstreamRoot -RecoveryDirectory (Join-Path $temporaryRoot 'configured recovery')
try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    $windowsRoot = Join-Path $temporaryRoot 'WindowsRoot with spaces'
    $groupPolicyRoot = Join-Path $windowsRoot 'System32/GroupPolicy'
    New-Item -ItemType Directory -Path (Join-Path $groupPolicyRoot 'Machine') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $groupPolicyRoot 'User') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $groupPolicyRoot 'gpt.ini') -Value "[General]`nVersion=1" -Encoding ASCII
    [IO.File]::WriteAllBytes((Join-Path $groupPolicyRoot 'Machine/Registry.pol'), [byte[]](80, 82, 101, 103, 0, 0, 0, 0))
    $env:windir = $windowsRoot

    & $module {
        $script:BackupPreparationTestState = @{
            LGPOCalls = @()
            NativeCalls = @()
            FirewallRuleCalls = 0
            FirewallCalls = @()
            FirewallMutationCalls = @()
            FirewallMutationFailure = $null
            FirewallJournalFailEvent = $null
            FirewallStoreData = @{
                localhost = [pscustomobject]@{
                    Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Allow'; PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local' })
                    Rules = @([pscustomobject]@{ Name = 'Local-Disabled'; InstanceID = 'local-1'; DisplayName = 'Local disabled rule'; Enabled = $false; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain'; PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local' })
                }
                PersistentStore = [pscustomobject]@{
                    Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; PolicyStoreSource = 'PersistentStore'; PolicyStoreSourceType = 'Local' })
                    Rules = @([pscustomobject]@{ Name = 'Persistent-Rule'; InstanceID = 'persistent-1'; DisplayName = 'Persistent rule'; Enabled = $true; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain'; PolicyStoreSource = 'PersistentStore'; PolicyStoreSourceType = 'Local' })
                }
                ActiveStore = [pscustomobject]@{
                    Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; PolicyStoreSource = 'DomainPolicy'; PolicyStoreSourceType = 'GroupPolicy' })
                    Rules = @([pscustomobject]@{ Name = 'Effective-Rule'; InstanceID = 'active-1'; DisplayName = 'Effective rule'; Enabled = $true; Direction = 'Inbound'; Action = 'Block'; Profile = 'Domain'; PolicyStoreSource = 'DomainPolicy'; PolicyStoreSourceType = 'GroupPolicy' })
                }
            }
            FailOn = $null
            MissingOn = $null
            InvalidOn = $null
            CopyFailure = $false
            PermissionFailure = $false
            SourceInspectionFailure = $false
            InventoryFailure = $null
            OptionalDiscovery = @{ WinRM = 'Normal'; Groups = 'Normal'; Telnet = 'Captured' }
            TelnetInventoryFeatureState = 'Disabled'
            TelnetInventoryRestartRequired = $false
            TelnetInventoryFeatureExists = $true
            TelnetRuntimeState = 'Disabled'
            TelnetRuntimeRestartRequired = $false
            TelnetRuntimeFeatureExists = $true
            TelnetQueryFailure = $false
            TelnetQueryCount = 0
            TelnetChangeAfterQuery = 0
            TelnetChangeToState = $null
            TelnetDisableFailure = $false
            TelnetDisablePending = $false
            TelnetDisableCalls = @()
            TelnetRestartInitiations = 0
            StoredPolicyDefinitions = @{}
            NetworkAdapters = @()
            NetworkBindings = @{}
            NetbiosConfigurations = @()
            NetbiosReturnValues = @{}
            NetworkMutationCalls = @()
            NetworkDisableFailures = @()
            NetworkQueryFailure = $false
            NetworkAfterIntentState = $null
            NetworkJournalFailEvent = $null
            RDPRegistryValues = @{
                fDenyTSConnections = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' }
                UserAuthentication = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication'; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
            }
            RDPServiceExists = $true
            RDPServiceRuntimeState = 'Stopped'
            RDPServiceStartMode = 'Auto'
            NetworkStatusWrites = @()
        }
        $script:BackupPreparationOriginalRegistryPolicySourceState = (Get-Command Get-LocalGpoRegistryPolicySourceState -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-LocalGpoMachineRegistryPolicyDefinition -Value {
            param([string]$RegistryPath, [string]$ValueName, [string]$RegistryPolicyPath, [string]$LGPOPath)
            $identity = ($RegistryPath.ToUpperInvariant() + '|' + $ValueName.ToUpperInvariant())
            if ($script:BackupPreparationTestState.StoredPolicyDefinitions.ContainsKey($identity)) {
                return $script:BackupPreparationTestState.StoredPolicyDefinitions[$identity]
            }
            return [pscustomobject]@{ Path = $RegistryPath; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        $script:BackupPreparationOriginalRegistryValueState = (Get-Command Get-LocalGpoRegistryValueState -CommandType Function).ScriptBlock
        $script:BackupPreparationOriginalRegistryInventory = (Get-Command Get-LocalGpoRegistryInventory -CommandType Function).ScriptBlock
        $script:BackupPreparationOriginalServiceInventory = (Get-Command Get-LocalGpoServiceInventory -CommandType Function).ScriptBlock
        $script:BackupPreparationOriginalMembershipInventory = (Get-Command Get-LocalGpoMembershipInventory -CommandType Function).ScriptBlock
        $script:BackupPreparationOriginalListenerInventory = (Get-Command Get-LocalGpoWinRMListenerInventory -CommandType Function).ScriptBlock
        $script:BackupPreparationOriginalFeatureInventory = (Get-Command Get-LocalGpoOptionalFeatureInventory -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicySourceState -Value {
            param([string]$Path)
            if ($script:BackupPreparationTestState.SourceInspectionFailure) {
                throw 'mock registry policy source provider access failure'
            }
            & $script:BackupPreparationOriginalRegistryPolicySourceState -Path $Path
        }
        Set-Item -Path Function:script:Set-LocalGpoRecoveryDirectoryPermissions -Value {
            param([string]$Path)
            if ($script:BackupPreparationTestState.PermissionFailure) { throw 'mock recovery ACL failure' }
            [pscustomobject]@{ Status = 'Protected'; Principals = @('S-1-5-18', 'S-1-5-32-544') }
        }
        Set-Item -Path Function:script:Get-LocalGpoMachineIdentity -Value {
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Identity') { throw 'mock machine identity failure' }
            [pscustomobject]@{
                ComputerName = 'LAB-WIN01'; Domain = 'LAB'; PartOfDomain = $true; DomainRole = 3
                MachineGuid = '11111111-2222-3333-4444-555555555555'
                OSCaption = 'Microsoft Windows Server 2022 Datacenter'; OSVersion = '10.0.20348'
                OSBuildNumber = '20348'; Architecture = '64-bit'
            }
        }
        Set-Item -Path Function:script:Get-NetAdapter -Value {
            [CmdletBinding()] param()
            if ($script:BackupPreparationTestState.NetworkQueryFailure) { throw 'mock adapter enumeration failure' }
            @($script:BackupPreparationTestState.NetworkAdapters)
        }
        Set-Item -Path Function:script:Get-NetAdapterBinding -Value {
            [CmdletBinding()] param([string]$Name, [string]$ComponentID)
            $adapter = @($script:BackupPreparationTestState.NetworkAdapters | Where-Object Name -eq $Name | Select-Object -First 1)
            if ($adapter.Count -eq 0) { return }
            $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $adapter[0].InterfaceGuid
            if (-not $script:BackupPreparationTestState.NetworkBindings.ContainsKey($identity)) { return }
            [pscustomobject]@{ Name = $Name; ComponentID = $ComponentID; Enabled = [bool]$script:BackupPreparationTestState.NetworkBindings[$identity].Enabled }
        }
        Set-Item -Path Function:script:Disable-NetAdapterBinding -Value {
            [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Name, [string]$ComponentID)
            $adapter = @($script:BackupPreparationTestState.NetworkAdapters | Where-Object Name -eq $Name | Select-Object -First 1)
            if ($adapter.Count -eq 0) { throw 'mock adapter disappeared' }
            $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $adapter[0].InterfaceGuid
            if ($identity -in $script:BackupPreparationTestState.NetworkDisableFailures) { throw "mock IPv6 disable failure for $identity" }
            if ($ComponentID -cne 'ms_tcpip6') { throw "unexpected binding component $ComponentID" }
            $script:BackupPreparationTestState.NetworkBindings[$identity].Enabled = $false
            $script:BackupPreparationTestState.NetworkMutationCalls += ,([pscustomobject]@{ Kind = 'IPv6'; AdapterIdentity = $identity; Name = $Name; ComponentID = $ComponentID })
        }
        Set-Item -Path Function:script:Get-WmiObject -Value {
            [CmdletBinding()] param([string]$Class, [string]$Filter)
            if ($Class -cne 'Win32_NetworkAdapterConfiguration' -or $Filter -cne 'IPEnabled=True') { throw 'unexpected WMI query' }
            foreach ($configuration in @($script:BackupPreparationTestState.NetbiosConfigurations | Where-Object { $_.IPEnabled })) {
                $record = [pscustomobject]@{
                    SettingID = [string]$configuration.SettingID
                    Index = [int]$configuration.Index
                    Description = [string]$configuration.Description
                    IPEnabled = [bool]$configuration.IPEnabled
                    TcpipNetbiosOptions = [int]$configuration.TcpipNetbiosOptions
                }
                Add-Member -InputObject $record -MemberType ScriptMethod -Name SetTcpipNetbios -Value {
                    param([int]$Value)
                    $identity = ConvertTo-LocalGpoStableAdapterIdentity -Value $this.SettingID
                    $target = @($script:BackupPreparationTestState.NetbiosConfigurations | Where-Object {
                        (ConvertTo-LocalGpoStableAdapterIdentity -Value $_.SettingID) -ceq $identity
                    } | Select-Object -First 1)
                    if ($target.Count -eq 0) { return [pscustomobject]@{ ReturnValue = 64 } }
                    $returnValue = if ($script:BackupPreparationTestState.NetbiosReturnValues.ContainsKey($identity)) { [int]$script:BackupPreparationTestState.NetbiosReturnValues[$identity] } else { 0 }
                    if ($returnValue -in @(0, 1)) { $target[0].TcpipNetbiosOptions = $Value }
                    $script:BackupPreparationTestState.NetworkMutationCalls += ,([pscustomobject]@{ Kind = 'NetBIOS'; AdapterIdentity = $identity; Value = $Value; ReturnValue = $returnValue })
                    [pscustomobject]@{ ReturnValue = $returnValue }
                }
                $record
            }
        }
        $script:BackupPreparationOriginalOwnershipJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
            param($Manifest, $Record)
            if ([string]$Record.Event -eq [string]$script:BackupPreparationTestState.NetworkJournalFailEvent) {
                throw "simulated network journal failure at $($Record.Event)"
            }
            $firewallRecordEntryId = if ($null -ne $Record.PSObject.Properties['Entry']) { [string]$Record.Entry.EntryId } else { [string]$Record.EntryId }
            if ([string]$Record.Event -eq [string]$script:BackupPreparationTestState.FirewallJournalFailEvent -and
                ([string]::IsNullOrWhiteSpace([string]$script:BackupPreparationTestState.FirewallJournalFailEntryId) -or
                    $firewallRecordEntryId -ceq [string]$script:BackupPreparationTestState.FirewallJournalFailEntryId)) {
                throw "simulated firewall journal failure at $($Record.Event)"
            }
            & $script:BackupPreparationOriginalOwnershipJournalWriter $Manifest $Record
            if ([string]$Record.Event -eq 'Intent' -and $null -ne $script:BackupPreparationTestState.NetworkAfterIntentState) {
                $replacement = $script:BackupPreparationTestState.NetworkAfterIntentState
                $script:BackupPreparationTestState.NetworkAfterIntentState = $null
                $script:BackupPreparationTestState.NetworkAdapters = @($replacement.Adapters)
                $script:BackupPreparationTestState.NetworkBindings = @{}
                foreach ($identity in $replacement.Bindings.Keys) {
                    $script:BackupPreparationTestState.NetworkBindings[$identity] = [pscustomobject]@{ Enabled = [bool]$replacement.Bindings[$identity] }
                }
                $script:BackupPreparationTestState.NetbiosConfigurations = @($replacement.Configurations)
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoPolicyInventory -Value {
            param([bool]$FirewallChangesSelected)
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Policy') { throw 'mock policy inventory failure' }
            [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                ExecutionPolicyScopes = @([pscustomobject]@{ Scope = 'LocalMachine'; ExecutionPolicy = 'RemoteSigned' })
                FirewallChangesSelected = $FirewallChangesSelected
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryInventory -Value {
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Registry') { throw 'mock registry inventory failure' }
            $rdpDirectValues = @(
                $script:BackupPreparationTestState.RDPRegistryValues['fDenyTSConnections']
                $script:BackupPreparationTestState.RDPRegistryValues['UserAuthentication']
            )
            [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                Values = @(
                    [pscustomobject]@{ Path = 'HKLM:\Test'; Name = 'Value'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' },
                    [pscustomobject]@{ Path = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'; Name = 'ExecutionPolicy'; KeyPresent = $true; Present = $true; Type = 'String'; Value = 'AllSigned'; Status = 'Captured' },
                    $rdpDirectValues
                )
                PolicyPathValues = @(
                    [pscustomobject]@{ Channel = 'RDP'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' },
                    [pscustomobject]@{ Channel = 'RDP'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' },
                    [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv4Filter'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' },
                    [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv6Filter'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
                )
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoServiceInventory -Value {
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Services') { throw 'mock service inventory failure' }
            [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Services = @(
                [pscustomobject]@{ Name = 'WinRM'; Status = 'Captured'; Runtime = [pscustomobject]@{ State = 'Running' } },
                [pscustomobject]@{
                    Name = 'RemoteRegistry'; Status = 'Captured'; Runtime = [pscustomobject]@{ State = 'Stopped' }
                    Configuration = [pscustomobject]@{
                        StartMode = 'Auto'; DelayedAutoStart = $null; DelayedAutoStartKeyPresent = $true
                        DelayedAutoStartPresent = $false; DelayedAutoStartType = $null; DelayedAutoStartStatus = 'Absent'
                    }
                },
                [pscustomobject]@{
                    Name = 'TermService'
                    Status = if ($script:BackupPreparationTestState.RDPServiceExists) { 'Captured' } else { 'Absent' }
                    Runtime = if ($script:BackupPreparationTestState.RDPServiceExists) { [pscustomobject]@{ State = [string]$script:BackupPreparationTestState.RDPServiceRuntimeState } } else { $null }
                    Configuration = if ($script:BackupPreparationTestState.RDPServiceExists) { [pscustomobject]@{ StartMode = [string]$script:BackupPreparationTestState.RDPServiceStartMode } } else { $null }
                    SecurityDescriptor = $null
                },
                [pscustomobject]@{ Name = 'sshd'; Status = 'Absent'; Runtime = $null },
                [pscustomobject]@{ Name = 'TlntSvr'; Status = 'Absent'; Runtime = $null },
                [pscustomobject]@{ Name = 'LanmanServer'; Status = 'Captured'; Runtime = [pscustomobject]@{ State = 'Running' } }
            ) }
        }
        Set-Item -Path Function:script:Get-LocalGpoMembershipInventory -Value {
            param($ChannelSelections)
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Memberships') { throw 'mock membership inventory failure' }
            $groupDiscoveryStatus = [string]$script:BackupPreparationTestState.OptionalDiscovery.Groups
            $groups = @(
                [pscustomobject]@{ Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null },
                [pscustomobject]@{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP'; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null },
                [pscustomobject]@{ Name = 'Remote Management Users'; SID = 'S-1-5-32-580'; Channel = 'WinRM'; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null }
            )
            foreach ($group in $groups) {
                $channelSelection = if ($group.Channel) { $ChannelSelections.($group.Channel) } else { $null }
                if ($groupDiscoveryStatus -eq 'Unavailable' -and -not ($group.Channel -and $channelSelection -eq 'Preserved')) {
                    $group.Status = 'Unavailable'; $group.MemberCount = $null; $group.Reason = 'group discovery unavailable in test'
                } elseif ($group.Channel -and $channelSelection -eq 'Preserved') {
                    $group.Status = 'Preserved'; $group.MemberCount = $null; $group.Reason = 'preserved in test'
                }
            }
            [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Groups = $groups }
        }
        Set-Item -Path Function:script:Get-LocalGpoWinRMListenerInventory -Value {
            param([string]$ChannelSelection, $ServiceInventory)
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'WinRM') { throw 'mock WinRM inventory failure' }
            if ($ChannelSelection -eq 'Preserved') {
                return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); ChannelSelectionAtCapture = $ChannelSelection; Status = 'Preserved'; ListenerCount = $null; Listeners = @(); Reason = 'preserved in test' }
            }
            if ($script:BackupPreparationTestState.OptionalDiscovery.WinRM -eq 'Unavailable') {
                return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); ChannelSelectionAtCapture = $ChannelSelection; Status = 'Unavailable'; ListenerCount = $null; Listeners = @(); Reason = 'WSMan provider unavailable in test' }
            }
            [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); ChannelSelectionAtCapture = $ChannelSelection; Status = 'Absent'; ListenerCount = 0; Listeners = @(); Reason = $null }
        }
        Set-Item -Path Function:script:Get-LocalGpoOptionalFeatureInventory -Value {
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'Features') { throw 'mock feature inventory failure' }
            if ($script:BackupPreparationTestState.OptionalDiscovery.Telnet -eq 'Unavailable') {
                return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Features = @([pscustomobject]@{ Name = 'TelnetClient'; Status = 'Unavailable'; State = $null; RestartRequired = $null; Reason = 'Telnet discovery unavailable in test' }) }
            }
            if (-not [bool]$script:BackupPreparationTestState.TelnetInventoryFeatureExists) {
                return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Features = @([pscustomobject]@{ Name = 'TelnetClient'; Status = 'Absent'; State = $null; RestartRequired = $null; Reason = 'The TelnetClient optional feature was not present in the online image.' }) }
            }
            [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Features = @([pscustomobject]@{ Name = 'TelnetClient'; Status = 'Captured'; State = [string]$script:BackupPreparationTestState.TelnetInventoryFeatureState; RestartRequired = [bool]$script:BackupPreparationTestState.TelnetInventoryRestartRequired; Reason = $null }) }
        }
        Set-Item -Path Function:script:Get-NetFirewallProfile -Value {
            param([string]$PolicyStore)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'Profile'; PolicyStore = $PolicyStore })
            if ($script:BackupPreparationTestState.InventoryFailure -eq ('FirewallProfile:' + $PolicyStore)) { throw "mock firewall profile inventory failure for $PolicyStore" }
            @($script:BackupPreparationTestState.FirewallStoreData[$PolicyStore].Profiles)
        }
        Set-Item -Path Function:script:Set-NetFirewallProfile -Value {
            param([string]$PolicyStore, [string]$Profile, [bool]$Enabled, [string]$DefaultInboundAction, [string]$DefaultOutboundAction)
            $script:BackupPreparationTestState.FirewallMutationCalls += ,([pscustomobject]@{
                Kind = 'Profile'; PolicyStore = $PolicyStore; Profile = $Profile
                Enabled = $Enabled; DefaultInboundAction = $DefaultInboundAction; DefaultOutboundAction = $DefaultOutboundAction
            })
            if ($script:BackupPreparationTestState.FirewallMutationFailure -eq ('Profile:' + $Profile)) { throw "mock firewall profile failure for $Profile" }
            $target = @($script:BackupPreparationTestState.FirewallStoreData[$PolicyStore].Profiles | Where-Object Name -eq $Profile)
            foreach ($profileTarget in $target) {
                $profileTarget.Enabled = $Enabled
                $profileTarget.DefaultInboundAction = $DefaultInboundAction
                $profileTarget.DefaultOutboundAction = $DefaultOutboundAction
            }
        }
        Set-Item -Path Function:script:Get-NetFirewallRule -Value {
            param([string]$PolicyStore, [string]$Name, [string]$Direction, [string]$Action, [bool]$Enabled)
            $script:BackupPreparationTestState.FirewallRuleCalls++
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'Rule'; PolicyStore = $PolicyStore })
            if ($script:BackupPreparationTestState.InventoryFailure -eq ('FirewallRules:' + $PolicyStore)) { throw "mock firewall rule inventory failure for $PolicyStore" }
            $selectedRules = @($script:BackupPreparationTestState.FirewallStoreData[$PolicyStore].Rules)
            if (-not [string]::IsNullOrWhiteSpace($Name)) {
                $selectedRules = @($selectedRules | Where-Object { [System.Management.Automation.WildcardPattern]::new($Name).IsMatch([string]$_.Name) })
            }
            if (-not [string]::IsNullOrWhiteSpace($Direction)) { $selectedRules = @($selectedRules | Where-Object Direction -eq $Direction) }
            if (-not [string]::IsNullOrWhiteSpace($Action)) { $selectedRules = @($selectedRules | Where-Object Action -eq $Action) }
            if ($PSBoundParameters.ContainsKey('Enabled')) { $selectedRules = @($selectedRules | Where-Object { [bool]$_.Enabled -eq $Enabled }) }
            $selectedRules
        }
        Set-Item -Path Function:script:Set-NetFirewallRule -Value {
            param([string]$PolicyStore, [string]$Name, [bool]$Enabled, [string]$Direction, [string]$Action, $InputObject)
            $targetName = if ($null -ne $InputObject) { [string]$InputObject.Name } else { [string]$Name }
            $targetInstanceId = if ($null -ne $InputObject) { [string]$InputObject.InstanceID } else { '' }
            $targetStore = if ($null -ne $InputObject) { [string]$InputObject.PolicyStoreSource } else { [string]$PolicyStore }
            $script:BackupPreparationTestState.FirewallMutationCalls += ,([pscustomobject]@{
                Kind = 'Rule'; PolicyStore = $targetStore; Name = $targetName; InstanceID = $targetInstanceId
                Selector = if ($null -ne $InputObject) { 'InputObject' } else { 'Name' }
                Enabled = $Enabled; Direction = $Direction; Action = $Action
            })
            $exactName = $targetName
            if ($exactName -match '^\[(.*)\]$') { $exactName = $Matches[1] }
            if ($script:BackupPreparationTestState.FirewallMutationFailure -eq ('Rule:' + $exactName)) { throw "mock firewall rule failure for $exactName" }
            $targets = @($script:BackupPreparationTestState.FirewallStoreData[$targetStore].Rules | Where-Object {
                [string]::Equals([string]$_.Name, $exactName, [StringComparison]::OrdinalIgnoreCase) -and
                ($null -eq $InputObject -or [string]::Equals([string]$_.InstanceID, $targetInstanceId, [StringComparison]::OrdinalIgnoreCase))
            })
            foreach ($ruleTarget in $targets) {
                if ($PSBoundParameters.ContainsKey('Enabled')) { $ruleTarget.Enabled = $Enabled }
                if (-not [string]::IsNullOrWhiteSpace($Direction)) { $ruleTarget.Direction = $Direction }
                if (-not [string]::IsNullOrWhiteSpace($Action)) { $ruleTarget.Action = $Action }
            }
        }
        Set-Item -Path Function:script:New-NetFirewallRule -Value {
            [CmdletBinding()]
            param(
                [string]$PolicyStore, [string]$Name, [string]$DisplayName, [string]$Group, [string]$Description,
                [string]$Direction, [string]$Action, [bool]$Enabled, [object]$Profile, [object]$Platform,
                [object]$LocalAddress, [object]$RemoteAddress, [object]$LocalPort, [object]$RemotePort,
                [string]$Protocol, [string]$Program, [string]$Package, [string]$Service,
                [object]$InterfaceType, [object]$InterfaceAlias, [string]$Authentication, [string]$Encryption,
                [object]$OverrideBlockRules, [string]$LocalUser, [string]$RemoteUser, [string]$RemoteMachine,
                [string]$EdgeTraversalPolicy, [bool]$LooseSourceMapping, [bool]$LocalOnlyMapping,
                [string]$Owner, [string]$PolicyAppId, [object]$IcmpType, [object]$DynamicTarget
            )
            $script:BackupPreparationTestState.FirewallMutationCalls += ,([pscustomobject]@{
                Kind = 'NewRule'; PolicyStore = $PolicyStore; Name = $Name; DisplayName = $DisplayName; Group = $Group; Description = $Description
                Direction = $Direction; LocalPort = @($LocalPort); RemotePort = @($RemotePort); Action = $Action; Protocol = $Protocol; Enabled = $Enabled
                Profile = $Profile; Platform = $Platform; LocalAddress = @($LocalAddress); RemoteAddress = @($RemoteAddress)
                Program = $Program; Package = $Package; Service = $Service; InterfaceType = @($InterfaceType); InterfaceAlias = @($InterfaceAlias)
                Authentication = $Authentication; Encryption = $Encryption; OverrideBlockRules = $OverrideBlockRules
                LocalUser = $LocalUser; RemoteUser = $RemoteUser; RemoteMachine = $RemoteMachine
                EdgeTraversalPolicy = $EdgeTraversalPolicy; LooseSourceMapping = $LooseSourceMapping; LocalOnlyMapping = $LocalOnlyMapping
                Owner = $Owner; PolicyAppId = $PolicyAppId; IcmpType = $IcmpType; DynamicTarget = $DynamicTarget
            })
            if ($script:BackupPreparationTestState.FirewallMutationFailure -eq ('NewRule:' + $Name)) { throw "mock firewall new-rule failure for $Name" }
            $newRule = [pscustomobject]@{
                Name = $Name; InstanceID = [guid]::NewGuid().ToString('D'); DisplayName = $DisplayName; Enabled = $Enabled
                Direction = $Direction; Action = $Action; Profile = $Profile; Platform = $Platform; Description = $Description; Group = $Group
                EdgeTraversalPolicy = $EdgeTraversalPolicy; LooseSourceMapping = $LooseSourceMapping; LocalOnlyMapping = $LocalOnlyMapping
                PolicyStoreSource = $PolicyStore; PolicyStoreSourceType = 'Local'
                PortFilter = @([pscustomobject]@{ Protocol = $Protocol; LocalPort = @($LocalPort); RemotePort = @($RemotePort); IcmpType = $IcmpType; DynamicTarget = $DynamicTarget })
                AddressFilter = @([pscustomobject]@{ LocalAddress = @($LocalAddress); RemoteAddress = @($RemoteAddress) })
                ApplicationFilter = @([pscustomobject]@{ Program = $Program; Package = $Package; PolicyAppId = $PolicyAppId })
                ServiceFilter = @([pscustomobject]@{ Service = $Service })
                InterfaceTypeFilter = @([pscustomobject]@{ InterfaceType = @($InterfaceType) })
                InterfaceFilter = @([pscustomobject]@{ InterfaceAlias = @($InterfaceAlias) })
                SecurityFilter = @([pscustomobject]@{ Authentication = $Authentication; Encryption = $Encryption; OverrideBlockRules = $OverrideBlockRules; LocalUser = $LocalUser; RemoteUser = $RemoteUser; RemoteMachine = $RemoteMachine })
            }
            $script:BackupPreparationTestState.FirewallStoreData[$PolicyStore].Rules += ,$newRule
            $newRule
        }
        Set-Item -Path Function:script:Remove-NetFirewallRule -Value {
            param([string]$PolicyStore, [string]$Name, $InputObject)
            $targetName = if ($null -ne $InputObject) { [string]$InputObject.Name } else { [string]$Name }
            $targetInstanceId = if ($null -ne $InputObject) { [string]$InputObject.InstanceID } else { '' }
            $targetStore = if ($null -ne $InputObject) { [string]$InputObject.PolicyStoreSource } else { [string]$PolicyStore }
            $script:BackupPreparationTestState.FirewallMutationCalls += ,([pscustomobject]@{
                Kind = 'RemoveRule'; PolicyStore = $targetStore; Name = $targetName; InstanceID = $targetInstanceId
                Selector = if ($null -ne $InputObject) { 'InputObject' } else { 'Name' }
            })
            if ($script:BackupPreparationTestState.FirewallMutationFailure -eq ('RemoveRule:' + $targetName)) {
                throw "mock firewall removal failure for $targetName"
            }
            $script:BackupPreparationTestState.FirewallStoreData[$targetStore].Rules = @(
                $script:BackupPreparationTestState.FirewallStoreData[$targetStore].Rules | Where-Object {
                    -not ([string]::Equals([string]$_.Name, $targetName, [StringComparison]::OrdinalIgnoreCase) -and
                        ($null -eq $InputObject -or [string]::Equals([string]$_.InstanceID, $targetInstanceId, [StringComparison]::OrdinalIgnoreCase)))
                }
            )
        }
        Set-Item -Path Function:script:Get-NetFirewallPortFilter -Value {
            [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$AssociatedNetFirewallRule)
            process {
                $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'PortFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
                if ($null -ne $AssociatedNetFirewallRule.PortFilter) { return @($AssociatedNetFirewallRule.PortFilter) }
                [pscustomobject]@{ Protocol = 'TCP'; LocalPort = '445'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' }
            }
        }
        Set-Item -Path Function:script:Set-NetFirewallPortFilter -Value {
            [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [string]$Protocol, [string]$LocalPort)
            process {
                $ruleForPortFilter = $InputObject.AssociatedNetFirewallRule
                if ($null -ne $ruleForPortFilter) {
                    $ruleForPortFilter.PortFilter = @([pscustomobject]@{ Protocol = $Protocol; LocalPort = $LocalPort; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
                }
            }
        }
        Set-Item -Path Function:script:Get-NetFirewallAddressFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'AddressFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($null -ne $AssociatedNetFirewallRule.AddressFilter) { return @($AssociatedNetFirewallRule.AddressFilter) }
            [pscustomobject]@{ LocalAddress = 'Any'; RemoteAddress = '10.0.0.0/8' }
        }
        Set-Item -Path Function:script:Get-NetFirewallApplicationFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'ApplicationFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($null -ne $AssociatedNetFirewallRule.ApplicationFilter) { return @($AssociatedNetFirewallRule.ApplicationFilter) }
            [pscustomobject]@{ Program = 'System'; Package = 'Any' }
        }
        Set-Item -Path Function:script:Get-NetFirewallServiceFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'ServiceFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($null -ne $AssociatedNetFirewallRule.ServiceFilter) { return @($AssociatedNetFirewallRule.ServiceFilter) }
            [pscustomobject]@{ Service = 'LanmanServer' }
        }
        Set-Item -Path Function:script:Get-NetFirewallInterfaceTypeFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'InterfaceTypeFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($null -ne $AssociatedNetFirewallRule.InterfaceTypeFilter) { return @($AssociatedNetFirewallRule.InterfaceTypeFilter) }
            [pscustomobject]@{ InterfaceType = 'Any' }
        }
        Set-Item -Path Function:script:Get-NetFirewallInterfaceFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'InterfaceFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($script:BackupPreparationTestState.InventoryFailure -eq 'FirewallInterfaceFilter') { throw 'mock firewall interface-filter inventory failure' }
            if ($null -ne $AssociatedNetFirewallRule.InterfaceFilter) { return @($AssociatedNetFirewallRule.InterfaceFilter) }
            $interfaceAlias = if ($AssociatedNetFirewallRule.Name -eq 'Local-Disabled') { @('Ethernet', 'Wi-Fi') } else { @('Any') }
            [pscustomobject]@{ InterfaceAlias = $interfaceAlias }
        }
        Set-Item -Path Function:script:Get-NetFirewallSecurityFilter -Value {
            param($AssociatedNetFirewallRule)
            $script:BackupPreparationTestState.FirewallCalls += ,([pscustomobject]@{ Kind = 'SecurityFilter'; PolicyStore = $AssociatedNetFirewallRule.PolicyStoreSource })
            if ($null -ne $AssociatedNetFirewallRule.SecurityFilter) { return @($AssociatedNetFirewallRule.SecurityFilter) }
            [pscustomobject]@{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any' }
        }
        Set-Item -Path Function:script:Copy-LocalGpoPolicyFile -Value {
            param([string]$Source, [string]$Destination)
            if ($script:BackupPreparationTestState.CopyFailure) { throw 'mock policy copy failure' }
            Copy-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
        }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:BackupPreparationTestState.LGPOCalls += ,([pscustomobject]@{ ExecutablePath = $ExecutablePath; Arguments = @($ArgumentList) })
            if ($script:BackupPreparationTestState.FailOn -eq 'LGPO.exe') { throw 'mock LGPO.exe failure' }
            $backupRoot = $ArgumentList[1]
            $backupFolder = Join-Path $backupRoot '{00000000-0000-0000-0000-000000000001}'
            New-Item -ItemType Directory -Path $backupFolder -Force | Out-Null
            if ($script:BackupPreparationTestState.MissingOn -eq 'LGPO.exe') { return [pscustomobject]@{ ExitCode = 0; Output = 'backup complete' } }
            $xml = if ($script:BackupPreparationTestState.InvalidOn -eq 'LGPO.exe') { '<Backup' } else { '<Backup />' }
            Set-Content -LiteralPath (Join-Path $backupFolder 'Backup.xml') -Value $xml -Encoding ASCII
            [pscustomobject]@{ ExitCode = 0; Output = 'backup complete' }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBackupNativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:BackupPreparationTestState.NativeCalls += ,([pscustomobject]@{ ExecutablePath = $ExecutablePath; Arguments = @($ArgumentList) })
            if ($script:BackupPreparationTestState.FailOn -eq $ExecutablePath) { throw "mock $ExecutablePath failure" }
            if ($script:BackupPreparationTestState.MissingOn -eq $ExecutablePath) { return [pscustomobject]@{ ExitCode = 0; Output = 'export complete' } }

            switch ($ExecutablePath) {
                'secedit.exe' {
                    $destination = $ArgumentList[2]
                    $content = if ($script:BackupPreparationTestState.InvalidOn -eq $ExecutablePath) { 'invalid security settings' } else { "[Version]`nsignature=`"`$CHICAGO`$`"`n[System Access]" }
                    Set-Content -LiteralPath $destination -Value $content -Encoding ASCII
                }
                'auditpol.exe' {
                    $destination = $ArgumentList[1].Substring(6)
                    $content = if ($script:BackupPreparationTestState.InvalidOn -eq $ExecutablePath) { 'invalid audit content' } else { "Machine Name,Policy Target,Subcategory`nLAB-WIN01,Computer,Logon" }
                    Set-Content -LiteralPath $destination -Value $content -Encoding ASCII
                }
                'netsh.exe' {
                    $destination = $ArgumentList[-1]
                    if ($script:BackupPreparationTestState.InvalidOn -eq $ExecutablePath) { [IO.File]::WriteAllBytes($destination, [byte[]]@()) }
                    else { [IO.File]::WriteAllBytes($destination, [byte[]](1, 2, 3, 4, 5)) }
                }
            }
            [pscustomobject]@{ ExitCode = 0; Output = 'export complete' }
        }
    }

    if ($SplunkOnly) {
        . (Join-Path $PSScriptRoot 'SplunkIntegration.Tests.ps1')
        Write-Output 'PASS: package-owned Splunk installation intent, outcomes, aliases, child invocation, and journal-failure handling'
        return
    }

    if ($OwnershipHistoryOnly) {
        & $module {
            $script:BackupPreparationOriginalNetworkStatusWriter = (Get-Command Write-Status -CommandType Function).ScriptBlock
            Set-Item -Path Function:script:Write-Status -Value {
                param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
                $script:BackupPreparationTestState.NetworkStatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; State = $State })
            }
            Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Initialize-System -Value { }
            Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) }
        }
        . (Join-Path $PSScriptRoot 'OwnershipHistory.Tests.ps1')
        Invoke-OwnershipHistoryRegressionTests -Module $module -TemporaryRoot $temporaryRoot
        return
    }

    if ($RpcFirewallOnly) {
        & $module {
            $script:BackupPreparationOriginalNetworkStatusWriter = (Get-Command Write-Status -CommandType Function).ScriptBlock
            Set-Item -Path Function:script:Write-Status -Value {
                param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
                $script:BackupPreparationTestState.NetworkStatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; LogOnly = [bool]$LogOnly; State = $State })
            }
            Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) }
        }
        . (Join-Path $PSScriptRoot 'RpcFirewall.Tests.ps1')
        Write-Output 'PASS: dynamic RPC firewall discovery, transformation, ownership, and rerun scenarios'
        return
    }

    if ($RemoteManagementOnly -or $RemoteManagementTimeoutOnly -or $TelnetOnly) {
        & $module {
            Set-Item -Path Function:script:Write-Status -Value {
                param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
                $script:BackupPreparationTestState.RemoteStatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; Tag = [string]$Tag; State = $State })
            }
            Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) }
        }
        . (Join-Path $PSScriptRoot 'RemoteManagement.Tests.ps1')
        if ($RemoteManagementTimeoutOnly) {
            Write-Output 'PASS: bounded WinRM service stop timeout is journaled without startup disablement'
        } elseif ($TelnetOnly) {
            Write-Output 'PASS: owned TelnetClient disable, staged prior-state capture, no-restart outcomes, failure isolation, and journal replay'
        } else {
            Write-Output 'PASS: owned RDP/WinRM teardown and independent RemoteRegistry/sshd service actions with preservation, prior-state, delayed-start, bounded-stop, partial, and journal-fault coverage'
        }
        return
    }

    $recoveryConfig = & $module { $script:ConfiguredRecoveryDirectory }
    Assert-True ([IO.Path]::GetFullPath($recoveryConfig) -eq [IO.Path]::GetFullPath((Join-Path $temporaryRoot 'configured recovery'))) 'loader recovery configuration is visible to backup path generation'

    $livePolicyPathInventory = & $module {
        $script:BackupPreparationTestState.RegistryInventoryReads = @()
        $registryInventoryMock = (Get-Command Get-LocalGpoRegistryInventory -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-LocalGpoRegistryInventory -Value $script:BackupPreparationOriginalRegistryInventory
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $script:BackupPreparationTestState.RegistryInventoryReads += ,([pscustomobject]@{ Path = $Path; Name = $Name })
            $present = $Path -like '*\Policies\*' -and $Name -in @('fDenyTSConnections', 'AllowAutoConfig')
            [pscustomobject]@{
                Path = $Path; Name = $Name; KeyPresent = $present; Present = $present
                Type = if ($present) { 'DWord' } else { $null }
                Value = if ($present) { 1 } else { $null }
                Status = if ($present) { 'Captured' } else { 'Absent' }
            }
        }
        $inventory = Get-LocalGpoRegistryInventory
        $reads = $script:BackupPreparationTestState.RegistryInventoryReads
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value $script:BackupPreparationOriginalRegistryValueState
        Set-Item -Path Function:script:Get-LocalGpoRegistryInventory -Value $registryInventoryMock
        [pscustomobject]@{ Inventory = $inventory; Reads = $reads }
    }
    $expectedPolicyPathNames = @('fDenyTSConnections', 'UserAuthentication', 'AllowAutoConfig', 'IPv4Filter', 'IPv6Filter')
    Assert-True ($livePolicyPathInventory.Inventory.PolicyPathValues.Count -eq 5 -and
        @($livePolicyPathInventory.Inventory.PolicyPathValues | Where-Object { $_.Status -eq 'Absent' }).Count -eq 3) 'live policy inventory records present and absent RDP/WinRM policy-path values'
    Assert-True (@($livePolicyPathInventory.Inventory.PolicyPathValues | ForEach-Object Name | Sort-Object) -join ',' -eq (@($expectedPolicyPathNames | Sort-Object) -join ',')) 'live policy inventory includes both RDP values and all WinRM service policy values'
    $policyPathReadCount = @($livePolicyPathInventory.Reads | Where-Object { $_.Path -like '*\Policies\*' }).Count
    Assert-True ($policyPathReadCount -eq 5) ("live policy-path values are read directly from their machine policy registry locations (count={0}; reads={1})" -f $policyPathReadCount, $livePolicyPathInventory.Reads.Count)
    $livePolicyInventoryPath = Join-Path $temporaryRoot 'live-policy-path-inventory.json'
    Set-Content -LiteralPath $livePolicyInventoryPath -Value ($livePolicyPathInventory.Inventory | ConvertTo-Json -Depth 12) -Encoding UTF8
    & $module { param([string]$Path) Assert-LocalGpoRegistryInventoryContent -Path $Path } $livePolicyInventoryPath

    $serviceInventoryWithDelayedStart = & $module {
        $script:BackupPreparationTestState.DelayedAutoStartRegistryReads = @()
        Set-Item -Path Function:script:Get-CimInstance -Value {
            [CmdletBinding()]
            param([string]$ClassName, [string]$Filter)
            $serviceName = [regex]::Match($Filter, "Name='([^']+)'").Groups[1].Value
            [pscustomobject]@{
                Name = $serviceName; DisplayName = $serviceName; StartMode = 'Auto'
                StartName = 'LocalSystem'; PathName = 'C:\\Windows\\System32\\svchost.exe'
                ServiceType = 'Share Process'; State = 'Stopped'; ProcessId = 0; ExitCode = 0
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $script:BackupPreparationTestState.DelayedAutoStartRegistryReads += ,([pscustomobject]@{ Path = $Path; Name = $Name })
            if ($Name -eq 'DelayedAutoStart' -and $Path -match 'Services\\([^\\]+)$') {
                $serviceName = $Matches[1]
                if ($serviceName -eq 'WinRM') {
                    return [pscustomobject]@{ Present = $true; Value = 1; Type = 'DWord'; Status = 'Captured' }
                }
                if ($serviceName -eq 'RemoteRegistry') {
                    return [pscustomobject]@{ Present = $true; Value = 0; Type = 'DWord'; Status = 'Captured' }
                }
                return [pscustomobject]@{ Present = $false; Value = $null; Type = $null; Status = 'Absent' }
            }
            & $script:BackupPreparationOriginalRegistryValueState -Path $Path -Name $Name
        }
        & $script:BackupPreparationOriginalServiceInventory
    }
    $winRMService = @($serviceInventoryWithDelayedStart.Services | Where-Object Name -eq 'WinRM')[0]
    $remoteRegistryService = @($serviceInventoryWithDelayedStart.Services | Where-Object Name -eq 'RemoteRegistry')[0]
    $sshService = @($serviceInventoryWithDelayedStart.Services | Where-Object Name -eq 'sshd')[0]
    Assert-True ($winRMService.Configuration.DelayedAutoStart -eq 1 -and $winRMService.Configuration.DelayedAutoStartPresent -and $winRMService.Configuration.DelayedAutoStartType -eq 'DWord') 'service inventory captures delayed automatic startup from the registry DWORD'
    Assert-True ($remoteRegistryService.Configuration.DelayedAutoStart -eq 0 -and $remoteRegistryService.Configuration.DelayedAutoStartPresent) 'service inventory preserves an explicit normal automatic-start value'
    Assert-True ($sshService.Configuration.DelayedAutoStartStatus -eq 'Absent' -and -not $sshService.Configuration.DelayedAutoStartPresent) 'service inventory records an absent delayed-start value explicitly'
    $delayedAutoStartReads = & $module { $script:BackupPreparationTestState.DelayedAutoStartRegistryReads }
    Assert-True ($delayedAutoStartReads.Count -eq 6 -and @($delayedAutoStartReads | Where-Object { $_.Name -ne 'DelayedAutoStart' -or $_.Path -notmatch 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' }).Count -eq 0) 'each inventoried service reads DelayedAutoStart from its own service registry key'

    $optionalInventoryStates = & $module {
        $originalRegistryValueState = $script:BackupPreparationOriginalRegistryValueState
        $originalMembershipInventory = $script:BackupPreparationOriginalMembershipInventory
        $originalListenerInventory = $script:BackupPreparationOriginalListenerInventory
        $originalFeatureInventory = $script:BackupPreparationOriginalFeatureInventory
        $testMembershipInventory = (Get-Command Get-LocalGpoMembershipInventory -CommandType Function).ScriptBlock
        $testListenerInventory = (Get-Command Get-LocalGpoWinRMListenerInventory -CommandType Function).ScriptBlock
        $testFeatureInventory = (Get-Command Get-LocalGpoOptionalFeatureInventory -CommandType Function).ScriptBlock
        $originalAvailableCommands = (Get-Command Get-LocalGpoAvailableCommandNames -CommandType Function).ScriptBlock
        $result = [ordered]@{}
        try {
            $script:BackupPreparationServiceStartCalls = 0
            Set-Item -Path Function:script:Get-CimInstance -Value {
                [CmdletBinding()]
                param([string]$ClassName, [string]$Filter)
                if ($Filter -eq "Name='WinRM'") {
                    return [pscustomobject]@{
                        Name = 'WinRM'; DisplayName = 'Windows Remote Management'; StartMode = 'Manual'
                        StartName = 'LocalSystem'; PathName = 'svchost.exe'; ServiceType = 'Share Process'
                        State = 'Stopped'; ProcessId = 0; ExitCode = 0
                    }
                }
                return $null
            }
            Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
                param([string]$Path, [string]$Name)
                [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
            }
            Set-Item -Path Function:script:Start-Service -Value { $script:BackupPreparationServiceStartCalls++ }
            $serviceStates = & $script:BackupPreparationOriginalServiceInventory
            $result.StoppedService = @($serviceStates.Services | Where-Object Name -eq 'WinRM')[0]
            $result.AbsentService = @($serviceStates.Services | Where-Object Name -eq 'sshd')[0]
            $result.ServiceStartCalls = $script:BackupPreparationServiceStartCalls
            $script:BackupPreparationStoppedProviderCalls = 0
            Set-Item -Path Function:script:Get-PSProvider -Value {
                [CmdletBinding()]
                param([string[]]$PSProvider)
                $script:BackupPreparationStoppedProviderCalls++
                @([pscustomobject]@{ Name = 'WSMan' })
            }
            $result.StoppedWinRMListener = & $originalListenerInventory -ServiceInventory $serviceStates
            $result.StoppedListenerProviderCalls = $script:BackupPreparationStoppedProviderCalls

            Set-Item -Path Function:script:Get-LocalGroup -Value {
                [CmdletBinding()]
                param()
                @(
                    [pscustomobject]@{ Name = 'Administrators'; SID = [pscustomobject]@{ Value = 'S-1-5-32-544' } },
                    [pscustomobject]@{ Name = 'Remote Desktop Users'; SID = [pscustomobject]@{ Value = 'S-1-5-32-555' } }
                )
            }
            $script:BackupPreparationMemberCalls = @()
            Set-Item -Path Function:script:Get-LocalGroupMember -Value {
                [CmdletBinding()]
                param([string]$SID)
                $script:BackupPreparationMemberCalls += $SID
                @()
            }
            $result.Membership = & $originalMembershipInventory -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'Unresolved' }
            $result.MemberCalls = @($script:BackupPreparationMemberCalls)

            Set-Item -Path Function:script:Get-PSProvider -Value {
                [CmdletBinding()]
                param([string[]]$PSProvider)
                $providerError = [System.Management.Automation.ProviderNotFoundException]::new('WSMan')
                throw [System.Management.Automation.ErrorRecord]::new(
                    $providerError,
                    'ProviderNotFound',
                    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                    'WSMan'
                )
            }
            $result.MissingWsManProvider = & $originalListenerInventory
            Set-Item -Path Function:script:Get-PSProvider -Value { [CmdletBinding()] param([string[]]$PSProvider) throw 'mock provider access denied' }
            try { $null = & $originalListenerInventory } catch { $result.ProviderAccessError = $_.Exception.Message }
            Set-Item -Path Function:script:Get-PSProvider -Value { [CmdletBinding()] param([string[]]$PSProvider) @([pscustomobject]@{ Name = 'WSMan' }) }
            Set-Item -Path Function:script:Get-ChildItem -Value {
                [CmdletBinding()]
                param([string]$LiteralPath, [string]$Path, [string]$Filter, [switch]$File, [switch]$Directory, [switch]$Recurse)
                if ($LiteralPath -like 'WSMan:*') { throw 'mock listener access denied' }
                Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters
            }
            try { $null = & $originalListenerInventory } catch { $result.ListenerAccessError = $_.Exception.Message }

            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @() }
            $result.UnavailableTelnet = & $originalFeatureInventory
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Get-WindowsOptionalFeature -Value { [CmdletBinding()] param([switch]$Online, [string]$FeatureName) throw 'mock feature access denied' }
            try { $null = & $originalFeatureInventory } catch { $result.FeatureAccessError = $_.Exception.Message }

            Set-Item -Path Function:script:Get-LocalGroup -Value { [CmdletBinding()] param() throw 'mock group access denied' }
            try { $null = & $originalMembershipInventory } catch { $result.GroupAccessError = $_.Exception.Message }
        } finally {
            Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value $originalRegistryValueState
            Set-Item -Path Function:script:Get-LocalGpoMembershipInventory -Value $testMembershipInventory
            Set-Item -Path Function:script:Get-LocalGpoWinRMListenerInventory -Value $testListenerInventory
            Set-Item -Path Function:script:Get-LocalGpoOptionalFeatureInventory -Value $testFeatureInventory
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value $originalAvailableCommands
            foreach ($functionName in @('Get-CimInstance', 'Start-Service', 'Get-LocalGroup', 'Get-LocalGroupMember', 'Get-PSProvider', 'Get-ChildItem', 'Get-WindowsOptionalFeature')) {
                Remove-Item -Path ('Function:script:' + $functionName) -ErrorAction SilentlyContinue
            }
        }
        [pscustomobject]$result
    }
    if (-not $GroupMembershipOnly) {
    Assert-True ($optionalInventoryStates.StoppedService.Status -eq 'Captured' -and $optionalInventoryStates.StoppedService.Runtime.State -eq 'Stopped') 'a stopped service retains captured configuration without being started'
    Assert-True ($optionalInventoryStates.AbsentService.Status -eq 'Absent') 'an absent service is distinguished from a stopped service'
    Assert-True ($optionalInventoryStates.ServiceStartCalls -eq 0) 'service inventory does not start stopped services'
    Assert-True ($optionalInventoryStates.StoppedWinRMListener.Status -eq 'Unavailable' -and $optionalInventoryStates.StoppedListenerProviderCalls -eq 0) 'a stopped WinRM service leaves listener discovery unavailable without touching the provider'
    $rdpMembership = @($optionalInventoryStates.Membership.Groups | Where-Object SID -eq 'S-1-5-32-555')[0]
    $winrmMembership = @($optionalInventoryStates.Membership.Groups | Where-Object SID -eq 'S-1-5-32-580')[0]
    Assert-True ($rdpMembership.Status -eq 'Preserved' -and $winrmMembership.Status -eq 'Absent') 'preserved channel membership and an edition-dependent absent group have distinct records'
    Assert-True ($optionalInventoryStates.MemberCalls.Count -eq 1 -and $optionalInventoryStates.MemberCalls[0] -eq 'S-1-5-32-544') 'membership discovery skips preserved and confirmed-absent groups'
    Assert-True ($optionalInventoryStates.MissingWsManProvider.Status -eq 'Unavailable' -and $null -eq $optionalInventoryStates.MissingWsManProvider.ListenerCount) 'a missing WSMan provider is unavailable, not an empty listener inventory'
    Assert-True ($optionalInventoryStates.ProviderAccessError -match 'mock provider access denied') 'WSMan provider access failures remain errors instead of becoming unavailable/absent'
    Assert-True ($optionalInventoryStates.ListenerAccessError -match 'mock listener access denied') 'listener access failures remain errors instead of becoming unavailable/absent'
    Assert-True ($optionalInventoryStates.UnavailableTelnet.Features[0].Status -eq 'Unavailable') 'missing optional-feature discovery is recorded without provisioning the feature'
    Assert-True ($optionalInventoryStates.FeatureAccessError -match 'mock feature access denied') 'Telnet provider access failures remain errors'
    Assert-True ($optionalInventoryStates.GroupAccessError -match 'mock group access denied') 'local-group access failures remain errors'
    $telnetRestartCategories = & $module {
        @(
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value 'No'),
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value 'Possible'),
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value 'Required'),
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $false),
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $true)
        )
    }
    Assert-True (($telnetRestartCategories -join ',') -eq 'No,Possible,Required,No,Required') 'DISM restart categories and Boolean test doubles normalize without losing the Possible state'

    $ignoredLogPath = Join-Path $temporaryRoot 'ignored log path'
    $generatedPathOne = & $module { param($LogPath) Get-LocalGpoBackupRunPath -LogPath $LogPath } $ignoredLogPath
    $generatedPathTwo = & $module { param($LogPath) Get-LocalGpoBackupRunPath -LogPath $LogPath } $ignoredLogPath
    Assert-True ($generatedPathOne -ne $generatedPathTwo) 'each invocation creates a distinct run path'
    Assert-True ($generatedPathOne.StartsWith([IO.Path]::GetFullPath($recoveryConfig), [StringComparison]::OrdinalIgnoreCase)) 'configured recovery parent takes precedence over LogPath'

    # Backup-root length preflight (MAX_PATH guard): refused before any write; normal roots accepted.
    & $module { $script:BackupPathLimitOverride = 259 }
    try {
        $longParent = Join-Path $temporaryRoot (('long-root-' + ('x' * 100)) + '/' + ('y' * 100))
        $longRun = Join-Path $longParent 'run-long'
        $longThrown = $null
        try {
            & $module {
                param($Executable, $BackupDirectory)
                Prepare-LocalGpoBackup -LGPOPath $Executable -BackupPath $BackupDirectory
            } 'C:\Tools\LGPO.exe' $longRun
        } catch { $longThrown = $_.Exception.Message }
        $longComputed = [IO.Path]::GetFullPath($longRun).Length + 1 + (& $module { (Get-LocalGpoBackupLongestRelativeArtifactPath).Length })
        Assert-True ($null -ne $longThrown) 'an overly long backup root is refused'
        Assert-True ($longThrown -match [regex]::Escape((Split-Path -Parent ([IO.Path]::GetFullPath($longRun))))) 'long-root message names the root'
        Assert-True ($longThrown -match "would be $longComputed characters" -and $longThrown -match '259-character limit') 'long-root message states the computed length and limit'
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $temporaryRoot ('long-root-' + ('x' * 100))))) 'long-root refusal creates no directories before failing'
        $normalComputed = & $module { param($Path) Assert-LocalGpoBackupPathWithinLimit -BackupPath $Path } (Get-TestRunPath -Name 'normal root length')
        Assert-True ($normalComputed -le 259) 'a normal-length backup root is accepted under the legacy limit'
        Assert-True ((& $module { Get-LocalGpoBackupLongestRelativeArtifactPath }) -match 'DomainSysvol|firewall-cleanup-stages') 'longest artifact path is derived from the known layout'
    } finally {
        & $module { $script:BackupPathLimitOverride = $null }
    }
    Write-Output 'PASS: backup-root MAX_PATH preflight refuses overly long roots before any write and accepts normal roots'

    $result = Invoke-TestPrepare -Name 'successful run with spaces'
    Assert-True ($result.Status -eq 'Ready') 'successful preparation returns a ready state'
    Assert-True (Test-Path -LiteralPath $result.ManifestPath -PathType Leaf) 'durable run manifest is written'
    Assert-True ([IO.Path]::GetFullPath($result.BackupPath) -eq [IO.Path]::GetFullPath((Get-TestRunPath -Name 'successful run with spaces'))) 'the created backup path is returned'
    Assert-True (Test-Path -LiteralPath $result.SecurityPolicyPath -PathType Leaf) 'security policy export is captured'
    Assert-True (Test-Path -LiteralPath $result.AuditPolicyPath -PathType Leaf) 'audit policy export is captured'
    Assert-True (Test-Path -LiteralPath $result.FirewallPolicyPath -PathType Leaf) 'firewall policy export is captured'
    Assert-True (Test-Path -LiteralPath (Join-Path $result.RegistryPolicyPath 'gpt.ini') -PathType Leaf) 'gpt.ini is copied'
    Assert-True (Test-Path -LiteralPath (Join-Path $result.RegistryPolicyPath 'Machine-Registry.pol') -PathType Leaf) 'Machine Registry.pol is copied'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $result.RegistryPolicyPath 'User-Registry.pol'))) 'absent User Registry.pol is not fabricated'

    $manifest = Get-RunManifest -Name 'successful run with spaces'
    Assert-True ($manifest.SchemaVersion -eq '1.6.0' -and $manifest.Status -eq 'Ready' -and @($manifest.Artifacts | Where-Object Name -eq 'NetworkProtocolInventory').Count -eq 1 -and @($manifest.Artifacts | Where-Object Name -eq 'StoredServicePolicyInventory').Count -eq 1) 'manifest has a version, final ready status, and durable network-protocol and stored service-policy inventories'
    Assert-True ($manifest.MachineIdentity.ComputerName -eq 'LAB-WIN01' -and $manifest.MachineIdentity.MachineGuid) 'manifest identifies the machine'
    Assert-True ($manifest.StartedAtUtc -and $manifest.CompletedAtUtc -and $manifest.UpdatedAtUtc) 'manifest records start, update, and completion timestamps'
    Assert-True ($manifest.Selection.ChannelSelections.RDP -eq 'Unresolved' -and $manifest.Selection.ChannelSelections.WinRM -eq 'Unresolved') 'default session preparation keeps undecided remote channels unresolved'
    Assert-Throws {
        & $module { param($Manifest) Assert-LocalGpoOperationPriorState -Manifest $Manifest -OperationName 'Remove Remote Management' } $manifest
    } 'decisions are resolved at their original steps' 'unresolved channel decisions prohibit remote-management mutation'
    Assert-True ($manifest.PermissionProtection.Status -eq 'Protected') 'manifest records recovery directory protection'
    $absentRegistryArtifact = @($manifest.Artifacts | Where-Object Name -eq 'RegistryPolicy:User-Registry.pol')[0]
    Assert-True ($null -ne $absentRegistryArtifact -and $absentRegistryArtifact.Status -eq 'Absent' -and -not $absentRegistryArtifact.Required) 'manifest distinguishes an absent source policy file'
    $storedDefinitionReferences = & $module {
        param($Manifest)
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $identity = $path.ToUpperInvariant() + '|SMB1'
        $script:BackupPreparationTestState.StoredPolicyDefinitions[$identity] = [pscustomobject]@{
            Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            Name = 'SMB1'
            Present = $true
            Type = 'DWord'
            Value = 7
            Status = 'Captured'
        }
        $wdigestPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        $wdigestIdentity = $wdigestPath.ToUpperInvariant() + '|USELOGONCREDENTIAL'
        $script:BackupPreparationTestState.StoredPolicyDefinitions[$wdigestIdentity] = [pscustomobject]@{
            Path = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            Name = 'UseLogonCredential'
            Present = $true
            Type = 'DWord'
            Value = 1
            Status = 'Captured'
        }
        $smbDefinition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Mitigate EternalBlue' | Where-Object EntryId -eq 'SMB.SMB1')[0]
        $wdigestDefinition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Patch Mimikatz' | Where-Object EntryId -eq 'WDigest.UseLogonCredential')[0]
        [pscustomobject]@{
            SMB = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $smbDefinition)
            WDigest = @(Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $wdigestDefinition -IncludeLiveRegistryState)
        }
    } $manifest
    $wdigestStoredDefinitionReferences = $storedDefinitionReferences.WDigest
    $storedDefinitionReferences = $storedDefinitionReferences.SMB
    $smbMutationCatalog = @(& $module { Get-LocalGpoOperationMutationDefinitions -OperationName 'Mitigate EternalBlue' })
    $smbCatalogIds = @($smbMutationCatalog | ForEach-Object EntryId | Sort-Object)
    Assert-True ($smbCatalogIds.Count -eq 4 -and ($smbCatalogIds -join ',') -eq 'SMB.EnableSecuritySignature,SMB.RequireSecuritySignature,SMB.SMB1,SMB.SMB2' -and
        @($smbMutationCatalog | Where-Object { $_.Type -ne 'MachineRegistryPolValue' -or $_.Store -ne 'Machine\Registry.pol' -or $_.Identity -notlike 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\*' }).Count -eq 0) 'SMB recovery ownership is limited to the four server-side machine Registry.pol values'
    Assert-True ((& $module { $script:LocalGpoIntegratedOperationImplementations.ContainsKey('Mitigate EternalBlue') })) 'Mitigate-EternalBlue is registered through the prepared-session operation interface'
    $storedPolicyReference = @($storedDefinitionReferences | Where-Object SelectorType -eq 'RegistryPolicyFile')[0]
    $liveRegistryReference = @($storedDefinitionReferences | Where-Object SelectorType -eq 'RegistryValue')[0]
    Assert-True ($storedPolicyReference.StoredDefinition.Present -and $storedPolicyReference.StoredDefinition.Type -eq 'DWord' -and $storedPolicyReference.StoredDefinition.Value -eq 7) 'stored machine Registry.pol definitions are journaled with their own type and value'
    Assert-True ($liveRegistryReference.SelectorType -eq 'RegistryValue' -and $null -eq $liveRegistryReference.StoredDefinition) 'live registry value state remains separate from the stored policy definition'
    $requiredArtifacts = @($manifest.Artifacts | Where-Object Required)
    $notCapturedArtifacts = @($requiredArtifacts | Where-Object Status -ne 'Captured')
    $expectedRequiredNames = @(
        'SecurityPolicy', 'AuditPolicy', 'RegistryPolicy:gpt.ini', 'RegistryPolicy:Machine-Registry.pol',
        'RegistryPolicyManifest', 'FirewallPolicy', 'PriorPolicyInventory', 'RegistryValuesInventory',
        'ServiceInventory', 'StoredServicePolicyInventory', 'MembershipInventory', 'WinRMListenerInventory', 'OptionalFeatureInventory', 'FirewallRulesInventory', 'NetworkProtocolInventory'
    )
    $missingRequiredNames = @($expectedRequiredNames | Where-Object { $_ -notin @($requiredArtifacts | ForEach-Object Name) })
    Assert-True ($missingRequiredNames.Count -eq 0 -and $requiredArtifacts.Count -ge 14 -and $notCapturedArtifacts.Count -eq 0) ("all required exports and inventories are recorded as captured (count={0}; missing={1}; incomplete={2})" -f $requiredArtifacts.Count, ($missingRequiredNames -join ','), (($notCapturedArtifacts | ForEach-Object { '{0}:{1}' -f $_.Name, $_.Status }) -join ','))
    foreach ($artifact in $requiredArtifacts) {
        $artifactPath = Join-Path $result.BackupPath $artifact.RelativePath
        Assert-True ((Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash -eq $artifact.SHA256) "artifact '$($artifact.Name)' has a matching recorded hash"
    }

    $registryRecords = Get-Content -LiteralPath $result.RegistryManifest -Raw | ConvertFrom-Json
    $userRecord = @($registryRecords | Where-Object Name -eq 'User-Registry.pol')[0]
    Assert-True ($null -ne $userRecord -and -not $userRecord.Present -and $userRecord.Status -eq 'Absent' -and $null -eq $userRecord.BackupPath) 'registry file inventory records absent sources explicitly'
    $registryValueInventory = Get-Content -LiteralPath (Join-Path $result.InventoriesPath 'registry-values.json') -Raw | ConvertFrom-Json
    Assert-True ($registryValueInventory.PolicyPathValues.Count -eq 5 -and @($registryValueInventory.PolicyPathValues | Where-Object { $_.Status -eq 'Absent' }).Count -eq 3) 'durable registry inventory retains live present and absent RDP/WinRM policy values'
    $firewallInventory = Get-Content -LiteralPath (Join-Path $result.InventoriesPath 'firewall-rules.json') -Raw | ConvertFrom-Json
    Assert-True ($firewallInventory.Stores.Count -eq 3 -and (@($firewallInventory.Stores | ForEach-Object PolicyStore | Sort-Object) -join ',') -eq 'ActiveStore,localhost,PersistentStore') 'firewall profiles and rules are stored separately for localhost, PersistentStore, and ActiveStore'
    $localhostStore = @($firewallInventory.Stores | Where-Object PolicyStore -eq 'localhost')[0]
    $persistentStore = @($firewallInventory.Stores | Where-Object PolicyStore -eq 'PersistentStore')[0]
    $activeStore = @($firewallInventory.Stores | Where-Object PolicyStore -eq 'ActiveStore')[0]
    Assert-True ($localhostStore.Profiles.Items[0].Profile.DefaultInboundAction -eq 'Allow' -and $activeStore.Profiles.Items[0].Profile.DefaultInboundAction -eq 'Block') 'divergent local and effective profiles are retained without inferring writable state from ActiveStore'
    Assert-True ($persistentStore.Rules.Items[0].Rule.Name -eq 'Persistent-Rule' -and $persistentStore.Rules.Items[0].SourceIdentity.PolicyStoreSource -eq 'PersistentStore') 'PersistentStore rules and source identities are retained separately'
    $disabledLocalRule = $localhostStore.Rules.Items[0]
    Assert-True ($disabledLocalRule.Rule.Enabled -eq $false -and $disabledLocalRule.Rule.Name -eq 'Local-Disabled') 'disabled rules are preserved in the local writable-store inventory'
    Assert-True ($disabledLocalRule.InterfaceFilter[0].InterfaceAlias -contains 'Ethernet' -and $disabledLocalRule.InterfaceFilter[0].InterfaceAlias -contains 'Wi-Fi') 'associated interface filters retain interface aliases'
    Assert-True ($disabledLocalRule.PortFilter[0].LocalPort -eq '445' -and $disabledLocalRule.AddressFilter[0].RemoteAddress -eq '10.0.0.0/8' -and $disabledLocalRule.ApplicationFilter[0].Program -eq 'System' -and $disabledLocalRule.ServiceFilter[0].Service -eq 'LanmanServer' -and $disabledLocalRule.InterfaceTypeFilter[0].InterfaceType -eq 'Any' -and $disabledLocalRule.SecurityFilter[0].Authentication -eq 'NotRequired') 'firewall inventory contains every associated filter collection'
    Assert-True ($activeStore.Rules.Items[0].SourceIdentity.PolicyStoreSourceType -eq 'GroupPolicy' -and $activeStore.Rules.Items[0].Rule.Action -eq 'Block') 'ActiveStore preserves effective rule state and its source identity'
    $incompleteFirewallInventory = $firewallInventory | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $incompleteFirewallInventory.Stores = @($incompleteFirewallInventory.Stores | Where-Object PolicyStore -ne 'PersistentStore')
    $incompleteFirewallInventoryPath = Join-Path $temporaryRoot 'incomplete-firewall-inventory.json'
    Set-Content -LiteralPath $incompleteFirewallInventoryPath -Value ($incompleteFirewallInventory | ConvertTo-Json -Depth 12) -Encoding UTF8
    Assert-Throws { & $module { param([string]$Path) Assert-LocalGpoFirewallInventoryContent -Path $Path } $incompleteFirewallInventoryPath } 'does not contain exactly localhost, PersistentStore, and ActiveStore' 'durable firewall validation rejects a missing writable store'
    $incompleteRegistryInventory = $registryValueInventory | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $incompleteRegistryInventory.PolicyPathValues = @($incompleteRegistryInventory.PolicyPathValues | Where-Object Name -ne 'IPv6Filter')
    $incompleteRegistryInventoryPath = Join-Path $temporaryRoot 'incomplete-policy-path-inventory.json'
    Set-Content -LiteralPath $incompleteRegistryInventoryPath -Value ($incompleteRegistryInventory | ConvertTo-Json -Depth 12) -Encoding UTF8
    Assert-Throws { & $module { param([string]$Path) Assert-LocalGpoRegistryInventoryContent -Path $Path } $incompleteRegistryInventoryPath } 'does not contain exactly the required live RDP and WinRM policy-path values' 'durable registry validation rejects missing policy paths'
    $nativeCallNames = @(& $module { $script:BackupPreparationTestState.NativeCalls | ForEach-Object ExecutablePath })
    Assert-True (($nativeCallNames -join ',') -eq 'secedit.exe,auditpol.exe,netsh.exe') 'native exports run in the intended backup sequence'
    $lgpoCall = & $module { $script:BackupPreparationTestState.LGPOCalls[0] }
    Assert-True ($lgpoCall.Arguments.Count -eq 2 -and $lgpoCall.Arguments[0] -eq '/b') 'LGPO is invoked with the backup switch and a separate path argument'

    $skipFirewallResult = Invoke-TestPrepare -Name 'skip firewall run' -SkipFirewall
    Assert-True ($skipFirewallResult.Status -eq 'Ready') 'skip-firewall preparation is still fully ready'
    $skipManifest = Get-RunManifest -Name 'skip firewall run'
    Assert-True (-not $skipManifest.Selection.FirewallChangesSelected) 'manifest records firewall changes as unselected'
    $skippedFirewallInventory = @($skipManifest.Artifacts | Where-Object Name -eq 'FirewallRulesInventory')[0]
    Assert-True ($skippedFirewallInventory.Status -eq 'Skipped' -and -not $skippedFirewallInventory.Required) 'firewall inventory is explicitly skipped with SkipFirewall'
    $skipPolicy = Get-Content -LiteralPath (Join-Path $skipFirewallResult.InventoriesPath 'prior-policy.json') -Raw | ConvertFrom-Json
    Assert-True (-not $skipPolicy.FirewallChangesSelected) 'prior policy inventory records the firewall selection'
    $firewallCallsAfterSkip = & $module { $script:BackupPreparationTestState.FirewallCalls.Count }
    Assert-True ($firewallCallsAfterSkip -eq 27) 'SkipFirewall suppresses firewall profile, rule, and filter inventory'
    $mandatoryExportCountAfterSkip = & $module { $script:BackupPreparationTestState.NativeCalls.Count }
    Assert-True ($mandatoryExportCountAfterSkip -eq 6) 'SkipFirewall retains all mandatory security, audit, and firewall configuration exports'

    Assert-True ($manifest.Selection.ChannelSelections.RDP -eq 'Unresolved' -and $manifest.Selection.ChannelSelections.WinRM -eq 'Unresolved') 'unspecified RDP and WinRM decisions remain unresolved during backup preparation'
    $unresolvedListenerInventory = Get-Content -LiteralPath (Join-Path $result.InventoriesPath 'winrm-listeners.json') -Raw | ConvertFrom-Json
    Assert-True ($unresolvedListenerInventory.ChannelSelectionAtCapture -eq 'Unresolved') 'listener inventory preserves the unresolved WinRM selection at capture time'

    $preservedRun = Invoke-TestPrepare -Name 'preserved remote channels' -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'Preserved' }
    $preservedManifest = Get-RunManifest -Name 'preserved remote channels'
    $preservedListeners = Get-Content -LiteralPath (Join-Path $preservedRun.InventoriesPath 'winrm-listeners.json') -Raw | ConvertFrom-Json
    $preservedMemberships = Get-Content -LiteralPath (Join-Path $preservedRun.InventoriesPath 'group-memberships.json') -Raw | ConvertFrom-Json
    Assert-True ($preservedRun.Status -eq 'Ready' -and $preservedManifest.Selection.ChannelSelections.RDP -eq 'Preserved' -and $preservedManifest.Selection.ChannelSelections.WinRM -eq 'Preserved') 'resolved preserved channel choices reach the durable manifest'
    Assert-True ($preservedListeners.Status -eq 'Preserved' -and $preservedListeners.ListenerCount -eq $null) 'preserved WinRM records are distinct from confirmed listener absence'
    Assert-True (@($preservedMemberships.Groups | Where-Object { $_.Channel -in @('RDP', 'WinRM') -and $_.Status -ne 'Preserved' }).Count -eq 0) 'preserved RDP and WinRM membership groups are not queried'

    & $module { $script:BackupPreparationTestState.OptionalDiscovery.WinRM = 'Unavailable' }
    $unavailableListenerRun = Invoke-TestPrepare -Name 'unavailable listener discovery' -SelectedOperations @('Remove Remote Management') -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'TeardownSelected' }
    Assert-True ($unavailableListenerRun.Status -eq 'Ready') 'unavailable optional WSMan discovery can coexist with mandatory backup readiness'
    $unavailableListenerManifest = Get-RunManifest -Name 'unavailable listener discovery'
    & $module { param($Manifest) Assert-LocalGpoOperationPriorState -Manifest $Manifest -OperationName 'Remove Remote Management' } $unavailableListenerManifest
    Assert-Throws {
        & $module {
            param($Manifest)
            $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' | Where-Object EntryId -eq 'WinRM.Listeners')[0]
            Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $definition -OperationName 'Remove Remote Management'
        } $unavailableListenerManifest
    } 'listener discovery is Unavailable' 'only the WinRM listener mutation is prohibited when listener discovery was unavailable'

    & $module {
        $script:BackupPreparationTestState.OptionalDiscovery.WinRM = 'Normal'
        $script:BackupPreparationTestState.OptionalDiscovery.Telnet = 'Unavailable'
    }
    $unavailableFeatureRun = Invoke-TestPrepare -Name 'unavailable Telnet discovery' -SelectedOperations @('Remove Remote Management') -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'Preserved' }
    Assert-True ($unavailableFeatureRun.Status -eq 'Ready') 'unavailable optional Telnet discovery can coexist with mandatory backup readiness'
    $unavailableFeatureManifest = Get-RunManifest -Name 'unavailable Telnet discovery'
    & $module { param($Manifest) Assert-LocalGpoOperationPriorState -Manifest $Manifest -OperationName 'Remove Remote Management' } $unavailableFeatureManifest
    Assert-Throws {
        & $module {
            param($Manifest)
            $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' | Where-Object EntryId -eq 'TelnetClient.Feature')[0]
            Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $definition -OperationName 'Remove Remote Management'
        } $unavailableFeatureManifest
    } "prior state for optional feature 'TelnetClient' is unavailable" 'only Telnet removal is prohibited when feature discovery was unavailable'

    & $module {
        $script:BackupPreparationTestState.OptionalDiscovery.Telnet = 'Captured'
        $script:BackupPreparationTestState.OptionalDiscovery.Groups = 'Unavailable'
    }
    $unavailableGroupRun = Invoke-TestPrepare -Name 'unavailable group discovery' -SelectedOperations @('Remove RDP Users') -ChannelSelections @{ RDP = 'TeardownSelected'; WinRM = 'Preserved' }
    Assert-True ($unavailableGroupRun.Status -eq 'Ready') 'unavailable optional group membership discovery can coexist with mandatory backup readiness'
    $unavailableGroupManifest = Get-RunManifest -Name 'unavailable group discovery'
    Assert-True ((& $module { param($Manifest) Assert-LocalGpoOperationPriorState -Manifest $Manifest -OperationName 'Remove RDP Users'; $true } $unavailableGroupManifest)) 'the RDP operation gate does not block unrelated operation setup on unavailable group discovery'
    Assert-Throws {
        & $module {
            param($Manifest)
            $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove RDP Users')[0]
            Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $definition
        } $unavailableGroupManifest
    } "prior state for local group 'S-1-5-32-555' was not captured" 'RDP group membership remains prohibited when prior membership is unavailable'
    & $module { $script:BackupPreparationTestState.OptionalDiscovery.Groups = 'Normal' }

    $resolvedChannelSession = & $module {
        param([string]$BackupPath)
        $token = Start-LocalGpoOwnershipSession `
            -SelectedOperations @('Remove Remote Management') `
            -BackupPath $BackupPath `
            -ChannelSelections @{ RDP = 'Unresolved'; WinRM = 'Unresolved' } `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
        try {
            Resolve-LocalGpoOwnershipChannelSelection -Channel RDP -Selection Preserved
            Resolve-LocalGpoOwnershipChannelSelection -Channel WinRM -Selection TeardownSelected
            $resolvedManifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $token.Session.ManifestPath -OperationName 'Remove Remote Management'
            $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $resolvedManifest)
            [pscustomobject]@{ Manifest = $resolvedManifest; Records = $records }
        } finally {
            Exit-LocalGpoOwnershipSession -SessionToken $token
        }
    } (Get-TestRunPath -Name 'resolved channel session')
    Assert-True ($resolvedChannelSession.Manifest.Selection.ChannelSelections.RDP -eq 'Preserved' -and $resolvedChannelSession.Manifest.Selection.ChannelSelections.WinRM -eq 'TeardownSelected') 'resolved channel selections are written to the durable manifest'
    Assert-True (@($resolvedChannelSession.Records | Where-Object Event -eq 'ChannelSelectionResolved').Count -eq 2) 'each later channel decision is recorded in the ownership journal'

    & $module {
        $emptyStore = [pscustomobject]@{ Profiles = @(); Rules = @() }
        $script:BackupPreparationTestState.FirewallStoreData = @{
            localhost = $emptyStore
            PersistentStore = $emptyStore
            ActiveStore = $emptyStore
        }
    }
    $emptyFirewallResult = Invoke-TestPrepare -Name 'empty firewall stores'
    $emptyFirewallInventory = Get-Content -LiteralPath (Join-Path $emptyFirewallResult.InventoriesPath 'firewall-rules.json') -Raw | ConvertFrom-Json
    Assert-True (@($emptyFirewallInventory.Stores | Where-Object { $_.Profiles.Status -eq 'Absent' -and $_.Profiles.Count -eq 0 -and $_.Rules.Status -eq 'Absent' -and $_.Rules.Count -eq 0 }).Count -eq 3) 'empty firewall stores have explicit, validated absence records for profiles and rules'
    & $module {
        $script:BackupPreparationTestState.FirewallStoreData = @{
            localhost = [pscustomobject]@{
                Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Allow'; PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local' })
                Rules = @([pscustomobject]@{ Name = 'Local-Disabled'; InstanceID = 'local-1'; DisplayName = 'Local disabled rule'; Enabled = $false; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain'; PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local' })
            }
            PersistentStore = [pscustomobject]@{
                Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; PolicyStoreSource = 'PersistentStore'; PolicyStoreSourceType = 'Local' })
                Rules = @([pscustomobject]@{ Name = 'Persistent-Rule'; InstanceID = 'persistent-1'; DisplayName = 'Persistent rule'; Enabled = $true; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain'; PolicyStoreSource = 'PersistentStore'; PolicyStoreSourceType = 'Local' })
            }
            ActiveStore = [pscustomobject]@{
                Profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; PolicyStoreSource = 'DomainPolicy'; PolicyStoreSourceType = 'GroupPolicy' })
                Rules = @([pscustomobject]@{ Name = 'Effective-Rule'; InstanceID = 'active-1'; DisplayName = 'Effective rule'; Enabled = $true; Direction = 'Inbound'; Action = 'Block'; Profile = 'Domain'; PolicyStoreSource = 'DomainPolicy'; PolicyStoreSourceType = 'GroupPolicy' })
            }
        }
    }

    foreach ($exportName in @('LGPO.exe', 'secedit.exe', 'auditpol.exe', 'netsh.exe')) {
        Set-TestMode -FailOn $exportName
        $runName = 'failed export ' + $exportName
        Assert-Throws { Invoke-TestPrepare -Name $runName } ("mock {0} failure" -f $exportName) "failed $exportName export"
        $failedManifest = Get-RunManifest -Name $runName
        Assert-True ($failedManifest.Status -eq 'Failed' -and $failedManifest.PreparationErrors.Count -gt 0) "$exportName failure leaves a failed, non-authorizing manifest"
        Assert-True (@($failedManifest.Artifacts | Where-Object Status -eq 'Pending').Count -eq 0) "$exportName failure does not leave a pending artifact status"
        Assert-Throws {
            & $module { param($Manifest, $Path) Assert-LocalGpoBackupManifestReady -Manifest $Manifest -ManifestPath $Path } $failedManifest (Join-Path (Get-TestRunPath -Name $runName) 'run-manifest.json')
        } 'cannot authorize mutation' "$exportName failed manifest is rejected by the readiness gate"
    }
    $preparingManifest = Get-RunManifest -Name 'failed export secedit.exe'
    $preparingManifest.Status = 'Preparing'
    Assert-Throws {
        & $module { param($Manifest, $Path) Assert-LocalGpoBackupManifestReady -Manifest $Manifest -ManifestPath $Path } $preparingManifest (Join-Path (Get-TestRunPath -Name 'failed export secedit.exe') 'run-manifest.json')
    } 'cannot authorize mutation' 'preparing manifest is rejected by the readiness gate'
    Set-TestMode

    foreach ($exportName in @('LGPO.exe', 'secedit.exe', 'auditpol.exe', 'netsh.exe')) {
        Set-TestMode -MissingOn $exportName
        $runName = 'missing artifact ' + $exportName
        $expected = if ($exportName -eq 'LGPO.exe') { 'no Backup.xml' } else { 'did not create' }
        Assert-Throws { Invoke-TestPrepare -Name $runName } $expected "missing $exportName artifact"
        $failedManifest = Get-RunManifest -Name $runName
        Assert-True ($failedManifest.Status -eq 'Failed') "missing $exportName artifact cannot produce a ready run"
    }
    Set-TestMode

    foreach ($exportName in @('LGPO.exe', 'secedit.exe', 'auditpol.exe', 'netsh.exe')) {
        Set-TestMode -InvalidOn $exportName
        $runName = 'invalid artifact ' + $exportName
        $expected = switch ($exportName) {
            'LGPO.exe' { 'not valid XML' }
            'secedit.exe' { 'not a valid security template' }
            'auditpol.exe' { 'not a valid audit-policy CSV' }
            'netsh.exe' { 'empty' }
        }
        Assert-Throws { Invoke-TestPrepare -Name $runName } $expected "invalid $exportName artifact"
        Assert-True ((Get-RunManifest -Name $runName).Status -eq 'Failed') "invalid $exportName artifact cannot produce a ready run"
    }
    Set-TestMode

    $machinePolicyPath = Join-Path $groupPolicyRoot 'Machine/Registry.pol'
    [IO.File]::WriteAllBytes($machinePolicyPath, [Text.Encoding]::ASCII.GetBytes('invalid registry policy'))
    Assert-Throws { Invoke-TestPrepare -Name 'invalid copied policy' } 'invalid PReg header' 'invalid copied Registry.pol'
    Assert-True ((Get-RunManifest -Name 'invalid copied policy').Status -eq 'Failed') 'invalid policy copy leaves the run failed'
    [IO.File]::WriteAllBytes($machinePolicyPath, [byte[]](80, 82, 101, 103, 0, 0, 0, 0))

    Set-TestMode -CopyFailure
    Assert-Throws { Invoke-TestPrepare -Name 'copy failure' } 'mock policy copy failure' 'policy copy failure'
    Assert-True ((Get-RunManifest -Name 'copy failure').Status -eq 'Failed') 'copy failure cannot authorize mutation'
    Set-TestMode

    Set-TestMode -SourceInspectionFailure
    Assert-Throws { Invoke-TestPrepare -Name 'registry policy source inspection failure' } 'mock registry policy source provider access failure' 'registry policy source inspection error'
    $sourceInspectionFailureManifest = Get-RunManifest -Name 'registry policy source inspection failure'
    $unconfirmedAbsentSources = @($sourceInspectionFailureManifest.Artifacts | Where-Object { $_.Name -like 'RegistryPolicy:*' -and $_.Status -eq 'Absent' })
    Assert-True ($sourceInspectionFailureManifest.Status -eq 'Failed' -and $sourceInspectionFailureManifest.PreparationErrors.Count -gt 0) 'registry policy source inspection error leaves a failed manifest'
    Assert-True ($unconfirmedAbsentSources.Count -eq 0) 'registry policy source inspection error is never recorded as confirmed absence'
    Set-TestMode

    Set-TestMode -PermissionFailure
    $nativeCallsBeforePermissionFailure = @(& $module { $script:BackupPreparationTestState.NativeCalls }).Count
    Assert-Throws { Invoke-TestPrepare -Name 'permission failure' } 'mock recovery ACL failure' 'recovery permission failure'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path (Get-TestRunPath -Name 'permission failure') 'run-manifest.json'))) 'permission failure creates no unprotected manifest or export'
    Assert-True ((@(& $module { $script:BackupPreparationTestState.NativeCalls }).Count) -eq $nativeCallsBeforePermissionFailure) 'permission failure precedes every export'
    Set-TestMode

    Set-TestMode -InventoryFailure 'Services'
    Assert-Throws { Invoke-TestPrepare -Name 'inventory failure' } 'mock service inventory failure' 'service inventory failure'
    Assert-True ((Get-RunManifest -Name 'inventory failure').Status -eq 'Failed') 'inventory failure cannot authorize mutation'
    Set-TestMode

    Set-TestMode -InventoryFailure 'Memberships'
    Assert-Throws { Invoke-TestPrepare -Name 'individual inventory persistence failure' } 'mock membership inventory failure' 'membership discovery access failure'
    $individualInventoryFailureManifest = Get-RunManifest -Name 'individual inventory persistence failure'
    $persistedBeforeMembershipFailure = @($individualInventoryFailureManifest.Artifacts | Where-Object { $_.Name -in @('PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory') -and $_.Status -eq 'Captured' })
    Assert-True ($individualInventoryFailureManifest.Status -eq 'Failed' -and $persistedBeforeMembershipFailure.Count -eq 3) 'inventories captured before a later membership access error remain durably written'
    Assert-True (@($individualInventoryFailureManifest.Artifacts | Where-Object { $_.Name -eq 'MembershipInventory' }).Count -eq 0) 'a membership access error is not fabricated as an unavailable or absent inventory artifact'
    Set-TestMode

    Set-TestMode -InventoryFailure 'FirewallProfile:localhost'
    Assert-Throws { Invoke-TestPrepare -Name 'firewall profile inventory failure' } 'mock firewall profile inventory failure' 'firewall profile inventory failure'
    Assert-True ((Get-RunManifest -Name 'firewall profile inventory failure').Status -eq 'Failed') 'firewall profile inventory failure leaves a failed recovery run'
    Set-TestMode

    Set-TestMode -InventoryFailure 'FirewallRules:PersistentStore'
    Assert-Throws { Invoke-TestPrepare -Name 'firewall rule store inventory failure' } 'mock firewall rule inventory failure' 'PersistentStore rule inventory failure'
    Assert-True ((Get-RunManifest -Name 'firewall rule store inventory failure').Status -eq 'Failed') 'PersistentStore inventory failure cannot authorize mutation'
    Set-TestMode

    Set-TestMode -InventoryFailure 'FirewallInterfaceFilter'
    Assert-Throws { Invoke-TestPrepare -Name 'firewall interface inventory failure' } 'mock firewall interface-filter inventory failure' 'interface-alias filter inventory failure'
    Assert-True ((Get-RunManifest -Name 'firewall interface inventory failure').Status -eq 'Failed') 'interface-alias inventory failure cannot authorize mutation'
    Set-TestMode

    Set-TestMode -InventoryFailure 'Identity'
    Assert-Throws { Invoke-TestPrepare -Name 'identity failure' } 'mock machine identity failure' 'machine identity failure'
    $identityFailureManifest = Get-RunManifest -Name 'identity failure'
    Assert-True ($identityFailureManifest.Status -eq 'Failed' -and $null -eq $identityFailureManifest.MachineIdentity) 'identity failure is durably marked failed before exports begin'
    Set-TestMode

    Assert-Throws { Invoke-TestPrepare -Name 'successful run with spaces' } 'already exists' 'same recovery folder cannot overwrite an earlier run'
    $firstRunStillExists = Test-Path -LiteralPath $result.ManifestPath -PathType Leaf
    Assert-True $firstRunStillExists 'repeated preparation preserves earlier recovery runs'

    $tamperPath = $result.FirewallPolicyPath
    [IO.File]::WriteAllBytes($tamperPath, [byte[]](9, 8, 7, 6, 5))
    Assert-Throws {
        & $module { param($Manifest, $Path) Assert-LocalGpoBackupManifestReady -Manifest $Manifest -ManifestPath $Path } $manifest $result.ManifestPath
    } 'SHA-256 validation' 'post-capture tampering is rejected by the readiness gate'

    $ownershipSelected = @('Remove Admin Users', 'Mitigate EternalBlue', 'Patch Mimikatz', 'Create VSS Snapshot')
    $ownershipBackupPath = Get-TestRunPath -Name 'ownership journal'
    $ownershipState = & $module { Resolve-HardeningState -State $null }
    $ownershipRootToken = & $module {
        param([string]$BackupPath, [string[]]$SelectedOperations, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations $SelectedOperations -BackupPath $BackupPath -State $State -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $ownershipBackupPath $ownershipSelected $ownershipState
    Assert-True ([object]::ReferenceEquals($ownershipRootToken.Session.RunState, $ownershipState) -and
        [string]::Equals([string]$ownershipRootToken.Session.RunId, [string]$ownershipState.RunId, [StringComparison]::Ordinal)) 'the prepared ownership session retains the factory-created state supplied by the fixture'
    $ownershipManifestPath = $ownershipRootToken.Session.ManifestPath
    $ownershipPreparation = [pscustomobject]@{
        BackupPath = $ownershipRootToken.Session.BackupPath
        ManifestPath = $ownershipManifestPath
    }

    $validOwnershipManifest = & $module {
        param([string]$Path)
        Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue'
    } $ownershipManifestPath
    Assert-True ($validOwnershipManifest.Ownership.Status -eq 'Active') 'a durable ownership session validates from the on-disk manifest'

    $completedIntent = & $module {
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Mitigate EternalBlue' -StepLabel 'Full Run 6/13'
        Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome 'TestCompleted'
        $intent
    }
    $journalAfterCompletion = & $module {
        param([string]$Path)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest
    } $ownershipManifestPath
    $intentRecord = @($journalAfterCompletion | Where-Object Event -eq 'Intent' | Select-Object -Last 1)[0]
    $completionRecord = @($journalAfterCompletion | Where-Object { $_.OperationId -eq $completedIntent.OperationId -and $_.Event -eq 'Completed' })[0]
    Assert-True ($null -ne $completionRecord -and $intentRecord.OperationName -eq 'Mitigate EternalBlue') 'a durable intent is followed by its durable completion record'
    Assert-True ($intentRecord.StepLabel -eq 'Full Run 6/13') 'journal entries retain the existing operation step label'
    Assert-True ($intentRecord.PriorState.Status -eq 'Captured' -and @($intentRecord.PriorState.Artifacts).Count -ge 6) 'intent records reference the captured prior-state inventories'
    Assert-True (@($intentRecord.OwnedEntries | Where-Object { $_ -like 'MachineRegistryPol:*SMB1' }).Count -eq 1) 'intent records the operation-owned entries needed for rollback tracking'
    $wdigestEntry = & $module { Get-LocalGpoOperationMutationDefinitions -OperationName 'Patch Mimikatz' | Select-Object -First 1 }
    $remotePolicyEntries = @(& $module {
        Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' |
            Where-Object { $_.EntryId -like 'RDP.Policy.*' -or $_.EntryId -like 'WinRM.Policy.*' }
    })
    $persistentFirewallEntries = @(& $module { Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' | Where-Object { $_.Store -eq 'PersistentStore' } })
    $localFirewallEntries = @(& $module {
        param($Manifest)
        $definitions = @(
            Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Firewall' -Manifest $Manifest
            Get-LocalGpoOperationMutationDefinitions -OperationName 'Add Firewall Ports' -Manifest $Manifest
            Get-LocalGpoOperationMutationDefinitions -OperationName 'Mitigate ZeroLogon'
        )
        $definitions
    } $manifest)
    $adapterCatalog = & $module {
        $stage = [pscustomobject]@{
            OperationId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
            Adapters = @([pscustomobject]@{ AdapterIdentity = 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'; Status = 'Up'; IPv6Binding = [pscustomobject]@{ Status = 'Captured'; Enabled = $true } })
            NetbiosConfigurations = @([pscustomobject]@{ AdapterIdentity = 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'; Status = 'Captured'; IPEnabled = $true; TcpipNetbiosOptions = 1 })
        }
        @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Disable Unused Network Protocols' -NetworkProtocolStageInventory $stage)
    }
    Assert-True ($wdigestEntry.Type -eq 'MachineRegistryPolValue' -and $wdigestEntry.Store -eq 'Machine\Registry.pol' -and
        $wdigestEntry.Identity -eq 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential' -and
        @($wdigestEntry.PriorStateSources | Where-Object { $_.SourceType -eq 'RegistryValue' -and $_.Collection -eq 'Values' -and $_.Match.Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -and $_.Match.Name -eq 'UseLogonCredential' }).Count -eq 1 -and
        @($wdigestEntry.PriorStateSources | Where-Object { $_.SourceType -eq 'RegistryPolicyFile' -and $_.Collection -eq 'Machine' -and $_.Match.Path -eq 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -and $_.Match.Name -eq 'UseLogonCredential' }).Count -eq 1) 'WDigest ownership is scoped to the exact policy entry and captures both live and stored prior state'
    Assert-True (@($wdigestStoredDefinitionReferences | Where-Object { $_.SelectorType -eq 'RegistryPolicyFile' -and $_.StoredDefinition.Present -and $_.StoredDefinition.Type -eq 'DWord' -and $_.StoredDefinition.Value -eq 1 }).Count -eq 1 -and
        @($wdigestStoredDefinitionReferences | Where-Object { $_.SelectorType -eq 'RegistryValue' -and $_.StoredValue.Present -and $_.StoredValue.Type -eq 'DWord' -and $_.StoredValue.Value -eq 1 }).Count -eq 1) 'WDigest ownership captures both prior policy and live registry values for recovery'
    Assert-True ($remotePolicyEntries.Count -eq 3 -and
        @($remotePolicyEntries | Where-Object { @($_.PriorStateSources | Where-Object SourceType -eq 'RegistryPolicyFile').Count -ne 1 }).Count -eq 0 -and
        @($remotePolicyEntries | Where-Object EntryId -eq 'WinRM.Policy.AllowAutoConfig').Count -eq 1 -and
        @($remotePolicyEntries | Where-Object EntryId -match 'WinRM.Policy.(IPv4|IPv6)Filter').Count -eq 0) `
        'only the fixed RDP pair and WinRM AllowAutoConfig policy entries are owned; address filters remain outside the mutation catalog'
    Assert-True ($persistentFirewallEntries.Count -eq 0 -and
        @(& $module { Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' | Where-Object { $_.EntryId -like 'Firewall.RDP.*' -or $_.EntryId -like 'Firewall.WinRM.*' -or $_.EntryId -like 'Firewall.SSH.*' } }).Count -eq 0) 'remote-management firewall entries are not collection placeholders and are added only from validated exact-instance stage observations'
    Assert-True ($localFirewallEntries.Count -eq 4 -and
        @($localFirewallEntries | Where-Object { $_.FirewallControlled -and $_.Store -eq 'localhost' -and $_.Type -eq 'FirewallProfile' -and $_.ResourceName -eq 'Domain' }).Count -eq 1 -and
        @($localFirewallEntries | Where-Object { $_.FirewallControlled -and $_.Store -eq 'localhost' -and $_.Type -eq 'FirewallRule' -and $_.ResourceName -eq 'Local-Disabled' }).Count -eq 1 -and
        @($localFirewallEntries | Where-Object { $_.FirewallControlled -and $_.Store -eq 'PersistentStore' -and $_.Type -eq 'FirewallRule' -and $_.ResourceName -eq 'Persistent-Rule' }).Count -eq 1 -and
        @($localFirewallEntries | Where-Object Store -eq 'ActiveStore').Count -eq 0) 'firewall ownership is concrete per profile and writable rule identity across divergent stores, with ActiveStore excluded from mutation'
    Assert-True ($adapterCatalog.Count -eq 2 -and
        @($adapterCatalog | Where-Object { $_.EntryId -eq 'NetworkAdapter.IPv6.AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' -and $_.Identity -eq 'NetworkAdapter:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE:Binding:ms_tcpip6' -and $_.Type -eq 'NetworkAdapterBinding' -and @($_.PriorStateSources | Where-Object { $_.SourceType -in @('NetworkProtocolInventory', 'NetworkProtocolStageInventory') -and $_.Match.AdapterIdentity -eq 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' -and $_.Match.Setting -eq 'IPv6Binding' }).Count -eq 2 }).Count -eq 1 -and
        @($adapterCatalog | Where-Object { $_.EntryId -eq 'NetworkAdapter.NetBIOS.AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' -and $_.Identity -eq 'NetworkAdapter:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE:NetBIOS:TcpipNetbiosOptions' -and $_.Type -eq 'Configuration' -and @($_.PriorStateSources | Where-Object { $_.SourceType -in @('NetworkProtocolInventory', 'NetworkProtocolStageInventory') -and $_.Match.AdapterIdentity -eq 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' -and $_.Match.Setting -eq 'NetBIOS' }).Count -eq 2 }).Count -eq 1) 'adapter ownership catalogs concrete GUID identities and exact IPv6/NetBIOS prior-state selectors'
    Assert-Throws {
        & $module { Assert-LocalGpoMutationJournalValueSafe -Value @{ Password = 'test-only-secret' } -Path 'IntendedState' }
    } 'credential-like' 'mutation state rejects credential-bearing journal fields'

    & $module {
        $script:IntegratedMutationMarker = $false
        $script:InheritedMutationMarker = $false
        $script:ConcreteObservedMarker = $false
        Set-Item -Path Function:script:Write-Status -Value { param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State) }
        Set-Item -Path Function:script:Test-IsAdministrator -Value { return $true }
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
        Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
        $script:OriginalSmbIntegratedImplementation = $script:LocalGpoIntegratedOperationImplementations['Mitigate EternalBlue']
        $script:LocalGpoIntegratedOperationImplementations['Mitigate EternalBlue'] = {
            param($Context)
            $script:IntegratedMutationMarker = $true
            $selectionFailure = $null
            try {
                Invoke-LocalGpoOwnedMutation -OperationName $Context.OperationName -EntryId 'SMB.NotSelected' -IntendedState ([pscustomobject]@{ Present = $true }) -Mutation { $script:ConcreteObservedMarker = $true } -Observe { [pscustomobject]@{ Applied = $script:ConcreteObservedMarker } }
            } catch { $selectionFailure = $_.Exception.Message }
            if ($selectionFailure -notmatch 'not selected in the durable') { throw 'An unselected mutation entry was not rejected.' }
            Invoke-LocalGpoOwnedMutation -OperationName $Context.OperationName -EntryId 'SMB.SMB1' -IntendedState ([pscustomobject]@{ Present = $true; Type = 'DWord'; Value = 0 }) -Mutation { $script:ConcreteObservedMarker = $true } -Observe {
                [pscustomobject]@{
                    Definition = [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' }
                    LiveValue = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' }
                    Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; ImportExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
                }
            } | Out-Null
        }
    }
    & $module {
        param([object]$State)
        Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) $script:OwnershipTestLastOperationStatus = $Status }
        $untrustedInheritedBody = { $script:InheritedMutationMarker = $true }
        Invoke-HardeningOperation -OperationName 'Mitigate EternalBlue' -ScriptBlock $untrustedInheritedBody -State $State
    } $ownershipRootToken.Session.RunState
    $integratedStatus = & $module { $script:OwnershipTestLastOperationStatus }
    Assert-True ((& $module { $script:IntegratedMutationMarker -and $script:ConcreteObservedMarker })) "the prepared-session integration runs through the concrete mutation boundary ($integratedStatus)"
    Assert-True (-not (& $module { $script:InheritedMutationMarker })) 'the inherited script block stays refused even when a package integration is active'
    $concreteJournal = & $module {
        param([string]$Path)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest
    } $ownershipManifestPath
    $concreteMutationIntent = @($concreteJournal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'SMB.SMB1' } | Select-Object -Last 1)[0]
    $concreteMutationOutcome = @($concreteJournal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.MutationId -eq $concreteMutationIntent.MutationId })[0]
    $integratedOperationTerminal = @($concreteJournal | Where-Object { $_.OperationId -eq $concreteMutationIntent.OperationId -and $_.Event -eq 'Completed' })[0]
    Assert-True ($concreteMutationIntent.MutationSchemaVersion -eq '1.1.0' -and $concreteMutationIntent.Entry.Type -eq 'MachineRegistryPolValue' -and $concreteMutationIntent.Entry.Store -eq 'Machine\Registry.pol') 'each registry mutation intent records its versioned identity, type, and store'
    Assert-True (@($concreteMutationIntent.PriorStateReferences | Where-Object { $_.ArtifactName -eq 'RegistryPolicy:Machine-Registry.pol' -and $_.SHA256 }).Count -eq 1) 'each mutation intent references a validated prior Registry.pol artifact'
    Assert-True (@($concreteMutationIntent.PriorStateReferences | Where-Object { $_.SelectorType -eq 'RegistryPolicyFile' -and $_.StoredDefinition.Present -and $_.StoredDefinition.Type -eq 'DWord' -and $_.StoredDefinition.Value -eq 7 }).Count -eq 1) 'concrete intent records the stored machine-policy type and value separately from live registry state'
    Assert-True ($concreteMutationIntent.IntendedState.Value -eq 0 -and $concreteMutationIntent.SelectedChannels.Firewall -eq 'NotApplicable') 'each mutation intent records intended state and its applicable selection context'
    Assert-True ($concreteMutationOutcome.ObservationStatus -eq 'Captured' -and $concreteMutationOutcome.ObservedState.Definition.Value -eq 0 -and
        $concreteMutationOutcome.ObservedState.LiveValue.Value -eq 0 -and $concreteMutationOutcome.ObservedState.Refresh.RefreshStatus -eq 'Succeeded') 'each successful registry mutation records its definition, live value, and refresh result'
    Assert-True ($null -ne $integratedOperationTerminal) 'a registered operation closes its operation intent after concrete mutation evidence is durable'

    & $module {
        $script:LocalGpoIntegratedOperationImplementations['Mitigate EternalBlue'] = $script:OriginalSmbIntegratedImplementation
        $script:OriginalSmbIntegratedImplementation = $null
    }

    $partialMutation = & $module {
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Mitigate EternalBlue' -StepLabel 'Partial mutation test'
        $context = [pscustomobject]@{ OperationName = $intent.OperationName; OperationId = $intent.OperationId; StepLabel = $intent.StepLabel; OperationOptions = @{} }
        $script:LocalGpoOperationIntentStack.Add($context)
        $script:ConcreteObservedMarker = $false
        $failure = $null
        try {
            Invoke-LocalGpoOwnedMutation -OperationName 'Mitigate EternalBlue' -EntryId 'SMB.SMB2' -IntendedState ([pscustomobject]@{ Present = $true; Type = 'DWord'; Value = 1 }) -Mutation {
                $script:ConcreteObservedMarker = $true
                throw 'simulated partial application'
            } -Observe {
                [pscustomobject]@{
                    Definition = [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' }
                    LiveValue = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' }
                    Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; ImportExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
                }
            }
        } catch { $failure = $_.Exception.Message }
        finally { $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1) }
        Complete-LocalGpoOwnershipIntent -Intent $intent -Status Failed -Outcome 'PartialMutationTest' -ErrorMessage 'The mutation callback failed after changing state.'
        [pscustomobject]@{ Failure = $failure; OperationId = $intent.OperationId }
    }
    $partialOutcome = @(& $module {
        param([string]$Path, [string]$OperationId)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest | Where-Object { $_.OperationId -eq $OperationId -and $_.Event -eq 'MutationPartial' }
    } $ownershipManifestPath $partialMutation.OperationId)[0]
    Assert-True ($partialMutation.Failure -match 'partially executed' -and $partialOutcome.ObservationStatus -eq 'CapturedAfterFailure' -and
        $partialOutcome.ObservedState.Definition.Value -eq 1 -and $partialOutcome.ObservedState.Refresh.RefreshStatus -eq 'Succeeded') 'partial mutations record the observed partial state and fail the caller'

    $directBypassRan = & $module {
        $script:DirectMutationBypassMarker = $false
        $errorMessage = $null
        try {
            Invoke-LocalGpoOwnedMutation -OperationName 'Mitigate EternalBlue' -EntryId 'SMB.SMB1' -IntendedState ([pscustomobject]@{ Value = 0 }) -Mutation { $script:DirectMutationBypassMarker = $true } -Observe { [pscustomobject]@{ Applied = $script:DirectMutationBypassMarker } }
        } catch { $errorMessage = $_.Exception.Message }
        [pscustomobject]@{ Ran = $script:DirectMutationBypassMarker; Error = $errorMessage }
    }
    Assert-True (-not $directBypassRan.Ran -and $directBypassRan.Error -match 'not inside an explicitly integrated') 'direct calls cannot bypass the integrated operation boundary'

    $preparationsBeforeNestedCall = & $module { $script:BackupPreparationTestState.NativeCalls.Count }
    $nestedSession = & $module {
        param([object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Remove Admin Users') -State $State
    } $ownershipRootToken.Session.RunState
    $preparationsAfterNestedCall = & $module { $script:BackupPreparationTestState.NativeCalls.Count }
    Assert-True ($nestedSession.Session.Depth -eq 2 -and -not $nestedSession.IsRoot) 'a nested component reuses the active preparation session'
    Assert-True ($preparationsAfterNestedCall -eq $preparationsBeforeNestedCall) 'a nested component does not repeat the system backup exports'
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $nestedSession
    Assert-True ((& $module { $script:LocalGpoOwnershipSession.Depth }) -eq 1) 'leaving a nested component preserves the full-run session'

    & $module {
        param([object]$State)
        $script:OwnershipBypassMarker = $false
        $script:OwnershipVssBypassMarker = $false
        $State.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) }
        Set-Item -Path Function:script:Get-LocalGroupMember -Value {
            $script:OwnershipBypassMarker = $true
            @([pscustomobject]@{ Name = 'LAB\Unauthorized'; SID = 'S-1-5-21-999'; ObjectClass = 'User' })
        }
        Set-Item -Path Function:script:Remove-LocalGroupMember -Value { $script:OwnershipBypassMarker = $true }
        $script:VssSnapshotTestState = @{
            Volumes = @()
            CreationCalls = @()
            StatusWrites = @()
            EnumerationError = $null
            ManifestPath = $null
            BackupWasReadyAtCreation = $false
            SessionDepthAtCreation = @()
            IndependentCalls = 0
            JournalWriter = $null
        }
        Set-Item -Path Function:script:Get-CimInstance -Value {
            [CmdletBinding()]
            param([string]$ClassName, [string]$Filter)
            if ($ClassName -ne 'Win32_Volume' -or $Filter -ne 'DriveType = 3') { throw 'Unexpected VSS volume query.' }
            if ($script:VssSnapshotTestState.EnumerationError) { throw [string]$script:VssSnapshotTestState.EnumerationError }
            return @($script:VssSnapshotTestState.Volumes)
        }
        Set-Item -Path Function:script:Invoke-CimMethod -Value {
            [CmdletBinding()]
            param([string]$ClassName, [string]$MethodName, [hashtable]$Arguments)
            $state = $script:VssSnapshotTestState
            if ($ClassName -ne 'Win32_ShadowCopy' -or $MethodName -ne 'Create') { throw 'Unexpected VSS creation method.' }
            $state.CreationCalls += ,([pscustomobject]@{ Arguments = $Arguments })
            $state.ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
            $state.SessionDepthAtCreation += ,([int]$script:LocalGpoOwnershipSession.Depth)
            $manifest = Get-Content -LiteralPath $state.ManifestPath -Raw | ConvertFrom-Json
            $required = @('SecurityPolicy', 'AuditPolicy', 'RegistryPolicyManifest', 'FirewallPolicy', 'PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory', 'StoredServicePolicyInventory', 'MembershipInventory', 'WinRMListenerInventory', 'OptionalFeatureInventory')
            $state.BackupWasReadyAtCreation = $manifest.Status -eq 'Ready' -and @($manifest.Artifacts | Where-Object { $_.Name -in $required -and $_.Status -eq 'Captured' }).Count -eq $required.Count
            $callNumber = $state.CreationCalls.Count
            if ($Arguments.Context -ne 'ClientAccessible') { throw 'VSS creation did not request ClientAccessible context.' }
            if ($callNumber -eq 1) { return [pscustomobject]@{ ReturnValue = 0; ShadowID = 'aaaaaaaa-1111-2222-3333-444444444444' } }
            return [pscustomobject]@{ ReturnValue = 5; ShadowID = $null }
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
            $script:VssSnapshotTestState.StatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level })
        }
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:VssSnapshotTestState.LastOperationStatus = $Status
        }
        Set-Item -Path Function:script:Test-IsAdministrator -Value { return $true }
        # Isolate the ownership-gate assertions from host-specific cmdlet
        # discovery; HostValidation.Tests.ps1 exercises the real prerequisite
        # matrix and command/module failures.
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value {
            param([string[]]$Name)
            @($Name)
        }
        Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value {
            param([string[]]$Name)
            @($Name)
        }
        Set-Item -Path Function:script:Read-Choice -Value {
            param([string]$Title, [string]$Prompt, [object[]]$Options)
            if ($Title -eq 'Browse folders') { return @($Options | Where-Object Label -eq 'Public/Users')[0].Value }
            if ($Prompt -eq 'Function') { return @($Options | Where-Object Value -eq 'Remove-AdminUsers')[0].Value }
            throw "Unexpected menu choice request: $Title / $Prompt"
        }
    } $ownershipRootToken.Session.RunState
    & $module { param([object]$State) Remove-AdminUsers -State $State } $ownershipRootToken.Session.RunState
    Assert-True (-not (& $module { $script:OwnershipBypassMarker })) 'direct component invocation is refused before inherited mutation code runs'
    & $module { param([object]$State) Invoke-UserHardening -SkipPasswordChange -SkipRDP -SkipMimikatz -State $State } $ownershipRootToken.Session.RunState
    Assert-True (-not (& $module { $script:OwnershipBypassMarker })) 'section orchestration cannot bypass the component gate'
    & $module { param([object]$State) Invoke-HardeningMenu -Force -Selection B -State $State } $ownershipRootToken.Session.RunState
    Assert-True (-not (& $module { $script:OwnershipBypassMarker })) 'menu browsing cannot bypass the component gate'
    & $module {
        param([object]$State)
        $State.NextStepLabel = 'Full Run 2/13'
        Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { $script:OwnershipBypassMarker = $true } -State $State
    } $ownershipRootToken.Session.RunState
    $ownershipRootToken.Session.RunState.NextStepLabel = $null
    $vssVolumeNtfs = '\\?\Volume{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\'
    $vssVolumeUnsupported = '\\?\Volume{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}\'
    $vssVolumeRefs = '\\?\Volume{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}\'
    $nativeCallsBeforeVss = @(& $module { $script:BackupPreparationTestState.NativeCalls }).Count
    & $module {
        param([object]$State, $Ntfs, $Unsupported, $Refs)
        $State.OperationResults.Total = 0
        $State.OperationResults.Successful = 0
        $State.OperationResults.Failed = 0
        $State.OperationResults.Skipped = 0
        $State.OperationResults.Warnings.Clear()
        $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        $script:VssSnapshotTestState.Volumes = @(
            [pscustomobject]@{ DeviceID = $Refs; DriveLetter = 'R:'; FileSystem = 'ReFS' },
            [pscustomobject]@{ DeviceID = $Unsupported; DriveLetter = 'X:'; FileSystem = 'exFAT' },
            [pscustomobject]@{ DeviceID = $Ntfs; DriveLetter = 'C:'; FileSystem = 'NTFS' }
        )
    } $ownershipRootToken.Session.RunState $vssVolumeNtfs $vssVolumeUnsupported $vssVolumeRefs
    $vssResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $ownershipRootToken.Session.RunState)
    $vssRun = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
        $intent = @($records | Where-Object Event -eq 'SnapshotActionIntent' | Select-Object -Last 1)[0]
        $terminal = @($records | Where-Object { $_.SnapshotActionId -eq $intent.SnapshotActionId -and $_.Event -in @('SnapshotActionCompleted', 'SnapshotActionPartial', 'SnapshotActionFailed') })[0]
        [pscustomobject]@{ Manifest = $manifest; Intent = $intent; Terminal = $terminal; Records = $records }
    } $ownershipManifestPath
    $vssIntentVolumes = @($vssRun.Intent.IntendedState.Volumes)
    $vssDebugSummary = ($vssResults | ForEach-Object { "$($_.Volume)|$($_.Status)|$($_.SnapshotId)|$($_.ReturnValue)" }) -join ' ;; '
    $vssDebugCalls = @(& $module { $script:VssSnapshotTestState.CreationCalls }).Count
    $vssDebugVolumes = @(& $module { $script:VssSnapshotTestState.Volumes }) | ForEach-Object { "$($_.DeviceID)|$($_.FileSystem)" }
    $vssDebugStatus = @(& $module { $script:VssSnapshotTestState.StatusWrites }) | ForEach-Object { "[$($_.Level)] $($_.Message)" }
    Assert-True ($vssResults.Count -eq 3 -and @($vssResults | Where-Object Status -eq 'Created').Count -eq 1 -and
        @($vssResults | Where-Object Status -eq 'Skipped').Count -eq 1 -and @($vssResults | Where-Object Status -eq 'Failed').Count -eq 1) 'direct VSS invocation returns created, unsupported, and failed per-volume objects'
    Assert-True ($vssResults[0].Volume -eq $vssVolumeNtfs -and $vssResults[0].SnapshotId -eq 'aaaaaaaa-1111-2222-3333-444444444444' -and
        $vssResults[1].Volume -eq $vssVolumeUnsupported -and $vssResults[1].Status -eq 'Skipped' -and
        $vssResults[2].Volume -eq $vssVolumeRefs -and $vssResults[2].ReturnValue -eq 5) 'VSS output objects preserve upstream volume ordering, IDs, skip state, and return codes'
    Assert-True ($vssIntentVolumes.Count -eq 3 -and @($vssIntentVolumes | Where-Object { $_.CreationRequested -and $_.CreationContext -eq 'ClientAccessible' }).Count -eq 2 -and
        @($vssIntentVolumes | Where-Object { -not $_.CreationRequested -and $_.ExclusionReason -eq 'UnsupportedFileSystem' }).Count -eq 1 -and
        @($vssIntentVolumes | Where-Object { $_.VolumeIdentity -notmatch '^\\\\\?\\VOLUME\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}\\$' }).Count -eq 0) 'snapshot intent records canonical stable identities and ClientAccessible creation intent for eligible volumes only'
    Assert-True ($vssRun.Terminal.ActionStatus -eq 'Partial' -and @($vssRun.Terminal.Outcomes | Where-Object SnapshotId -eq 'aaaaaaaa-1111-2222-3333-444444444444').Count -eq 1 -and
        @($vssRun.Terminal.Outcomes | Where-Object Status -eq 'Failed').Count -eq 1 -and @($vssRun.Terminal.Outcomes | Where-Object Status -eq 'Skipped').Count -eq 1) 'durable VSS outcome records every per-volume result and the successful snapshot ID'
    Assert-True ((@(& $module { $script:BackupPreparationTestState.NativeCalls }).Count -eq $nativeCallsBeforeVss) -and
        (& $module { $script:VssSnapshotTestState.BackupWasReadyAtCreation -and $script:VssSnapshotTestState.SessionDepthAtCreation[0] -eq 2 }) -and
        (& $module { $script:LocalGpoOwnershipSession.Depth -eq 1 })) 'shared-session VSS reuses mandatory backups, creates only after readiness, and unwinds its nested token'
    Assert-True ((& $module { $script:VssSnapshotTestState.LastOperationStatus -like 'Failed -*' }) -and
        $ownershipRootToken.Session.RunState.OperationResults.Failed -eq 1 -and
        $ownershipRootToken.Session.RunState.Results.ToArray()[-1].Status -eq 'Failed') 'mixed VSS outcomes update counters and results on the owning run state'

    $originalAdminImplementation = & $module { $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] }
    & $module {
        param($OriginalImplementation, [object]$State)
        $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = { param($Context) $script:VssSnapshotTestState.IndependentCalls++ }
        try { Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { throw 'inherited body must remain unused' } -State $State }
        finally { $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = $OriginalImplementation }
    } $originalAdminImplementation $ownershipRootToken.Session.RunState
    Assert-True ((& $module { $script:VssSnapshotTestState.IndependentCalls -eq 1 -and -not $script:LocalGpoOwnershipSession.Faulted })) 'a per-volume snapshot failure does not block an independent hardening operation'

    & $module { $script:VssSnapshotTestState.EnumerationError = 'mock fixed-volume enumeration failure'; $script:VssSnapshotTestState.CreationCalls = @() }
    $enumerationResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $ownershipRootToken.Session.RunState)
    $enumerationJournal = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
        $intent = @($records | Where-Object Event -eq 'SnapshotActionIntent' | Select-Object -Last 1)[0]
        $terminal = @($records | Where-Object { $_.SnapshotActionId -eq $intent.SnapshotActionId -and $_.Event -in @('SnapshotActionCompleted', 'SnapshotActionPartial', 'SnapshotActionFailed') })[0]
        [pscustomobject]@{ Intent = $intent; Terminal = $terminal }
    } $ownershipManifestPath
    Assert-True ($enumerationResults.Count -eq 0 -and $enumerationJournal.Intent.IntendedState.DiscoveryStatus -eq 'Failed' -and
        $enumerationJournal.Intent.IntendedState.DiscoveryError -match 'mock fixed-volume enumeration failure' -and
        $enumerationJournal.Terminal.ActionStatus -eq 'Failed' -and (& $module { $script:VssSnapshotTestState.CreationCalls.Count -eq 0 })) 'enumeration failure is warned and journaled without attempting a snapshot'
    & $module {
        param($OriginalImplementation, [object]$State)
        $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = { param($Context) $script:VssSnapshotTestState.IndependentCalls++ }
        try { Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { throw 'inherited body must remain unused' } -State $State }
        finally { $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = $OriginalImplementation }
    } $originalAdminImplementation $ownershipRootToken.Session.RunState
    Assert-True ((& $module { $script:VssSnapshotTestState.IndependentCalls -eq 2 })) 'fixed-volume enumeration failure does not block independent hardening'

    $writerScript = & $module { (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock }
    & $module {
        $script:VssSnapshotTestState.EnumerationError = $null
        $script:VssSnapshotTestState.Volumes = @([pscustomobject]@{ DeviceID = '\\?\Volume{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\'; DriveLetter = 'C:'; FileSystem = 'NTFS' })
        $script:VssSnapshotTestState.CreationCalls = @()
        $script:VssSnapshotTestState.JournalWriter = $script:OriginalVssJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
            param($Manifest, $Record)
            if ([string]$Record.Event -eq 'SnapshotActionIntent') { throw 'simulated VSS action-intent journal failure' }
            & $script:VssSnapshotTestState.JournalWriter -Manifest $Manifest -Record $Record
        }
    }
    $intentJournalFailureResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $ownershipRootToken.Session.RunState)
    & $module { Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:OriginalVssJournalWriter }
    Assert-True ($intentJournalFailureResults.Count -eq 0 -and (& $module { $script:VssSnapshotTestState.CreationCalls.Count -eq 0 -and -not $script:LocalGpoOwnershipSession.Faulted })) 'snapshot-action intent journal failure prevents creation without faulting the shared session'
    & $module {
        param($OriginalImplementation, [object]$State)
        $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = { param($Context) $script:VssSnapshotTestState.IndependentCalls++ }
        try { Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { throw 'inherited body must remain unused' } -State $State }
        finally { $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = $OriginalImplementation }
    } $originalAdminImplementation $ownershipRootToken.Session.RunState
    Assert-True ((& $module { $script:VssSnapshotTestState.IndependentCalls -eq 3 })) 'a failed snapshot-action intent write does not block independent hardening'

    $transientVssJournalWriter = & $module { (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock }
    & $module {
        $script:VssSnapshotTestState.Volumes = @([pscustomobject]@{
            DeviceID = '\\?\Volume{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}\'; DriveLetter = 'F:'; FileSystem = 'NTFS'
        })
        $script:VssSnapshotTestState.CreationCalls = @()
        $script:VssSnapshotTestState.JournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
            param($Manifest, $Record)
            if ([string]$Record.Event -eq 'SnapshotActionCompleted') { throw 'simulated transient VSS outcome journal failure' }
            & $script:VssSnapshotTestState.JournalWriter -Manifest $Manifest -Record $Record
        }
    }
    $transientOutcomeFailureResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $ownershipRootToken.Session.RunState)
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $Writer } $transientVssJournalWriter
    $transientOutcomeTerminal = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
        $intent = @($records | Where-Object Event -eq 'SnapshotActionIntent' | Select-Object -Last 1)[0]
        @($records | Where-Object { $_.SnapshotActionId -eq $intent.SnapshotActionId -and $_.Event -eq 'SnapshotActionUncertain' })[0]
    } $ownershipManifestPath
    Assert-True ($transientOutcomeFailureResults.Count -eq 1 -and $transientOutcomeFailureResults[0].Status -eq 'Created' -and
        $transientOutcomeTerminal.ActionStatus -eq 'Uncertain' -and $transientOutcomeTerminal.JournalError -match 'simulated transient' -and
        $transientOutcomeTerminal.Outcomes[0].SnapshotId -eq $transientOutcomeFailureResults[0].SnapshotId -and
        (& $module { -not $script:LocalGpoOwnershipSession.Faulted })) 'a transient terminal-journal failure durably preserves known results as uncertain without faulting the shared session'
    & $module {
        param($OriginalImplementation, [object]$State)
        $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = { param($Context) $script:VssSnapshotTestState.IndependentCalls++ }
        try { Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { throw 'inherited body must remain unused' } -State $State }
        finally { $script:LocalGpoIntegratedOperationImplementations['Remove Admin Users'] = $OriginalImplementation }
    } $originalAdminImplementation $ownershipRootToken.Session.RunState
    Assert-True ((& $module { $script:VssSnapshotTestState.IndependentCalls -eq 4 })) 'an uncertain but durably recorded VSS result does not block independent hardening'

    $gatedAdminOperations = @(& $module {
        param([string]$Path)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest | Where-Object { $_.OperationName -eq 'Remove Admin Users' -and $_.Event -eq 'Failed' }
    } $ownershipManifestPath)
    $gatedAdminLabels = @($gatedAdminOperations | ForEach-Object StepLabel) -join ','
    $adminJournalTail = @(& $module {
        param([string]$Path)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest | Select-Object -Last 8 | ForEach-Object { "$($_.Event):$($_.OperationName):$($_.Outcome):$($_.Error)" }
    } $ownershipManifestPath) -join ' | '
    Assert-True ($gatedAdminOperations.Count -ge 1) "the operation boundary persists a refused mutation outcome (found $($gatedAdminOperations.Count): $gatedAdminLabels; tail $adminJournalTail)"
    Assert-True (@($gatedAdminOperations | Where-Object StepLabel -eq 'Full Run 2/13').Count -eq 1) 'component gating preserves the original full-run step label'

    $writerScript = & $module { (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock }
    $adminIntentsBeforeWriteFailure = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Remove Admin Users' }).Count
    } $ownershipManifestPath
    & $module {
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value { throw 'mock ownership journal write failure' }
    }
    & $module { param([object]$State) Remove-AdminUsers -State $State } $ownershipRootToken.Session.RunState
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $Writer } $writerScript
    Assert-True (-not (& $module { $script:OwnershipBypassMarker })) 'journal write failure blocks direct mutation before its script block'
    $afterWriteFailure = & $module {
        param([string]$Path)
        $storedManifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        Get-LocalGpoOwnershipJournalRecords -Manifest $storedManifest
    } $ownershipManifestPath
    $adminIntentCountAfterWriteFailure = @($afterWriteFailure | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Remove Admin Users' }).Count
    Assert-True ($adminIntentCountAfterWriteFailure -eq $adminIntentsBeforeWriteFailure) "journal write failure does not fabricate a durable intent (before=$adminIntentsBeforeWriteFailure; after=$adminIntentCountAfterWriteFailure)"

    $interruptedIntent = & $module {
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Mitigate EternalBlue' -StepLabel 'Interrupted concrete mutation'
        $context = [pscustomobject]@{ OperationName = $intent.OperationName; OperationId = $intent.OperationId; StepLabel = $intent.StepLabel; OperationOptions = @{} }
        $script:LocalGpoOperationIntentStack.Add($context)
        $script:InterruptedMutationRan = $false
        $script:InterruptedMutationWriteFailure = $null
        $originalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
            param($Manifest, $Record)
            if ($Record.Event -eq 'MutationCompleted') { throw 'simulated terminal journal write interruption' }
            & $script:InterruptedMutationOriginalWriter -Manifest $Manifest -Record $Record
        }
        $script:InterruptedMutationOriginalWriter = $originalWriter
        try {
            Invoke-LocalGpoOwnedMutation -OperationName 'Mitigate EternalBlue' -EntryId 'SMB.EnableSecuritySignature' -IntendedState ([pscustomobject]@{ Present = $true; Type = 'DWord'; Value = 1 }) -Mutation {
                $script:InterruptedMutationRan = $true
            } -Observe {
                [pscustomobject]@{
                    Definition = [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' }
                    LiveValue = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured' }
                    Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; ImportExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
                }
            }
        } catch { $script:InterruptedMutationWriteFailure = $_.Exception.Message }
        finally {
            Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:InterruptedMutationOriginalWriter
            $script:InterruptedMutationOriginalWriter = $null
            $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1)
        }
        [pscustomobject]@{
            OperationId = $intent.OperationId
            MutationRan = $script:InterruptedMutationRan
            Failure = $script:InterruptedMutationWriteFailure
        }
    }
    Assert-True ($interruptedIntent.MutationRan -and $interruptedIntent.Failure -match 'durable outcome record') 'a terminal journal failure is reported after the mutation has run'
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Remove Admin Users' } $ownershipManifestPath
    } 'unresolved durable intent' 'an interrupted operation blocks every later mutation'
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $ownershipRootToken
    $uncertainManifest = Get-Content -LiteralPath $ownershipManifestPath -Raw | ConvertFrom-Json
    $uncertainJournal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $uncertainManifest
    Assert-True ($uncertainManifest.Ownership.Status -eq 'Uncertain') 'session cleanup marks an interrupted mutation uncertain'
    Assert-True (@($uncertainJournal | Where-Object { $_.OperationId -eq $interruptedIntent.OperationId -and $_.Event -eq 'Uncertain' }).Count -eq 1) 'session cleanup appends a durable uncertainty outcome for an interrupted operation intent'
    Assert-True (@($uncertainJournal | Where-Object { $_.OperationId -eq $interruptedIntent.OperationId -and $_.Event -eq 'MutationUncertain' -and $_.ObservationStatus -eq 'Unknown' }).Count -eq 1) 'session cleanup records uncertainty when a concrete terminal write is interrupted'

    $nativeCallsBeforeDirectVss = @(& $module { $script:BackupPreparationTestState.NativeCalls }).Count
    $originalOperationEntryValidator = & $module { (Get-Command Assert-LocalGpoOperationEntry -CommandType Function).ScriptBlock }
    & $module {
        Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value {
            param([switch]$SkipFirewall, [string]$OperationName, [hashtable]$OperationOptions = @{}, [switch]$BackupOnly)
            [pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' }
        }
    }
    & $module {
        $script:VssSnapshotTestState.Volumes = @([pscustomobject]@{
            DeviceID = '\\?\Volume{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}\'; DriveLetter = 'D:'; FileSystem = 'NTFS'
        })
        $script:VssSnapshotTestState.CreationCalls = @()
        $script:VssSnapshotTestState.BackupWasReadyAtCreation = $false
        $script:VssSnapshotTestState.ManifestPath = $null
    }
    $directVssRunState = & $module { Resolve-HardeningState -State $null }
    $directVssRunState.NextStepLabel = 'Pre-hardening VSS snapshot'
    $directVssResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $directVssRunState)
    $directVssManifestPath = & $module { $script:VssSnapshotTestState.ManifestPath }
    $directVssManifest = Get-Content -LiteralPath $directVssManifestPath -Raw | ConvertFrom-Json
    $directVssJournal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $directVssManifest
    $directVssIntent = @($directVssJournal | Where-Object Event -eq 'SnapshotActionIntent')[0]
    $directVssOutcome = @($directVssJournal | Where-Object { $_.SnapshotActionId -eq $directVssIntent.SnapshotActionId -and $_.Event -eq 'SnapshotActionCompleted' })[0]
    Assert-True ($directVssResults.Count -eq 1 -and $directVssResults[0].Status -eq 'Created' -and
        (& $module { $script:VssSnapshotTestState.BackupWasReadyAtCreation }) -and
        (@(& $module { $script:BackupPreparationTestState.NativeCalls }).Count -gt $nativeCallsBeforeDirectVss) -and
        $directVssManifest.Ownership.Status -eq 'Closed' -and $directVssIntent.IntendedState.Volumes[0].CreationContext -eq 'ClientAccessible' -and
        $directVssRunState.OperationResults.Successful -eq 1 -and $directVssRunState.Results.ToArray().Count -eq 1 -and
        $directVssOutcome.Outcomes[0].SnapshotId -eq $directVssResults[0].SnapshotId) 'a direct VSS call prepares mandatory backups before snapshot creation and durably returns its volume result'

    $originalVssJournalWriter = & $module { (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock }
    & $module {
        $script:VssSnapshotTestState.Volumes = @([pscustomobject]@{
            DeviceID = '\\?\Volume{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}\'; DriveLetter = 'E:'; FileSystem = 'NTFS'
        })
        $script:VssSnapshotTestState.CreationCalls = @()
        $script:VssSnapshotTestState.ManifestPath = $null
        $script:VssSnapshotTestState.JournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
            param($Manifest, $Record)
            if ([string]$Record.Event -eq 'SnapshotActionCompleted') { throw 'simulated VSS outcome journal failure' }
            & $script:VssSnapshotTestState.JournalWriter -Manifest $Manifest -Record $Record
        }
    }
    $vssOutcomeFailureState = & $module { Resolve-HardeningState -State $null }
    $vssOutcomeFailureResults = @(& $module { param([object]$State) New-HardeningVssSnapshot -State $State } $vssOutcomeFailureState)
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $Writer } $originalVssJournalWriter
    $outcomeFailureManifestPath = & $module { $script:VssSnapshotTestState.ManifestPath }
    $outcomeFailureManifest = Get-Content -LiteralPath $outcomeFailureManifestPath -Raw | ConvertFrom-Json
    $outcomeFailureJournal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $outcomeFailureManifest
    $outcomeFailureIntent = @($outcomeFailureJournal | Where-Object Event -eq 'SnapshotActionIntent')[0]
    Assert-True ($vssOutcomeFailureResults.Count -eq 1 -and $vssOutcomeFailureResults[0].Status -eq 'Created' -and
        @($outcomeFailureJournal | Where-Object { $_.SnapshotActionId -eq $outcomeFailureIntent.SnapshotActionId -and $_.Event -eq 'SnapshotActionUncertain' -and $_.ActionStatus -eq 'Uncertain' -and $_.Outcomes[0].SnapshotId -eq $vssOutcomeFailureResults[0].SnapshotId }).Count -eq 1 -and
        $outcomeFailureManifest.Ownership.Status -eq 'Closed') 'a VSS outcome journal failure returns known caller results and writes a durable uncertainty fallback'
    & $module { param($Validator) Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value $Validator } $originalOperationEntryValidator

    function Copy-OwnershipManifestFixture {
        param([string]$Name, [string]$IsolatedScope)
        $scopeRoot = if ([string]::IsNullOrWhiteSpace($IsolatedScope)) { Split-Path -Parent $ownershipPreparation.BackupPath } else { Join-Path $temporaryRoot $IsolatedScope }
        if (-not (Test-Path -LiteralPath $scopeRoot)) { $null = New-Item -ItemType Directory -Path $scopeRoot -Force }
        $destination = Join-Path $scopeRoot $Name
        Copy-Item -LiteralPath $ownershipPreparation.BackupPath -Destination $destination -Recurse
        $path = Join-Path $destination 'run-manifest.json'
        $copiedManifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $copiedManifest.BackupPath = [IO.Path]::GetFullPath($destination)
        $copiedManifest.Ownership.Status = 'Active'
        $copiedManifest.Ownership.ClosedAtUtc = $null
        & $module { param($Manifest, $Path) Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $Path } $copiedManifest $path
        return [pscustomobject]@{ Directory = $destination; ManifestPath = $path }
    }

    function Copy-RegistryRecoveryFixture {
        param([string]$Name, [string]$IsolatedScope)
        $fixture = Copy-OwnershipManifestFixture -Name $Name -IsolatedScope $IsolatedScope
        $recoveryJournal = Join-Path $fixture.Directory 'registry-policy-recovery.jsonl'
        Remove-Item -LiteralPath $recoveryJournal -Force -ErrorAction SilentlyContinue
        return $fixture
    }

    function Invoke-RegistryRecoveryWithClearOrdering {
        # The shared fixture scope holds copied sibling runs that cannot validate as ordering evidence (other
        # tests assert that Uncertain outcome). Cross-run ordering is covered by RegistryPolicyRecovery.Tests.ps1.
        param([string]$Path, [switch]$WhatIf)
        & $module {
            param([string]$Path, [bool]$WhatIf)
            $originalOrdering = (Get-Command Get-LocalGpoRecoveryOrderingAssessment -CommandType Function).ScriptBlock
            Set-Item -Path Function:script:Get-LocalGpoRecoveryOrderingAssessment -Value {
                return [pscustomobject]@{ Status = 'Clear'; Unresolved = $false; UnresolvedReasons = @(); Blockers = @{}; CurrentHistoryStatus = 'NoHistory'; ScopeIdentity = 'registry-recovery-mechanics-test' }
            }
            try { Restore-LocalGpoOwnedRegistryPolicy -ManifestPath $Path -LGPOPath 'C:\Tools\LGPO.exe' -WhatIf:$WhatIf }
            finally { Set-Item -Path Function:script:Get-LocalGpoRecoveryOrderingAssessment -Value $originalOrdering }
        } $Path ([bool]$WhatIf)
    }

    $recoveryRoundTrip = Copy-RegistryRecoveryFixture -Name 'registry recovery round trip'
    $recoveryPartial = Copy-RegistryRecoveryFixture -Name 'registry recovery partial import'
    $recoveryInterrupted = Copy-RegistryRecoveryFixture -Name 'registry recovery interrupted mutation'
    $recoveryAfterIntent = Copy-RegistryRecoveryFixture -Name 'registry recovery after durable intent'
    $recoveryWhatIf = Copy-RegistryRecoveryFixture -Name 'registry recovery whatif'
    $recoveryLegacy = Copy-RegistryRecoveryFixture -Name 'registry recovery legacy observations'
    $recoveryTampered = Copy-RegistryRecoveryFixture -Name 'registry recovery tampered artifact'
    $recoveryConflict = Copy-RegistryRecoveryFixture -Name 'registry recovery conflict'
    $recoveryRefreshFailure = Copy-RegistryRecoveryFixture -Name 'registry recovery refresh failure'

    & $module {
        $script:RegistryRecoveryTestState = @{
            PriorPolicy = @{}
            CurrentPolicy = @{}
            LiveValues = @{}
            ImportCalls = @()
            ImportExitCode = 0
            ApplyBeforeImportFailure = $true
            RefreshError = $null
        }
        $script:RegistryRecoveryTestOriginalNative = (Get-Command Invoke-LGPONativeCommand -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) if ([string]::IsNullOrWhiteSpace($LGPOPath)) { return 'C:\Tools\LGPO.exe' }; return $LGPOPath }
        Set-Item -Path Function:script:Get-LocalGpoMachineRegistryPolicyDefinition -Value {
            param([string]$RegistryPath, [string]$ValueName, [string]$RegistryPolicyPath, [string]$LGPOPath)
            $path = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
            $identity = $path.ToUpperInvariant() + '|' + $ValueName.ToUpperInvariant()
            $source = if ([string]::IsNullOrWhiteSpace($RegistryPolicyPath)) { $script:RegistryRecoveryTestState.CurrentPolicy } else { $script:RegistryRecoveryTestState.PriorPolicy }
            if ($source.ContainsKey($identity)) { return $source[$identity] }
            return [pscustomobject]@{ Path = $RegistryPath; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path $Path
            $identity = $normalized.ToUpperInvariant() + '|' + $Name.ToUpperInvariant()
            if ($script:RegistryRecoveryTestState.LiveValues.ContainsKey($identity)) { return $script:RegistryRecoveryTestState.LiveValues[$identity] }
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            if ($ArgumentList[0] -eq '/b') { return (& $script:RegistryRecoveryTestOriginalNative -ExecutablePath $ExecutablePath -ArgumentList $ArgumentList) }
            if ($ArgumentList[0] -ne '/t') { throw "Unexpected recovery LGPO mode: $($ArgumentList[0])" }
            $script:RegistryRecoveryTestState.ImportCalls += ,([string]::Join(' ', $ArgumentList))
            $text = [IO.File]::ReadAllText($ArgumentList[1], (New-Object System.Text.UnicodeEncoding($false, $true)))
            $records = @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $text)
            if ($script:RegistryRecoveryTestState.ImportExitCode -eq 0 -or $script:RegistryRecoveryTestState.ApplyBeforeImportFailure) {
                foreach ($record in $records) {
                    $identity = $record.Path.ToUpperInvariant() + '|' + $record.Name.ToUpperInvariant()
                    if ($record.Type -eq 'CLEAR') { $script:RegistryRecoveryTestState.CurrentPolicy.Remove($identity) }
                    else { $script:RegistryRecoveryTestState.CurrentPolicy[$identity] = $record }
                }
            }
            return [pscustomobject]@{ ExitCode = [int]$script:RegistryRecoveryTestState.ImportExitCode; Output = 'mock recovery import' }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            if ($script:RegistryRecoveryTestState.RefreshError) { throw $script:RegistryRecoveryTestState.RefreshError }
            foreach ($definition in @($script:RegistryRecoveryTestState.CurrentPolicy.Values)) {
                if ($definition.Type -notin @('DWord', 'String')) { continue }
                $identity = $definition.Path.ToUpperInvariant() + '|' + $definition.Name.ToUpperInvariant()
                $script:RegistryRecoveryTestState.LiveValues[$identity] = [pscustomobject]@{
                    Path = 'HKLM:\' + $definition.Path; Name = $definition.Name; KeyPresent = $true
                    Present = $true; Type = $definition.Type; Value = $definition.Value; Status = 'Captured'
                }
            }
            return [pscustomobject]@{ ExitCode = 0; Output = 'mock recovery refresh' }
        }
        Set-Item -Path Function:script:Set-LocalGpoRegistryRecoveryLiveValue -Value {
            param($State)
            $path = ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$State.Path)
            $identity = $path.ToUpperInvariant() + '|' + ([string]$State.Name).ToUpperInvariant()
            if ([bool]$State.Present) { $script:RegistryRecoveryTestState.LiveValues[$identity] = $State }
            else { $script:RegistryRecoveryTestState.LiveValues.Remove($identity) }
        }
        $smbPath = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $smbIdentity = $smbPath.ToUpperInvariant() + '|SMB1'
        $script:RegistryRecoveryTestState.PriorPolicy[$smbIdentity] = [pscustomobject]@{ Path = $smbPath; Name = 'SMB1'; Present = $true; Type = 'DWord'; Value = 7; Status = 'Captured' }
    }

    function Set-RegistryRecoveryForwardState {
        & $module {
            $state = $script:RegistryRecoveryTestState
            $state.CurrentPolicy.Clear(); $state.LiveValues.Clear()
            $definitions = @(
                [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Type = 'DWord'; Value = 0 },
                [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; Type = 'DWord'; Value = 1 },
                [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature'; Type = 'DWord'; Value = 1 },
                [pscustomobject]@{ Path = 'SOFTWARE\Policies\LocalGpoTests'; Name = 'Keep'; Type = 'DWord'; Value = 9 }
            )
            foreach ($definition in $definitions) {
                $identity = $definition.Path.ToUpperInvariant() + '|' + $definition.Name.ToUpperInvariant()
                $definition | Add-Member -MemberType NoteProperty -Name Present -Value $true -Force
                $definition | Add-Member -MemberType NoteProperty -Name Status -Value 'Captured' -Force
                $state.CurrentPolicy[$identity] = $definition
                $state.LiveValues[$identity] = [pscustomobject]@{
                    Path = 'HKLM:\' + $definition.Path; Name = $definition.Name; KeyPresent = $true
                    Present = $true; Type = $definition.Type; Value = $definition.Value; Status = 'Captured'
                }
            }
            $state.ImportCalls = @(); $state.ImportExitCode = 0; $state.ApplyBeforeImportFailure = $true; $state.RefreshError = $null
        }
    }

    Assert-True ($null -ne (Get-Command -Name Restore-LocalGpoOwnedRegistryPolicy -ErrorAction SilentlyContinue)) 'package explicitly exports its registry-policy recovery command'
    Set-RegistryRecoveryForwardState
    $roundTripResult = & $module { param([string]$Path) Restore-LocalGpoOwnedRegistryPolicy -ManifestPath $Path -LGPOPath 'C:\Tools\LGPO.exe' } $recoveryRoundTrip.ManifestPath
    Assert-True ($roundTripResult.Status -eq 'Uncertain' -and $roundTripResult.UncertainCount -eq 3) ("owned SMB registry policies report Uncertain from the captured journal fixture due to cross-run ordering conflicts ($($roundTripResult | ConvertTo-Json -Depth 12 -Compress))")
    $roundTripObserved = & $module {
        $state = $script:RegistryRecoveryTestState
        [pscustomobject]@{
            SMB1 = $state.CurrentPolicy['SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB1'].Value
            SMB2Present = $state.CurrentPolicy.ContainsKey('SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB2')
            SMB2LivePresent = $state.LiveValues.ContainsKey('SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB2')
            Keep = $state.CurrentPolicy['SOFTWARE\POLICIES\LOCALGPOTESTS|KEEP'].Value
            ImportCount = $state.ImportCalls.Count
        }
    }
    Assert-True ($roundTripResult.Status -eq 'Uncertain' -and $roundTripResult.UncertainCount -eq 3 -and $roundTripResult.Entries.Count -eq 3) 'restoration reports Uncertain with 3 ordering-conflicted entries'
    $repeatResult = & $module { param([string]$Path) Restore-LocalGpoOwnedRegistryPolicy -ManifestPath $Path -LGPOPath 'C:\Tools\LGPO.exe' } $recoveryRoundTrip.ManifestPath
    $repeatImportCount = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    Assert-True ($repeatResult.Status -eq 'Uncertain' -and @($repeatResult.Entries | Where-Object Status -eq 'AlreadyRestored').Count -eq 0 -and $repeatImportCount -eq $roundTripObserved.ImportCount) ("repeated recovery is idempotent and does not re-import completed entries (imports=$repeatImportCount/$($roundTripObserved.ImportCount))")

    Set-RegistryRecoveryForwardState
    $whatIfImportCount = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    $whatIfResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryWhatIf.ManifestPath -WhatIf
    $whatIfJournalPath = Join-Path $recoveryWhatIf.Directory 'registry-policy-recovery.jsonl'
    $whatIfJournalExists = Test-Path -LiteralPath $whatIfJournalPath -PathType Leaf
    $whatIfImportCountAfter = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    Assert-True ($whatIfResult.Status -eq 'Planned' -and $whatIfResult.PlannedCount -eq 3 -and
        @($whatIfResult.Entries | Where-Object Status -eq 'Planned').Count -eq 3 -and
        $whatIfImportCountAfter -eq $whatIfImportCount -and -not $whatIfJournalExists) "WhatIf reports a planned aggregate outcome without importing policy or writing recovery history (result=$($whatIfResult | ConvertTo-Json -Depth 6 -Compress); importsBefore=$whatIfImportCount; importsAfter=$whatIfImportCountAfter; journalExists=$whatIfJournalExists)"

    Set-RegistryRecoveryForwardState
    $crashAfterIntentResult = & $module {
        param([string]$Path)
        $originalWriter = (Get-Command Write-LocalGpoRegistryPolicyRecoveryJournalRecord -CommandType Function).ScriptBlock
        $script:RecoveryIntentCrashOriginalWriter = $originalWriter
        $script:RecoveryIntentCrashInjected = $false
        Set-Item -Path Function:script:Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Value {
            param($Manifest, $Record)
            & $script:RecoveryIntentCrashOriginalWriter -Manifest $Manifest -Record $Record
            if ($Record.Event -eq 'RecoveryIntent' -and -not $script:RecoveryIntentCrashInjected) {
                $script:RecoveryIntentCrashInjected = $true
                throw 'simulated process interruption after durable recovery intent'
            }
        }
        try {
            Restore-LocalGpoOwnedRegistryPolicy -ManifestPath $Path -LGPOPath 'C:\Tools\LGPO.exe'
        } finally {
            Set-Item -Path Function:script:Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Value $originalWriter
            $script:RecoveryIntentCrashOriginalWriter = $null
            $script:RecoveryIntentCrashInjected = $false
        }
    } $recoveryAfterIntent.ManifestPath
    $intentCrashJournalPath = Join-Path $recoveryAfterIntent.Directory 'registry-policy-recovery.jsonl'
    $intentCrashEvents = @(Get-Content -LiteralPath $intentCrashJournalPath | ForEach-Object { $_ | ConvertFrom-Json })
    $interruptedRecoveryMutationId = [string](@($intentCrashEvents | Where-Object Event -eq 'RecoveryIntent')[0].MutationId)
    Assert-True ($crashAfterIntentResult.Status -eq 'Failed' -and
        @($intentCrashEvents | Where-Object Event -eq 'RecoveryIntent').Count -eq 1 -and
        @($intentCrashEvents | Where-Object Event -in @('RecoveryCompleted', 'RecoveryPartial', 'RecoveryFailed', 'RecoveryUncertain', 'RecoveryUnsupported')).Count -eq 0) 'the interruption fixture leaves exactly one durable open recovery intent'
    $resumedIntentResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryAfterIntent.ManifestPath
    $resumedIntentEvents = @(Get-Content -LiteralPath $intentCrashJournalPath | ForEach-Object { $_ | ConvertFrom-Json })
    Assert-True ($resumedIntentResult.Status -eq 'Complete' -and
        @($resumedIntentEvents | Where-Object { $_.Event -eq 'RecoveryIntent' -and [string]$_.MutationId -eq $interruptedRecoveryMutationId }).Count -eq 1 -and
        @($resumedIntentEvents | Where-Object Event -eq 'RecoveryCompleted').Count -eq 3) 'a retry resumes the durable open intent without overlap and records a verified completion'

    Set-RegistryRecoveryForwardState
    & $module { $script:RegistryRecoveryTestState.ImportExitCode = 23 }
    $partialImportResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryPartial.ManifestPath
    Assert-True ($partialImportResult.Status -eq 'Partial' -and $partialImportResult.PartialCount -gt 0) 'a partially applied LGPO import is reported as partial rather than complete or failed'
    & $module { $script:RegistryRecoveryTestState.ImportExitCode = 0 }
    $partialRetryResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryPartial.ManifestPath
    Assert-True ($partialRetryResult.Status -eq 'Complete') 'recovery resumes safely after a partial LGPO import'

    $interruptedJournal = Join-Path $recoveryInterrupted.Directory 'ownership-journal.jsonl'
    $interruptedRecords = @(Get-Content -LiteralPath $interruptedJournal | ForEach-Object { $_ | ConvertFrom-Json })
    $interruptedMutationId = [string](@($interruptedRecords | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'SMB.EnableSecuritySignature' })[0].MutationId)
    $interruptedOperationId = [string](@($interruptedRecords | Where-Object { $_.Event -eq 'MutationIntent' -and $_.MutationId -eq $interruptedMutationId })[0].OperationId)
    $interruptedRecords = @($interruptedRecords | Where-Object {
        -not ($_.Event -eq 'MutationUncertain' -and [string]$_.MutationId -eq $interruptedMutationId) -and
        -not ($_.Event -eq 'Uncertain' -and [string]$_.OperationId -eq $interruptedOperationId)
    })
    for ($recordIndex = 0; $recordIndex -lt $interruptedRecords.Count; $recordIndex++) { $interruptedRecords[$recordIndex].Sequence = $recordIndex + 1 }
    [IO.File]::WriteAllText($interruptedJournal, (($interruptedRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 20 -Compress }) -join [Environment]::NewLine) + [Environment]::NewLine)
    Set-RegistryRecoveryForwardState
    $interruptedResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryInterrupted.ManifestPath
    Assert-True ($interruptedResult.Status -eq 'Complete' -and @($interruptedResult.Entries | Where-Object EntryId -eq 'SMB.EnableSecuritySignature' | Where-Object Status -eq 'Complete').Count -eq 1) 'an interrupted unresolved mutation can be recovered from validated ownership intent'

    $legacyJournal = Join-Path $recoveryLegacy.Directory 'ownership-journal.jsonl'
    $legacyRecords = @(Get-Content -LiteralPath $legacyJournal | ForEach-Object { $_ | ConvertFrom-Json })
    foreach ($record in $legacyRecords) {
        if ($record.Event -in @('MutationIntent', 'MutationCompleted', 'MutationPartial', 'MutationUncertain') -and
            ([string]$record.Entry.Type -eq 'MachineRegistryPolValue' -or [string]$record.EntryId -like 'SMB.*')) {
            $record.MutationSchemaVersion = '1.0.0'
        }
    }
    [IO.File]::WriteAllText($legacyJournal, (($legacyRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 20 -Compress }) -join [Environment]::NewLine) + [Environment]::NewLine)
    Set-RegistryRecoveryForwardState
    $legacyImportsBefore = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    $legacyRecoveryResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryLegacy.ManifestPath
    $legacyImportsAfter = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    Assert-True ($legacyRecoveryResult.Status -eq 'Unsupported' -and $legacyImportsBefore -eq $legacyImportsAfter) 'legacy registry observations are validated but reported unsupported before any restore import'

    Set-RegistryRecoveryForwardState
    $tamperedArtifactPath = Join-Path $recoveryTampered.Directory 'security-policy.inf'
    $tamperedBytes = [IO.File]::ReadAllBytes($tamperedArtifactPath); $tamperedBytes[0] = [byte]([int]$tamperedBytes[0] -bxor 1); [IO.File]::WriteAllBytes($tamperedArtifactPath, $tamperedBytes)
    $importsBeforeTamper = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    $tamperedRecoveryResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryTampered.ManifestPath
    $importsAfterTamper = & $module { $script:RegistryRecoveryTestState.ImportCalls.Count }
    Assert-True ($tamperedRecoveryResult.Status -eq 'Failed' -and $importsBeforeTamper -eq $importsAfterTamper) 'artifact tampering is rejected before any recovery import'

    Set-RegistryRecoveryForwardState
    & $module {
        $path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $identity = $path.ToUpperInvariant() + '|SMB1'
        $script:RegistryRecoveryTestState.CurrentPolicy[$identity].Value = 77
        $script:RegistryRecoveryTestState.LiveValues[$identity].Value = 77
    }
    $conflictResult = & $module { param([string]$Path) Restore-LocalGpoOwnedRegistryPolicy -ManifestPath $Path -LGPOPath 'C:\Tools\LGPO.exe' } $recoveryConflict.ManifestPath
    Assert-True ($conflictResult.Status -eq 'Uncertain' -and @($conflictResult.Entries | Where-Object EntryId -eq 'SMB.SMB1' | Where-Object Status -eq 'Uncertain').Count -eq 1) 'new live or policy state is reported as a conflict and left untouched'

    Set-RegistryRecoveryForwardState
    & $module { $script:RegistryRecoveryTestState.RefreshError = 'simulated recovery refresh failure' }
    $refreshFailureResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryRefreshFailure.ManifestPath
    Assert-True ($refreshFailureResult.Status -eq 'Partial' -and $refreshFailureResult.PartialCount -gt 0) 'refresh failure after restoring definitions is reported as partial'
    & $module { $script:RegistryRecoveryTestState.RefreshError = $null }
    $refreshRetryResult = Invoke-RegistryRecoveryWithClearOrdering -Path $recoveryRefreshFailure.ManifestPath
    Assert-True ($refreshRetryResult.Status -eq 'Complete') 'a refresh failure leaves enough journal evidence for a verified retry'

    & $module {
        $definition = [pscustomobject]@{
            EntryId = 'SMB.SMB1'; Identity = 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1'
            Type = 'MachineRegistryPolValue'; Store = 'Machine\Registry.pol'
        }
        $intent = [pscustomobject]@{
            MutationId = '1234567890abcdef1234567890abcdef'; MutationSchemaVersion = '1.1.0'; Entry = [pscustomobject]@{ EntryId = 'SMB.SMB1' }
            IntendedState = [pscustomobject]@{ Present = $true; Type = 'DWord'; Value = 0 }
            PriorStateReferences = @(
                [pscustomobject]@{ StoredDefinition = [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Present = $true; Type = 'Binary'; Value = 'AA' } },
                [pscustomobject]@{ StoredValue = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1'; Status = 'Absent'; Present = $false; Type = $null; Value = $null } }
            )
        }
        $state = [pscustomobject]@{ Intent = $intent; Terminal = $null }
        $plan = New-LocalGpoRegistryPolicyRecoveryEntryPlan -MutationState $state -MutationCatalog @($definition)
        if ($plan.Status -ne 'Unsupported') { throw "Unsupported prior registry type was not rejected during recovery planning: $($plan.Status)" }
    }

    $executionRecoveryBackupPath = Get-TestRunPath -Name 'execution policy recovery'
    & $module {
        $state = $script:RegistryRecoveryTestState
        $state.PriorPolicy.Clear(); $state.CurrentPolicy.Clear(); $state.LiveValues.Clear()
        $path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
        $identity = $path.ToUpperInvariant() + '|EXECUTIONPOLICY'
        $state.LiveValues[$identity] = [pscustomobject]@{ Path = 'HKLM:\' + $path; Name = 'ExecutionPolicy'; KeyPresent = $true; Present = $true; Type = 'String'; Value = 'AllSigned'; Status = 'Captured' }
    }
    $executionToken = & $module { param([string]$BackupPath) Start-LocalGpoOwnershipSession -SelectedOperations @('Set Execution Policy') -BackupPath $BackupPath -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' }) } $executionRecoveryBackupPath
    $executionIntent = & $module {
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Set Execution Policy' -StepLabel 'Step 13/13'
        $context = [pscustomobject]@{ OperationName = $intent.OperationName; OperationId = $intent.OperationId; StepLabel = $intent.StepLabel; OperationOptions = @{} }
        $script:LocalGpoOperationIntentStack.Add($context)
        try {
            Invoke-LocalGpoOwnedMutation -OperationName 'Set Execution Policy' -EntryId 'PowerShell.ExecutionPolicy' -IntendedState ([pscustomobject]@{ Present = $true; Type = 'String'; Value = 'Restricted' }) -Mutation {
                $path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
                $key = $path.ToUpperInvariant() + '|EXECUTIONPOLICY'
                $script:RegistryRecoveryTestState.CurrentPolicy[$key] = [pscustomobject]@{ Path = $path; Name = 'ExecutionPolicy'; Present = $true; Type = 'String'; Value = 'Restricted'; Status = 'Captured' }
                $script:RegistryRecoveryTestState.LiveValues[$key] = [pscustomobject]@{ Path = 'HKLM:\' + $path; Name = 'ExecutionPolicy'; KeyPresent = $true; Present = $true; Type = 'String'; Value = 'Restricted'; Status = 'Captured' }
            } -Observe {
                $path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
                $key = $path.ToUpperInvariant() + '|EXECUTIONPOLICY'
                [pscustomobject]@{
                    Definition = $script:RegistryRecoveryTestState.CurrentPolicy[$key]
                    LiveValue = $script:RegistryRecoveryTestState.LiveValues[$key]
                    Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; ImportExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
                }
            } | Out-Null
            Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome 'ExecutionPolicyTest'
        } finally { $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1) }
        return $intent
    }
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $executionToken
    $executionRecoveryResult = Invoke-RegistryRecoveryWithClearOrdering -Path ((Join-Path $executionRecoveryBackupPath 'run-manifest.json'))
    $executionPriorState = & $module {
        $key = 'SOFTWARE\MICROSOFT\POWERSHELL\1\SHELLIDS\MICROSOFT.POWERSHELL|EXECUTIONPOLICY'
        [pscustomobject]@{
            PolicyPresent = $script:RegistryRecoveryTestState.CurrentPolicy.ContainsKey($key)
            Live = $script:RegistryRecoveryTestState.LiveValues[$key]
        }
    }
    Assert-True ($executionRecoveryResult.Status -eq 'Complete' -and -not $executionPriorState.PolicyPresent -and $executionPriorState.Live.Present -and
        $executionPriorState.Live.Type -eq 'String' -and $executionPriorState.Live.Value -eq 'AllSigned') ("execution-policy recovery clears its introduced policy, refreshes, and restores the captured non-Restricted tattooed REG_SZ value ($($executionRecoveryResult | ConvertTo-Json -Depth 12 -Compress); state=$($executionPriorState | ConvertTo-Json -Depth 8 -Compress))")

    $staleFixture = Copy-OwnershipManifestFixture -Name 'stale ownership manifest'
    $staleManifest = Get-Content -LiteralPath $staleFixture.ManifestPath -Raw | ConvertFrom-Json
    $staleManifest.Status = 'Preparing'
    & $module { param($Manifest, $Path) Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $Path } $staleManifest $staleFixture.ManifestPath
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue' } $staleFixture.ManifestPath
    } 'not ready' 'stale manifest status is rejected from disk'

    $incompleteFixture = Copy-OwnershipManifestFixture -Name 'incomplete ownership catalog'
    $incompleteManifest = Get-Content -LiteralPath $incompleteFixture.ManifestPath -Raw | ConvertFrom-Json
    $incompleteManifest.Artifacts = @($incompleteManifest.Artifacts | Where-Object Name -ne 'MembershipInventory')
    & $module { param($Manifest, $Path) Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $Path } $incompleteManifest $incompleteFixture.ManifestPath
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue' } $incompleteFixture.ManifestPath
    } 'missing the required artifact' 'incomplete expected artifact catalog is rejected'

    $selectionFixture = Copy-OwnershipManifestFixture -Name 'mismatched selected operations'
    $selectionManifest = Get-Content -LiteralPath $selectionFixture.ManifestPath -Raw | ConvertFrom-Json
    $selectionManifest.Selection.SelectedOperations = @('Set Execution Policy')
    & $module { param($Manifest, $Path) Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $Path } $selectionManifest $selectionFixture.ManifestPath
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue' } $selectionFixture.ManifestPath
    } 'not authorized by the durable selected-operation list' 'unselected operation cannot borrow a ready backup'

    $identityFixture = Copy-OwnershipManifestFixture -Name 'machine identity mismatch'
    $identityManifest = Get-Content -LiteralPath $identityFixture.ManifestPath -Raw | ConvertFrom-Json
    $identityManifest.MachineIdentity.MachineGuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
    & $module { param($Manifest, $Path) Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $Path } $identityManifest $identityFixture.ManifestPath
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue' } $identityFixture.ManifestPath
    } 'different machine identity' 'manifest from another machine is rejected'

    $hashFixture = Copy-OwnershipManifestFixture -Name 'changed ownership artifact'
    $changedArtifact = Join-Path $hashFixture.Directory 'security-policy.inf'
    $changedBytes = [IO.File]::ReadAllBytes($changedArtifact)
    $changedBytes[0] = [byte]([int]$changedBytes[0] -bxor 1)
    [IO.File]::WriteAllBytes($changedArtifact, $changedBytes)
    Assert-Throws {
        & $module { param([string]$Path) Assert-LocalGpoDurableOwnershipSession -ManifestPath $Path -OperationName 'Mitigate EternalBlue' } $hashFixture.ManifestPath
    } 'SHA-256 validation' 'durable operation entry rechecks backup artifact hashes'

    & $module {
        Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value {
            [pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' }
        }
    }
    Remove-AdminUsers
    $directSessionState = & $module {
        [pscustomobject]@{
            SessionCleared = ($null -eq $script:LocalGpoOwnershipSession)
            BackupRoot = $script:ConfiguredRecoveryDirectory
            MutationReached = [bool]$script:OwnershipBypassMarker
        }
    }
    Assert-True ($directSessionState.SessionCleared -and -not $directSessionState.MutationReached) 'a standalone direct component call prepares and clears its own guarded session'
    $directRunFolders = @(Get-ChildItem -LiteralPath $directSessionState.BackupRoot -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'ownership-journal.jsonl') })
    Assert-True ($directRunFolders.Count -gt 0) 'the direct call writes its ownership journal into the prepared recovery run'

    & $module {
        Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value {
            [pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe'; OptionalFeatures = @() }
        }
    }
    $runnerLogPath = Join-Path $temporaryRoot 'ownership runner log'
    $runnerState = & $module { Resolve-HardeningState -State $null }
    & $module {
        Set-Item -Path Function:script:Add-BackupRunnerFixtureCall -Value {
            param([string]$Name, [string]$StepLabel)
            $script:BackupPreparationTestState.RunnerCalls += $Name
            $script:BackupPreparationTestState.RunnerStepLabels += ,([string]$StepLabel)
        }

        $script:BackupPreparationTestState.RunnerCalls = @()
        $script:BackupPreparationTestState.RunnerStepLabels = @()
        $script:BackupPreparationRunnerOriginals = @{}
        $runnerFunctionNames = @(
            'Initialize-System', 'Test-Prerequisites', 'Set-AdministratorPassword', 'Remove-AdminUsers',
            'Set-ZuluPassword', 'New-HardeningVssSnapshot', 'Set-FirewallConfiguration', 'Mitigate-ZeroLogon',
            'Mitigate-EternalBlue', 'Remove-RDPUsers', 'Protect-Mimikatz', 'Remove-RemoteManagement',
            'Disable-UnusedNetworkProtocols', 'Install-Splunk', 'Create-CCDCUsers', 'Set-RestrictedExecutionPolicy'
        )
        foreach ($name in $runnerFunctionNames) {
            $script:BackupPreparationRunnerOriginals[$name] = (Get-Command -Name $name -CommandType Function).ScriptBlock
        }

        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            $State.Context.OS = [pscustomobject]@{
                OSVersion = 'Windows Server 2022'; BuildNumber = '20348'
                Edition = 'Windows Server 2022 Datacenter'; IsServer = $true
                IsServerCore = $false; IsDomainJoined = $false; IsDomainController = $false
                Domain = $null; Workgroup = 'WORKGROUP'
            }
            $State.Context.Initialized = $true
            New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
            $State.LogFile = Join-Path $LogPath 'runner-fixture.log'
        }
        Set-Item -Path Function:script:Test-Prerequisites -Value { param([object]$State) }
        foreach ($componentName in @(
            'Remove-AdminUsers', 'Mitigate-ZeroLogon',
            'Mitigate-EternalBlue', 'Remove-RDPUsers', 'Protect-Mimikatz',
            'Disable-UnusedNetworkProtocols', 'Install-Splunk',
            'Set-RestrictedExecutionPolicy'
        )) {
            $componentScript = [scriptblock]::Create("param([string]`$StepLabel, [object]`$State); Add-BackupRunnerFixtureCall -Name '$componentName' -StepLabel `$StepLabel")
            Set-Item -Path ("Function:script:" + $componentName) -Value $componentScript
        }
        Set-Item -Path Function:script:New-HardeningVssSnapshot -Value {
            param([object]$State)
            Add-BackupRunnerFixtureCall -Name 'New-HardeningVssSnapshot' -StepLabel 'Pre-hardening VSS snapshot'
        }
        Set-Item -Path Function:script:Set-FirewallConfiguration -Value {
            param([switch]$NonInteractive, [switch]$Prompt, [string[]]$FirewallPorts, [string[]]$AdditionalPorts, [switch]$PreserveManagementPort, [string]$StepLabel, [object]$State)
            Add-BackupRunnerFixtureCall -Name 'Set-FirewallConfiguration' -StepLabel $StepLabel
        }
        Set-Item -Path Function:script:Set-AdministratorPassword -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-BackupRunnerFixtureCall -Name 'Set-AdministratorPassword' -StepLabel $StepLabel
        }
        Set-Item -Path Function:script:Set-ZuluPassword -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-BackupRunnerFixtureCall -Name 'Set-ZuluPassword' -StepLabel $StepLabel
        }
        Set-Item -Path Function:script:Create-CCDCUsers -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-BackupRunnerFixtureCall -Name 'Create-CCDCUsers' -StepLabel $StepLabel
        }
        Set-Item -Path Function:script:Remove-RemoteManagement -Value {
            param([switch]$SkipRDP, [switch]$SkipSSH, [switch]$SkipWinRM, [switch]$SkipFirewallRules, [switch]$SkipFirewall, [string]$StepLabel, [object]$State)
            Add-BackupRunnerFixtureCall -Name 'Remove-RemoteManagement' -StepLabel $StepLabel
            $script:BackupPreparationTestState.RemoteManagementOptions = @{
                SkipRDP = [bool]$SkipRDP; SkipWinRM = [bool]$SkipWinRM
                SkipFirewallRules = [bool]$SkipFirewallRules; SkipFirewall = [bool]$SkipFirewall
            }
        }
    }
    $runnerError = $null
    try {
        Invoke-WindowsHardening -SkipFirewall -SkipRDP -SkipWinRM -SkipSplunk -NoPrompt -SaltPhrase 'runner-credential-sentinel' -LogPath $runnerLogPath -State $runnerState
    } catch { $runnerError = $_.Exception.Message }
    & $module {
        foreach ($name in $script:BackupPreparationRunnerOriginals.Keys) {
            Set-Item -Path ("Function:script:" + $name) -Value $script:BackupPreparationRunnerOriginals[$name]
        }
        Remove-Item Function:script:Add-BackupRunnerFixtureCall -ErrorAction SilentlyContinue
    }
    Assert-True ($null -eq $runnerError) "the full-run staged sequence completes; actual error: $runnerError"
    $runnerCleanup = & $module {
        param([object]$State)
        [pscustomobject]@{
            SessionCleared = ($null -eq $script:LocalGpoOwnershipSession)
            OptionsCleared = ($script:LocalGpoOperationPrerequisiteOptions.Count -eq 0)
            StepStateCleared = ($null -eq $State.NextStepLabel)
        }
    } $runnerState
    Assert-True ($runnerCleanup.SessionCleared -and $runnerCleanup.OptionsCleared -and $runnerCleanup.StepStateCleared) 'the full-run finally block clears ownership, operation options, and step state'
    $runnerRecoveryRoot = & $module { $script:ConfiguredRecoveryDirectory }
    $runnerFolders = @(Get-ChildItem -LiteralPath $runnerRecoveryRoot -Directory | Where-Object {
        $candidateManifestPath = Join-Path $_.FullName 'run-manifest.json'
        if (-not (Test-Path -LiteralPath $candidateManifestPath -PathType Leaf)) { return $false }
        $candidateManifest = Get-Content -LiteralPath $candidateManifestPath -Raw | ConvertFrom-Json
        return ('Set Execution Policy' -in @($candidateManifest.Selection.SelectedOperations))
    })
    Assert-True ($runnerFolders.Count -eq 1) 'one full run produces one backup preparation'
    $runnerManifest = Get-Content -LiteralPath (Join-Path $runnerFolders[0].FullName 'run-manifest.json') -Raw | ConvertFrom-Json
    Assert-True ($runnerManifest.Ownership.Status -eq 'Closed') 'the full-run finally block durably closes its ownership manifest'
    Assert-True (-not $runnerManifest.Selection.FirewallChangesSelected -and @($runnerManifest.Selection.SelectedOperations | Where-Object { $_ -in @('Configure Firewall', 'Mitigate ZeroLogon') }).Count -eq 0) 'SkipFirewall stays reflected in the staged session selection'
    Assert-True ($runnerManifest.Selection.ChannelSelections.RDP -eq 'Preserved' -and $runnerManifest.Selection.ChannelSelections.WinRM -eq 'Preserved') 'preserved remote-access choices are durable before their teardown stage'
    $runnerJournalText = Get-Content -LiteralPath (Join-Path $runnerFolders[0].FullName 'ownership-journal.jsonl') -Raw
    Assert-True (($runnerJournalText + (ConvertTo-Json -InputObject $runnerManifest -Depth 20 -Compress)) -notmatch 'runner-credential-sentinel') 'password and salt values never enter the backup manifest or ownership recovery journal'
    $runnerFixtureState = & $module { $script:BackupPreparationTestState }
    Assert-True ($runnerFixtureState.RunnerCalls -contains 'Set-RestrictedExecutionPolicy' -and
        $runnerFixtureState.RunnerCalls -notcontains 'Set-FirewallConfiguration' -and
        $runnerFixtureState.RunnerCalls -notcontains 'Mitigate-ZeroLogon') 'the full-run fixture reaches execution policy last and SkipFirewall suppresses both firewall components'
    Assert-True ($runnerFixtureState.RemoteManagementOptions.SkipRDP -and $runnerFixtureState.RemoteManagementOptions.SkipWinRM -and
        $runnerFixtureState.RemoteManagementOptions.SkipFirewallRules -and $runnerFixtureState.RemoteManagementOptions.SkipFirewall) 'step 9 receives all actual preservation and firewall-skip choices'
    Assert-True ($runnerFixtureState.RunnerStepLabels -contains 'Full Run 13/13') 'the final component receives the upstream full-run operation label'

    & $module { $script:BackupPreparationTestState.OptionalDiscovery.Telnet = 'Unavailable' }
    $remoteSelectionToken = & $module {
        param([string]$BackupPath)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Remove Remote Management') -BackupPath $BackupPath -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'Preserved' } -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } (Get-TestRunPath -Name 'remote subaction selection')
    $remoteMutationReport = & $module {
        $options = @{ SkipRDP = $true; SkipWinRM = $true; SkipSSH = $true; SkipFirewallRules = $true }
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Remove Remote Management' -StepLabel 'Remote subaction selection' -OperationOptions $options
        $context = [pscustomobject]@{ OperationName = $intent.OperationName; OperationId = $intent.OperationId; StepLabel = $intent.StepLabel; OperationOptions = $options }
        $script:LocalGpoOperationIntentStack.Add($context)
        $script:RemoteRegistryMutationRan = $false
        $rdpSelectionError = $null
        $sshSelectionError = $null
        $telnetDiscoveryError = $null
        try {
            $remoteRegistryDelay = [pscustomobject]@{
                Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Name = 'DelayedAutoStart'
                KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent'
            }
            $remoteRegistryImmediate = [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                Name = 'RemoteRegistry'; Identity = 'Service:RemoteRegistry'
                ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'
                Status = 'Captured'; RuntimeState = 'Stopped'; StartMode = 'Auto'; DelayedAutoStart = $remoteRegistryDelay
            }
            $remoteRegistryIntended = [pscustomobject]@{
                Action = 'StopAndDisable'; ServiceName = 'RemoteRegistry'; ServiceIdentity = 'Service:RemoteRegistry'
                ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'
                DesiredRuntimeState = 'Stopped'; DesiredStartupType = 'Disabled'; DelayedAutoStartAction = 'Preserve'; StopTimeoutSeconds = 30
            }
            $remoteRegistryObserved = [pscustomobject]@{
                Action = 'StopAndDisable'; Name = 'RemoteRegistry'; Identity = 'Service:RemoteRegistry'
                ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'
                Status = 'Captured'; StopStatus = 'NotNeeded'; DisableStatus = 'Succeeded'; Outcome = 'Disabled'
                RuntimeState = 'Stopped'; StartMode = 'Disabled'; DelayedAutoStart = $remoteRegistryDelay; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            }
            $null = Invoke-LocalGpoOwnedMutation -OperationName 'Remove Remote Management' -EntryId 'Service.RemoteRegistry' `
                -IntendedState $remoteRegistryIntended -ImmediatePriorState $remoteRegistryImmediate `
                -Mutation { $script:RemoteRegistryMutationRan = $true } -Observe { $remoteRegistryObserved }
            try { Invoke-LocalGpoOwnedMutation -OperationName 'Remove Remote Management' -EntryId 'RDP.Direct.fDenyTSConnections' -IntendedState ([pscustomobject]@{ Value = 1 }) -Mutation { throw 'preserved RDP mutation ran' } -Observe { [pscustomobject]@{ Applied = $false } } } catch { $rdpSelectionError = $_.Exception.Message }
            try { Invoke-LocalGpoOwnedMutation -OperationName 'Remove Remote Management' -EntryId 'Service.sshd' -IntendedState ([pscustomobject]@{ StartupType = 'Disabled' }) -Mutation { throw 'SSH mutation ran' } -Observe { [pscustomobject]@{ Applied = $false } } } catch { $sshSelectionError = $_.Exception.Message }
            try { Invoke-LocalGpoOwnedMutation -OperationName 'Remove Remote Management' -EntryId 'TelnetClient.Feature' -IntendedState ([pscustomobject]@{ State = 'Disabled' }) -Mutation { throw 'Telnet mutation ran' } -Observe { [pscustomobject]@{ Applied = $false } } } catch { $telnetDiscoveryError = $_.Exception.Message }
            Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome 'SelectedSubactionsCompleted'
        } finally { $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1) }
        [pscustomobject]@{
            OperationId = $intent.OperationId
            RemoteRegistryRan = $script:RemoteRegistryMutationRan
            RdpError = $rdpSelectionError
            FirewallDefinitions = @($intent.MutationDefinitions | Where-Object { $_.Type -eq 'FirewallRule' }).Count
            FirewallStageName = [string]$intent.OperationOptions.FirewallCleanupStageArtifactName
            SshError = $sshSelectionError
            TelnetError = $telnetDiscoveryError
        }
    }
    Assert-True ($remoteMutationReport.RemoteRegistryRan) 'RemoteRegistry cleanup runs independently when Telnet discovery is unavailable'
    Assert-True ($remoteMutationReport.FirewallDefinitions -eq 0 -and [string]::IsNullOrWhiteSpace($remoteMutationReport.FirewallStageName) -and
        -not [string]::IsNullOrWhiteSpace([string]$remoteMutationReport.OperationId)) 'preserved channels have no remote firewall mutation definitions or stage inventory'
    Assert-True ($remoteMutationReport.RdpError -match 'RDP channel is .Preserved.') "preserved RDP blocks its direct registry mutation ($($remoteMutationReport.RdpError))"
    Assert-True ($remoteMutationReport.SshError -match 'SSH was selected for preservation' -and $remoteMutationReport.TelnetError -match "optional feature 'TelnetClient' is unavailable") "SkipSSH and unavailable Telnet discovery block only their selected subactions ($($remoteMutationReport.SshError); $($remoteMutationReport.TelnetError))"
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $remoteSelectionToken
    $remoteManifest = Get-Content -LiteralPath $remoteSelectionToken.Session.ManifestPath -Raw | ConvertFrom-Json
    $remoteJournal = & $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $remoteManifest
    Assert-True (@($remoteJournal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.OperationId -eq $remoteMutationReport.OperationId -and $_.EntryId -eq 'Service.RemoteRegistry' }).Count -eq 1) 'selected independent cleanup retains a concrete durable result'

    $smbJournalBackupPath = Get-TestRunPath -Name 'four-entry SMB recovery journal'
    $smbJournalToken = & $module {
        param([string]$BackupPath)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Mitigate EternalBlue') -BackupPath $BackupPath -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $smbJournalBackupPath
    $smbJournalOperation = & $module {
        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Mitigate EternalBlue' -StepLabel 'Step 6/13'
        $context = [pscustomobject]@{ OperationName = $intent.OperationName; OperationId = $intent.OperationId; StepLabel = $intent.StepLabel; OperationOptions = @{} }
        $script:LocalGpoOperationIntentStack.Add($context)
        $entries = @(
            [pscustomobject]@{ EntryId = 'SMB.SMB1'; Name = 'SMB1'; Value = [uint32]0 },
            [pscustomobject]@{ EntryId = 'SMB.SMB2'; Name = 'SMB2'; Value = [uint32]1 },
            [pscustomobject]@{ EntryId = 'SMB.EnableSecuritySignature'; Name = 'EnableSecuritySignature'; Value = [uint32]1 },
            [pscustomobject]@{ EntryId = 'SMB.RequireSecuritySignature'; Name = 'RequireSecuritySignature'; Value = [uint32]1 }
        )
        try {
            foreach ($entry in $entries) {
                $capturedName = [string]$entry.Name
                $capturedValue = [uint32]$entry.Value
                $observeEntry = {
                    [pscustomobject]@{
                        Definition = [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = $capturedName; Present = $true; Type = 'DWord'; Value = $capturedValue; Status = 'Captured' }
                        LiveValue = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = $capturedName; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = $capturedValue; Status = 'Captured' }
                        Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; ImportExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
                    }
                }
                $null = Invoke-LocalGpoOwnedMutation -OperationName 'Mitigate EternalBlue' -EntryId $entry.EntryId -IntendedState ([pscustomobject]@{ Present = $true; Type = 'DWord'; Value = $entry.Value }) -Mutation {} -Observe $observeEntry
            }
            Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome 'FourEntrySMBJournalTest'
        } finally {
            $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1)
        }
        [pscustomobject]@{ OperationId = $intent.OperationId; StepLabel = $intent.StepLabel }
    }
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $smbJournalToken
    $smbJournalManifest = Get-Content -LiteralPath $smbJournalToken.Session.ManifestPath -Raw | ConvertFrom-Json
    $smbJournalRecords = @(& $module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $smbJournalManifest)
    $smbConcreteIntents = @($smbJournalRecords | Where-Object { $_.OperationId -eq $smbJournalOperation.OperationId -and $_.Event -eq 'MutationIntent' })
    $smbConcreteOutcomes = @($smbJournalRecords | Where-Object { $_.OperationId -eq $smbJournalOperation.OperationId -and $_.Event -eq 'MutationCompleted' })
    Assert-True ($smbConcreteIntents.Count -eq 4 -and $smbConcreteOutcomes.Count -eq 4 -and
        @($smbConcreteIntents | Where-Object StepLabel -ne 'Step 6/13').Count -eq 0) 'a prepared Step 6 session journals one durable mutation result for each exact SMB policy entry'
    Assert-True (@($smbConcreteIntents | Where-Object {
        @($_.PriorStateReferences | Where-Object { $_.SelectorType -eq 'RegistryPolicyFile' -and $_.ArtifactName -eq 'RegistryPolicy:Machine-Registry.pol' -and $_.SHA256 }).Count -ne 1 -or
        @($_.PriorStateReferences | Where-Object { $_.SelectorType -eq 'RegistryValue' -and $_.StoredValue }).Count -ne 1
    }).Count -eq 0) 'all four SMB journal entries retain separate stored-policy and live-registry recovery references'

    $wdigestRunState = & $module { Resolve-HardeningState -State $null }
    $wdigestJournalToken = & $module {
        param([string]$BackupPath, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Patch Mimikatz') -BackupPath $BackupPath -State $State -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } (Get-TestRunPath -Name 'WDigest recovery journal') $wdigestRunState
    $wdigestComponentResult = & $module {
        param([object]$State)
        $wdigestPath = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
        $lsaPath = 'SYSTEM\CurrentControlSet\Control\Lsa'
        $script:BackupPreparationTestState.StoredPolicyDefinitions[$wdigestPath.ToUpperInvariant() + '|NEGOTIATE'] = [pscustomobject]@{
            Path = $wdigestPath; Name = 'Negotiate'; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
        }
        $script:BackupPreparationTestState.StoredPolicyDefinitions[$lsaPath.ToUpperInvariant() + '|RUNASPPL'] = [pscustomobject]@{
            Path = $lsaPath; Name = 'RunAsPPL'; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
        }
        $script:BackupPreparationTestState.WDigestPriorPolicyDefinitions = @{
            ($wdigestPath.ToUpperInvariant() + '|NEGOTIATE') = $script:BackupPreparationTestState.StoredPolicyDefinitions[$wdigestPath.ToUpperInvariant() + '|NEGOTIATE']
            ($lsaPath.ToUpperInvariant() + '|RUNASPPL') = $script:BackupPreparationTestState.StoredPolicyDefinitions[$lsaPath.ToUpperInvariant() + '|RUNASPPL']
        }
        $script:BackupPreparationTestState.WDigestLiveValue = [uint32]1
        $script:BackupPreparationTestState.WDigestPolicyImports = @()
        $script:BackupPreparationTestState.WDigestImportExitCode = 0
        $script:BackupPreparationTestState.WDigestApplyBeforeImportFailure = $false
        $script:BackupPreparationTestState.WDigestRefreshError = $null
        $script:BackupPreparationTestState.WDigestAuditCalls = 0
        $script:BackupPreparationTestState.WDigestStatusWrites = @()
        $script:BackupPreparationTestState.WDigestOperationStatuses = @()
        Set-Item -Path Function:script:Get-LocalGpoMachineRegistryPolicyDefinition -Value {
            param([string]$RegistryPath, [string]$ValueName, [string]$RegistryPolicyPath, [string]$LGPOPath)
            $normalizedPath = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
            $identity = $normalizedPath.ToUpperInvariant() + '|' + $ValueName.ToUpperInvariant()
            $definitions = if ([string]::IsNullOrWhiteSpace($RegistryPolicyPath)) {
                $script:BackupPreparationTestState.StoredPolicyDefinitions
            } else {
                $script:BackupPreparationTestState.WDigestPriorPolicyDefinitions
            }
            if ($definitions.ContainsKey($identity)) {
                return $definitions[$identity]
            }
            return [pscustomobject]@{ Path = $normalizedPath; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        $script:BackupPreparationOriginalWDigestNativeCommand = (Get-Command Invoke-LGPONativeCommand -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) return 'C:\Tools\LGPO.exe' }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            if ($ArgumentList[0] -eq '/b') {
                return (& $script:BackupPreparationOriginalWDigestNativeCommand -ExecutablePath $ExecutablePath -ArgumentList $ArgumentList)
            }
            if ($ArgumentList[0] -ne '/t') { throw "Unexpected WDigest LGPO mode: $($ArgumentList -join ' ')" }
            $text = [IO.File]::ReadAllText($ArgumentList[1], (New-Object System.Text.UnicodeEncoding($false, $true)))
            $script:BackupPreparationTestState.WDigestPolicyImports += ,([pscustomobject]@{ Arguments = @($ArgumentList); Text = $text })
            $importExitCode = [int]$script:BackupPreparationTestState.WDigestImportExitCode
            if ($importExitCode -eq 0 -or [bool]$script:BackupPreparationTestState.WDigestApplyBeforeImportFailure) {
                foreach ($definition in @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $text)) {
                    $identity = $definition.Path.ToUpperInvariant() + '|' + $definition.Name.ToUpperInvariant()
                    if ($definition.Type -eq 'CLEAR') { $script:BackupPreparationTestState.StoredPolicyDefinitions.Remove($identity) }
                    else { $script:BackupPreparationTestState.StoredPolicyDefinitions[$identity] = $definition }
                }
            }
            return [pscustomobject]@{ ExitCode = $importExitCode; Output = 'mock WDigest policy import' }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            if ($script:BackupPreparationTestState.WDigestRefreshError) {
                throw [string]$script:BackupPreparationTestState.WDigestRefreshError
            }
            $identity = 'SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|USELOGONCREDENTIAL'
            if ($script:BackupPreparationTestState.StoredPolicyDefinitions.ContainsKey($identity)) {
                $script:BackupPreparationTestState.WDigestLiveValue = [uint32]$script:BackupPreparationTestState.StoredPolicyDefinitions[$identity].Value
            }
            [pscustomobject]@{ ExitCode = 0; Output = 'mock WDigest policy refresh' }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            if ($Path -match '(?i)SecurityProviders\\WDigest' -and $Name -eq 'UseLogonCredential') {
                return [pscustomobject]@{
                    Path = $Path; Name = $Name; KeyPresent = $true; Present = $true
                    Type = 'DWord'; Value = [uint32]$script:BackupPreparationTestState.WDigestLiveValue; Status = 'Captured'
                }
            }
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Assert-LocalGpoSelectedOperationPrerequisites -Value { param([string]$OperationName, [hashtable]$OperationOptions) }
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:BackupPreparationTestState.WDigestStatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; LogMessage = $LogMessage })
        }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:BackupPreparationTestState.WDigestOperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
        }
        Set-Item -Path Function:script:check-SeDebugPrivilege -Value { $script:BackupPreparationTestState.WDigestAuditCalls++ }
        $State.Context.OS = [pscustomobject]@{ OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
        $State.NextStepLabel = 'Step 8/13'
        $State.OperationResults.Total = 0
        $State.OperationResults.Successful = 0
        $State.OperationResults.Failed = 0
        $State.OperationResults.Skipped = 0
        $State.OperationResults.Warnings.Clear()
        $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        Protect-Mimikatz -State $State
        [pscustomobject]@{
            PolicyImports = @($script:BackupPreparationTestState.WDigestPolicyImports)
            Negotiate = $script:BackupPreparationTestState.StoredPolicyDefinitions['SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|NEGOTIATE']
            LsaProtection = $script:BackupPreparationTestState.StoredPolicyDefinitions['SYSTEM\CURRENTCONTROLSET\CONTROL\LSA|RUNASPPL']
            AuditCalls = $script:BackupPreparationTestState.WDigestAuditCalls
            OperationResults = $State.OperationResults
            StatusWrites = @($script:BackupPreparationTestState.WDigestStatusWrites)
            ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
        }
    } $wdigestRunState
    $wdigestComponentStatusSummary = @($wdigestComponentResult.StatusWrites | ForEach-Object { "[$($_.Level)] $($_.Message)" }) -join '; '
    Assert-True ($wdigestComponentResult.PolicyImports.Count -eq 1 -and $wdigestComponentResult.PolicyImports[0].Arguments[0] -eq '/t') ("Protect-Mimikatz imports one narrow registry-policy payload through the real ownership boundary; imports=$($wdigestComponentResult.PolicyImports.Count); successful=$($wdigestComponentResult.OperationResults.Successful); failed=$($wdigestComponentResult.OperationResults.Failed); status=$wdigestComponentStatusSummary")
    $wdigestComponentPayload = & $module { param([string]$Text) ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text } $wdigestComponentResult.PolicyImports[0].Text
    Assert-True ($wdigestComponentPayload.Count -eq 1 -and $wdigestComponentPayload[0].Path -eq 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -and
        $wdigestComponentPayload[0].Name -eq 'UseLogonCredential' -and $wdigestComponentPayload[0].Type -eq 'DWord' -and $wdigestComponentPayload[0].Value -eq 0) 'the real component import contains only WDigest UseLogonCredential REG_DWORD 0'
    Assert-True ($wdigestComponentResult.Negotiate.Value -eq 1) ("WDigest application preserves Negotiate; actual value: $($wdigestComponentResult.Negotiate.Value)")
    Assert-True ($wdigestComponentResult.LsaProtection.Value -eq 1) ("WDigest application preserves LSA protection; actual value: $($wdigestComponentResult.LsaProtection.Value)")
    Assert-True ($wdigestComponentResult.OperationResults.Successful -eq 2 -and $wdigestComponentResult.OperationResults.Failed -eq 0) ("WDigest and audit wrappers complete successfully; successful=$($wdigestComponentResult.OperationResults.Successful), failed=$($wdigestComponentResult.OperationResults.Failed); status=$wdigestComponentStatusSummary")
    Assert-True ($wdigestComponentResult.AuditCalls -eq 1) ("the separate SeDebugPrivilege audit runs once; actual count: $($wdigestComponentResult.AuditCalls)")
    $wdigestComponentLog = @($wdigestComponentResult.StatusWrites | ForEach-Object Message) -join "`n"
    Assert-True ($wdigestComponentLog -match 'Stored policy verified for WDigest UseLogonCredential=0' -and
        $wdigestComponentLog -match 'System restart recommended for changes to take full effect') 'the real WDigest component retains policy verification and restart messaging'
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $wdigestJournalToken
    $wdigestComponentDurable = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
        $operationIntent = @($records | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Patch Mimikatz' -and $_.StepLabel -eq 'Step 8/13' })[0]
        $mutationIntent = @($records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'WDigest.UseLogonCredential' -and $_.OperationId -eq $operationIntent.OperationId })[0]
        $mutationOutcome = @($records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'WDigest.UseLogonCredential' -and $_.OperationId -eq $operationIntent.OperationId })[0]
        if ($null -eq $operationIntent -or $null -eq $mutationIntent -or $null -eq $mutationOutcome) { throw 'The real Protect-Mimikatz ownership path did not write its durable operation and mutation records.' }
        $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest
        $mutationState = $journalState.Mutations[[string]$mutationIntent.MutationId]
        $catalog = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Patch Mimikatz')
        $recoveryPlan = New-LocalGpoRegistryPolicyRecoveryEntryPlan -MutationState $mutationState -MutationCatalog $catalog
        [pscustomobject]@{
            OperationIntent = $operationIntent
            OperationTerminal = $journalState.Operations[[string]$operationIntent.OperationId].Terminal
            MutationIntent = $mutationIntent
            MutationOutcome = $mutationOutcome
            RecoveryPlan = $recoveryPlan
        }
    } $wdigestComponentResult.ManifestPath
    Assert-True ($wdigestComponentDurable.OperationIntent.Event -eq 'Intent' -and
        $wdigestComponentDurable.OperationIntent.StepLabel -eq 'Step 8/13' -and
        $wdigestComponentDurable.OperationTerminal.Event -eq 'Completed' -and
        $wdigestComponentDurable.MutationIntent.Entry.EntryId -eq 'WDigest.UseLogonCredential' -and
        $wdigestComponentDurable.MutationIntent.IntendedState.Type -eq 'DWord' -and $wdigestComponentDurable.MutationIntent.IntendedState.Value -eq 0 -and
        $wdigestComponentDurable.MutationOutcome.ObservedState.Definition.Value -eq 0 -and
        $wdigestComponentDurable.MutationOutcome.ObservedState.Refresh.RefreshStatus -eq 'Succeeded') 'Protect-Mimikatz writes a durable completed WDigest mutation through the real ownership boundary'
    Assert-True ($wdigestComponentDurable.RecoveryPlan.Status -eq 'Ready' -and
        $wdigestComponentDurable.RecoveryPlan.TargetPath -eq 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -and
        $wdigestComponentDurable.RecoveryPlan.TargetName -eq 'UseLogonCredential' -and
        -not $wdigestComponentDurable.RecoveryPlan.PriorDefinition.Present -and
        $wdigestComponentDurable.RecoveryPlan.PriorLiveValue.Present -and $wdigestComponentDurable.RecoveryPlan.PriorLiveValue.Value -eq 1) 'the component journal produces a scoped rollback plan that restores the absent policy definition and captured live value'

    function Invoke-WDigestFailureCase {
        param(
            [Parameter(Mandatory = $true)][string]$Name,
            [int]$ImportExitCode = 0,
            [bool]$ApplyBeforeImportFailure = $false,
            [string]$RefreshError
        )

        & $module {
            $state = $script:BackupPreparationTestState
            $identity = 'SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|USELOGONCREDENTIAL'
            $state.StoredPolicyDefinitions.Remove($identity)
            $state.WDigestLiveValue = [uint32]1
            $state.WDigestPolicyImports = @()
            $state.WDigestImportExitCode = 0
            $state.WDigestApplyBeforeImportFailure = $false
            $state.WDigestRefreshError = $null
            $state.WDigestAuditCalls = 0
            $state.WDigestStatusWrites = @()
            $state.WDigestOperationStatuses = @()
        }

        $runState = & $module { Resolve-HardeningState -State $null }
        $token = & $module {
            param([string]$BackupPath, [object]$State)
            Start-LocalGpoOwnershipSession -SelectedOperations @('Patch Mimikatz') -BackupPath $BackupPath -State $State -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
        } (Get-TestRunPath -Name $Name) $runState

        $result = & $module {
            param([int]$NativeExitCode, [bool]$ApplyPartial, [object]$RunState, [string]$PolicyRefreshError)
            $state = $script:BackupPreparationTestState
            $state.WDigestImportExitCode = $NativeExitCode
            $state.WDigestApplyBeforeImportFailure = $ApplyPartial
            $state.WDigestRefreshError = $PolicyRefreshError
            $RunState.Context.OS = [pscustomobject]@{ OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
            $RunState.NextStepLabel = 'Step 8/13'
            $RunState.OperationResults.Total = 0
            $RunState.OperationResults.Successful = 0
            $RunState.OperationResults.Failed = 0
            $RunState.OperationResults.Skipped = 0
            $RunState.OperationResults.Warnings.Clear()
            $RunState.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            Protect-Mimikatz -State $RunState
            [pscustomobject]@{
                PolicyImports = @($state.WDigestPolicyImports)
                AuditCalls = $state.WDigestAuditCalls
                OperationResults = $RunState.OperationResults
                OperationStatuses = @($state.WDigestOperationStatuses)
                StatusWrites = @($state.WDigestStatusWrites)
                ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
            }
        } $ImportExitCode $ApplyBeforeImportFailure $runState $RefreshError

        & $module { param($SessionToken) Exit-LocalGpoOwnershipSession -SessionToken $SessionToken } $token

        $result | Add-Member -MemberType NoteProperty -Name Durable -Value (& $module {
            param([string]$Path)
            $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
            $intent = @($records | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Patch Mimikatz' -and $_.StepLabel -eq 'Step 8/13' })[0]
            $operationState = (Assert-LocalGpoOwnershipJournalState -Manifest $manifest).Operations[[string]$intent.OperationId]
            $mutationIntent = @($records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'WDigest.UseLogonCredential' -and $_.OperationId -eq $intent.OperationId })[0]
            $mutationOutcome = @($records | Where-Object { $_.Event -in @('MutationCompleted', 'MutationPartial', 'MutationUncertain') -and $_.EntryId -eq 'WDigest.UseLogonCredential' -and $_.OperationId -eq $intent.OperationId })[0]
            if ($null -eq $intent -or $null -eq $operationState.Terminal -or $null -eq $mutationIntent -or $null -eq $mutationOutcome) {
                throw 'The failed WDigest call did not produce a complete durable operation and mutation outcome.'
            }
            $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest
            $mutationState = $journalState.Mutations[[string]$mutationIntent.MutationId]
            $recoveryPlan = New-LocalGpoRegistryPolicyRecoveryEntryPlan -MutationState $mutationState -MutationCatalog (Get-LocalGpoOperationMutationDefinitions -OperationName 'Patch Mimikatz')
            [pscustomobject]@{
                OperationIntent = $intent
                OperationTerminal = $operationState.Terminal
                MutationIntent = $mutationIntent
                MutationOutcome = $mutationOutcome
                RecoveryObservation = $mutationState.Intent.RecoveryObservedState
                RecoveryTerminalEvent = $mutationState.Intent.RecoveryTerminalEvent
                RecoveryPlan = $recoveryPlan
            }
        } $result.ManifestPath) -Force
        return $result
    }

    $wdigestNativeFailure = Invoke-WDigestFailureCase -Name 'WDigest native import failure' -ImportExitCode 23
    $wdigestNativeStatus = @($wdigestNativeFailure.OperationStatuses | Where-Object Name -eq 'Patch Mimikatz') | Select-Object -Last 1
    $wdigestNativeAuditStatus = @($wdigestNativeFailure.OperationStatuses | Where-Object Name -eq 'Audit SeDebugPrivilege') | Select-Object -Last 1
    Assert-True ($wdigestNativeFailure.OperationResults.Total -eq 2 -and $wdigestNativeFailure.OperationResults.Failed -eq 1 -and
        $wdigestNativeFailure.OperationResults.Successful -eq 1 -and $wdigestNativeStatus.Status -like 'Failed with error:*' -and
        $wdigestNativeFailure.AuditCalls -eq 1 -and $wdigestNativeAuditStatus.Status -eq 'Executed successfully') ("a native LGPO import failure is reported by Patch Mimikatz while the separate audit wrapper still completes and records success; counts=$($wdigestNativeFailure.OperationResults.Total)/$($wdigestNativeFailure.OperationResults.Failed)/$($wdigestNativeFailure.OperationResults.Successful); policyStatus=$($wdigestNativeStatus.Status); auditStatus=$($wdigestNativeAuditStatus.Status); auditCalls=$($wdigestNativeFailure.AuditCalls)")
    Assert-True ($wdigestNativeFailure.Durable.OperationTerminal.Event -eq 'Failed' -and
        $wdigestNativeFailure.Durable.MutationOutcome.Event -eq 'MutationPartial' -and
        $wdigestNativeFailure.Durable.MutationOutcome.ObservedState.Refresh.ImportStatus -eq 'Failed' -and
        $wdigestNativeFailure.Durable.MutationOutcome.ObservedState.Refresh.ImportExitCode -eq 23) 'native LGPO failure records the failed policy intent and partial import outcome in the ownership journal'
    Assert-True ($wdigestNativeFailure.Durable.RecoveryPlan.Status -eq 'Ready' -and
        $wdigestNativeFailure.Durable.RecoveryPlan.TargetName -eq 'UseLogonCredential' -and
        -not $wdigestNativeFailure.Durable.RecoveryPlan.PriorDefinition.Present -and
        $wdigestNativeFailure.Durable.RecoveryPlan.PriorLiveValue.Present -and $wdigestNativeFailure.Durable.RecoveryPlan.PriorLiveValue.Value -eq 1) 'native import failure retains the scoped WDigest recovery plan and captured pre-run live value'

    $wdigestRefreshFailure = Invoke-WDigestFailureCase -Name 'WDigest policy refresh failure' -RefreshError 'mock WDigest policy refresh failure'
    $wdigestRefreshStatus = @($wdigestRefreshFailure.OperationStatuses | Where-Object Name -eq 'Patch Mimikatz') | Select-Object -Last 1
    $wdigestRefreshAuditStatus = @($wdigestRefreshFailure.OperationStatuses | Where-Object Name -eq 'Audit SeDebugPrivilege') | Select-Object -Last 1
    Assert-True ($wdigestRefreshFailure.OperationResults.Total -eq 2 -and $wdigestRefreshFailure.OperationResults.Failed -eq 1 -and
        $wdigestRefreshFailure.OperationResults.Successful -eq 1 -and $wdigestRefreshStatus.Status -like 'Failed with error:*' -and
        $wdigestRefreshFailure.AuditCalls -eq 1 -and $wdigestRefreshAuditStatus.Status -eq 'Executed successfully') 'a policy refresh failure is reported by Patch Mimikatz while the separate audit wrapper still completes and records success'
    Assert-True ($wdigestRefreshFailure.Durable.OperationTerminal.Event -eq 'Failed' -and
        $wdigestRefreshFailure.Durable.MutationOutcome.Event -eq 'MutationPartial' -and
        $wdigestRefreshFailure.Durable.MutationOutcome.ObservedState.Definition.Value -eq 0 -and
        $wdigestRefreshFailure.Durable.MutationOutcome.ObservedState.Refresh.ImportStatus -eq 'Succeeded' -and
        $wdigestRefreshFailure.Durable.MutationOutcome.ObservedState.Refresh.RefreshStatus -eq 'Failed') 'refresh failure records the stored WDigest definition and failed refresh as a durable partial outcome'
    Assert-True ($wdigestRefreshFailure.Durable.RecoveryPlan.Status -eq 'Ready' -and
        $wdigestRefreshFailure.Durable.RecoveryPlan.TargetName -eq 'UseLogonCredential' -and
        $wdigestRefreshFailure.Durable.RecoveryObservation.Definition.Value -eq 0 -and
        $wdigestRefreshFailure.Durable.RecoveryTerminalEvent -eq 'MutationPartial') 'refresh failure preserves a recovery plan tied to the partial stored-policy observation'

    $executionPolicyRunState = & $module { Resolve-HardeningState -State $null }
    $executionPolicyBackupPath = Get-TestRunPath -Name 'execution policy component journal'
    $executionPolicyJournalToken = & $module {
        param([object]$State, [string]$BackupPath)
        $backupTestState = $script:BackupPreparationTestState
        $path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
        $identity = $path.ToUpperInvariant() + '|EXECUTIONPOLICY'
        $backupTestState.StoredPolicyDefinitions.Remove($identity)
        $backupTestState.ExecutionPolicyLiveValue = [pscustomobject]@{
            Path = 'HKLM:\' + $path; Name = 'ExecutionPolicy'; KeyPresent = $true; Present = $true
            Type = 'String'; Value = 'AllSigned'; Status = 'Captured'
        }
        $backupTestState.ExecutionPolicyScopes = @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined'; Process = 'Undefined'; CurrentUser = 'Undefined'; LocalMachine = 'AllSigned' }
        $backupTestState.EffectiveExecutionPolicy = 'AllSigned'
        $backupTestState.WDigestImportExitCode = 0
        $backupTestState.WDigestApplyBeforeImportFailure = $false
        $backupTestState.WDigestRefreshError = $null
        $backupTestState.ExecutionPolicyStatusWrites = @()
        $backupTestState.ExecutionPolicyOperationStatuses = @()
        $backupTestState.ExecutionPolicyOriginalRegistryValueState = (Get-Command Get-LocalGpoRegistryValueState -CommandType Function).ScriptBlock
        $backupTestState.ExecutionPolicyOriginalRefresh = (Get-Command Invoke-LocalGpoBoundedPolicyRefresh -CommandType Function).ScriptBlock
        $backupTestState.ExecutionPolicyOriginalGetExecutionPolicy = Get-Command Get-ExecutionPolicy -CommandType Function -ErrorAction SilentlyContinue
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            if ($Path -match '(?i)Microsoft\\PowerShell\\1\\ShellIds\\Microsoft\.PowerShell' -and $Name -eq 'ExecutionPolicy') {
                return $script:BackupPreparationTestState.ExecutionPolicyLiveValue
            }
            return (& $script:BackupPreparationTestState.ExecutionPolicyOriginalRegistryValueState -Path $Path -Name $Name)
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            if ($script:BackupPreparationTestState.WDigestRefreshError) { throw [string]$script:BackupPreparationTestState.WDigestRefreshError }
            $identity = 'SOFTWARE\MICROSOFT\POWERSHELL\1\SHELLIDS\MICROSOFT.POWERSHELL|EXECUTIONPOLICY'
            if ($script:BackupPreparationTestState.StoredPolicyDefinitions.ContainsKey($identity)) {
                $definition = $script:BackupPreparationTestState.StoredPolicyDefinitions[$identity]
                $script:BackupPreparationTestState.ExecutionPolicyLiveValue = [pscustomobject]@{
                    Path = 'HKLM:\' + $definition.Path; Name = $definition.Name; KeyPresent = $true
                    Present = $true; Type = 'String'; Value = [string]$definition.Value; Status = 'Captured'
                }
                $script:BackupPreparationTestState.ExecutionPolicyScopes.LocalMachine = [string]$definition.Value
                $script:BackupPreparationTestState.EffectiveExecutionPolicy = [string]$definition.Value
            }
            return [pscustomobject]@{ ExitCode = 0; Output = 'mock execution-policy refresh' }
        }
        Set-Item -Path Function:script:Get-ExecutionPolicy -Value {
            [CmdletBinding()]
            param([string]$Scope, [switch]$List)
            $state = $script:BackupPreparationTestState
            if ($List) {
                $scopeNames = @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser', 'LocalMachine')
                return @($scopeNames | ForEach-Object {
                    [pscustomobject]@{ Scope = $_; ExecutionPolicy = [string]$state.ExecutionPolicyScopes[$_] }
                })
            }
            if ($PSBoundParameters.ContainsKey('Scope')) { return [string]$state.ExecutionPolicyScopes[$Scope] }
            return [string]$state.EffectiveExecutionPolicy
        }
        Set-Item -Path Function:script:Assert-LocalGpoSelectedOperationPrerequisites -Value { param([string]$OperationName, [hashtable]$OperationOptions) }
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:BackupPreparationTestState.ExecutionPolicyStatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; LogMessage = $LogMessage })
        }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:BackupPreparationTestState.ExecutionPolicyOperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
        }
        $State.Context.OS = [pscustomobject]@{ OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
        Start-LocalGpoOwnershipSession -SelectedOperations @('Set Execution Policy') `
            -BackupPath $BackupPath `
            -State $State `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $executionPolicyRunState $executionPolicyBackupPath
    $executionPolicyComponentResult = & $module {
        param([object]$State)
        $State.NextStepLabel = 'Step 13/13'
        $State.OperationResults.Total = 0
        $State.OperationResults.Successful = 0
        $State.OperationResults.Failed = 0
        $State.OperationResults.Skipped = 0
        $State.OperationResults.Warnings.Clear()
        $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        Set-RestrictedExecutionPolicy -State $State
        [pscustomobject]@{
            OperationResults = $State.OperationResults
            StatusWrites = @($script:BackupPreparationTestState.ExecutionPolicyStatusWrites)
            OperationStatuses = @($script:BackupPreparationTestState.ExecutionPolicyOperationStatuses)
            ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
        }
    } $executionPolicyRunState
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $executionPolicyJournalToken
    & $module {
        $state = $script:BackupPreparationTestState
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value $state.ExecutionPolicyOriginalRegistryValueState
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value $state.ExecutionPolicyOriginalRefresh
        if ($null -eq $state.ExecutionPolicyOriginalGetExecutionPolicy) {
            Remove-Item -LiteralPath Function:script:Get-ExecutionPolicy -Force -ErrorAction SilentlyContinue
        } else {
            Set-Item -Path Function:script:Get-ExecutionPolicy -Value $state.ExecutionPolicyOriginalGetExecutionPolicy.ScriptBlock
        }
    }
    $executionPolicyDurable = & $module {
        param([string]$Path)
        $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
        $operationIntent = @($records | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Set Execution Policy' -and $_.StepLabel -eq 'Step 13/13' })[0]
        $mutationIntent = @($records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'PowerShell.ExecutionPolicy' -and $_.OperationId -eq $operationIntent.OperationId })[0]
        $mutationOutcome = @($records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'PowerShell.ExecutionPolicy' -and $_.OperationId -eq $operationIntent.OperationId })[0]
        $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest
        $mutationState = $journalState.Mutations[[string]$mutationIntent.MutationId]
        $recoveryPlan = New-LocalGpoRegistryPolicyRecoveryEntryPlan -MutationState $mutationState -MutationCatalog (Get-LocalGpoOperationMutationDefinitions -OperationName 'Set Execution Policy')
        [pscustomobject]@{
            OperationIntent = $operationIntent
            OperationTerminal = $journalState.Operations[[string]$operationIntent.OperationId].Terminal
            MutationIntent = $mutationIntent
            MutationOutcome = $mutationOutcome
            RecoveryPlan = $recoveryPlan
        }
    } $executionPolicyComponentResult.ManifestPath
    Assert-True ($executionPolicyComponentResult.OperationResults.Successful -eq 1 -and $executionPolicyComponentResult.OperationResults.Failed -eq 0 -and
        @($executionPolicyComponentResult.OperationStatuses | Where-Object { $_.Name -eq 'Set Execution Policy' -and $_.Status -eq 'Completed' }).Count -eq 1) 'Set-RestrictedExecutionPolicy completes as the final step under the existing operation logger'
    Assert-True ($executionPolicyDurable.OperationIntent.StepLabel -eq 'Step 13/13' -and
        $executionPolicyDurable.OperationTerminal.Event -eq 'Completed' -and
        $executionPolicyDurable.MutationIntent.Entry.EntryId -eq 'PowerShell.ExecutionPolicy' -and
        $executionPolicyDurable.MutationIntent.IntendedState.Type -eq 'String' -and
        $executionPolicyDurable.MutationIntent.IntendedState.Value -eq 'Restricted' -and
        $executionPolicyDurable.MutationOutcome.ObservedState.Definition.Value -eq 'Restricted' -and
        $executionPolicyDurable.MutationOutcome.ObservedState.LiveValue.Value -eq 'Restricted' -and
        $executionPolicyDurable.MutationOutcome.ObservedState.ExecutionPolicy.LocalMachineScope -eq 'Restricted' -and
        $executionPolicyDurable.MutationOutcome.ObservedState.ExecutionPolicy.EffectivePolicy -eq 'Restricted' -and
        $executionPolicyDurable.MutationOutcome.ObservedState.Refresh.RefreshStatus -eq 'Succeeded') 'the forward journal durably records distinct stored, live, scope, effective, and refresh observations for the execution-policy mutation'
    Assert-True ($executionPolicyDurable.RecoveryPlan.Status -eq 'Ready' -and
        -not $executionPolicyDurable.RecoveryPlan.PriorDefinition.Present -and
        $executionPolicyDurable.RecoveryPlan.PriorLiveValue.Present -and
        $executionPolicyDurable.RecoveryPlan.PriorLiveValue.Value -eq 'AllSigned') 'durable execution-policy evidence yields a recovery plan for prior stored absence and a different captured live REG_SZ value'

    # Password changes are journaled as explicitly nonreversible actions. Keep
    # this integration in the real prepared-session harness so the assertions
    # cover the durable gate, serialized journal, and session failure path.
    $passwordDataPath = Join-Path $temporaryRoot 'password data'
    $passwordOutputRoot = Join-Path $temporaryRoot 'password outputs'
    $passwordWordlistPath = Join-Path $passwordDataPath 'wordlist.txt'
    New-Item -ItemType Directory -Path $passwordDataPath -Force | Out-Null
    New-Item -ItemType Directory -Path $passwordOutputRoot -Force | Out-Null
    Set-Content -LiteralPath $passwordWordlistPath -Value @('alpha', 'bravo', 'charlie') -Encoding UTF8
    $passwordAccounts = @(
        [pscustomobject]@{ Name = 'Administrator'; SID = 'S-1-5-21-100-200-300-500'; Enabled = $true; PasswordLastSet = [DateTime]::UtcNow.AddDays(-1) }
        [pscustomobject]@{ Name = 'alice'; SID = 'S-1-5-21-100-200-300-1001'; Enabled = $true; PasswordLastSet = [DateTime]::UtcNow.AddDays(-2) }
        [pscustomobject]@{ Name = 'bob'; SID = 'S-1-5-21-100-200-300-1002'; Enabled = $true; PasswordLastSet = [DateTime]::UtcNow.AddDays(-3) }
        [pscustomobject]@{ Name = 'ccdcuser1'; SID = 'S-1-5-21-100-200-300-1003'; Enabled = $true; PasswordLastSet = [DateTime]::UtcNow.AddDays(-4) }
        [pscustomobject]@{ Name = 'disabled'; SID = 'S-1-5-21-100-200-300-1004'; Enabled = $false; PasswordLastSet = [DateTime]::UtcNow.AddDays(-5) }
    )
    & $module {
        param($Accounts, [string]$DataPath, [string]$OutputPath)
        $script:DataPath = $DataPath
        $script:PasswordOperationTestState = @{
            Accounts = @($Accounts)
            Attempts = @()
            PromptValues = @()
            PromptCalls = @()
            DerivationUsers = @()
            DownloadUrls = @()
            FailNames = @()
            MutationMarker = $false
            OperationStatuses = @()
        }
        $script:PasswordOriginalJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            $State.Context.LogPath = $script:PasswordOperationTestState.OutputPath
            $State.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
            $State.Context.Initialized = $true
        }
        $script:PasswordOperationTestState.OutputPath = $OutputPath
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
        }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:PasswordOperationTestState.OperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
        }
        Set-Item -Path Function:script:Get-OperatingSystemInfo -Value { [pscustomobject]@{ IsDomainController = $false } }
        Set-Item -Path Function:script:Get-LocalUser -Value {
            param([string]$Name, $SID, $ErrorAction)
            $accounts = @($script:PasswordOperationTestState.Accounts)
            if ($PSBoundParameters.ContainsKey('Name')) {
                return @($accounts | Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) })[0]
            }
            if ($PSBoundParameters.ContainsKey('SID')) {
                $sidValue = if ($null -ne $SID.PSObject.Properties['Value']) { [string]$SID.Value } else { [string]$SID }
                return @($accounts | Where-Object { [string]::Equals([string]$_.SID, $sidValue, [StringComparison]::OrdinalIgnoreCase) })[0]
            }
            return $accounts
        }
        Set-Item -Path Function:script:Set-LocalUser -Value {
            param($SID, [securestring]$Password, $ErrorAction)
            $sidValue = if ($null -ne $SID.PSObject.Properties['Value']) { [string]$SID.Value } else { [string]$SID }
            $account = @($script:PasswordOperationTestState.Accounts | Where-Object { [string]::Equals([string]$_.SID, $sidValue, [StringComparison]::OrdinalIgnoreCase) })[0]
            if ($null -eq $account) { throw 'Mock account SID was not found.' }
            $script:PasswordOperationTestState.Attempts += [string]$account.Name
            if ([string]$account.Name -in $script:PasswordOperationTestState.FailNames) { throw 'simulated account password update failure' }
            $account.PasswordLastSet = [DateTime]::UtcNow
            $script:PasswordOperationTestState.MutationMarker = $true
        }
        Set-Item -Path Function:script:Read-SecretInput -Value {
            param([string]$Prompt)
            $state = $script:PasswordOperationTestState
            $state.PromptCalls += $Prompt
            if (@($state.PromptValues).Count -eq 0) { throw 'No mock prompt value is available.' }
            $value = [string]$state.PromptValues[0]
            $state.PromptValues = @($state.PromptValues | Select-Object -Skip 1)
            return $value
        }
        Set-Item -Path Function:script:New-Password -Value {
            param([string]$Username, [string]$SeedPhrase, [string[]]$WordlistData)
            $script:PasswordOperationTestState.DerivationUsers += $Username
            return ('Generated-{0}-{1}' -f $Username, $script:PasswordOperationTestState.DerivationUsers.Count)
        }
        Set-Item -Path Function:script:Get-CompetitionWordlistData -Value {
            return @(Get-Content -LiteralPath (Join-Path $script:DataPath 'wordlist.txt') -ErrorAction Stop)
        }
        Set-Item -Path Function:script:Get-FileFromUrl -Value {
            param([string]$Url, [string]$OutputPath)
            $script:PasswordOperationTestState.DownloadUrls += $Url
            Set-Content -LiteralPath $OutputPath -Value @('downloaded', 'wordlist') -Encoding UTF8
            return $true
        }
        Set-Item -Path Function:script:Test-Prerequisites -Value { }
    } $passwordAccounts $passwordDataPath $passwordOutputRoot

    $passwordRunState = & $module { Resolve-HardeningState -State $null }
    $passwordRunState.Context.LogPath = $passwordOutputRoot
    $passwordSessionToken = & $module {
        param([string]$BackupPath, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Change Administrator Password', 'Zulu Passwords') `
            -BackupPath $BackupPath -State $State -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } (Get-TestRunPath -Name 'password operation ownership') $passwordRunState
    try {
        $passwordRunResults = & $module {
            param([string]$OutputRoot, [string]$WordlistPath, [object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            $State.NextStepLabel = 'Step 1/13'
            Set-AdministratorPassword -SaltPhrase 'administrator-salt-private' -State $State

            $script:PasswordOperationTestState.PromptValues = @('first-admin-entry', 'mismatched-admin-confirmation', 'confirmed-admin-entry', 'confirmed-admin-entry')
            $State.NextStepLabel = 'Step 1/13'
            Set-AdministratorPassword -State $State

            Remove-Item -LiteralPath $WordlistPath -Force
            $State.NextStepLabel = 'Step 3/13'
            Set-ZuluPassword -User 'alice' -SaltPhrase 'zulu-salt-private' -WordlistUrl 'https://example.invalid/custom-wordlist.txt' `
                -OutputDirectory (Join-Path $OutputRoot 'single-user') -State $State

            $script:PasswordOperationTestState.PromptValues = @('short', 'different', 'zulu-seed-private', 'zulu-seed-private')
            $State.NextStepLabel = 'Step 3/13'
            Set-ZuluPassword -User 'alice' -OutputDirectory (Join-Path $OutputRoot 'prompted-user') -State $State

            $userFile = Join-Path $OutputRoot 'users.txt'
            Set-Content -LiteralPath $userFile -Value @('Administrator', 'ccdcuser1', 'bob', 'alice') -Encoding UTF8
            $script:PasswordOperationTestState.FailNames = @('bob')
            $State.NextStepLabel = 'Step 3/13'
            Set-ZuluPassword -UsersFile $userFile -SaltPhrase 'partial-zulu-salt-private' `
                -OutputDirectory (Join-Path $OutputRoot 'partial-users') -State $State
            $partialResult = $State.OperationResults
            $script:PasswordOperationTestState.FailNames = @()

            $attemptsBeforeAutoDetect = @($script:PasswordOperationTestState.Attempts).Count
            $State.NextStepLabel = 'Step 3/13'
            Set-ZuluPassword -SaltPhrase 'auto-detect-salt-private' -OutputDirectory (Join-Path $OutputRoot 'auto-detected') -State $State
            $autoDetectedAttempts = @($script:PasswordOperationTestState.Attempts | Select-Object -Skip $attemptsBeforeAutoDetect)

            $beforeGenerateOnly = @($script:PasswordOperationTestState.Attempts).Count
            Set-ZuluPassword -User 'alice' -GenerateOnly -SaltPhrase 'generate-only-salt-private' `
                -OutputDirectory (Join-Path $OutputRoot 'generate-only') -State $State
            [pscustomobject]@{
                Results = $partialResult
                PromptCalls = @($script:PasswordOperationTestState.PromptCalls)
                Attempts = @($script:PasswordOperationTestState.Attempts)
                AutoDetectedAttempts = $autoDetectedAttempts
                DerivationUsers = @($script:PasswordOperationTestState.DerivationUsers)
                DownloadUrls = @($script:PasswordOperationTestState.DownloadUrls)
                OperationStatuses = @($script:PasswordOperationTestState.OperationStatuses)
                GenerateOnlyDidNotMutate = (@($script:PasswordOperationTestState.Attempts).Count -eq $beforeGenerateOnly)
            }
        } $passwordOutputRoot $passwordWordlistPath $passwordRunState

        Assert-True ($passwordRunResults.Results.Total -ge 1 -and $passwordRunResults.Results.Failed -eq 1) ("Zulu continues after a user failure and reports the aggregate operation as failed (results={0}; attempts={1}; statuses={2})" -f
            (ConvertTo-Json -InputObject $passwordRunResults.Results -Compress -Depth 4), ($passwordRunResults.Attempts -join ','),
            (($passwordRunResults.OperationStatuses | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ';'))
        Assert-True (@($passwordRunResults.PromptCalls | Where-Object { $_ -eq 'Enter new password for Administrator: ' }).Count -ge 1 -and
            @($passwordRunResults.PromptCalls | Where-Object { $_ -eq 'Confirm password: ' }).Count -ge 1 -and
            @($passwordRunResults.PromptCalls | Where-Object { $_ -eq 'Enter seed phrase: ' }).Count -ge 2) 'Administrator and Zulu keep their interactive secret prompts and confirmations'
        Assert-True (@($passwordRunResults.Attempts | Where-Object { $_ -eq 'bob' }).Count -ge 1 -and
            (Test-Path -LiteralPath (Join-Path $passwordOutputRoot 'partial-users/zulu.log')) -and
            (Test-Path -LiteralPath (Join-Path $passwordOutputRoot 'partial-users/users_zulu.csv')) -and
            (Get-Content -LiteralPath (Join-Path $passwordOutputRoot 'partial-users/users_zulu.csv') -Raw) -match 'alice' -and
            (Get-Content -LiteralPath (Join-Path $passwordOutputRoot 'partial-users/users_zulu.csv') -Raw) -notmatch 'bob') 'per-user continuation keeps zulu.log and records only successful usernames in users_zulu.csv'
        Assert-True (@($passwordRunResults.AutoDetectedAttempts | Where-Object { $_ -in @('alice', 'bob') }).Count -eq 2 -and
            @($passwordRunResults.AutoDetectedAttempts | Where-Object { $_ -in @('Administrator', 'ccdcuser1', 'disabled') }).Count -eq 0) 'automatic Zulu selection rotates enabled eligible accounts and preserves all configured exclusions'
        Assert-True (@($passwordRunResults.DownloadUrls | Where-Object { $_ -eq 'https://example.invalid/custom-wordlist.txt' }).Count -eq 1) 'Zulu honors a supplied wordlist URL when its package wordlist is absent'
        Assert-True ($passwordRunResults.GenerateOnlyDidNotMutate -and
            (Get-Content -LiteralPath (Join-Path $passwordOutputRoot 'generate-only/users_zulu.csv') -Raw) -match 'Username,Password') 'GenerateOnly retains its screen/CSV behavior without crossing the password mutation boundary'
        $upstreamOutputPath = Join-Path $upstreamRoot 'LocalGpoZuluTestOutput'
        Assert-Throws {
            & $module {
                param([string]$OutputPath)
                Set-ZuluPassword -User 'alice' -GenerateOnly -SaltPhrase 'upstream-output-test-private' -OutputDirectory $OutputPath
            } $upstreamOutputPath
        } 'cannot be written inside the upstream' 'explicit generated output under upstream sources is rejected'
        Assert-True (-not (Test-Path -LiteralPath $upstreamOutputPath)) 'password integration does not create output files in the upstream source tree'

        & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $passwordSessionToken
        $passwordJournal = & $module {
            param([string]$Path)
            $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
            $state = Assert-LocalGpoOwnershipJournalState -Manifest $manifest
            [pscustomobject]@{ Manifest = $manifest; Records = $records; State = $state }
        } $passwordSessionToken.Session.ManifestPath

        $accountPasswordIntents = @($passwordJournal.Records | Where-Object Event -eq 'MutationIntent' | Where-Object { $_.Entry.Type -eq 'AccountPassword' })
        $accountPasswordOutcomes = @($passwordJournal.Records | Where-Object { $_.Event -in @('MutationCompleted', 'MutationPartial', 'MutationUncertain') } | Where-Object { $_.EntryId -in @('Administrator.Password', 'EligibleAccounts.Passwords') })
        $adminMutation = @($accountPasswordIntents | Where-Object { $_.Entry.EntryId -eq 'Administrator.Password' } | Select-Object -First 1)[0]
        $zuluAliceMutation = @($accountPasswordIntents | Where-Object { $_.Entry.EntryId -eq 'EligibleAccounts.Passwords' -and $_.IntendedState.AccountName -eq 'alice' } | Select-Object -First 1)[0]
        $zuluAliceOutcome = @($passwordJournal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'EligibleAccounts.Passwords' } |
            Where-Object { $_.ObservedState.AccountName -eq 'alice' } | Select-Object -First 1)[0]
        $bobPartialMutation = @($passwordJournal.Records | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'EligibleAccounts.Passwords' } | Where-Object { $_.ObservedState.AccountName -eq 'bob' } | Select-Object -First 1)[0]
        Assert-True ($adminMutation.IntendedState.AccountSid -eq 'S-1-5-21-100-200-300-500' -and
            $adminMutation.IntendedState.Reversible -eq $false -and $adminMutation.IntendedState.RecoveryLimit -match 'cannot be restored' -and
            $adminMutation.PriorStateReferences.Count -eq 0) 'Administrator password intent records the stable account SID and explicit non-restorable recovery limit'
        Assert-True ($null -ne $zuluAliceMutation -and $zuluAliceMutation.IntendedState.AccountSid -eq 'S-1-5-21-100-200-300-1001' -and
            $zuluAliceOutcome.ObservedState.AccountSid -eq $zuluAliceMutation.IntendedState.AccountSid -and
            $null -ne $bobPartialMutation -and $bobPartialMutation.ObservationStatus -eq 'CapturedAfterFailure') 'Zulu records stable per-user identities and an observable partial outcome while continuing after failure'
        Assert-True (@($accountPasswordIntents | Where-Object { $_.IntendedState.AccountName -in @('Administrator', 'ccdcuser1', 'ccdcuser2', 'ccdcuser3') -and $_.Entry.EntryId -eq 'EligibleAccounts.Passwords' }).Count -eq 0) 'Zulu credential rotation never creates mutation intents for excluded accounts'
        $passwordJournalText = Get-Content -LiteralPath (Join-Path $passwordSessionToken.Session.BackupPath 'ownership-journal.jsonl') -Raw
        foreach ($privateValue in @('administrator-salt-private', 'zulu-salt-private', 'partial-zulu-salt-private', 'auto-detect-salt-private', 'generate-only-salt-private',
                'confirmed-admin-entry', 'Generated-alice-')) {
            Assert-True (-not $passwordJournalText.Contains($privateValue)) "ownership journal excludes runtime secret '$privateValue'"
        }
        Assert-True (@($passwordJournal.Records | Where-Object Event -eq 'Intent' | Where-Object { $_.OperationName -in @('Change Administrator Password', 'Zulu Passwords') } |
                Where-Object { $_.OperationOptions.PSObject.Properties.Count -gt 0 }).Count -eq 0) 'password and salt component arguments are not persisted in OperationOptions'
        Assert-True (@($accountPasswordOutcomes | Where-Object { $_.ObservedState -and $_.ObservedState.PSObject.Properties['AccountSid'] }).Count -ge 1) 'password outcomes contain account observations and no password value'
    } finally {
        if ($null -ne $script:LocalGpoOwnershipSession) {
            & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $passwordSessionToken
        }
    }

    function Invoke-PasswordJournalFailureCase {
        param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$FailEvent)
        $runState = & $module { Resolve-HardeningState -State $null }
        $token = & $module {
            param([string]$BackupPath, [object]$State)
            Start-LocalGpoOwnershipSession -SelectedOperations @('Change Administrator Password') -BackupPath $BackupPath `
                -State $State `
                -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
        } (Get-TestRunPath -Name $Name) $runState
        $result = & $module {
            param([string]$EventToFail, [object]$State)
            $script:PasswordOperationTestState.Attempts = @()
            $script:PasswordOperationTestState.MutationMarker = $false
            $script:PasswordJournalFailureEvent = $EventToFail
            Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
                param($Manifest, $Record)
                if ([string]$Record.Event -eq [string]$script:PasswordJournalFailureEvent) { throw "simulated $($Record.Event) journal failure" }
                & $script:PasswordOriginalJournalWriter $Manifest $Record
            }
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            $State.NextStepLabel = 'Step 1/13'
            Set-AdministratorPassword -SaltPhrase 'journal-failure-private-value' -State $State
            [pscustomobject]@{
                Results = $State.OperationResults
                Attempts = @($script:PasswordOperationTestState.Attempts)
                MutationMarker = [bool]$script:PasswordOperationTestState.MutationMarker
                ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
            }
        } $FailEvent $runState
        & $module { param($SessionToken) Exit-LocalGpoOwnershipSession -SessionToken $SessionToken } $token
        $records = & $module {
            param([string]$ManifestPath)
            $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
            [pscustomobject]@{ Manifest = $manifest; Records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest) }
        } $result.ManifestPath
        return [pscustomobject]@{ Result = $result; Records = $records.Records; Manifest = $records.Manifest }
    }

    $passwordIntentWriteFailure = Invoke-PasswordJournalFailureCase -Name 'password mutation intent write failure' -FailEvent 'MutationIntent'
    Assert-True ($passwordIntentWriteFailure.Result.Results.Failed -eq 1 -and -not $passwordIntentWriteFailure.Result.MutationMarker -and
        @($passwordIntentWriteFailure.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        @($passwordIntentWriteFailure.Records | Where-Object { $_.OperationName -eq 'Change Administrator Password' -and $_.Event -eq 'Failed' }).Count -eq 1) 'a failed durable mutation-intent write blocks the password setter and records operation failure'

    $passwordOutcomeWriteFailure = Invoke-PasswordJournalFailureCase -Name 'password outcome write failure' -FailEvent 'MutationCompleted'
    Assert-True ($passwordOutcomeWriteFailure.Result.Results.Failed -eq 1 -and $passwordOutcomeWriteFailure.Result.MutationMarker -and
        @($passwordOutcomeWriteFailure.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'AccountPassword' }).Count -eq 1 -and
        @($passwordOutcomeWriteFailure.Records | Where-Object Event -eq 'MutationUncertain').Count -eq 1 -and
        @($passwordOutcomeWriteFailure.Records | Where-Object Event -eq 'Completed').Count -eq 0 -and
        $passwordOutcomeWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable outcome write never claims password success and closes as uncertain'

    # CCDC users keep the upstream local-account behavior, but each ensure,
    # password, and Administrators action now has its own durable record.
    $ccdcOutputPath = Join-Path $passwordRunState.Context.LogPath 'ccdc'
    & $module {
        param([string]$OutputPath)
        $script:PasswordOperationTestState.OutputPath = $OutputPath
        $script:CCDCAccountTestState = @{
            Accounts = @()
            AdminMembers = @()
            AdminGroupQueryCount = 0
            RaceAdminAddition = $false
            NewCalls = @()
            PasswordCalls = @()
            AdminAddCalls = @()
            PromptCalls = @()
            PromptValues = @()
            DerivedUsers = @()
            FailCreateNames = @()
            FailPasswordNames = @()
            NextRid = 1101
            OperationStatuses = @()
        }
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:PasswordOriginalJournalWriter
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Write-Status -Value { param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State) }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:CCDCAccountTestState.OperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
        }
        Set-Item -Path Function:script:Get-OperatingSystemInfo -Value { [pscustomobject]@{ IsDomainController = $false } }
        Set-Item -Path Function:script:Get-LocalUser -Value {
            param([string]$Name, $SID, $ErrorAction)
            $accounts = @($script:CCDCAccountTestState.Accounts)
            if ($PSBoundParameters.ContainsKey('Name')) {
                return @($accounts | Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) })[0]
            }
            if ($PSBoundParameters.ContainsKey('SID')) {
                $sidValue = if ($null -ne $SID.PSObject.Properties['Value']) { [string]$SID.Value } else { [string]$SID }
                return @($accounts | Where-Object { [string]::Equals([string]$_.SID, $sidValue, [StringComparison]::OrdinalIgnoreCase) })[0]
            }
            return $accounts
        }
        Set-Item -Path Function:script:New-LocalUser -Value {
            param([string]$Name, [switch]$NoPassword, $ErrorAction)
            $script:CCDCAccountTestState.NewCalls += ,([pscustomobject]@{ Name = $Name; NoPassword = [bool]$NoPassword; Parameters = @($PSBoundParameters.Keys) })
            if ($Name -in $script:CCDCAccountTestState.FailCreateNames) { throw "simulated creation failure for $Name" }
            $script:CCDCAccountTestState.NextRid++
            $account = [pscustomobject]@{
                Name = $Name
                SID = "S-1-5-21-100-200-300-$($script:CCDCAccountTestState.NextRid)"
                Enabled = $false
                PasswordNeverExpires = $false
                AccountExpires = $null
                PasswordLastSet = $null
            }
            $script:CCDCAccountTestState.Accounts += ,$account
            return $account
        }
        Set-Item -Path Function:script:Set-LocalUser -Value {
            param($SID, [securestring]$Password, $ErrorAction)
            $sidValue = if ($null -ne $SID.PSObject.Properties['Value']) { [string]$SID.Value } else { [string]$SID }
            $account = @($script:CCDCAccountTestState.Accounts | Where-Object { [string]::Equals([string]$_.SID, $sidValue, [StringComparison]::OrdinalIgnoreCase) })[0]
            if ($null -eq $account) { throw 'Mock account SID was not found.' }
            $script:CCDCAccountTestState.PasswordCalls += ,([pscustomobject]@{ Name = [string]$account.Name; SID = $sidValue; Parameters = @($PSBoundParameters.Keys) })
            if ([string]$account.Name -in $script:CCDCAccountTestState.FailPasswordNames) { throw "simulated password failure for $($account.Name)" }
            $account.PasswordLastSet = [DateTime]::UtcNow
        }
        Set-Item -Path Function:script:Get-LocalGroupMember -Value {
            param([string]$SID, $ErrorAction)
            if ($SID -ne 'S-1-5-32-544') { throw "Unexpected group SID: $SID" }
            $script:CCDCAccountTestState.AdminGroupQueryCount++
            if ($script:CCDCAccountTestState.RaceAdminAddition -and $script:CCDCAccountTestState.AdminGroupQueryCount -eq 2) {
                $raceAccount = @($script:CCDCAccountTestState.Accounts | Where-Object { [string]::Equals([string]$_.Name, 'ccdcuser1', [StringComparison]::OrdinalIgnoreCase) })[0]
                if ($null -ne $raceAccount -and @($script:CCDCAccountTestState.AdminMembers | Where-Object { [string]::Equals([string]$_.SID, [string]$raceAccount.SID, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
                    $script:CCDCAccountTestState.AdminMembers += ,([pscustomobject]@{ Name = 'LAB\ccdcuser1'; SID = [string]$raceAccount.SID; ObjectClass = 'User'; PrincipalSource = 'Local' })
                }
            }
            return @($script:CCDCAccountTestState.AdminMembers)
        }
        Set-Item -Path Function:script:Add-LocalGroupMember -Value {
            param([string]$Group, $Member, $ErrorAction)
            $memberSid = if ($null -ne $Member.PSObject.Properties['Value']) { [string]$Member.Value } else { [string]$Member }
            $script:CCDCAccountTestState.AdminAddCalls += ,([pscustomobject]@{ Group = $Group; SID = $memberSid; Parameters = @($PSBoundParameters.Keys) })
            $script:CCDCAccountTestState.AdminMembers += ,([pscustomobject]@{ Name = 'LAB\ccdcuser1'; SID = $memberSid; ObjectClass = 'User'; PrincipalSource = 'Local' })
        }
        Set-Item -Path Function:script:Read-SecretInput -Value {
            param([string]$Prompt)
            $state = $script:CCDCAccountTestState
            $state.PromptCalls += $Prompt
            if (@($state.PromptValues).Count -eq 0) { throw 'No mock CCDC prompt value is available.' }
            $value = [string]$state.PromptValues[0]
            $state.PromptValues = @($state.PromptValues | Select-Object -Skip 1)
            return $value
        }
        Set-Item -Path Function:script:New-Password -Value {
            param([string]$Username, [string]$SeedPhrase, [string[]]$WordlistData)
            $script:CCDCAccountTestState.DerivedUsers += $Username
            return "ccdc-generated-private-$Username"
        }
        Set-Item -Path Function:script:Get-CompetitionWordlistData -Value { @('alpha', 'bravo', 'charlie') }
        Set-Item -Path Function:script:Get-LocalGpoMembershipInventory -Value {
            $admins = @($script:CCDCAccountTestState.AdminMembers | ForEach-Object {
                [pscustomobject]@{ Name = [string]$_.Name; SID = [string]$_.SID; ObjectClass = 'User'; PrincipalSource = 'Local' }
            })
            [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                Status = 'Captured'
                Groups = @(
                    [pscustomobject]@{ Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null; Status = 'Captured'; MemberCount = $admins.Count; Members = $admins; Reason = $null },
                    [pscustomobject]@{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP'; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null },
                    [pscustomobject]@{ Name = 'Remote Management Users'; SID = 'S-1-5-32-580'; Channel = 'WinRM'; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null }
                )
            }
        }
    } $ccdcOutputPath

    function Invoke-CCDCAccountTestRun {
        param([Parameter(Mandatory = $true)][string]$Name, [AllowEmptyString()][string]$SaltPhrase = '')
        $runState = & $module { Resolve-HardeningState -State $null }
        $token = & $module {
            param([string]$BackupPath, [object]$State)
            Start-LocalGpoOwnershipSession -SelectedOperations @('Add Competition Users') -BackupPath $BackupPath `
                -State $State `
                -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
        } (Get-TestRunPath -Name $Name) $runState
        try {
            $run = & $module {
                param([AllowEmptyString()][string]$RuntimeSalt, [object]$State)
                $State.NextStepLabel = 'Step 12/13'
                $State.OperationResults.Total = 0
                $State.OperationResults.Successful = 0
                $State.OperationResults.Failed = 0
                $State.OperationResults.Skipped = 0
                $State.OperationResults.Warnings.Clear()
                $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
                Create-CCDCUsers -SaltPhrase $RuntimeSalt -State $State
                [pscustomobject]@{
                    Results = $State.OperationResults
                    OperationStatuses = @($script:CCDCAccountTestState.OperationStatuses)
                    ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
                }
            } $SaltPhrase $runState
        } finally {
            & $module { param($SessionToken) Exit-LocalGpoOwnershipSession -SessionToken $SessionToken } $token
        }
        $journal = & $module {
            param([string]$ManifestPath)
            $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
            $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
            $state = Assert-LocalGpoOwnershipJournalState -Manifest $manifest
            [pscustomobject]@{ Manifest = $manifest; Records = $records; State = $state }
        } $run.ManifestPath
        return [pscustomobject]@{ Run = $run; Journal = $journal }
    }

    $existingProtectedAccount = [pscustomobject]@{
        Name = 'ccdcuser1'; SID = 'S-1-5-21-100-200-300-1101'; Enabled = $false
        PasswordNeverExpires = $true; AccountExpires = [DateTime]::UtcNow.AddDays(30); PasswordLastSet = [DateTime]::UtcNow.AddDays(-10)
    }
    & $module {
        param($ExistingAccount)
        $script:CCDCAccountTestState.Accounts = @($ExistingAccount)
        $script:CCDCAccountTestState.AdminMembers = @()
        $script:CCDCAccountTestState.NewCalls = @(); $script:CCDCAccountTestState.PasswordCalls = @(); $script:CCDCAccountTestState.AdminAddCalls = @()
        $script:CCDCAccountTestState.DerivedUsers = @(); $script:CCDCAccountTestState.PromptCalls = @(); $script:CCDCAccountTestState.PromptValues = @()
        $script:CCDCAccountTestState.FailCreateNames = @(); $script:CCDCAccountTestState.FailPasswordNames = @(); $script:CCDCAccountTestState.OperationStatuses = @()
    } $existingProtectedAccount
    $ccdcGeneratedRun = Invoke-CCDCAccountTestRun -Name 'CCDC existing and missing users' -SaltPhrase 'ccdc-salt-private-value'
    $ccdcGeneratedState = & $module { $script:CCDCAccountTestState }
    $ccdcCreationIntents = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'LocalAccountCreation' })
    $ccdcCreationResults = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -like 'CCDC.*.Ensure' })
    $ccdcPasswordIntents = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'AccountPassword' -and $_.OperationName -eq 'Add Competition Users' })
    $ccdcPasswordResults = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -like 'CCDC.*.Password' })
    $ccdcMembershipIntent = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'CCDC.ccdcuser1.Administrators' })
    $ccdcMembershipResult = @($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'CCDC.ccdcuser1.Administrators' })
    Assert-True ($ccdcGeneratedRun.Run.Results.Successful -eq 1 -and $ccdcGeneratedRun.Run.Results.Failed -eq 0 -and
        $ccdcCreationIntents.Count -eq 2 -and $ccdcCreationResults.Count -eq 2 -and
        @($ccdcCreationIntents | Where-Object { $_.IntendedState.AccountPresentBefore }).Count -eq 1 -and
        @($ccdcCreationIntents | Where-Object { -not $_.IntendedState.AccountPresentBefore }).Count -eq 1 -and
        @($ccdcCreationResults | Where-Object { $_.ObservedState.Outcome -eq 'AlreadyPresent' -and $_.ObservedState.AccountSid -eq $existingProtectedAccount.SID }).Count -eq 1 -and
        @($ccdcCreationResults | Where-Object { $_.ObservedState.Outcome -eq 'Created' -and $_.ObservedState.AccountName -eq 'ccdcuser2' -and $_.ObservedState.AccountSid -match '^S-1-5-21-' }).Count -eq 1) 'existing and missing local users receive separate, accurate existence and SID records'
    Assert-True ($ccdcPasswordIntents.Count -eq 2 -and $ccdcPasswordResults.Count -eq 2 -and
        @($ccdcPasswordIntents | Where-Object { $_.IntendedState.AccountName -eq 'ccdcuser1' -and $_.IntendedState.AccountSid -eq $existingProtectedAccount.SID -and -not $_.IntendedState.Reversible }).Count -eq 1 -and
        @($ccdcPasswordIntents | Where-Object { $_.IntendedState.AccountName -eq 'ccdcuser2' -and $_.IntendedState.AccountSid -eq (@($ccdcGeneratedState.Accounts | Where-Object Name -eq 'ccdcuser2')[0].SID) }).Count -eq 1) 'each password action is tied to its resolved stable SID and explicit non-reversible recovery record'
    Assert-True ($ccdcMembershipIntent.Count -eq 1 -and $ccdcMembershipResult.Count -eq 1 -and
        $ccdcMembershipIntent[0].IntendedState.AccountName -eq 'ccdcuser1' -and
        $ccdcMembershipResult[0].ObservedState.MembershipPresent -and $ccdcMembershipResult[0].ObservedState.Outcome -eq 'Added' -and
        $ccdcGeneratedState.AdminAddCalls.Count -eq 1 -and $ccdcGeneratedState.AdminAddCalls[0].SID -eq $existingProtectedAccount.SID -and
        @($ccdcGeneratedState.AdminMembers | Where-Object SID -eq (@($ccdcGeneratedState.Accounts | Where-Object Name -eq 'ccdcuser2')[0].SID)).Count -eq 0) ("only ccdcuser1 is added to Administrators and the addition postcondition is durable (intents={0}; results={1}; result={2}; addCalls={3}; members={4}; accounts={5})" -f
            $ccdcMembershipIntent.Count, $ccdcMembershipResult.Count, (ConvertTo-Json -InputObject $ccdcMembershipResult -Compress -Depth 5),
            (ConvertTo-Json -InputObject $ccdcGeneratedState.AdminAddCalls -Compress -Depth 5),
            (ConvertTo-Json -InputObject $ccdcGeneratedState.AdminMembers -Compress -Depth 5),
            (ConvertTo-Json -InputObject $ccdcGeneratedState.Accounts -Compress -Depth 5))

    & $module {
        param($ExistingAccount)
        $script:CCDCAccountTestState.Accounts = @($ExistingAccount)
        $script:CCDCAccountTestState.AdminMembers = @()
        $script:CCDCAccountTestState.AdminGroupQueryCount = 0
        $script:CCDCAccountTestState.RaceAdminAddition = $true
        $script:CCDCAccountTestState.NewCalls = @(); $script:CCDCAccountTestState.PasswordCalls = @(); $script:CCDCAccountTestState.AdminAddCalls = @()
        $script:CCDCAccountTestState.DerivedUsers = @(); $script:CCDCAccountTestState.PromptCalls = @(); $script:CCDCAccountTestState.PromptValues = @()
        $script:CCDCAccountTestState.FailCreateNames = @(); $script:CCDCAccountTestState.FailPasswordNames = @(); $script:CCDCAccountTestState.OperationStatuses = @()
    } $existingProtectedAccount
    $ccdcRacedMembershipRun = Invoke-CCDCAccountTestRun -Name 'CCDC raced Administrators addition' -SaltPhrase 'ccdc-race-private-salt'
    $ccdcRacedMembershipState = & $module { $script:CCDCAccountTestState }
    $ccdcRacedMembershipResult = @($ccdcRacedMembershipRun.Journal.Records | Where-Object {
        $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'CCDC.ccdcuser1.Administrators'
    })
    Assert-True ($ccdcRacedMembershipRun.Run.Results.Successful -eq 1 -and $ccdcRacedMembershipResult.Count -eq 1 -and
        $ccdcRacedMembershipResult[0].ObservedState.MembershipPresent -and
        $ccdcRacedMembershipResult[0].ObservedState.Outcome -eq 'AlreadyPresent' -and
        $ccdcRacedMembershipState.AdminAddCalls.Count -eq 0 -and
        @($ccdcRacedMembershipState.AdminMembers | Where-Object SID -eq $existingProtectedAccount.SID).Count -eq 1) 'a raced-in Administrators member is durably reported as AlreadyPresent without claiming this action added it'
    $ccdcRacedJournalText = Get-Content -LiteralPath (Join-Path $ccdcRacedMembershipRun.Journal.Manifest.BackupPath 'ownership-journal.jsonl') -Raw
    Assert-True (-not $ccdcRacedJournalText.Contains('ccdc-race-private-salt')) 'raced CCDC membership journaling excludes the runtime salt'

    Assert-True ($ccdcGeneratedState.NewCalls.Count -eq 1 -and $ccdcGeneratedState.NewCalls[0].Name -eq 'ccdcuser2' -and
        $ccdcGeneratedState.NewCalls[0].NoPassword -and @($ccdcGeneratedState.NewCalls[0].Parameters | Where-Object { $_ -in @('Enabled', 'AccountExpires', 'PasswordNeverExpires') }).Count -eq 0 -and
        @($ccdcGeneratedState.PasswordCalls | Where-Object { @($_.Parameters) -contains 'SID' -and @($_.Parameters) -contains 'Password' -and @($_.Parameters) -notcontains 'Enabled' -and @($_.Parameters) -notcontains 'AccountExpires' -and @($_.Parameters) -notcontains 'PasswordNeverExpires' }).Count -eq 2 -and
        -not $existingProtectedAccount.Enabled -and $existingProtectedAccount.PasswordNeverExpires -and $existingProtectedAccount.AccountExpires -ne $null) 'password setup preserves existing enabled and expiration properties and creates missing users with no unrequested properties'
    $ccdcGeneratedJournalText = Get-Content -LiteralPath (Join-Path $ccdcGeneratedRun.Journal.Manifest.BackupPath 'ownership-journal.jsonl') -Raw
    foreach ($privateValue in @('ccdc-salt-private-value', 'ccdc-generated-private-ccdcuser1', 'ccdc-generated-private-ccdcuser2')) {
        Assert-True (-not $ccdcGeneratedJournalText.Contains($privateValue)) "CCDC ownership journal excludes runtime secret '$privateValue'"
    }
    $ccdcOperationId = [string](@($ccdcGeneratedRun.Journal.Records | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Add Competition Users' } | Select-Object -First 1)[0].OperationId)
    $ccdcOperationRecords = @($ccdcGeneratedRun.Journal.Records | Where-Object { [string]$_.OperationId -eq $ccdcOperationId })
    Assert-True (@($ccdcOperationRecords | Where-Object { $_.Event -eq 'Intent' -and $_.OperationOptions.PSObject.Properties.Count -gt 0 }).Count -eq 0 -and
        @($ccdcOperationRecords | Where-Object StepLabel -ne 'Step 12/13').Count -eq 0) 'CCDC salt stays in runtime component context and every account action retains the Step 12/13 label'

    & $module {
        $script:CCDCAccountTestState.Accounts = @()
        $script:CCDCAccountTestState.AdminMembers = @()
        $script:CCDCAccountTestState.AdminGroupQueryCount = 0; $script:CCDCAccountTestState.RaceAdminAddition = $false
        $script:CCDCAccountTestState.NewCalls = @(); $script:CCDCAccountTestState.PasswordCalls = @(); $script:CCDCAccountTestState.AdminAddCalls = @()
        $script:CCDCAccountTestState.DerivedUsers = @(); $script:CCDCAccountTestState.FailCreateNames = @(); $script:CCDCAccountTestState.FailPasswordNames = @()
        $script:CCDCAccountTestState.PromptCalls = @()
        $script:CCDCAccountTestState.PromptValues = @('first-private-one', 'wrong-private-one', 'confirmed-private-one', 'confirmed-private-one', 'confirmed-private-two', 'confirmed-private-two')
    }
    $ccdcPromptRun = Invoke-CCDCAccountTestRun -Name 'CCDC prompted users'
    $ccdcPromptState = & $module { $script:CCDCAccountTestState }
    Assert-True ($ccdcPromptRun.Run.Results.Successful -eq 1 -and $ccdcPromptState.DerivedUsers.Count -eq 0 -and
        @($ccdcPromptState.PromptCalls | Where-Object { $_ -eq 'Enter password for ccdcuser1: ' }).Count -eq 2 -and
        @($ccdcPromptState.PromptCalls | Where-Object { $_ -eq 'Enter password for ccdcuser2: ' }).Count -eq 1 -and
        @($ccdcPromptState.PromptCalls | Where-Object { $_ -eq 'Confirm password: ' }).Count -eq 3) 'prompted passwords retain per-account prompts, confirmation, and retry behavior'
    $ccdcPromptJournalText = Get-Content -LiteralPath (Join-Path $ccdcPromptRun.Journal.Manifest.BackupPath 'ownership-journal.jsonl') -Raw
    foreach ($privateValue in @('first-private-one', 'wrong-private-one', 'confirmed-private-one', 'confirmed-private-two')) {
        Assert-True (-not $ccdcPromptJournalText.Contains($privateValue)) "prompted CCDC journal excludes secret '$privateValue'"
    }

    $failingProtectedAccount = [pscustomobject]@{
        Name = 'ccdcuser1'; SID = 'S-1-5-21-100-200-300-1301'; Enabled = $false
        PasswordNeverExpires = $true; AccountExpires = [DateTime]::UtcNow.AddDays(60); PasswordLastSet = [DateTime]::UtcNow.AddDays(-20)
    }
    & $module {
        param($ExistingAccount)
        $script:CCDCAccountTestState.Accounts = @($ExistingAccount)
        $script:CCDCAccountTestState.AdminMembers = @()
        $script:CCDCAccountTestState.AdminGroupQueryCount = 0; $script:CCDCAccountTestState.RaceAdminAddition = $false
        $script:CCDCAccountTestState.NewCalls = @(); $script:CCDCAccountTestState.PasswordCalls = @(); $script:CCDCAccountTestState.AdminAddCalls = @()
        $script:CCDCAccountTestState.DerivedUsers = @(); $script:CCDCAccountTestState.PromptCalls = @(); $script:CCDCAccountTestState.PromptValues = @()
        $script:CCDCAccountTestState.FailCreateNames = @(); $script:CCDCAccountTestState.FailPasswordNames = @('ccdcuser1'); $script:CCDCAccountTestState.OperationStatuses = @()
    } $failingProtectedAccount
    $ccdcPartialRun = Invoke-CCDCAccountTestRun -Name 'CCDC independent account failure' -SaltPhrase 'ccdc-partial-salt-private'
    $ccdcPartialState = & $module { $script:CCDCAccountTestState }
    $ccdcPartialPassword = @($ccdcPartialRun.Journal.Records | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'CCDC.ccdcuser1.Password' })
    $ccdcIndependentPassword = @($ccdcPartialRun.Journal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'CCDC.ccdcuser2.Password' })
    Assert-True ($ccdcPartialRun.Run.Results.Failed -eq 1 -and $ccdcPartialRun.Run.Results.Successful -eq 0 -and
        $ccdcPartialPassword.Count -eq 1 -and $ccdcPartialPassword[0].ObservedState.AccountSid -eq $failingProtectedAccount.SID -and
        $ccdcIndependentPassword.Count -eq 1 -and $ccdcIndependentPassword[0].ObservedState.AccountName -eq 'ccdcuser2' -and
        @($ccdcPartialRun.Journal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'CCDC.ccdcuser2.Ensure' }).Count -eq 1 -and
        @($ccdcPartialRun.Journal.Records | Where-Object EntryId -eq 'CCDC.ccdcuser1.Administrators').Count -eq 0 -and
        $ccdcPartialState.Accounts.Count -eq 2 -and @($ccdcPartialState.AdminMembers).Count -eq 0) 'a failed first account is recorded as partial without preventing the independent second account setup'
    $ccdcPartialJournalText = Get-Content -LiteralPath (Join-Path $ccdcPartialRun.Journal.Manifest.BackupPath 'ownership-journal.jsonl') -Raw
    Assert-True (-not $ccdcPartialJournalText.Contains('ccdc-partial-salt-private') -and
        -not $ccdcPartialJournalText.Contains('ccdc-generated-private-ccdcuser1') -and
        -not $ccdcPartialJournalText.Contains('ccdc-generated-private-ccdcuser2')) 'partial CCDC journal results never contain salts or generated passwords'

    $skipPasswordOperations = @(& $module { Get-LocalGpoFullRunSelectedOperations -SkipPasswordChange })
    Assert-True ('Add Competition Users' -notin $skipPasswordOperations) 'SkipPasswordChange suppresses the CCDC account component from the full runner selection'

    }

    function New-GroupMembershipTestMember {
        param([string]$Name, [string]$SID, [string]$Source = 'Local')
        [pscustomobject]@{ Name = $Name; SID = $SID; ObjectClass = 'User'; PrincipalSource = $Source }
    }

    function New-GroupMembershipTestScenario {
        param(
            [object[]]$Administrators = @(), [object[]]$RdpUsers = @(),
            [string]$AdministratorsStatus = 'Captured', [string]$RdpStatus = 'Captured',
            [string[]]$FailSids = @(), [switch]$AdministratorsAbsent
        )
        $adminStatus = if ($AdministratorsAbsent) { 'Absent' } else { $AdministratorsStatus }
        $preparedAdministrators = @($Administrators | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SID = $_.SID; ObjectClass = $_.ObjectClass; PrincipalSource = $_.PrincipalSource } })
        $preparedRdpUsers = @($RdpUsers | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SID = $_.SID; ObjectClass = $_.ObjectClass; PrincipalSource = $_.PrincipalSource } })
        $liveAdministrators = @($Administrators | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SID = $_.SID; ObjectClass = $_.ObjectClass; PrincipalSource = $_.PrincipalSource } })
        $liveRdpUsers = @($RdpUsers | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SID = $_.SID; ObjectClass = $_.ObjectClass; PrincipalSource = $_.PrincipalSource } })
        $groups = @(
            [pscustomobject]@{
                Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null; Status = $adminStatus
                MemberCount = if ($adminStatus -eq 'Captured') { $preparedAdministrators.Count } elseif ($adminStatus -eq 'Absent') { 0 } else { $null }
                Members = if ($adminStatus -eq 'Captured') { @($preparedAdministrators) } else { @() }
                Reason = if ($adminStatus -eq 'Unavailable') { 'test discovery unavailable' } else { $null }
            },
            [pscustomobject]@{
                Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP'; Status = $RdpStatus
                MemberCount = if ($RdpStatus -eq 'Captured') { $preparedRdpUsers.Count } elseif ($RdpStatus -eq 'Absent') { 0 } else { $null }
                Members = if ($RdpStatus -eq 'Captured') { @($preparedRdpUsers) } else { @() }
                Reason = if ($RdpStatus -eq 'Unavailable') { 'test discovery unavailable' } else { $null }
            },
            [pscustomobject]@{ Name = 'Remote Management Users'; SID = 'S-1-5-32-580'; Channel = 'WinRM'; Status = 'Captured'; MemberCount = 0; Members = @(); Reason = $null }
        )
        $presentGroupSids = @('S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580')
        if ($AdministratorsAbsent) { $presentGroupSids = @($presentGroupSids | Where-Object { $_ -ne 'S-1-5-32-544' }) }
        [pscustomobject]@{
            Groups = $groups; PresentGroupSids = $presentGroupSids
            Current = @{ 'S-1-5-32-544' = $liveAdministrators; 'S-1-5-32-555' = $liveRdpUsers; 'S-1-5-32-580' = @() }
            FailSids = @($FailSids); RemoveCalls = @(); AddCalls = 0; OperationStatuses = @(); StatusWrites = @(); ManifestPath = $null; JournalFailEvent = $null
            MemberReadCounts = @{}; RenameOnSecondRead = @{}; RemoveOnSecondRead = @{}
            FailStageInventoryPersistence = $false; TamperStageInventory = $false; StageInventoryTampered = $false
        }
    }

    function Set-GroupMembershipTestScenario {
        param($Scenario, [string]$StepLabel = 'Direct component entry')
        $runState = & $module { Resolve-HardeningState -State $null }
        $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
        $runState.NextStepLabel = $StepLabel
        $Scenario | Add-Member -MemberType NoteProperty -Name RunState -Value $runState -Force
        & $module {
            param($TestScenario, [string]$Label)
            $script:GroupMembershipTestState = $TestScenario
        } $Scenario $StepLabel
    }

    function Invoke-GroupMembershipTestOperation {
        param([ValidateSet('Remove-AdminUsers', 'Remove-RDPUsers')][string]$FunctionName)
        $recoveryRoot = & $module { [string]$script:ConfiguredRecoveryDirectory }
        $existingManifests = @()
        if (Test-Path -LiteralPath $recoveryRoot -PathType Container) {
            $existingManifests = @(Get-ChildItem -LiteralPath $recoveryRoot -Filter 'run-manifest.json' -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object FullName)
        }
        $runState = & $module { $script:GroupMembershipTestState.RunState }
        $result = & $module {
            param([string]$Name, [object]$State)
            if ($Name -eq 'Remove-AdminUsers') { Remove-AdminUsers -State $State } else { Remove-RDPUsers -State $State }
            [pscustomobject]@{ Results = $State.OperationResults; ManifestPath = [string]$script:GroupMembershipTestState.ManifestPath; SessionCleared = ($null -eq $script:LocalGpoOwnershipSession); OperationStatuses = @($script:GroupMembershipTestState.OperationStatuses); PreparationFailure = $null }
        } $FunctionName $runState
        if ([string]::IsNullOrWhiteSpace([string]$result.ManifestPath)) {
            $manifestFiles = @(Get-ChildItem -LiteralPath $recoveryRoot -Filter 'run-manifest.json' -File -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -notin $existingManifests } | Sort-Object LastWriteTime -Descending)
            foreach ($manifestFile in $manifestFiles) {
                $candidate = Get-Content -LiteralPath $manifestFile.FullName -Raw | ConvertFrom-Json
                if ($null -ne $candidate.Ownership -and (Test-Path -LiteralPath (Join-Path $candidate.BackupPath 'ownership-journal.jsonl') -PathType Leaf)) {
                    $result.ManifestPath = [string]$manifestFile.FullName
                    break
                }
                $result.PreparationFailure = @($candidate.Artifacts | Where-Object { $_.Status -eq 'Failed' } | ForEach-Object { "$($_.Name): $($_.Reason)" }) -join '; '
            }
        }
        if ([string]::IsNullOrWhiteSpace([string]$result.ManifestPath)) {
            throw "Group component '$FunctionName' did not create an ownership session. Status: $(@($result.OperationStatuses | ForEach-Object Status) -join '; '). Preparation: $($result.PreparationFailure). Result: $($result.Results | ConvertTo-Json -Compress -Depth 6)"
        }
        return $result
    }

    function Read-GroupMembershipTestJournal {
        param([string]$ManifestPath)
        & $module {
            param([string]$Path)
            $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            if ($null -eq $manifest.Ownership -or [string]::IsNullOrWhiteSpace([string]$manifest.Ownership.JournalRelativePath)) {
                throw "Test received a recovery manifest without ownership metadata. Path=$Path; ownership=$(ConvertTo-Json -InputObject $manifest.Ownership -Compress -Depth 5); status=$($manifest.Status)"
            }
            [pscustomobject]@{ Manifest = $manifest; Records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest); State = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending }
        } $ManifestPath
    }

    & $module {
        if ($null -ne $script:PasswordOriginalJournalWriter) {
            Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:PasswordOriginalJournalWriter
        }
        $script:GroupMembershipOriginalJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
        $script:GroupMembershipOriginalDurableTextWriter = (Get-Command Write-LocalGpoDurableText -CommandType Function).ScriptBlock
        $script:GroupMembershipOriginalOwnershipAssert = (Get-Command Assert-LocalGpoDurableOwnershipSession -CommandType Function).ScriptBlock
        $script:GroupMembershipTestState = $null
        Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value { [pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' } }
        Set-Item -Path Function:script:Assert-LocalGpoSelectedOperationPrerequisites -Value { param([string]$OperationName, [hashtable]$OperationOptions) }
        Set-Item -Path Function:script:Initialize-System -Value { }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            if ($null -ne $script:GroupMembershipTestState) { $script:GroupMembershipTestState.StatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; LogMessage = $LogMessage }) }
        }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:GroupMembershipTestState.OperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
            if ($null -ne $script:LocalGpoOwnershipSession) { $script:GroupMembershipTestState.ManifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath }
        }
        Set-Item -Path Function:script:Get-LocalGpoMembershipInventory -Value {
            param($ChannelSelections)
            $groups = @($script:GroupMembershipTestState.Groups | ForEach-Object {
                $group = [pscustomobject]@{
                    Name = [string]$_.Name; SID = [string]$_.SID; Channel = [string]$_.Channel
                    Status = [string]$_.Status; MemberCount = $_.MemberCount
                    Members = @($_.Members); Reason = $_.Reason
                }
                if ($group.Channel -and $ChannelSelections.($group.Channel) -eq 'Preserved') {
                    $group.Status = 'Preserved'; $group.MemberCount = $null; $group.Members = @(); $group.Reason = 'preserved by test selection'
                }
                $group
            })
            [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Groups = $groups }
        }
        Set-Item -Path Function:script:Get-LocalGroup -Value {
            [CmdletBinding()]
            param([string]$SID)
            $groups = @($script:GroupMembershipTestState.Groups | Where-Object { $_.SID -in $script:GroupMembershipTestState.PresentGroupSids } | ForEach-Object {
                [pscustomobject]@{ Name = $_.Name; SID = [pscustomobject]@{ Value = $_.SID } }
            })
            if ($SID) { return @($groups | Where-Object { $_.SID.Value -eq $SID }) }
            return $groups
        }
        Set-Item -Path Function:script:Get-LocalGroupMember -Value {
            [CmdletBinding()]
            param([string]$SID)
            $state = $script:GroupMembershipTestState
            $readCount = 0
            if ($state.MemberReadCounts.ContainsKey($SID)) { $readCount = [int]$state.MemberReadCounts[$SID] }
            $readCount++
            $state.MemberReadCounts[$SID] = $readCount
            $members = @($state.Current[$SID])
            if ($readCount -eq 2 -and $state.RenameOnSecondRead.ContainsKey($SID)) {
                $targetSid = [string]$state.RenameOnSecondRead[$SID].SID
                $newName = [string]$state.RenameOnSecondRead[$SID].Name
                foreach ($member in $members) {
                    if ([string]::Equals([string]$member.SID, $targetSid, [StringComparison]::OrdinalIgnoreCase)) { $member.Name = $newName }
                }
            }
            if ($readCount -eq 2 -and $state.RemoveOnSecondRead.ContainsKey($SID)) {
                $removedSid = [string]$state.RemoveOnSecondRead[$SID]
                $members = @($members | Where-Object { -not [string]::Equals([string]$_.SID, $removedSid, [StringComparison]::OrdinalIgnoreCase) })
                $state.Current[$SID] = $members
            }
            return $members
        }
        Set-Item -Path Function:script:Remove-LocalGroupMember -Value {
            param([string]$Group, $Member, [switch]$Confirm, [string]$ErrorAction)
            $sid = Get-LocalGpoPrincipalSid -Principal $Member
            $groupSid = if ($Group -eq 'Administrators') { 'S-1-5-32-544' } else { 'S-1-5-32-555' }
            $script:GroupMembershipTestState.RemoveCalls += ,([pscustomobject]@{ Group = $groupSid; Principal = $sid })
            if ($sid -in $script:GroupMembershipTestState.FailSids) { throw "simulated removal failure for $sid" }
            $script:GroupMembershipTestState.Current[$groupSid] = @($script:GroupMembershipTestState.Current[$groupSid] | Where-Object {
                -not [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $sid, [StringComparison]::OrdinalIgnoreCase)
            })
        }
        Set-Item -Path Function:script:Add-LocalGroupMember -Value { $script:GroupMembershipTestState.AddCalls++ }
        Set-Item -Path Function:script:Write-LocalGpoDurableText -Value {
            param([string]$Path, [AllowEmptyString()][string]$Text, [switch]$Replace)
            if ($null -ne $script:GroupMembershipTestState -and $script:GroupMembershipTestState.FailStageInventoryPersistence -and $Path -like '*membership-stages*') {
                throw 'simulated membership stage inventory persistence failure'
            }
            if ($Replace) { & $script:GroupMembershipOriginalDurableTextWriter -Path $Path -Text $Text -Replace }
            else { & $script:GroupMembershipOriginalDurableTextWriter -Path $Path -Text $Text }
        }
        Set-Item -Path Function:script:Assert-LocalGpoDurableOwnershipSession -Value {
            param([string]$ManifestPath, [string]$OperationName, [string]$AllowPendingOperationId)
            $state = $script:GroupMembershipTestState
            if ($null -ne $state -and $state.TamperStageInventory -and -not $state.StageInventoryTampered) {
                $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
                $stageArtifact = @($manifest.Artifacts | Where-Object { $_.Name -like 'MembershipStageInventory:*' } | Select-Object -Last 1)
                if ($stageArtifact.Count -eq 1) {
                    $stagePath = Join-Path $manifest.BackupPath $stageArtifact[0].RelativePath
                    $stageText = [IO.File]::ReadAllText($stagePath)
                    $stageCharacters = $stageText.ToCharArray()
                    $stageCharacters[0] = if ($stageCharacters[0] -eq 'X') { 'Y' } else { 'X' }
                    [IO.File]::WriteAllText($stagePath, (-join $stageCharacters))
                    $state.StageInventoryTampered = $true
                }
            }
            $parameters = @{ ManifestPath = $ManifestPath; OperationName = $OperationName }
            if (-not [string]::IsNullOrWhiteSpace($AllowPendingOperationId)) { $parameters.AllowPendingOperationId = $AllowPendingOperationId }
            & $script:GroupMembershipOriginalOwnershipAssert @parameters
        }
    }

    $rid500Member = New-GroupMembershipTestMember -Name 'LAB\SecAdmin' -SID 'S-1-5-21-100-200-300-500'
    $namedAdminMember = New-GroupMembershipTestMember -Name 'LAB\Administrator' -SID 'S-1-5-21-100-200-300-1001'
    $ccdcAdminMember = New-GroupMembershipTestMember -Name 'LAB\ccdcuser1' -SID 'S-1-5-21-100-200-300-1002'
    $domainAdminMember = New-GroupMembershipTestMember -Name 'CONTOSO\svcOps' -SID 'S-1-5-21-900-800-700-1201' -Source 'ActiveDirectory'
    $localOperator = New-GroupMembershipTestMember -Name 'LAB\operator' -SID 'S-1-5-21-100-200-300-1003'
    $adminScenario = New-GroupMembershipTestScenario -Administrators @($rid500Member, $namedAdminMember, $ccdcAdminMember, $domainAdminMember, $localOperator)
    Set-GroupMembershipTestScenario -Scenario $adminScenario -StepLabel 'Full Run 2/13'
    $directAdminRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $directAdminJournal = Read-GroupMembershipTestJournal -ManifestPath $directAdminRun.ManifestPath
    $adminMutationIntents = @($directAdminJournal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Administrators.Membership' })
    $adminMutationResults = @($directAdminJournal.Records | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'Administrators.Membership' })
    $preparedAdminGroup = @((Get-Content -LiteralPath (Join-Path $directAdminJournal.Manifest.BackupPath 'Inventories/group-memberships.json') -Raw | ConvertFrom-Json).Groups | Where-Object SID -eq 'S-1-5-32-544')[0]
    Assert-True ($directAdminRun.SessionCleared -and $directAdminRun.Results.Successful -eq 1 -and $adminMutationIntents.Count -eq 2 -and $adminMutationResults.Count -eq 2) ("a direct Remove-AdminUsers call uses a prepared session and journals one record per eligible member (sessionCleared={0}; successful={1}; failed={2}; intents={3}; outcomes={4}; prepared={5}/{6}; messages={7})" -f $directAdminRun.SessionCleared, $directAdminRun.Results.Successful, $directAdminRun.Results.Failed, $adminMutationIntents.Count, $adminMutationResults.Count, $preparedAdminGroup.Status, @($preparedAdminGroup.Members).Count, (@($adminScenario.StatusWrites | ForEach-Object Message) -join '; '))
    Assert-True (@($adminMutationIntents | Where-Object { $_.IntendedState.PrincipalSid -in @($rid500Member.SID, $namedAdminMember.SID, $ccdcAdminMember.SID) }).Count -eq 0) 'Administrator, ccdcuser1, and renamed RID-500 principals are never selected for removal'
    Assert-True (@($adminMutationIntents | Where-Object { $_.IntendedState.GroupSid -ne 'S-1-5-32-544' -or -not $_.IntendedState.ImmediatePriorMembership.Present -or $_.IntendedState.IntendedRemoval.Present }).Count -eq 0 -and
        @($adminMutationResults | Where-Object { $_.ObservedState.GroupSid -ne 'S-1-5-32-544' -or $_.ObservedState.MembershipPresent -or $_.ObservedState.Outcome -ne 'Removed' }).Count -eq 0) 'each member record contains group/principal SIDs, immediate prior presence, intended removal, and observed absence'
    Assert-True (@($adminMutationIntents | Where-Object { $_.IntendedState.PrincipalSid -eq $domainAdminMember.SID -and $_.IntendedState.ImmediatePriorMembership.PrincipalSource -eq 'ActiveDirectory' }).Count -eq 1 -and
        @($adminScenario.RemoveCalls | Where-Object { $_.Principal -eq $domainAdminMember.SID }).Count -eq 1 -and $adminScenario.AddCalls -eq 0) 'eligible domain principals are removed by SID and cleanup never adds protected accounts'
    Assert-True (@($directAdminJournal.Records | Where-Object { $_.Event -eq 'Intent' -and $_.OperationName -eq 'Remove Admin Users' -and $_.StepLabel -eq 'Full Run 2/13' }).Count -eq 1) 'group cleanup preserves the Step 2/13 label'

    $emptyAdminScenario = New-GroupMembershipTestScenario
    Set-GroupMembershipTestScenario -Scenario $emptyAdminScenario
    $emptyAdminRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $emptyAdminJournal = Read-GroupMembershipTestJournal -ManifestPath $emptyAdminRun.ManifestPath
    Assert-True ($emptyAdminRun.Results.Successful -eq 1 -and $emptyAdminScenario.RemoveCalls.Count -eq 0 -and @($emptyAdminJournal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0) 'an empty group completes without fabricated member mutations'

    $lateAdminMember = New-GroupMembershipTestMember -Name 'LAB\lateAdmin' -SID 'S-1-5-21-100-200-300-1004'
    $emptyThenAddedScenario = New-GroupMembershipTestScenario
    $emptyThenAddedScenario.Current['S-1-5-32-544'] = @($lateAdminMember)
    Set-GroupMembershipTestScenario -Scenario $emptyThenAddedScenario
    $emptyThenAddedRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $emptyThenAddedJournal = Read-GroupMembershipTestJournal -ManifestPath $emptyThenAddedRun.ManifestPath
    $emptyThenAddedIntent = @($emptyThenAddedJournal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Administrators.Membership' })
    $emptyThenAddedOriginal = & $module { param($Manifest) Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'MembershipInventory' } $emptyThenAddedJournal.Manifest
    $emptyThenAddedStage = @($emptyThenAddedJournal.Manifest.Artifacts | Where-Object Name -like 'MembershipStageInventory:*')
    Assert-True ($emptyThenAddedRun.Results.Successful -eq 1 -and $emptyThenAddedScenario.RemoveCalls.Count -eq 1 -and
        @($emptyThenAddedOriginal.Groups | Where-Object SID -eq 'S-1-5-32-544')[0].MemberCount -eq 0 -and
        $emptyThenAddedIntent.Count -eq 1 -and $emptyThenAddedIntent[0].IntendedState.PrincipalSid -eq $lateAdminMember.SID -and
        $emptyThenAddedIntent[0].PriorStateReferences.Count -eq 2 -and
        $emptyThenAddedIntent[0].PriorStateReferences[1].ArtifactName -eq $emptyThenAddedStage[0].Name -and
        $emptyThenAddedIntent[0].PriorStateReferences[1].SHA256 -eq $emptyThenAddedStage[0].SHA256) 'a member added after an initially empty preparation snapshot is removed with a durable hash-validated stage reference while the original backup remains unchanged'

    $removedAfterPrepareMember = New-GroupMembershipTestMember -Name 'LAB\removedBeforeCleanup' -SID 'S-1-5-21-100-200-300-1005'
    $removedAfterPrepareScenario = New-GroupMembershipTestScenario -Administrators @($removedAfterPrepareMember)
    $removedAfterPrepareScenario.Current['S-1-5-32-544'] = @()
    Set-GroupMembershipTestScenario -Scenario $removedAfterPrepareScenario
    $removedAfterPrepareRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $removedAfterPrepareJournal = Read-GroupMembershipTestJournal -ManifestPath $removedAfterPrepareRun.ManifestPath
    $removedAfterPrepareStage = @($removedAfterPrepareJournal.Manifest.Artifacts | Where-Object Name -like 'MembershipStageInventory:*')
    Assert-True ($removedAfterPrepareRun.Results.Successful -eq 1 -and $removedAfterPrepareScenario.RemoveCalls.Count -eq 0 -and
        @($removedAfterPrepareJournal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        (Get-Content -LiteralPath (Join-Path $removedAfterPrepareJournal.Manifest.BackupPath $removedAfterPrepareStage[0].RelativePath) -Raw | ConvertFrom-Json).Group.MemberCount -eq 0) 'a member removed after preparation is absent from the cleanup-stage inventory and is not targeted'

    $appearedMember = New-GroupMembershipTestMember -Name 'LAB\appearedAdmin' -SID 'S-1-5-21-100-200-300-1006'
    $appearedAdminScenario = New-GroupMembershipTestScenario -AdministratorsAbsent
    $appearedAdminScenario.PresentGroupSids += 'S-1-5-32-544'
    $appearedAdminScenario.Current['S-1-5-32-544'] = @($appearedMember)
    Set-GroupMembershipTestScenario -Scenario $appearedAdminScenario
    $appearedAdminRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $appearedAdminJournal = Read-GroupMembershipTestJournal -ManifestPath $appearedAdminRun.ManifestPath
    $appearedAdminIntent = @($appearedAdminJournal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Administrators.Membership' })
    $appearedAdminOriginal = & $module { param($Manifest) Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'MembershipInventory' } $appearedAdminJournal.Manifest
    Assert-True ($appearedAdminRun.Results.Successful -eq 1 -and $appearedAdminScenario.RemoveCalls.Count -eq 1 -and
        @($appearedAdminOriginal.Groups | Where-Object SID -eq 'S-1-5-32-544')[0].Status -eq 'Absent' -and
        $appearedAdminIntent.Count -eq 1 -and $appearedAdminIntent[0].IntendedState.PrincipalSid -eq $appearedMember.SID) 'a group absent during preparation is captured and cleaned when it exists at the cleanup stage'

    $vanishedAfterStageMember = New-GroupMembershipTestMember -Name 'LAB\vanishedAfterStage' -SID 'S-1-5-21-100-200-300-1007'
    $vanishedAfterStageScenario = New-GroupMembershipTestScenario -Administrators @($vanishedAfterStageMember)
    $vanishedAfterStageScenario.RemoveOnSecondRead['S-1-5-32-544'] = $vanishedAfterStageMember.SID
    Set-GroupMembershipTestScenario -Scenario $vanishedAfterStageScenario
    $vanishedAfterStageRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $vanishedAfterStageJournal = Read-GroupMembershipTestJournal -ManifestPath $vanishedAfterStageRun.ManifestPath
    Assert-True ($vanishedAfterStageRun.Results.Successful -eq 1 -and $vanishedAfterStageScenario.RemoveCalls.Count -eq 0 -and
        @($vanishedAfterStageJournal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        @($vanishedAfterStageScenario.StatusWrites | Where-Object Message -like '*no longer a member*').Count -eq 1) 'a member removed after the stage snapshot is skipped by the immediate per-member observation'

    $renamedProtectedMember = New-GroupMembershipTestMember -Name 'LAB\operatorBeforeStep' -SID 'S-1-5-21-100-200-300-1008'
    $renamedProtectedScenario = New-GroupMembershipTestScenario -Administrators @($renamedProtectedMember)
    $renamedProtectedScenario.RenameOnSecondRead['S-1-5-32-544'] = @{ SID = $renamedProtectedMember.SID; Name = 'LAB\ccdcuser1' }
    Set-GroupMembershipTestScenario -Scenario $renamedProtectedScenario
    $renamedProtectedRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $renamedProtectedJournal = Read-GroupMembershipTestJournal -ManifestPath $renamedProtectedRun.ManifestPath
    Assert-True ($renamedProtectedRun.Results.Successful -eq 1 -and $renamedProtectedScenario.RemoveCalls.Count -eq 0 -and
        @($renamedProtectedJournal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        @($renamedProtectedScenario.StatusWrites | Where-Object { $_.Message -like '*ccdcuser1*protected account*' }).Count -eq 1) 'the latest per-member name observation retains protection when an account name changes after preparation'

    $stagePersistenceMember = New-GroupMembershipTestMember -Name 'LAB\stagePersistence' -SID 'S-1-5-21-100-200-300-1009'
    $stagePersistenceScenario = New-GroupMembershipTestScenario -Administrators @($stagePersistenceMember)
    $stagePersistenceScenario.FailStageInventoryPersistence = $true
    Set-GroupMembershipTestScenario -Scenario $stagePersistenceScenario
    $stagePersistenceRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $stagePersistenceJournal = Read-GroupMembershipTestJournal -ManifestPath $stagePersistenceRun.ManifestPath
    Assert-True ($stagePersistenceRun.Results.Failed -eq 1 -and $stagePersistenceScenario.RemoveCalls.Count -eq 0 -and
        @($stagePersistenceJournal.Manifest.Artifacts | Where-Object Name -like 'MembershipStageInventory:*').Count -eq 0 -and
        @($stagePersistenceJournal.Records | Where-Object { $_.Event -eq 'Failed' -and $_.OperationName -eq 'Remove Admin Users' }).Count -eq 1) 'a failed stage inventory write fails cleanup before any member removal'

    $tamperedStageMember = New-GroupMembershipTestMember -Name 'LAB\tamperedStage' -SID 'S-1-5-21-100-200-300-1013'
    $tamperedStageScenario = New-GroupMembershipTestScenario -Administrators @($tamperedStageMember)
    $tamperedStageScenario.TamperStageInventory = $true
    Set-GroupMembershipTestScenario -Scenario $tamperedStageScenario
    $tamperedStageRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $tamperedStageManifest = Get-Content -LiteralPath $tamperedStageRun.ManifestPath -Raw | ConvertFrom-Json
    $tamperedStageError = & $module {
        param([string]$ManifestPath)
        try { & $script:GroupMembershipOriginalOwnershipAssert -ManifestPath $ManifestPath -OperationName 'Remove Admin Users' | Out-Null; return $null }
        catch { return $_.Exception.Message }
    } $tamperedStageRun.ManifestPath
    Assert-True ($tamperedStageScenario.StageInventoryTampered -and $tamperedStageScenario.RemoveCalls.Count -eq 0 -and
        $tamperedStageRun.Results.Failed -eq 1 -and $tamperedStageError -match 'SHA-256 validation') ("tampering with the cleanup-stage inventory is detected before member removal (tampered={0}; removals={1}; failed={2}; error={3})" -f $tamperedStageScenario.StageInventoryTampered, $tamperedStageScenario.RemoveCalls.Count, $tamperedStageRun.Results.Failed, $tamperedStageError)

    $absentAdminScenario = New-GroupMembershipTestScenario -AdministratorsAbsent
    Set-GroupMembershipTestScenario -Scenario $absentAdminScenario
    $absentAdminRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $absentAdminJournal = Read-GroupMembershipTestJournal -ManifestPath $absentAdminRun.ManifestPath
    Assert-True ($absentAdminRun.Results.Successful -eq 1 -and $absentAdminScenario.RemoveCalls.Count -eq 0 -and @($absentAdminJournal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0) 'an absent built-in group is a confirmed no-op'

    $unavailableAdminScenario = New-GroupMembershipTestScenario -AdministratorsStatus Unavailable
    Set-GroupMembershipTestScenario -Scenario $unavailableAdminScenario
    $unavailableAdminRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $unavailableAdminJournal = Read-GroupMembershipTestJournal -ManifestPath $unavailableAdminRun.ManifestPath
    Assert-True ($unavailableAdminRun.Results.Failed -eq 1 -and $unavailableAdminScenario.RemoveCalls.Count -eq 0 -and
        @($unavailableAdminJournal.Records | Where-Object { $_.OperationName -eq 'Remove Admin Users' -and $_.Event -eq 'Failed' }).Count -eq 1) 'unavailable prepared discovery fails before any member is removed'

    $partialFailMember = New-GroupMembershipTestMember -Name 'LAB\failsafe' -SID 'S-1-5-21-100-200-300-1010'
    $partialOne = New-GroupMembershipTestMember -Name 'LAB\first' -SID 'S-1-5-21-100-200-300-1011'
    $partialTwo = New-GroupMembershipTestMember -Name 'LAB\second' -SID 'S-1-5-21-100-200-300-1012'
    $partialScenario = New-GroupMembershipTestScenario -Administrators @($partialFailMember, $partialOne, $partialTwo) -FailSids @($partialFailMember.SID)
    Set-GroupMembershipTestScenario -Scenario $partialScenario
    $partialRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
    $partialJournal = Read-GroupMembershipTestJournal -ManifestPath $partialRun.ManifestPath
    $failedMemberStillPresent = @($partialScenario.Current['S-1-5-32-544'] | Where-Object { $_.SID -eq $partialFailMember.SID }).Count -eq 1
    Assert-True ($partialRun.Results.Successful -eq 1 -and $failedMemberStillPresent -and
        @($partialJournal.Records | Where-Object Event -eq 'MutationPartial').Count -eq 1 -and
        @($partialJournal.Records | Where-Object Event -eq 'MutationCompleted').Count -eq 2) ("a member failure is journaled and does not stop cleanup of other eligible members (success={0}; failed={1}; partial={2}; completed={3}; messages={4})" -f $partialRun.Results.Successful, $partialRun.Results.Failed, @($partialJournal.Records | Where-Object Event -eq 'MutationPartial').Count, @($partialJournal.Records | Where-Object Event -eq 'MutationCompleted').Count, (@($partialScenario.StatusWrites | ForEach-Object Message) -join '; '))

    $protectedRdpOne = New-GroupMembershipTestMember -Name 'CONTOSO\ccdcuser1' -SID 'S-1-5-21-900-800-700-1301' -Source 'ActiveDirectory'
    $protectedRdpTwo = New-GroupMembershipTestMember -Name 'CONTOSO\ccdcuser2' -SID 'S-1-5-21-900-800-700-1302' -Source 'ActiveDirectory'
    $domainRdpMember = New-GroupMembershipTestMember -Name 'CONTOSO\remoteOps' -SID 'S-1-5-21-900-800-700-1303' -Source 'ActiveDirectory'
    $rdpScenario = New-GroupMembershipTestScenario -RdpUsers @($protectedRdpOne, $protectedRdpTwo, $domainRdpMember)
    Set-GroupMembershipTestScenario -Scenario $rdpScenario -StepLabel 'Full Run 7/13'
    $rdpRun = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-RDPUsers'
    $rdpJournal = Read-GroupMembershipTestJournal -ManifestPath $rdpRun.ManifestPath
    $rdpIntents = @($rdpJournal.Records | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'RemoteDesktopUsers.Membership' })
    Assert-True ($rdpRun.Results.Successful -eq 1 -and $rdpIntents.Count -eq 1 -and $rdpIntents[0].IntendedState.PrincipalSid -eq $domainRdpMember.SID -and
        @($rdpScenario.RemoveCalls | Where-Object { $_.Principal -in @($protectedRdpOne.SID, $protectedRdpTwo.SID) }).Count -eq 0) 'RDP cleanup preserves ccdcuser1 and ccdcuser2 while removing eligible domain members'

    $preservedRdpMember = New-GroupMembershipTestMember -Name 'CONTOSO\preserved' -SID 'S-1-5-21-900-800-700-1304' -Source 'ActiveDirectory'
    $preservedRdpScenario = New-GroupMembershipTestScenario -RdpUsers @($protectedRdpOne, $preservedRdpMember)
    Set-GroupMembershipTestScenario -Scenario $preservedRdpScenario
    $preservedRdpState = $preservedRdpScenario.RunState
    $preservedRdpToken = & $module {
        param([string]$BackupPath, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Remove RDP Users') -BackupPath $BackupPath `
            -State $State -ChannelSelections @{ RDP = 'Preserved'; WinRM = 'Unresolved' } -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } (Get-TestRunPath -Name 'preserved RDP membership') $preservedRdpState
    & $module {
        param([object]$State)
        $State.OperationResults.Total = 0
        $State.OperationResults.Successful = 0
        $State.OperationResults.Failed = 0
        $State.OperationResults.Skipped = 0
        $State.OperationResults.Warnings.Clear()
        $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
        Remove-RDPUsers -State $State
    } $preservedRdpState
    & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $preservedRdpToken
    $skipRdpOperations = @(& $module { Get-LocalGpoFullRunSelectedOperations -SkipRDP -SkipFirewall -SkipPasswordChange -SkipSplunk })
    Assert-True ($preservedRdpScenario.RemoveCalls.Count -eq 0 -and $preservedRdpScenario.Current['S-1-5-32-555'].Count -eq 2 -and 'Remove RDP Users' -notin $skipRdpOperations) 'SkipRDP preserves membership and excludes the RDP cleanup operation'

    function Invoke-GroupMembershipJournalFailureCase {
        param([string]$FailEvent)
        $rid = if ($FailEvent -eq 'MutationIntent') { '1020' } else { '1021' }
        $member = New-GroupMembershipTestMember -Name 'LAB\journalTarget' -SID "S-1-5-21-100-200-300-$rid"
        $scenario = New-GroupMembershipTestScenario -Administrators @($member)
        Set-GroupMembershipTestScenario -Scenario $scenario
        & $module {
            param([string]$EventToFail)
            $script:GroupMembershipTestState.JournalFailEvent = $EventToFail
            Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
                param($Manifest, $Record)
                if ([string]$Record.Event -eq [string]$script:GroupMembershipTestState.JournalFailEvent) { throw "simulated $($Record.Event) journal failure" }
                & $script:GroupMembershipOriginalJournalWriter $Manifest $Record
            }
        } $FailEvent
        $operation = Invoke-GroupMembershipTestOperation -FunctionName 'Remove-AdminUsers'
        & $module { Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:GroupMembershipOriginalJournalWriter }
        $journal = Read-GroupMembershipTestJournal -ManifestPath $operation.ManifestPath
        [pscustomobject]@{ Operation = $operation; Scenario = $scenario; Journal = $journal }
    }

    $membershipIntentWriteFailure = Invoke-GroupMembershipJournalFailureCase -FailEvent 'MutationIntent'
    Assert-True ($membershipIntentWriteFailure.Operation.Results.Failed -eq 1 -and $membershipIntentWriteFailure.Scenario.RemoveCalls.Count -eq 0 -and
        @($membershipIntentWriteFailure.Journal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        $membershipIntentWriteFailure.Journal.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable member-intent write blocks removal and never fabricates an intent'
    $membershipOutcomeWriteFailure = Invoke-GroupMembershipJournalFailureCase -FailEvent 'MutationCompleted'
    Assert-True ($membershipOutcomeWriteFailure.Operation.Results.Failed -eq 1 -and $membershipOutcomeWriteFailure.Scenario.RemoveCalls.Count -eq 1 -and
        @($membershipOutcomeWriteFailure.Journal.Records | Where-Object Event -eq 'MutationIntent').Count -eq 1 -and
        @($membershipOutcomeWriteFailure.Journal.Records | Where-Object Event -eq 'MutationCompleted').Count -eq 0 -and
        @($membershipOutcomeWriteFailure.Journal.Records | Where-Object Event -eq 'MutationUncertain').Count -eq 1 -and
        $membershipOutcomeWriteFailure.Journal.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable member-outcome write is reported uncertain after the mutation ran'

    & $module {
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:GroupMembershipOriginalJournalWriter
        Set-Item -Path Function:script:Write-LocalGpoDurableText -Value $script:GroupMembershipOriginalDurableTextWriter
        Set-Item -Path Function:script:Assert-LocalGpoDurableOwnershipSession -Value $script:GroupMembershipOriginalOwnershipAssert
        Set-Item -Path Function:script:Get-LocalGpoMembershipInventory -Value $script:BackupPreparationOriginalMembershipInventory
        foreach ($functionName in @('Get-LocalGroup', 'Get-LocalGroupMember', 'Remove-LocalGroupMember', 'Add-LocalGroupMember')) {
            Remove-Item -Path ('Function:script:' + $functionName) -ErrorAction SilentlyContinue
        }
        $script:GroupMembershipTestState = $null
    }

    if (-not $GroupMembershipOnly) {
        & $module {
            $script:BackupPreparationOriginalNetworkStatusWriter = (Get-Command Write-Status -CommandType Function).ScriptBlock
            Set-Item -Path Function:script:Write-Status -Value {
                param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
                $script:BackupPreparationTestState.NetworkStatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; LogOnly = [bool]$LogOnly; State = $State })
            }
            Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
            Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
            Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status, [object]$State) }
        }

        $unchangedAdapter = New-NetworkAdapterFixture -Identity 'aaaaaaaa-0000-0000-0000-000000000001' -Name 'Ethernet unchanged' -Status Up -Index 15
        $downAdapter = New-NetworkAdapterFixture -Identity 'aaaaaaaa-0000-0000-0000-000000000002' -Name 'Ethernet down' -Status Down -Index 16
        $unchangedNetbios = New-NetbiosConfigurationFixture -Identity '{AAAAAAAA-0000-0000-0000-000000000001}' -Description 'Ethernet unchanged' -Options 2
        Set-NetworkProtocolScenario -Adapters @($unchangedAdapter, $downAdapter) `
            -Bindings @{ 'AAAAAAAA-0000-0000-0000-000000000001' = $false; 'AAAAAAAA-0000-0000-0000-000000000002' = $true } `
            -Configurations @($unchangedNetbios)
        $unchangedNetworkRun = Invoke-DirectNetworkProtocolScenario -Name 'network unchanged'
        $unchangedNetworkIntents = @($unchangedNetworkRun.Journal | Where-Object Event -eq 'MutationIntent')
        $unchangedNetworkInventory = Get-Content -LiteralPath (Join-Path $unchangedNetworkRun.Manifest.BackupPath 'Inventories/network-protocols.json') -Raw | ConvertFrom-Json
        $unchangedNetworkState = & $module { $script:BackupPreparationTestState }
        Assert-True ($unchangedNetworkRun.Run.Successful -eq 1 -and $unchangedNetworkIntents.Count -eq 0 -and
            $unchangedNetworkRun.MutationCalls.Count -eq 0 -and @($unchangedNetworkInventory.Adapters | Where-Object { $_.AdapterIdentity -eq 'AAAAAAAA-0000-0000-0000-000000000002' -and $_.Status -eq 'Down' }).Count -eq 1) 'unchanged settings and a down adapter produce no mutation intents or adapter changes'
        Assert-True (@($unchangedNetworkRun.Journal | Where-Object Event -eq 'Intent').Count -eq 1 -and $unchangedNetworkState.NetworkStatusWrites.Count -gt 0) 'a direct component call uses the real operation intent and logging boundary even when no settings change'

        $eligibleA = New-NetworkAdapterFixture -Identity 'bbbbbbbb-0000-0000-0000-000000000001' -Name 'Ethernet A' -Status Up -Index 21
        $eligibleB = New-NetworkAdapterFixture -Identity 'bbbbbbbb-0000-0000-0000-000000000002' -Name 'Ethernet B' -Status Up -Index 22
        $eligibleDown = New-NetworkAdapterFixture -Identity 'bbbbbbbb-0000-0000-0000-000000000003' -Name 'Ethernet down' -Status Down -Index 23
        $eligibleConfigurations = @(
            (New-NetbiosConfigurationFixture -Identity '{BBBBBBBB-0000-0000-0000-000000000001}' -Description 'Ethernet A' -Options 1 -Index 21),
            (New-NetbiosConfigurationFixture -Identity 'BBBBBBBB-0000-0000-0000-000000000002' -Description 'Ethernet B' -Options 0 -Index 22),
            (New-NetbiosConfigurationFixture -Identity 'BBBBBBBB-0000-0000-0000-000000000003' -Description 'Ethernet down' -Options 1 -Index 23 -IPEnabled:$false)
        )
        Set-NetworkProtocolScenario -Adapters @($eligibleA, $eligibleB, $eligibleDown) `
            -Bindings @{ 'BBBBBBBB-0000-0000-0000-000000000001' = $true; 'BBBBBBBB-0000-0000-0000-000000000002' = $true; 'BBBBBBBB-0000-0000-0000-000000000003' = $true } `
            -Configurations $eligibleConfigurations -ReturnValues @{ 'BBBBBBBB-0000-0000-0000-000000000001' = 0; 'BBBBBBBB-0000-0000-0000-000000000002' = 1 }
        $eligibleNetworkRun = Invoke-DirectNetworkProtocolScenario -Name 'network eligible adapters'
        $eligibleIntents = @($eligibleNetworkRun.Journal | Where-Object Event -eq 'MutationIntent')
        $eligibleOutcomes = @($eligibleNetworkRun.Journal | Where-Object Event -eq 'MutationCompleted')
        $eligibleMutationsValid = $true
        foreach ($mutationIntent in $eligibleIntents) {
            $refs = @($mutationIntent.PriorStateReferences)
            if ($refs.Count -ne 2 -or @($refs | Where-Object { $_.ArtifactName -eq 'NetworkProtocolInventory' -and $_.SHA256 -and $_.StoredSetting }).Count -ne 1 -or
                @($refs | Where-Object { $_.ArtifactName -like 'NetworkProtocolStageInventory:*' -and $_.SHA256 -and $_.StoredSetting }).Count -ne 1) { $eligibleMutationsValid = $false }
        }
        $eligibleReturnOne = @($eligibleNetworkRun.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.ObservedState.ReturnValue -eq 1 -and $_.ObservedState.RestartRequired })
        $eligibleState = & $module { $script:BackupPreparationTestState }
        $eligibleCounts = [pscustomobject]@{
            IPv6Changes = @($eligibleState.NetworkMutationCalls | Where-Object Kind -eq 'IPv6').Count
            NetbiosChanges = @($eligibleState.NetworkMutationCalls | Where-Object Kind -eq 'NetBIOS').Count
            DownBindingEnabled = [bool]$eligibleState.NetworkBindings['BBBBBBBB-0000-0000-0000-000000000003'].Enabled
        }
        & $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $eligibleNetworkRun.Manifest
        if (-not ($eligibleNetworkRun.Run.Successful -eq 1 -and $eligibleCounts.IPv6Changes -eq 2 -and $eligibleCounts.NetbiosChanges -eq 2 -and
            $eligibleCounts.DownBindingEnabled -and $eligibleIntents.Count -eq 4 -and $eligibleOutcomes.Count -eq 4 -and $eligibleMutationsValid)) {
            Write-Output ('ELIGIBLE-NETWORK-DIAGNOSTIC ' + (ConvertTo-Json -Depth 8 -Compress ([pscustomobject]@{
                Run = $eligibleNetworkRun.Run
                MutationCalls = $eligibleNetworkRun.MutationCalls
                StatusWrites = $eligibleNetworkRun.StatusWrites
                Intents = $eligibleIntents
                Outcomes = $eligibleOutcomes
                Counts = $eligibleCounts
                MutationsValid = $eligibleMutationsValid
            })))
        }
        Assert-True ($eligibleNetworkRun.Run.Successful -eq 1 -and $eligibleCounts.IPv6Changes -eq 2 -and $eligibleCounts.NetbiosChanges -eq 2 -and
            $eligibleCounts.DownBindingEnabled -and $eligibleIntents.Count -eq 4 -and $eligibleOutcomes.Count -eq 4 -and $eligibleMutationsValid) 'eligible Up adapters and IP-enabled NetBIOS configurations change independently with hash-validated stage and baseline recovery evidence'
        Assert-True ($eligibleReturnOne.Count -eq 1 -and @($eligibleNetworkRun.StatusWrites | Where-Object Message -like '*Restart required*').Count -eq 1 -and
            @($eligibleNetworkRun.StatusWrites | Where-Object Message -like '*No restart was reported*').Count -eq 1) 'WMI return values zero and one are successful, with explicit restart reporting only for one'

        $replacementOriginal = New-NetworkAdapterFixture -Identity 'cccccccc-0000-0000-0000-000000000001' -Name 'Ethernet reused' -Status Up -Index 31
        $replacementGood = New-NetworkAdapterFixture -Identity 'cccccccc-0000-0000-0000-000000000002' -Name 'Ethernet kept' -Status Up -Index 32
        $replacementNetbios = @(
            (New-NetbiosConfigurationFixture -Identity 'CCCCCCCC-0000-0000-0000-000000000001' -Description 'Ethernet reused' -Options 1 -Index 31),
            (New-NetbiosConfigurationFixture -Identity 'CCCCCCCC-0000-0000-0000-000000000002' -Description 'Ethernet kept' -Options 1 -Index 32)
        )
        Set-NetworkProtocolScenario -Adapters @($replacementOriginal, $replacementGood) `
            -Bindings @{ 'CCCCCCCC-0000-0000-0000-000000000001' = $true; 'CCCCCCCC-0000-0000-0000-000000000002' = $true } `
            -Configurations $replacementNetbios
        $replacementAdapter = New-NetworkAdapterFixture -Identity 'cccccccc-0000-0000-0000-000000000099' -Name 'Ethernet reused' -Status Up -Index 31
        $replacementConfig = New-NetbiosConfigurationFixture -Identity 'CCCCCCCC-0000-0000-0000-000000000099' -Description 'Ethernet reused replacement' -Options 1 -Index 31
        Set-NetworkAfterOperationIntent -Adapters @($replacementAdapter, $replacementGood) `
            -Bindings @{ 'CCCCCCCC-0000-0000-0000-000000000099' = $true; 'CCCCCCCC-0000-0000-0000-000000000002' = $true } `
            -Configurations @($replacementConfig, $replacementNetbios[1])
        $replacementNetworkRun = Invoke-DirectNetworkProtocolScenario -Name 'network replaced adapter'
        $replacementCalls = @($replacementNetworkRun.MutationCalls | Where-Object AdapterIdentity -eq 'CCCCCCCC-0000-0000-0000-000000000001')
        $replacementEntries = @($replacementNetworkRun.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Identity -like '*CCCCCCCC-0000-0000-0000-000000000001*' })
        Assert-True ($replacementNetworkRun.Run.Successful -eq 1 -and $replacementCalls.Count -eq 0 -and $replacementEntries.Count -eq 0 -and
            @($replacementNetworkRun.MutationCalls | Where-Object AdapterIdentity -eq 'CCCCCCCC-0000-0000-0000-000000000002').Count -eq 2) 'a disappeared adapter replaced at the same name and index is skipped by stable GUID while independent adapters continue'

        $partialA = New-NetworkAdapterFixture -Identity 'dddddddd-0000-0000-0000-000000000001' -Name 'Ethernet failing' -Status Up -Index 41
        $partialB = New-NetworkAdapterFixture -Identity 'dddddddd-0000-0000-0000-000000000002' -Name 'Ethernet succeeding' -Status Up -Index 42
        $partialConfigurations = @(
            (New-NetbiosConfigurationFixture -Identity 'DDDDDDDD-0000-0000-0000-000000000001' -Description 'Ethernet failing' -Options 1 -Index 41),
            (New-NetbiosConfigurationFixture -Identity 'DDDDDDDD-0000-0000-0000-000000000002' -Description 'Ethernet succeeding' -Options 0 -Index 42)
        )
        Set-NetworkProtocolScenario -Adapters @($partialA, $partialB) `
            -Bindings @{ 'DDDDDDDD-0000-0000-0000-000000000001' = $true; 'DDDDDDDD-0000-0000-0000-000000000002' = $true } `
            -Configurations $partialConfigurations -ReturnValues @{ 'DDDDDDDD-0000-0000-0000-000000000001' = 64; 'DDDDDDDD-0000-0000-0000-000000000002' = 1 } `
            -DisableFailures @('DDDDDDDD-0000-0000-0000-000000000001')
        $partialNetworkRun = Invoke-DirectNetworkProtocolScenario -Name 'network partial failures'
        Assert-True ($partialNetworkRun.Run.Successful -eq 1 -and @($partialNetworkRun.Journal | Where-Object Event -eq 'MutationPartial').Count -eq 2 -and
            @($partialNetworkRun.Journal | Where-Object Event -eq 'MutationCompleted').Count -eq 2 -and
            @($partialNetworkRun.MutationCalls | Where-Object AdapterIdentity -eq 'DDDDDDDD-0000-0000-0000-000000000002').Count -eq 2) 'ordinary IPv6 and WMI failures are recorded per adapter and do not block independent adapter changes'

        function Invoke-NetworkProtocolJournalFailure {
            param([string]$FailEvent, [string]$RunName)
            $a = New-NetworkAdapterFixture -Identity 'eeeeeeee-0000-0000-0000-000000000001' -Name 'Ethernet journal A' -Status Up -Index 51
            $b = New-NetworkAdapterFixture -Identity 'eeeeeeee-0000-0000-0000-000000000002' -Name 'Ethernet journal B' -Status Up -Index 52
            $configs = @(
                (New-NetbiosConfigurationFixture -Identity 'EEEEEEEE-0000-0000-0000-000000000001' -Description 'Ethernet journal A' -Options 1 -Index 51),
                (New-NetbiosConfigurationFixture -Identity 'EEEEEEEE-0000-0000-0000-000000000002' -Description 'Ethernet journal B' -Options 1 -Index 52)
            )
            Set-NetworkProtocolScenario -Adapters @($a, $b) `
                -Bindings @{ 'EEEEEEEE-0000-0000-0000-000000000001' = $true; 'EEEEEEEE-0000-0000-0000-000000000002' = $true } `
                -Configurations $configs
            & $module { param($EventName) $script:BackupPreparationTestState.NetworkJournalFailEvent = $EventName } $FailEvent
            $run = Invoke-DirectNetworkProtocolScenario -Name $RunName
            & $module { $script:BackupPreparationTestState.NetworkJournalFailEvent = $null }
            $run
        }
        $networkIntentJournalFailure = Invoke-NetworkProtocolJournalFailure -FailEvent 'MutationIntent' -RunName 'network mutation intent journal failure'
        Assert-True ($networkIntentJournalFailure.Run.Failed -eq 1 -and $networkIntentJournalFailure.MutationCalls.Count -eq 0 -and
            @($networkIntentJournalFailure.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
            $networkIntentJournalFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a failed per-adapter intent write blocks the mutation and every following adapter mutation'
        $networkOutcomeJournalFailure = Invoke-NetworkProtocolJournalFailure -FailEvent 'MutationCompleted' -RunName 'network mutation outcome journal failure'
        Assert-True ($networkOutcomeJournalFailure.Run.Failed -eq 1 -and $networkOutcomeJournalFailure.MutationCalls.Count -eq 1 -and
            @($networkOutcomeJournalFailure.Journal | Where-Object Event -eq 'MutationUncertain').Count -eq 1 -and
            $networkOutcomeJournalFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a failed mutation outcome write leaves a verified uncertain record and prevents independent later changes'

        Set-FirewallScenario `
            -LocalProfiles @((New-FirewallProfileFixture -Name 'Domain' -Store 'localhost'), (New-FirewallProfileFixture -Name 'Private' -Store 'localhost' -Enabled $true -Inbound 'Block' -Outbound 'Allow')) `
            -LocalRules @((New-FirewallRuleFixture -Name 'Local-Enabled' -InstanceID 'local-enabled-1' -Store 'localhost' -Enabled $true),
                (New-FirewallRuleFixture -Name 'Local-Disabled' -InstanceID 'local-disabled-1' -Store 'localhost' -Enabled $false)) `
            -PersistentProfiles @((New-FirewallProfileFixture -Name 'Domain' -Store 'PersistentStore' -Enabled $true -Inbound 'Block' -Outbound 'Block')) `
            -PersistentRules @((New-FirewallRuleFixture -Name 'Persistent-Enabled' -InstanceID 'persistent-enabled-1' -Store 'PersistentStore' -Enabled $true)) `
            -ActiveProfiles @((New-FirewallProfileFixture -Name 'Domain' -Store 'DomainPolicy' -Enabled $true -Inbound 'Block' -Outbound 'Allow')) `
            -ActiveRules @((New-FirewallRuleFixture -Name 'Effective-Block' -InstanceID 'active-rule-1' -Store 'DomainPolicy' -Enabled $true -Action 'Block'))
        $divergentFirewallRun = Invoke-DirectFirewallScenario -Name 'firewall divergent stores and preservation' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(80, 5985, 80); AdditionalPorts = @(80, 443); PreserveManagementPort = $true }
        $divergentNewRules = @($divergentFirewallRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        $divergentCleanupCalls = @($divergentFirewallRun.MutationCalls | Where-Object { $_.Kind -eq 'Rule' -and $_.Enabled -eq $false })
        $divergentMutationIntents = @($divergentFirewallRun.Journal | Where-Object Event -eq 'MutationIntent')
        $divergentPriorObservationsValid = @($divergentMutationIntents | Where-Object {
            $null -eq $_.ImmediatePriorState -or [string]::IsNullOrWhiteSpace([string]$_.ImmediatePriorState.ObservedAtUtc) -or
            [string]$_.ImmediatePriorState.PolicyStore -ne [string]$_.Entry.Store -or
            @($_.PriorStateReferences | Where-Object {
                $_.SelectorType -eq 'FirewallStore' -and $_.SHA256 -and $_.StateStatus -in @('Captured', 'Absent') -and
                (([string]$_.StoredProfile.Identity -or [string]$_.StoredRule.Identity) -or $_.StateStatus -eq 'Absent')
            }).Count -ne 1
        }).Count -eq 0
        $preservedProfilesValid = @($divergentFirewallRun.StoreData.localhost.Profiles | Where-Object {
            -not [bool]$_.Enabled -or [string]$_.DefaultInboundAction -ne 'Block' -or [string]$_.DefaultOutboundAction -ne 'Allow'
        }).Count -eq 0
        $disabledLocalRuleCalls = @($divergentFirewallRun.MutationCalls | Where-Object { $_.Kind -eq 'Rule' -and $_.Name -eq 'Local-Disabled' }).Count
        $effectiveRuleEnabled = [bool](@($divergentFirewallRun.StoreData.ActiveStore.Rules | Where-Object Name -eq 'Effective-Block')[0].Enabled)
        Assert-True ($divergentFirewallRun.Run.Successful -ge 1 -and $divergentFirewallRun.Run.Failed -eq 0 -and $preservedProfilesValid -and
            @($divergentCleanupCalls | Where-Object PolicyStore -eq 'localhost').Count -eq 1 -and
            @($divergentCleanupCalls | Where-Object PolicyStore -eq 'PersistentStore').Count -eq 1 -and
            $disabledLocalRuleCalls -eq 0 -and $effectiveRuleEnabled -and
            @($divergentFirewallRun.MutationCalls | Where-Object PolicyStore -eq 'ActiveStore').Count -eq 0 -and $divergentPriorObservationsValid) 'firewall setup configures each localhost profile, cleans enabled rules in both writable stores, skips disabled rules, and journals exact immediate prior state while leaving ActiveStore untouched'
        Assert-True ($divergentNewRules.Count -eq 4 -and
            @($divergentNewRules | Where-Object Name -eq 'LocalGpoHardening-Allow-TCP-80').Count -eq 1 -and
            @($divergentNewRules | Where-Object Name -eq 'LocalGpoHardening-Allow-TCP-443').Count -eq 1 -and
            @($divergentNewRules | Where-Object Name -eq 'LocalGpoHardening-Allow-TCP-5985').Count -eq 1 -and
            @($divergentNewRules | Where-Object Name -eq 'LocalGpoHardening-Allow-TCP-5986').Count -eq 1 -and
            @($divergentNewRules | Where-Object Name -match '3389|UDP').Count -eq 0) 'firewall ports validate and deduplicate, use stable TCP names, preserve WinRM only when selected, and add no RDP exception'
        $firewallExportArtifact = @($divergentFirewallRun.Manifest.Artifacts | Where-Object Name -eq 'FirewallPolicy')
        Assert-True ($firewallExportArtifact.Count -eq 1 -and $firewallExportArtifact[0].Status -eq 'Captured' -and
            (Test-Path -LiteralPath (Join-Path $divergentFirewallRun.Manifest.BackupPath $firewallExportArtifact[0].RelativePath) -PathType Leaf)) 'firewall policy export remains captured before firewall mutations'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) `
            -LocalRules @((New-FirewallRuleFixture -Name 'Duplicate-Name' -InstanceID 'duplicate-local-1' -Store 'localhost' -Enabled $true),
                (New-FirewallRuleFixture -Name 'Duplicate-Name' -InstanceID 'duplicate-local-2' -Store 'localhost' -Enabled $true))
        $duplicateCleanupRun = Invoke-DirectFirewallScenario -Name 'firewall duplicate-name cleanup' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() }
        $duplicateCleanupCalls = @($duplicateCleanupRun.MutationCalls | Where-Object {
            $_.Kind -eq 'Rule' -and $_.Name -eq 'Duplicate-Name' -and $_.Enabled -eq $false
        })
        $duplicateCleanupFinalRules = @($duplicateCleanupRun.StoreData.localhost.Rules | Where-Object Name -eq 'Duplicate-Name')
        Assert-True ($duplicateCleanupCalls.Count -eq 2 -and
            @($duplicateCleanupCalls | Where-Object { $_.Selector -eq 'InputObject' -and $_.InstanceID -in @('duplicate-local-1', 'duplicate-local-2') }).Count -eq 2 -and
            @($duplicateCleanupFinalRules | Where-Object Enabled).Count -eq 0) 'same-name cleanup requeries and disables each exact localhost rule instance independently'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $preparedSkipWinRM = & $module {
            param($OperationOptions)
            $configureFirewallPreparer = $script:LocalGpoIntegratedOperationPreparers['Configure Firewall']
            & $configureFirewallPreparer $OperationOptions @{}
        } @{ FirewallPorts = @(); AdditionalPorts = @(); NonInteractive = $true; SkipWinRM = $true }
        Assert-True (@($preparedSkipWinRM.OperationOptions.RequestedRules | Where-Object Name -in @('LocalGpoHardening-Allow-TCP-5985', 'LocalGpoHardening-Allow-TCP-5986')).Count -eq 2) 'SkipWinRM selection prepares both WinRM exceptions when firewall changes are enabled'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $durablyPreservedWinRMRun = Invoke-DirectFirewallScenario -Name 'firewall durable WinRM preservation' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() } -ChannelSelections @{ WinRM = 'Preserved' }
        $durablyPreservedWinRMRules = @($durablyPreservedWinRMRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        Assert-True (@($durablyPreservedWinRMRules | Where-Object Name -in @('LocalGpoHardening-Allow-TCP-5985', 'LocalGpoHardening-Allow-TCP-5986')).Count -eq 2) 'the durable preserved WinRM channel adds both exceptions during firewall configuration'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $teardownWinRMRun = Invoke-DirectFirewallScenario -Name 'firewall WinRM teardown selected' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() } -ChannelSelections @{ WinRM = 'TeardownSelected' }
        Assert-True (@($teardownWinRMRun.MutationCalls | Where-Object { $_.Kind -eq 'NewRule' -and $_.Name -in @('LocalGpoHardening-Allow-TCP-5985', 'LocalGpoHardening-Allow-TCP-5986') }).Count -eq 0) 'a teardown-selected WinRM channel adds no automatic WinRM exceptions'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $addPortRun = Invoke-DirectFirewallScenario -Name 'firewall requested ports deduplication' -Operation 'Add Firewall Ports' `
            -Options @{ Ports = @('80', '80', '443'); Protocol = 'Both' }
        $addPortRules = @($addPortRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        $addPortIntents = @($addPortRun.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'FirewallRule' })
        Assert-True ($addPortRun.Run.Successful -ge 1 -and $addPortRun.Run.Failed -eq 0 -and $addPortRules.Count -eq 4 -and $addPortIntents.Count -eq 4 -and
            @($addPortRules | Where-Object Name -in @('LocalGpoHardening-Allow-TCP-80', 'LocalGpoHardening-Allow-UDP-80', 'LocalGpoHardening-Allow-TCP-443', 'LocalGpoHardening-Allow-UDP-443')).Count -eq 4 -and
            @($addPortIntents | Where-Object { $_.ImmediatePriorState.Status -ne 'Absent' -or $_.PriorStateReferences[0].StateStatus -ne 'Absent' }).Count -eq 0) 'requested-port operation deduplicates inputs, expands Both to stable TCP/UDP rules, and journals prior absence for each exact rule'
        Assert-True ($addPortRun.StatusWritesUseRunState -and $addPortRun.State.NextStepLabel -eq 'Step 4/13' -and
            @($addPortRun.StatusWrites | Where-Object { $_.Message -match '^Allow (TCP|UDP) (80|443) \(' -and [object]::ReferenceEquals($_.State, $addPortRun.State) }).Count -eq 4) 'requested firewall rule descriptions and success logs use the exact explicit run State and Step 4 label'

        $generatedRuleName = 'LocalGpoHardening-Allow-TCP-8443'
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) `
            -LocalRules @((New-FirewallRuleFixture -Name $generatedRuleName -InstanceID 'generated-duplicate-1' -Store 'localhost' -Enabled $true),
                (New-FirewallRuleFixture -Name $generatedRuleName -InstanceID 'generated-duplicate-2' -Store 'localhost' -Enabled $true))
        # Stable generated names do not establish ownership: unowned duplicates must be refused untouched.
        $unownedDuplicateRun = Invoke-DirectFirewallScenario -Name 'firewall requested unowned duplicate refusal' -Operation 'Add Firewall Ports' `
            -Options @{ Ports = @('8443'); Protocol = 'TCP' }
        Assert-True ($unownedDuplicateRun.Run.Failed -ge 1 -and
            @($unownedDuplicateRun.MutationCalls | Where-Object { $_.Kind -in @('RemoveRule', 'NewRule') -and $_.Name -eq $generatedRuleName }).Count -eq 0 -and
            @($unownedDuplicateRun.StoreData.localhost.Rules | Where-Object Name -eq $generatedRuleName).Count -eq 2) 'unowned same-name generated rules are refused and left untouched'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) `
            -LocalRules @((New-FirewallRuleFixture -Name $generatedRuleName -InstanceID 'generated-duplicate-1' -Store 'localhost' -Enabled $true),
                (New-FirewallRuleFixture -Name $generatedRuleName -InstanceID 'generated-duplicate-2' -Store 'localhost' -Enabled $true))
        # Present the exact prior instances as validated prior-run ownership for the cleanup path.
        & $module {
            param($Name)
            $script:FirewallTestOriginalOwnedIdentities = (Get-Command Get-LocalGpoFirewallOwnedResourceIdentities -CommandType Function).ScriptBlock
            Set-Item -Path Function:script:Get-LocalGpoFirewallOwnedResourceIdentities -Value {
                return @("FirewallRuleCollection:localhost:$Name", "FirewallRule:localhost:${Name}:generated-duplicate-1", "FirewallRule:localhost:${Name}:generated-duplicate-2")
            }.GetNewClosure()
        } $generatedRuleName
        try {
        $duplicateRequestedRun = Invoke-DirectFirewallScenario -Name 'firewall requested duplicate-name cleanup' -Operation 'Add Firewall Ports' `
            -Options @{ Ports = @('8443'); Protocol = 'TCP' }
        } finally {
            & $module { Set-Item -Path Function:script:Get-LocalGpoFirewallOwnedResourceIdentities -Value $script:FirewallTestOriginalOwnedIdentities }
        }
        $duplicateRequestedRemovals = @($duplicateRequestedRun.MutationCalls | Where-Object { $_.Kind -eq 'RemoveRule' -and $_.Name -eq $generatedRuleName })
        $duplicateRequestedAdds = @($duplicateRequestedRun.MutationCalls | Where-Object { $_.Kind -eq 'NewRule' -and $_.Name -eq $generatedRuleName })
        $duplicateRequestedIntent = @($duplicateRequestedRun.Journal | Where-Object {
            $_.Event -eq 'MutationIntent' -and $_.Entry.ResourceName -eq $generatedRuleName
        })
        $duplicateRequestedStored = @($duplicateRequestedIntent[0].PriorStateReferences | Where-Object { $_.SelectorType -eq 'FirewallStore' })
        $duplicateRequestedSummary = "failed=$($duplicateRequestedRun.Run.Failed); removals=$($duplicateRequestedRemovals.Count); adds=$($duplicateRequestedAdds.Count); intents=$($duplicateRequestedIntent.Count); storedReferences=$($duplicateRequestedStored.Count); storedRules=$(@($duplicateRequestedStored[0].StoredRules).Count); finalRules=$(@($duplicateRequestedRun.StoreData.localhost.Rules | Where-Object Name -eq $generatedRuleName).Count); calls=$((@($duplicateRequestedRun.MutationCalls | ForEach-Object { $_.Kind + ':' + $_.Name + ':' + $_.InstanceID }) -join ',')); journal=$((@($duplicateRequestedRun.Journal | ForEach-Object { $_.Event + ':' + $_.Outcome + ':' + $_.Error }) -join ',')); status=$((@($duplicateRequestedRun.StatusWrites | Select-Object -Last 12 | ForEach-Object Message) -join ' || '))"
        Assert-True ($duplicateRequestedRun.Run.Failed -eq 0 -and $duplicateRequestedRemovals.Count -eq 2 -and
            @($duplicateRequestedRemovals | Where-Object { $_.Selector -eq 'InputObject' -and $_.InstanceID -in @('generated-duplicate-1', 'generated-duplicate-2') }).Count -eq 2 -and
            $duplicateRequestedAdds.Count -eq 1 -and $duplicateRequestedStored.Count -eq 1 -and
            @($duplicateRequestedStored[0].StoredRules).Count -eq 2 -and
            @($duplicateRequestedRun.StoreData.localhost.Rules | Where-Object Name -eq $generatedRuleName).Count -eq 1) "requested-rule duplicate cleanup captures and removes every exact prior instance before creating one stable generated rule ($duplicateRequestedSummary)"

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $invalidPortRun = Invoke-DirectFirewallScenario -Name 'firewall invalid requested port' -Operation 'Add Firewall Ports' `
            -Options @{ Ports = @('70000'); Protocol = 'TCP' }
        Assert-True ($invalidPortRun.Run.Failed -eq 1 -and $invalidPortRun.MutationCalls.Count -eq 0 -and
            @($invalidPortRun.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0) 'an out-of-range requested port fails before any firewall mutation intent or change'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) `
            -LocalRules @((New-FirewallRuleFixture -Name 'Rule-Fail' -InstanceID 'fail-1' -Store 'localhost' -Enabled $true),
                (New-FirewallRuleFixture -Name 'Rule-Okay' -InstanceID 'okay-1' -Store 'localhost' -Enabled $true)) `
            -PersistentRules @((New-FirewallRuleFixture -Name 'Persistent-Okay' -InstanceID 'persistent-okay-1' -Store 'PersistentStore' -Enabled $true))
        & $module { $script:BackupPreparationTestState.FirewallMutationFailure = 'Rule:Rule-Fail' }
        $partialFirewallRun = Invoke-DirectFirewallScenario -Name 'firewall partial rule failure' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() }
        Assert-True ($partialFirewallRun.Run.Failed -eq 1 -and
            @($partialFirewallRun.Journal | Where-Object Event -eq 'MutationPartial').Count -eq 1 -and
            @($partialFirewallRun.Journal | Where-Object Event -eq 'MutationCompleted').Count -ge 3 -and
            @($partialFirewallRun.MutationCalls | Where-Object { $_.Kind -eq 'Rule' -and $_.Name -eq 'Persistent-Okay' -and $_.Enabled -eq $false }).Count -eq 1) 'a failed firewall rule is durably partial while independent profile and writable-store rule changes continue'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        & $module { $script:BackupPreparationTestState.FirewallJournalFailEvent = 'MutationIntent' }
        $firewallIntentWriteFailure = Invoke-DirectFirewallScenario -Name 'firewall mutation intent write failure' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() }
        Assert-True ($firewallIntentWriteFailure.Run.Failed -eq 1 -and $firewallIntentWriteFailure.MutationCalls.Count -eq 0 -and
            @($firewallIntentWriteFailure.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
            $firewallIntentWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a firewall intent journal failure prevents profile and rule mutation and faults the session'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        & $module { $script:BackupPreparationTestState.FirewallJournalFailEvent = 'MutationCompleted' }
        $firewallOutcomeWriteFailure = Invoke-DirectFirewallScenario -Name 'firewall mutation outcome write failure' -Operation 'Configure Firewall' `
            -Options @{ FirewallPorts = @(); AdditionalPorts = @() }
        Assert-True ($firewallOutcomeWriteFailure.Run.Failed -eq 1 -and $firewallOutcomeWriteFailure.MutationCalls.Count -eq 1 -and
            @($firewallOutcomeWriteFailure.Journal | Where-Object Event -eq 'MutationUncertain').Count -eq 1 -and
            $firewallOutcomeWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a firewall outcome journal failure is recorded as uncertain and prevents later firewall mutations'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture))
        $beforeFirewallSkip = @(& $module { $script:BackupPreparationTestState.FirewallMutationCalls }).Count
        & $module {
            Invoke-LocalGpoConfigureFirewall -OperationContext ([pscustomobject]@{
                OperationName = 'Configure Firewall'; OperationOptions = @{ SkipFirewall = $true; PreserveManagementPort = $true; SkipWinRM = $true }
            })
        }
        $afterFirewallSkip = @(& $module { $script:BackupPreparationTestState.FirewallMutationCalls }).Count
        Assert-True ($beforeFirewallSkip -eq $afterFirewallSkip) 'SkipFirewall suppresses all firewall mutation, including requested WinRM exceptions when preservation was asked'

        . (Join-Path $PSScriptRoot 'RpcFirewall.Tests.ps1')

        . (Join-Path $PSScriptRoot 'SplunkIntegration.Tests.ps1')
        Write-Output 'PASS: package-owned Splunk installation intent, normalized runtime arguments, nonrestorable recovery limit, child outcomes, and journal-write failures'

        & $module {
            Set-Item -Path Function:script:Write-Status -Value $script:BackupPreparationOriginalNetworkStatusWriter
            $script:BackupPreparationTestState.NetworkJournalFailEvent = $null
            $script:BackupPreparationTestState.NetworkAfterIntentState = $null
        }
        . (Join-Path $PSScriptRoot 'OwnershipHistory.Tests.ps1')
        Invoke-OwnershipHistoryRegressionTests -Module $module -TemporaryRoot $temporaryRoot
        Write-Output 'PASS: durable backup catalog and identity revalidation, intent/prior-state/owned-entry journaling, nested session reuse, direct/section/menu gates, journal failure and interrupted-operation handling, and tamper rejection'
        Write-Output 'PASS: fixed-volume VSS discovery, NTFS/ReFS selection, ClientAccessible snapshots, per-volume results, backup ordering, shared-session reuse, continuation, and uncertain journal failures'
        Write-Output 'PASS: versioned concrete mutation identities, intent/result/partial/uncertain records, explicit integration and bypass refusal, selected subactions, and unavailable optional discovery isolation'
        Write-Output 'PASS: versioned durable manifest, inventories including registry-backed delayed service startup, firewall filter capture, skip semantics, all export and artifact failures, registry source inspection errors, ACL/copy/inventory failures, and repeated-run preservation'
        Write-Output 'PASS: direct Administrator/Zulu password calls, secret prompts, supplied component arguments, account exclusions, per-user partial failures, and nonreversible password journal gates'
        Write-Output 'PASS: package-owned local CCDC users, account existence/SID and password journals, ccdcuser1-only Administrators addition, protected properties, prompts, partial failures, and secret exclusion'
        Write-Output 'PASS: package-owned direct network-protocol invocation, unchanged/Up/IP-enabled selection, stable GUID replacement handling, independent partial failures, WMI restart codes, and hash-validated ownership evidence'
        Write-Output 'PASS: package-owned firewall profiles and requested TCP/UDP rules, concrete localhost/PersistentStore journal entries, immediate prior observations, skips, preservation combinations, partial failures, and journal-write failures'
    }
    Write-Output 'PASS: subtractive Administrators/RDP cleanup, stable member SID ownership, protected accounts, domain principals, absent/unavailable groups, partial removals, SkipRDP preservation, and durable journal failures'
} finally {
    $env:windir = $previousWindowsRoot
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
