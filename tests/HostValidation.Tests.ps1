#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'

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

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = & $loaderPath -UpstreamModulePath $upstreamRoot
try {
    & $module {
        $script:HostValidationTestState = @{
            Facts = [pscustomobject]@{
                IsWindows = $true
                ProductType = 1
                DomainRole = 0
                Caption = 'Microsoft Windows 11 Pro'
                Version = [version]'10.0.26100'
                Edition = 'Windows 11 Pro'
                EditionId = 'Professional'
                Is64BitOperatingSystem = $true
                Is64BitProcess = $true
                ProcessArchitecture = 'X64'
                OSArchitecture = 'X64'
            }
            AvailableCommands = @(
                'secedit.exe', 'auditpol.exe', 'netsh.exe', 'gpupdate.exe', 'sc.exe', 'Select-String',
                'Get-CimInstance', 'Get-ItemProperty', 'Set-ItemProperty', 'Get-ExecutionPolicy',
                'Get-LocalGroup', 'Get-LocalGroupMember', 'Get-ChildItem', 'Remove-Item',
                'Get-LocalGroupMember', 'Remove-LocalGroupMember', 'Get-SmbServerConfiguration',
                'Set-SmbServerConfiguration', 'Get-NetAdapter', 'Get-NetAdapterBinding', 'Disable-NetAdapterBinding', 'Get-WmiObject',
                'Get-NetFirewallProfile', 'Set-NetFirewallProfile', 'Get-NetFirewallRule',
                'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-NetFirewallRule', 'Disable-NetFirewallRule',
                'Get-NetFirewallPortFilter', 'Set-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter',
                'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter',
                'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter',
                'Get-LocalUser', 'Set-LocalUser', 'New-LocalUser', 'Add-LocalGroupMember',
                'Get-Service', 'Stop-Service', 'Set-Service', 'Disable-PSRemoting', 'Get-PSSessionConfiguration',
                'Invoke-WebRequest', 'Get-WindowsOptionalFeature',
                'Disable-WindowsOptionalFeature'
            )
            AvailableModules = @('Microsoft.PowerShell.LocalAccounts', 'SmbShare', 'NetAdapter', 'NetSecurity', 'Dism')
            TelnetFeature = $null
            IsAdministrator = $true
            InstallCount = 0
            BackupPreparationCount = 0
            BackupPreparationStatus = 'Ready'
            LastBackupArguments = $null
            RunState = $null
            ExitState = $null
            RunnerCalls = @()
            RunnerCallStates = @()
            ChannelResolutions = @()
            ExitCount = 0
            InstallMode = 'Real'
            NativeCalls = @()
            InitializeCount = 0
        }
        $script:HostValidationOriginalOwnershipStart = (Get-Command Start-LocalGpoOwnershipSession -CommandType Function).ScriptBlock

        Set-Item -Path Function:script:Get-LocalGpoHostFacts -Value {
            $script:HostValidationTestState.Facts
        }
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value {
            param([string[]]$Name)
            @($Name | Where-Object { $_ -in $script:HostValidationTestState.AvailableCommands })
        }
        Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value {
            param([string[]]$Name)
            @($Name | Where-Object { $_ -in $script:HostValidationTestState.AvailableModules })
        }
        Set-Item -Path Function:script:Test-IsAdministrator -Value {
            $script:HostValidationTestState.IsAdministrator
        }
        $script:HostValidationOriginalInstallLGPO = (Get-Command Install-LGPO -CommandType Function).ScriptBlock
        $script:HostValidationOriginalWriteStatus = (Get-Command Write-Status -CommandType Function).ScriptBlock
        $script:HostValidationOriginalSetOperationStatus = (Get-Command Set-OperationStatus -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Install-LGPO -Value {
            $script:HostValidationTestState.InstallCount++
            'C:\Tools\LGPO.exe'
        }
        Set-Item -Path Function:script:Get-WindowsOptionalFeature -Value {
            param([switch]$Online, [string]$FeatureName, [string]$ErrorAction)
            $script:HostValidationTestState.TelnetFeature
        }
        Set-Item -Path Function:script:Prepare-LocalGpoBackup -Value {
            param([string]$LGPOPath, [string]$BackupPath, [string[]]$SelectedOperations, $ChannelSelections, [switch]$SkipFirewall)
            $script:HostValidationTestState.BackupPreparationCount++
            $script:HostValidationTestState.LastBackupArguments = [pscustomobject]@{
                LGPOPath = $LGPOPath
                BackupPath = $BackupPath
                SelectedOperations = @($SelectedOperations)
                ChannelSelections = $ChannelSelections
                SkipFirewall = [bool]$SkipFirewall
            }
            [pscustomobject]@{ Status = $script:HostValidationTestState.BackupPreparationStatus; BackupPath = $BackupPath }
        }
        Set-Item -Path Function:script:Start-LocalGpoOwnershipSession -Value {
            param([string[]]$SelectedOperations, [string]$BackupPath, $ChannelSelections, [switch]$SkipFirewall, $Preflight, [object]$State)
            if ($null -eq $State) { throw 'HostValidation ownership setup received no invocation State.' }
            $script:HostValidationTestState.RunState = $State
            $preparation = Prepare-LocalGpoBackup -LGPOPath $Preflight.LGPOPath -BackupPath $BackupPath -SelectedOperations $SelectedOperations -ChannelSelections $ChannelSelections -SkipFirewall:$SkipFirewall
            if ($preparation.Status -ne 'Ready') {
                throw 'Backup preparation returned without a durable Ready manifest; no hardening changes are authorized.'
            }
            $session = [pscustomobject]@{
                BackupPath = $BackupPath
                ManifestPath = (Join-Path $BackupPath 'run-manifest.json')
                SessionId = [guid]::NewGuid().ToString('N')
                RunId = [string]$State.RunId
                RunState = $State
                Faulted = $false
                Depth = 1
                ChannelSelections = $ChannelSelections
            }
            $script:LocalGpoOwnershipSession = $session
            [pscustomobject]@{ Session = $session; IsRoot = $true }
        }
        Set-Item -Path Function:script:Exit-LocalGpoOwnershipSession -Value {
            param($SessionToken, [object]$State)
            if (-not $State -or -not [object]::ReferenceEquals($State, $SessionToken.Session.RunState)) {
                throw 'HostValidation ownership cleanup received a different or missing invocation State.'
            }
            $script:HostValidationTestState.ExitState = $State
            $script:HostValidationTestState.ExitCount++
            $script:LocalGpoOwnershipSession = $null
        }
    }

    $state = {
        & $module { $script:HostValidationTestState }
    }
    $setFacts = {
        param($Facts)
        & $module { param($Value) $script:HostValidationTestState.Facts = $Value } $Facts
    }
    $setCommands = {
        param([string[]]$Commands)
        & $module { param($Value) $script:HostValidationTestState.AvailableCommands = @($Value) } $Commands
    }
    $setModules = {
        param([string[]]$Modules)
        & $module { param($Value) $script:HostValidationTestState.AvailableModules = @($Value) } $Modules
    }
    $setAdministrator = {
        param([bool]$Value)
        & $module { param($IsAdmin) $script:HostValidationTestState.IsAdministrator = $IsAdmin } $Value
    }
    $invokeEntry = {
        param([hashtable]$Parameters)
        & $module { param($BoundParameters) Assert-LocalGpoOperationEntry @BoundParameters } $Parameters
    }

    $clientResult = & $invokeEntry @{}
    Assert-True ($clientResult.BackupPrerequisites.Ready) 'supported Windows 11 client reaches backup readiness'
    Assert-True ($clientResult.HostFacts.EditionId -eq 'Professional') 'supported client edition is retained in the validation result'
    Assert-True ($clientResult.LGPOPath -eq 'C:\Tools\LGPO.exe') 'validated LGPO path is returned for backup preparation'
    Assert-True (($clientResult.BackupPrerequisites.Commands -contains 'secedit.exe') -and
        ($clientResult.BackupPrerequisites.Commands -contains 'auditpol.exe') -and
        ($clientResult.BackupPrerequisites.Commands -contains 'netsh.exe')) 'all mandatory backup tools are represented in the result'
    Assert-True ($clientResult.RequiredOperations.Count -eq 0) 'backup-only entry does not preselect component requirements before decision stages'
    Assert-True ($clientResult.BackupPrerequisites.Modules -notcontains 'Microsoft.PowerShell.LocalAccounts') 'optional local-group inventory discovery is separate from mandatory backup prerequisites'
    $backupFirewallRequirement = @($clientResult.BackupInventoryRequirements | Where-Object Operation -like 'firewall backup*')[0]
    Assert-True ($backupFirewallRequirement.Commands -contains 'Get-NetFirewallInterfaceFilter') 'firewall backup inventory preflight requires interface-alias filters'
    $networkBackupRequirement = @($clientResult.BackupInventoryRequirements | Where-Object Operation -eq 'mandatory backup and inventory preparation')[0]
    Assert-True ($networkBackupRequirement.Modules -contains 'NetAdapter' -and
        @($networkBackupRequirement.Commands | Where-Object { $_ -in @('Get-NetAdapter', 'Get-NetAdapterBinding', 'Get-WmiObject') }).Count -eq 3) 'durable network-protocol recovery capture requires adapter, binding, and WMI discovery prerequisites'
    $networkOperationRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Disable Unused Network Protocols' }
    Assert-True ($networkOperationRequirements[0].Commands -contains 'Get-NetAdapterBinding' -and
        $networkOperationRequirements[0].Commands -contains 'Disable-NetAdapterBinding' -and
        $networkOperationRequirements[0].Commands -contains 'Get-WmiObject') 'network-protocol operation preflight includes every direct adapter and NetBIOS command'

    $smbResult = & $invokeEntry @{ OperationName = 'Mitigate EternalBlue' }
    Assert-True ($smbResult.RequiredOperations[0].Modules -contains 'SmbShare') 'the SMB component requires its own module'
    Assert-True ($smbResult.RequiredOperations[0].Commands -contains 'Get-SmbServerConfiguration') 'the SMB component requires read-only live configuration observation'
    Assert-True ($smbResult.RequiredOperations[0].Commands -notcontains 'Set-SmbServerConfiguration') 'the SMB component does not require the live configuration mutation command'
    Assert-True ($smbResult.LGPOPath -eq 'C:\Tools\LGPO.exe') 'the SMB component has a validated LGPO executable for machine policy application'
    Assert-True ($smbResult.RequiredOperations[0].Commands -notcontains 'Get-NetFirewallRule') 'an SMB direct entry does not require unrelated firewall component commands'

    $executionPolicyRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Set Execution Policy' }
    Assert-True ($executionPolicyRequirements[0].Commands -contains 'gpupdate.exe' -and
        $executionPolicyRequirements[0].Commands -contains 'Get-ExecutionPolicy' -and
        $executionPolicyRequirements[0].Commands -notcontains 'Set-ExecutionPolicy') 'execution-policy prerequisites cover policy refresh and read-only scope observations without requiring the native setter'
    & $module { Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Set Execution Policy' | Out-Null }
    $commandsBeforeExecutionPolicyCheck = (& $state).AvailableCommands
    & $setCommands @($commandsBeforeExecutionPolicyCheck | Where-Object { $_ -ne 'gpupdate.exe' })
    Assert-Throws {
        & $module { Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Set Execution Policy' | Out-Null }
    } 'Set Execution Policy: gpupdate.exe' 'missing machine-policy refresh command is rejected before execution-policy import'
    & $setCommands $commandsBeforeExecutionPolicyCheck
    & $setCommands @($commandsBeforeExecutionPolicyCheck | Where-Object { $_ -ne 'Get-ExecutionPolicy' })
    Assert-Throws {
        & $module { Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Set Execution Policy' | Out-Null }
    } 'Set Execution Policy: Get-ExecutionPolicy' 'missing read-only execution-policy observation command is rejected before import'
    & $setCommands $commandsBeforeExecutionPolicyCheck

    $wdigestRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Patch Mimikatz' }
    $auditRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Audit SeDebugPrivilege' }
    Assert-True ($wdigestRequirements[0].Commands -contains 'gpupdate.exe' -and
        @($wdigestRequirements[0].Commands | Where-Object { $_ -in @('Get-ItemProperty', 'Set-ItemProperty', 'New-ItemProperty', 'secedit.exe', 'Select-String') }).Count -eq 0) 'WDigest policy prerequisites require policy refresh without direct registry setters or audit tools'
    Assert-True ($auditRequirements[0].Commands.Count -eq 2 -and
        'secedit.exe' -in $auditRequirements[0].Commands -and 'Select-String' -in $auditRequirements[0].Commands) 'SeDebugPrivilege audit validates its own export and reporting prerequisites'
    $commandsBeforeAuditPrerequisiteCheck = (& $state).AvailableCommands
    & $setCommands @($commandsBeforeAuditPrerequisiteCheck | Where-Object { $_ -ne 'Select-String' })
    & $module { Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Patch Mimikatz' | Out-Null }
    Assert-Throws {
        & $module { Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Audit SeDebugPrivilege' | Out-Null }
    } 'Audit SeDebugPrivilege: Select-String' 'missing audit reporter is isolated to the audit operation'
    & $setCommands $commandsBeforeAuditPrerequisiteCheck

    $groupMutationRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Remove Admin Users' }
    Assert-True ($groupMutationRequirements[0].Commands -contains 'Get-LocalGroup') 'group cleanup requires group-existence discovery before member enumeration'

    # A supported server member is accepted alongside client Pro/Enterprise/Education.
    & $module {
        $script:HostValidationTestState.Facts = [pscustomobject]@{
            IsWindows = $true; ProductType = 3; DomainRole = 3
            Caption = 'Microsoft Windows Server 2022 Datacenter'
            Version = [version]'10.0.20348'; Edition = 'Windows Server 2022 Datacenter'
            EditionId = 'ServerDatacenter'; Is64BitOperatingSystem = $true
            Is64BitProcess = $true; ProcessArchitecture = 'X64'; OSArchitecture = 'X64'
        }
    }
    $serverResult = & $invokeEntry @{}
    Assert-True ($serverResult.BackupPrerequisites.Ready) 'supported Windows Server member reaches backup readiness'

    $runnerLogPath = Join-Path ([IO.Path]::GetTempPath()) 'LocalGpoHardeningHostTests'
    & $module {
        $script:HostValidationRunnerOriginals = @{}
        $runnerFunctionNames = @(
            'Initialize-System', 'Test-Prerequisites', 'Show-OperationSummary',
            'Resolve-LocalGpoOwnershipChannelSelection', 'Remove-AdminUsers', 'New-HardeningVssSnapshot',
            'Mitigate-EternalBlue', 'Protect-Mimikatz', 'Disable-UnusedNetworkProtocols',
            'Set-RestrictedExecutionPolicy', 'Remove-RemoteManagement'
        )
        foreach ($name in $runnerFunctionNames) {
            $script:HostValidationRunnerOriginals[$name] = (Get-Command -Name $name -CommandType Function).ScriptBlock
        }
        Set-Item -Path Function:script:Add-HostValidationRunnerCall -Value {
            param([string]$Name, [object]$State, [string]$StepLabel)
            $script:HostValidationTestState.RunnerCalls += $Name
            $script:HostValidationTestState.RunnerCallStates += ,([pscustomobject]@{
                Name = $Name
                RunId = if ($State) { [string]$State.RunId } else { $null }
                StepLabel = $StepLabel
            })
        }

        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            if ($null -eq $State) { throw 'HostValidation initializer received no invocation State.' }
            $State.Context.OS = [pscustomobject]@{
                OSVersion = 'Windows Server 2022'; BuildNumber = '20348'
                Edition = 'Windows Server 2022 Datacenter'; IsServer = $true
                IsServerCore = $false; IsDomainJoined = $true; IsDomainController = $false
                Domain = 'example.test'; Workgroup = $null; OSFamily = 'Server2022'
            }
            $State.Context.Initialized = $true
            if (-not [string]::IsNullOrWhiteSpace($LogPath)) { $State.Context.LogPath = $LogPath }
        }
        foreach ($promptName in @('Read-YesNo', 'Read-Choice', 'Read-HostAddress', 'Read-SecretInput')) {
            Set-Item -Path ("Function:script:" + $promptName) -Value ([scriptblock]::Create("throw 'Unexpected prompt: $promptName'"))
        }
        Set-Item -Path Function:script:Test-Prerequisites -Value { }
        Set-Item -Path Function:script:Show-OperationSummary -Value { }
        Set-Item -Path Function:script:Resolve-LocalGpoOwnershipChannelSelection -Value {
            param([string]$Channel, [string]$Selection, [object]$State, [string]$StepLabel)
            $script:HostValidationTestState.ChannelResolutions += ,([pscustomobject]@{ Channel = $Channel; Selection = $Selection })
            $script:LocalGpoOwnershipSession.ChannelSelections[$Channel] = $Selection
        }
        foreach ($componentName in @(
            'Remove-AdminUsers', 'New-HardeningVssSnapshot', 'Mitigate-EternalBlue',
            'Protect-Mimikatz', 'Disable-UnusedNetworkProtocols', 'Set-RestrictedExecutionPolicy'
        )) {
            $componentScript = if ($componentName -eq 'New-HardeningVssSnapshot') {
                [scriptblock]::Create("param([object]`$State); Add-HostValidationRunnerCall -Name '$componentName' -State `$State")
            } else {
                [scriptblock]::Create("param([string]`$StepLabel, [object]`$State); Add-HostValidationRunnerCall -Name '$componentName' -State `$State -StepLabel `$StepLabel")
            }
            Set-Item -Path ("Function:script:" + $componentName) -Value $componentScript
        }
        Set-Item -Path Function:script:Remove-RemoteManagement -Value {
            param([switch]$SkipRDP, [switch]$SkipSSH, [switch]$SkipWinRM, [switch]$SkipFirewallRules, [switch]$SkipFirewall, [string]$StepLabel, [object]$State)
            Add-HostValidationRunnerCall -Name 'Remove-RemoteManagement' -State $State -StepLabel $StepLabel
            $script:HostValidationTestState.LastRemoteOptions = @{
                SkipRDP = [bool]$SkipRDP; SkipWinRM = [bool]$SkipWinRM
                SkipFirewallRules = [bool]$SkipFirewallRules; SkipFirewall = [bool]$SkipFirewall
            }
        }
        $script:HostValidationTestState.RunnerCalls = @()
        $script:HostValidationTestState.RunnerCallStates = @()
        $script:HostValidationTestState.ChannelResolutions = @()
    }
    $runnerError = $null
    try {
        Invoke-WindowsHardening -SkipFirewall -SkipPasswordChange -SkipRDP -SkipWinRM -SkipSplunk -NoPrompt -LogPath $runnerLogPath
    } catch {
        $runnerError = $_.Exception.Message
    }
    Assert-True ($null -eq $runnerError) "supported host completes the staged runner fixture; actual error: $runnerError"
    Assert-True ((& $module { $null -eq $script:LocalGpoPreflight -and $null -eq $script:LocalGpoOwnershipSession })) 'runner clears preflight and ownership-session state after completion'
    $runnerBackupState = & $state
    Assert-True ($runnerBackupState.BackupPreparationCount -eq 1) 'supported host reaches backup preparation after successful validation'
    Assert-True ($runnerBackupState.LastBackupArguments.LGPOPath -eq 'C:\Tools\LGPO.exe') 'backup preparation receives the validated LGPO executable'
    Assert-True (-not [string]::IsNullOrWhiteSpace($runnerBackupState.LastBackupArguments.BackupPath)) 'backup preparation receives a run-specific destination path'
    Assert-True ($runnerBackupState.LastBackupArguments.SkipFirewall) 'runner passes SkipFirewall into backup selection'
    Assert-True ($runnerBackupState.LastBackupArguments.SelectedOperations.Count -gt 0) 'runner persists its selected operations before the full run'
    Assert-True ($runnerBackupState.LastBackupArguments.ChannelSelections.RDP -eq 'Preserved' -and $runnerBackupState.LastBackupArguments.ChannelSelections.WinRM -eq 'Preserved') 'resolved SkipRDP and SkipWinRM selections reach session preparation'
    Assert-True ($runnerBackupState.ExitCount -eq 1 -and [object]::ReferenceEquals($runnerBackupState.ExitState, $runnerBackupState.RunState) -and
        $runnerBackupState.RunnerCalls -contains 'Set-RestrictedExecutionPolicy') 'runner executes through step 13 and closes its single ownership session with the same State'
    Assert-True ($runnerBackupState.RunnerCallStates.Count -gt 0 -and
        @($runnerBackupState.RunnerCallStates | Where-Object { $_.RunId -ne $runnerBackupState.RunState.RunId }).Count -eq 0) 'all mocked components receive the same full-run State used by initialization'
    Assert-True ($runnerBackupState.LastRemoteOptions.SkipRDP -and $runnerBackupState.LastRemoteOptions.SkipWinRM -and $runnerBackupState.LastRemoteOptions.SkipFirewallRules -and $runnerBackupState.LastRemoteOptions.SkipFirewall) 'step 9 receives the actual RDP, WinRM, and firewall preservation choices'

    $commandsBeforeOptionalDiscovery = (& $state).AvailableCommands
    & $setCommands @($commandsBeforeOptionalDiscovery | Where-Object { $_ -notin @('Get-LocalGroup', 'Get-LocalGroupMember', 'Get-WindowsOptionalFeature') })
    $optionalDiscoveryResult = & $invokeEntry @{ BackupOnly = $true; SkipFirewall = $true }
    Assert-True ($optionalDiscoveryResult.BackupPrerequisites.Ready) 'unavailable optional group and Telnet discovery does not weaken or block mandatory backup readiness'
    Assert-True (-not $optionalDiscoveryResult.OptionalFeatures[0].Available) 'preflight reports unavailable Telnet discovery without enabling the feature'
    & $setCommands $commandsBeforeOptionalDiscovery

    & $module { $script:HostValidationTestState.BackupPreparationStatus = 'Preparing' }
    $incompleteBackupError = $null
    try {
        Invoke-WindowsHardening -SkipFirewall -SkipPasswordChange -SkipRDP -SkipWinRM -SkipSplunk -NoPrompt -LogPath $runnerLogPath
    } catch {
        $incompleteBackupError = $_.Exception.Message
    }
    Assert-True ($incompleteBackupError -match 'no hardening changes are authorized') 'runner rejects preparation that has not returned a durable Ready state'
    & $module { $script:HostValidationTestState.BackupPreparationStatus = 'Ready' }

    $priorInstallCount = (& $state).InstallCount
    $priorBackupPreparationCount = (& $state).BackupPreparationCount
    $homeFacts = [pscustomobject]@{
        IsWindows = $true; ProductType = 1; DomainRole = 0
        Caption = 'Microsoft Windows 11 Home'; Version = [version]'10.0.26100'
        Edition = 'Windows 11 Home'; EditionId = 'Core'; Is64BitOperatingSystem = $true
        Is64BitProcess = $true; ProcessArchitecture = 'X64'; OSArchitecture = 'X64'
    }
    & $setFacts $homeFacts
    Assert-Throws { & $invokeEntry @{} } 'Home editions' 'Client Home rejection'
    Assert-True ((& $state).InstallCount -eq $priorInstallCount) 'Home rejection occurs before LGPO acquisition or backup preparation'
    Assert-Throws {
        Invoke-WindowsHardening -SkipFirewall -SkipPasswordChange -SkipRDP -SkipWinRM -SkipSplunk -NoPrompt -LogPath $runnerLogPath
    } 'Home editions' 'runner rejects Client Home before backup preparation'
    Assert-True ((& $state).BackupPreparationCount -eq $priorBackupPreparationCount) 'failed runner validation does not reach backup preparation'
    & $module {
        foreach ($name in $script:HostValidationRunnerOriginals.Keys) {
            Set-Item -Path ("Function:script:" + $name) -Value $script:HostValidationRunnerOriginals[$name]
        }
        Remove-Item Function:script:Add-HostValidationRunnerCall -ErrorAction SilentlyContinue
    }

    $unsupportedEditionFacts = $clientResult.HostFacts | Select-Object *
    $unsupportedEditionFacts.Edition = 'Windows 11 IoT Enterprise'
    $unsupportedEditionFacts.EditionId = 'IoTEnterprise'
    & $setFacts $unsupportedEditionFacts
    Assert-Throws { & $invokeEntry @{} } 'EditionID ''IoTEnterprise''' 'unsupported non-Home client edition rejection'
    Assert-True ((& $state).InstallCount -eq $priorInstallCount) 'unsupported client edition is rejected before LGPO acquisition or backup preparation'

    $dcFacts = [pscustomobject]@{
        IsWindows = $true; ProductType = 3; DomainRole = 5
        Caption = 'Microsoft Windows Server 2022 Datacenter'; Version = [version]'10.0.20348'
        Edition = 'Windows Server 2022 Datacenter'; EditionId = 'ServerDatacenter'
        Is64BitOperatingSystem = $true; Is64BitProcess = $true
        ProcessArchitecture = 'X64'; OSArchitecture = 'X64'
    }
    & $setFacts $dcFacts
    Assert-Throws { & $invokeEntry @{} } 'Domain controllers are not supported' 'domain-controller rejection'

    $linuxFacts = [pscustomobject]@{
        IsWindows = $false; ProductType = $null; DomainRole = $null
        Caption = 'Unix'; Version = $null; Edition = $null; EditionId = $null
        Is64BitOperatingSystem = $true; Is64BitProcess = $true
        ProcessArchitecture = $null; OSArchitecture = $null
    }
    & $setFacts $linuxFacts
    Assert-Throws { & $invokeEntry @{} } 'can run only on Windows' 'non-Windows operation rejection'

    & $module {
        Set-Item -Path Function:script:Start-LocalGpoOwnershipSession -Value $script:HostValidationOriginalOwnershipStart
        $script:DirectOperationMutationMarker = $false
        $script:DirectOperationInitializationMarker = $false
        Set-Item -Path Function:script:Initialize-System -Value { $script:DirectOperationInitializationMarker = $true }
        Set-Item -Path Function:script:Set-OperationStatus -Value { param([string]$Name, [string]$Status) }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage)
        }
        Invoke-HardeningOperation -OperationName 'Remove Admin Users' -ScriptBlock { $script:DirectOperationMutationMarker = $true }
    }
    $directHostGateState = & $module {
        [pscustomobject]@{
            MutationRan = $script:DirectOperationMutationMarker
            InitializationRan = $script:DirectOperationInitializationMarker
        }
    }
    Assert-True (-not $directHostGateState.MutationRan -and -not $directHostGateState.InitializationRan) 'direct component preflight rejects unsupported hosts before initialization or mutation'

    & $setFacts $clientResult.HostFacts
    & $setAdministrator $false
    Assert-Throws { & $invokeEntry @{} } 'requires an elevated Administrator session' 'non-elevated operation rejection'
    & $setAdministrator $true

    $x86Facts = $clientResult.HostFacts | Select-Object *
    $x86Facts.Is64BitProcess = $false
    $x86Facts.ProcessArchitecture = 'X86'
    & $setFacts $x86Facts
    Assert-Throws { & $invokeEntry @{} } 'native 64-bit PowerShell process' 'non-native architecture rejection'

    & $setFacts $clientResult.HostFacts
    $priorInstallCount = (& $state).InstallCount
    $available = (& $state).AvailableCommands
    & $setCommands @($available | Where-Object { $_ -ne 'Get-NetFirewallInterfaceFilter' })
    Assert-Throws { & $invokeEntry @{} } 'Get-NetFirewallInterfaceFilter' 'missing interface-alias firewall inventory command rejection'
    & $setCommands $available
    & $setCommands @($available | Where-Object { $_ -ne 'secedit.exe' })
    Assert-Throws { & $invokeEntry @{} } 'secedit.exe' 'missing mandatory backup tool rejection'
    Assert-True ((& $state).InstallCount -eq $priorInstallCount) 'missing backup tool is reported before LGPO acquisition'

    & $setCommands $available
    & $setCommands @($available | Where-Object { $_ -ne 'Get-NetAdapterBinding' })
    Assert-Throws { & $invokeEntry @{ BackupOnly = $true } } 'Get-NetAdapterBinding' 'missing network adapter binding inventory command rejection'
    & $setCommands $available
    $priorInstallCount = (& $state).InstallCount
    & $setModules @('Microsoft.PowerShell.LocalAccounts', 'SmbShare', 'NetAdapter')
    Assert-Throws { & $invokeEntry @{} } 'NetSecurity' 'missing selected firewall module rejection'
    Assert-True ((& $state).InstallCount -eq $priorInstallCount) 'missing selected module is reported before LGPO acquisition'

    # Switches remove only their own command groups. Core and backup tools stay required.
    $switchCommands = @(
        'secedit.exe', 'auditpol.exe', 'netsh.exe',
        'Get-CimInstance', 'Get-ItemProperty', 'Get-ExecutionPolicy', 'Get-LocalGroupMember', 'Get-ChildItem',
        'Get-NetAdapter', 'Get-NetAdapterBinding', 'Get-WmiObject'
    )
    & $setCommands $switchCommands
    & $setModules @('Microsoft.PowerShell.LocalAccounts', 'SmbShare', 'NetAdapter')
    $switchResult = & $invokeEntry @{
        SkipFirewall = $true
        BackupOnly = $true
    }
    Assert-True ($switchResult.BackupPrerequisites.Ready) 'skip switches do not weaken mandatory backup readiness'
    Assert-True ($switchResult.BackupInventoryRequirements.Count -eq 1) '-SkipFirewall suppresses firewall profile and rule inventory prerequisites'
    Assert-True (@($switchResult.BackupInventoryRequirements[0].Commands | Where-Object { $_ -like 'Get-NetFirewall*' }).Count -eq 0) '-SkipFirewall also suppresses interface-filter inventory prerequisites'
    Assert-True ($switchResult.RequiredOperations.Count -eq 0) 'unresolved component choices remain deferred at backup-only entry'

    & $setCommands $available
    & $setModules @('Microsoft.PowerShell.LocalAccounts', 'SmbShare', 'NetAdapter', 'NetSecurity', 'Dism')

    $configureFirewallRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Configure Firewall' }
    $addFirewallPortRequirements = & $module { Get-LocalGpoOperationCommandRequirements -OperationName 'Add Firewall Ports' }
    Assert-True ($configureFirewallRequirements[0].Modules -contains 'NetSecurity' -and
        @($configureFirewallRequirements[0].Commands | Where-Object { $_ -in @('Get-NetFirewallProfile', 'Set-NetFirewallProfile', 'Get-NetFirewallRule', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule') }).Count -eq 6 -and
        $configureFirewallRequirements[0].Commands -notcontains 'Disable-NetFirewallRule') 'Configure Firewall preflight covers localhost profile changes, concrete writable-rule cleanup, and generated rules'
    Assert-True ($addFirewallPortRequirements[0].Modules -contains 'NetSecurity' -and
        @($addFirewallPortRequirements[0].Commands | Where-Object { $_ -in @('Get-NetFirewallRule', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Set-NetFirewallPortFilter') }).Count -eq 6) 'Add Firewall Ports preflight covers stable rule lookup, create/update, and filter mutation'

    $firewallObservationFilterCommands = @(
        'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter',
        'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter',
        'Get-NetFirewallSecurityFilter'
    )
    foreach ($firewallOperation in @('Configure Firewall', 'Add Firewall Ports')) {
        $operationCommands = if ($firewallOperation -eq 'Configure Firewall') { $configureFirewallRequirements[0].Commands } else { $addFirewallPortRequirements[0].Commands }
        foreach ($filterCommand in $firewallObservationFilterCommands) {
            Assert-True ($operationCommands -contains $filterCommand) "$firewallOperation requires $filterCommand for rule observations"
        }
    }
    foreach ($filterCommand in $firewallObservationFilterCommands) {
        & $setCommands @($available | Where-Object { $_ -ne $filterCommand })
        foreach ($firewallOperation in @('Configure Firewall', 'Add Firewall Ports')) {
            Assert-Throws {
                & $module { param($Name) Assert-LocalGpoSelectedOperationPrerequisites -OperationName $Name | Out-Null } $firewallOperation
            } $filterCommand "missing $filterCommand is rejected for $firewallOperation"
        }
    }
    & $setCommands $available

    $zeroLogonRequirements = & $module {
        Get-LocalGpoOperationCommandRequirements -OperationName 'Mitigate ZeroLogon'
    }
    foreach ($filterCommand in @(
        'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter',
        'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter'
    )) {
        Assert-True ($zeroLogonRequirements[0].Commands -contains $filterCommand) "ZeroLogon requires $filterCommand"
    }

    $remotePreservationOptions = @{
        SkipRDP = $true
        SkipWinRM = $true
        PreserveManagementPort = $true
        SkipFirewallRules = $true
    }
    $remotePreservationResult = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $remotePreservationOptions
        SkipFirewall = $true
    }
    $remotePreservationCommands = @($remotePreservationResult.RequiredOperations | ForEach-Object { $_.Commands })
    Assert-True ($remotePreservationCommands.Count -eq 0 -and $remotePreservationResult.RequiredOperations[0].Modules.Count -eq 0) `
        'remote-management action prerequisites are deferred out of the operation-wide validation gate'
    $remoteRegistryAction = & $module { Get-LocalGpoRemoteManagementActionRequirements -ActionName 'RemoteRegistry.Direct' }
    Assert-True (@($remoteRegistryAction[0].Commands | Where-Object { $_ -in @('Get-CimInstance', 'Get-ItemProperty', 'Get-Service', 'Set-Service') }).Count -eq 4 -and
        $remoteRegistryAction[0].Commands -notcontains 'Stop-Service') 'RemoteRegistry keeps its exact observation, controller-stop, and startup prerequisites at its selected action'
    $preservedWinrmRemoting = & $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'WinRM.PSRemoting' -OperationOptions $Options } $remotePreservationOptions
    Assert-True ($preservedWinrmRemoting.Count -eq 0) 'preserved WinRM does not require Disable-PSRemoting or endpoint discovery'
    $suppressedFirewallAction = & $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'Firewall.SSH' -OperationOptions $Options } $remotePreservationOptions
    Assert-True ($suppressedFirewallAction.Count -eq 0) 'SkipFirewall suppresses remote-management firewall action prerequisites'

    $beforeRemoteActionGate = (& $state).AvailableCommands
    & $setCommands @($beforeRemoteActionGate | Where-Object { $_ -ne 'Get-PSSessionConfiguration' })
    $remoteEntryWithoutEndpointDiscovery = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = @{ SkipRDP = $true; SkipWinRM = $false; SkipSSH = $true; SkipFirewallRules = $false }
        SkipFirewall = $true
    }
    Assert-True ($remoteEntryWithoutEndpointDiscovery.OperationName -eq 'Remove Remote Management') `
        'missing optional endpoint discovery does not block operation entry or unrelated actions'
    Assert-Throws {
        & $module {
            Assert-LocalGpoRemoteManagementActionPrerequisites -ActionName 'WinRM.PSRemoting' `
                -OperationOptions @{ SkipWinRM = $false; SkipFirewall = $false } | Out-Null
        }
    } 'Get-PSSessionConfiguration' 'the selected WinRM remoting action rejects missing endpoint discovery before it runs'
    & $setCommands $beforeRemoteActionGate
    Assert-True ($remotePreservationCommands -notcontains 'Get-WindowsOptionalFeature' -and
        $remotePreservationCommands -notcontains 'Disable-WindowsOptionalFeature' -and
        $remotePreservationResult.RequiredOperations[0].Modules -notcontains 'Dism') 'optional Telnet commands are isolated from the operation-wide prerequisite gate'

    $forwardedRemoteOptions = & $module {
        $originalInvoke = (Get-Command Invoke-HardeningOperation -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Invoke-HardeningOperation -Value {
            param([string]$OperationName, [scriptblock]$ScriptBlock)
            $script:ForwardedRemoteOptions = $script:LocalGpoOperationPrerequisiteOptions[$OperationName]
        }
        try {
            Remove-RemoteManagement -SkipRDP -SkipWinRM -SkipFirewallRules -SkipFirewall
            $script:ForwardedRemoteOptions
        } finally {
            Set-Item -Path Function:script:Invoke-HardeningOperation -Value $originalInvoke
        }
    }
    Assert-True ($forwardedRemoteOptions.SkipRDP -and $forwardedRemoteOptions.SkipWinRM -and $forwardedRemoteOptions.SkipFirewallRules -and $forwardedRemoteOptions.SkipFirewall) 'direct Remove-RemoteManagement passes its preservation switches into the component gate'

    $sshOnlyOptions = @{
        SkipRDP = $true
        SkipWinRM = $true
        SkipFirewallRules = $false
        SkipSSH = $false
    }
    $sshOnlyResult = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $sshOnlyOptions
    }
    $sshOnlyCommands = @(& $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'Firewall.SSH' -OperationOptions $Options } $sshOnlyOptions | ForEach-Object Commands)
    Assert-True ($sshOnlyCommands -contains 'Get-NetFirewallRule') 'independently selected SSH cleanup retains firewall-rule prerequisites'
    foreach ($filterCommand in $firewallObservationFilterCommands) {
        Assert-True ($sshOnlyCommands -contains $filterCommand) "SSH cleanup requires $filterCommand for complete exact-rule observations"
    }
    Assert-True ($sshOnlyCommands -notcontains 'Disable-PSRemoting') 'SSH-only cleanup does not require Disable-PSRemoting'
    $beforeRemoteFilterCommands = (& $state).AvailableCommands
    foreach ($filterCommand in $firewallObservationFilterCommands) {
        & $setCommands @($beforeRemoteFilterCommands | Where-Object { $_ -ne $filterCommand })
        Assert-Throws {
            & $module {
                Assert-LocalGpoRemoteManagementActionPrerequisites -ActionName 'Firewall.SSH' `
                    -OperationOptions @{ SkipRDP = $true; SkipWinRM = $true; SkipSSH = $false; SkipFirewallRules = $false } | Out-Null
            }
        } $filterCommand "missing $filterCommand is rejected for exact SSH cleanup"
    }
    & $setCommands $beforeRemoteFilterCommands
    $sshSkippedOptions = @{ SkipRDP = $true; SkipWinRM = $true; SkipSSH = $true; SkipFirewallRules = $false }
    $sshSkippedResult = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $sshSkippedOptions
    }
    $sshSkippedFirewall = & $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'Firewall.SSH' -OperationOptions $Options } $sshSkippedOptions
    Assert-True ($sshSkippedFirewall.Count -eq 0) 'SkipSSH omits firewall cleanup when RDP and WinRM are preserved'
    $remoteRegistrySkippedSsh = & $module { Get-LocalGpoRemoteManagementActionRequirements -ActionName 'RemoteRegistry.Direct' -OperationOptions @{ SkipRDP = $true; SkipWinRM = $true; SkipSSH = $true; SkipFirewallRules = $false } }
    Assert-True ($remoteRegistrySkippedSsh[0].Commands -contains 'Get-CimInstance' -and
        $remoteRegistrySkippedSsh[0].Commands -contains 'Set-Service') 'RemoteRegistry remains independently selected when SSH is skipped'

    $winrmWithoutFirewallOptions = @{
        SkipRDP = $true
        SkipWinRM = $false
        SkipSSH = $true
        SkipFirewallRules = $true
    }
    $winrmWithoutFirewallResult = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $winrmWithoutFirewallOptions
        SkipFirewall = $true
    }
    $winrmWithoutFirewallCommands = @(& $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'WinRM.PSRemoting' -OperationOptions $Options } $winrmWithoutFirewallOptions | ForEach-Object Commands)
    Assert-True ($winrmWithoutFirewallCommands -notcontains 'Disable-PSRemoting') 'WinRM teardown with firewall changes suppressed omits Disable-PSRemoting'
    Assert-True ($winrmWithoutFirewallCommands -notcontains 'Get-PSSessionConfiguration') 'SkipFirewallRules omits Disable-PSRemoting endpoint discovery'
    $winrmWithoutFirewallCleanup = & $module { param($Options) Get-LocalGpoRemoteManagementActionRequirements -ActionName 'Firewall.WinRM' -OperationOptions $Options } $winrmWithoutFirewallOptions
    Assert-True ($winrmWithoutFirewallCleanup.Count -eq 0) 'SkipFirewallRules omits firewall rule cleanup prerequisites'

    & $module {
        $script:HostValidationTestState.TelnetFeature = [pscustomobject]@{ FeatureName = 'TelnetClient'; State = 'Enabled' }
    }
    $enabledTelnetResult = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $remotePreservationOptions
        SkipFirewall = $true
    }
    Assert-True ($enabledTelnetResult.RequiredOperations[0].Commands -notcontains 'Disable-WindowsOptionalFeature' -and
        $enabledTelnetResult.RequiredOperations[0].Modules -notcontains 'Dism') 'enabled Telnet prerequisites remain local to its independent subaction'

    $beforeEnabledTelnetCommands = (& $state).AvailableCommands
    & $setCommands @($beforeEnabledTelnetCommands | Where-Object { $_ -ne 'Disable-WindowsOptionalFeature' })
    $withoutTelnetDisable = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $remotePreservationOptions
        SkipFirewall = $true
    }
    Assert-True ($withoutTelnetDisable.OperationName -eq 'Remove Remote Management') 'a missing optional Telnet disable command cannot prevent unrelated remote-management teardown'
    & $setCommands $beforeEnabledTelnetCommands

    & $module { $script:HostValidationTestState.TelnetFeature = $null }
    $missingGetOptionalFeature = (& $state).AvailableCommands
    & $setCommands @($missingGetOptionalFeature | Where-Object { $_ -ne 'Get-WindowsOptionalFeature' })
    $withoutTelnetDiscovery = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = $remotePreservationOptions
        SkipFirewall = $true
    }
    Assert-True ($withoutTelnetDiscovery.OperationName -eq 'Remove Remote Management') 'missing optional Telnet discovery is handled inside the Telnet subaction instead of blocking operation setup'
    & $setCommands $missingGetOptionalFeature

    # The initial run check is backup-only. Once an interactive choice resolves,
    # the selected operation is checked at its existing step boundary.
    $winrmDisabledAtStage = & $invokeEntry @{ BackupOnly = $true; SkipFirewall = $true }
    Assert-True ($winrmDisabledAtStage.RequiredOperations.Count -eq 0) 'interactive full-run entry defers WinRM requirements until after the WinRM decision'
    $afterWinrmDisableChoice = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = @{ SkipRDP = $true; SkipWinRM = $false; SkipFirewallRules = $false; SkipSSH = $false }
    }
    $afterWinrmRemotingRequirements = & $module {
        Get-LocalGpoRemoteManagementActionRequirements -ActionName 'WinRM.PSRemoting' `
            -OperationOptions @{ SkipRDP = $true; SkipWinRM = $false; SkipFirewallRules = $false; SkipSSH = $false }
    }
    Assert-True ($afterWinrmRemotingRequirements[0].Commands -contains 'Disable-PSRemoting') 'the resolved WinRM-disable choice requires Disable-PSRemoting only when firewall changes are enabled'
    Assert-True ($afterWinrmRemotingRequirements[0].Commands -contains 'Get-PSSessionConfiguration') 'the resolved WinRM-disable choice requires PowerShell endpoint discovery'
    $afterWinrmPreserveChoice = & $invokeEntry @{
        OperationName = 'Remove Remote Management'
        OperationOptions = @{ SkipRDP = $true; SkipWinRM = $true; SkipFirewallRules = $false; SkipSSH = $false }
    }
    $afterWinrmPreserveRequirements = & $module {
        Get-LocalGpoRemoteManagementActionRequirements -ActionName 'WinRM.PSRemoting' `
            -OperationOptions @{ SkipRDP = $true; SkipWinRM = $true; SkipFirewallRules = $false; SkipSSH = $false }
    }
    Assert-True ($afterWinrmPreserveRequirements.Count -eq 0) 'the resolved WinRM-preserve choice omits Disable-PSRemoting and endpoint discovery'
    $afterRdpDisableChoice = & $invokeEntry @{ OperationName = 'Remove RDP Users' }
    Assert-True ($afterRdpDisableChoice.OperationName -eq 'Remove RDP Users') 'RDP user cleanup is validated when its later decision stage selects it'
    $rdpTeardownRequirements = & $module {
        Get-LocalGpoRemoteManagementActionRequirements -ActionName 'RDP.Direct' -OperationOptions @{
            SkipWinRM = $true; SkipRDP = $false; SkipSSH = $true; SkipFirewallRules = $true
        }
    }
    Assert-True ($rdpTeardownRequirements[0].Commands -contains 'New-ItemProperty' -and
        $rdpTeardownRequirements[0].Commands -contains 'Get-CimInstance') 'the selected RDP teardown includes its DWORD registry writer and TermService observation prerequisites'
    Assert-True ($rdpTeardownRequirements[0].Commands -notcontains 'Disable-PSRemoting') 'RDP-only teardown does not require WinRM cmdlets'

    $commandsBeforeDirectGate = (& $state).AvailableCommands
    & $setCommands @($commandsBeforeDirectGate | Where-Object { $_ -ne 'Get-SmbServerConfiguration' })
    & $module {
        $script:HostValidationTestState.TelnetFeature = $null
        $script:DirectComponentMutationMarker = $false
        Invoke-HardeningOperation -OperationName 'Mitigate EternalBlue' -ScriptBlock {
            $script:DirectComponentMutationMarker = $true
        }
    }
    Assert-True (-not (& $module { $script:DirectComponentMutationMarker })) 'missing read-only SMB observation fails before the operation script block can mutate'
    & $setCommands $commandsBeforeDirectGate

    # LGPO acquisition failure through the real runner, production Write-Status,
    # Invoke-HardeningOperation, counters, and a real log file. Install-LGPO is
    # real in the /? case; only its metadata and native command are mocked.
    & $module {
        Set-Item -Path Function:script:Write-Status -Value $script:HostValidationOriginalWriteStatus
        Set-Item -Path Function:script:Set-OperationStatus -Value $script:HostValidationOriginalSetOperationStatus
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            if ($State -and $State.Context.Initialized -and -not $Force) { return }
            if ($null -eq $State) { throw 'HostValidation initializer received no invocation State.' }
            $script:HostValidationTestState.RunState = $State
            $script:HostValidationTestState.InitializeCount++
            $State.Context.OS = [pscustomobject]@{ OSVersion = 'Windows Server 2022'; OSFamily = 'Server2022'; BuildNumber = '20348'; Edition = 'Datacenter'; IsServer = $true; IsServerCore = $false }
            $State.Context.Initialized = $true
            Start-HardeningLog -LogPath $LogPath -State $State
        }
        $script:HostValidationTestState.InitializeCount = 0
        $script:HostValidationLgpoComponentCalls = @()
        foreach ($componentName in @(
            'Remove-AdminUsers', 'New-HardeningVssSnapshot', 'Mitigate-EternalBlue', 'Protect-Mimikatz',
            'Disable-UnusedNetworkProtocols', 'Set-RestrictedExecutionPolicy', 'Remove-RemoteManagement'
        )) {
            Set-Item -Path ("Function:script:" + $componentName) -Value ([scriptblock]::Create("`$script:HostValidationLgpoComponentCalls += '$componentName'"))
        }
        Set-Item -Path Function:script:Install-LGPO -Value {
            $script:HostValidationTestState.InstallCount++
            if ($script:HostValidationTestState.InstallMode -eq 'Throw') { throw 'mock Microsoft download unreachable' }
            & $script:HostValidationOriginalInstallLGPO
        }
        Set-Item -Path Function:script:Get-LGPOExecutableMetadata -Value {
            param([string]$ExecutablePath)
            [pscustomobject]@{
                CompanyName = 'Microsoft Corporation'; OriginalFilename = 'LGPO.exe'
                ProductName = 'Local Group Policy Object Utility'; FileVersion = '3.0.2004.13001'
                SignatureStatus = 'Valid'; SignerSubject = 'CN=Microsoft Corporation, O=Microsoft Corporation, C=US'
            }
        }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:HostValidationTestState.NativeCalls += ,@($ArgumentList)
            [pscustomobject]@{ ExitCode = 7; Output = 'mock help failure output' }
        }
    }
    $lgpoRoot = Join-Path ([IO.Path]::GetTempPath()) ("LocalGpoHostLgpo-{0}" -f [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $lgpoRoot -Force
    $lgpoFakeExe = Join-Path $lgpoRoot 'LGPO.exe'
    [IO.File]::WriteAllText($lgpoFakeExe, 'mock executable')
    $assertLgpoFailureEvidence = {
        param($RunState, [string]$Label, [string]$ExpectedCause)
        $fixture = & $state
        $results = @($RunState.Results.ToArray())
        $logText = Get-Content -LiteralPath $RunState.LogFile -Raw -ErrorAction Stop
        Assert-True ($fixture.InstallCount -eq 1) "$Label attempts Install-LGPO exactly once"
        Assert-True ($RunState.OperationResults.Total -eq 4 -and $RunState.OperationResults.Failed -eq 4 -and
            $RunState.OperationResults.Successful -eq 0 -and $RunState.OperationResults.Skipped -eq 0) "$Label counts four failed dependent operations"
        Assert-True (@($results | Where-Object { $_.Status -eq 'Failed' -and $_.Message -match [regex]::Escape($ExpectedCause) }).Count -eq 4) "$Label per-step results carry the acquisition cause"
        Assert-True ($RunState.LogEvents.Count -eq 0 -and $logText -match [regex]::Escape($ExpectedCause)) "$Label flushes the cause into the log file"
        Assert-True ($logText -match 'backup is NOT ready' -and $logText -match 'LGPO /b cannot run' -and $logText -match 'was NOT run') "$Label log says backup and direct hardening did not proceed"
        Assert-True ($logText -notmatch 'backup preparation completed' -and $logText -notmatch 'completed successfully' -and $logText -notmatch 'applied successfully') "$Label log claims neither backup readiness nor applied policy"
        Assert-True ($fixture.BackupPreparationCount -eq 0 -and @(& $module { $script:HostValidationLgpoComponentCalls }).Count -eq 0) "$Label runs no backup preparation, direct step, or dependent mutation"
        Assert-True (-not (& $module { $null -ne $script:LocalGpoPreflight -or $null -ne $script:LocalGpoOwnershipSession })) "$Label leaves no preflight or ownership state behind"
    }
    $runLgpoFailure = {
        param([string]$Mode, [object]$SuppliedState, [string]$LogDir)
        & $module { param($Value) $script:HostValidationTestState.InstallMode = $Value; $script:HostValidationTestState.InstallCount = 0; $script:HostValidationTestState.BackupPreparationCount = 0; $script:HostValidationTestState.NativeCalls = @(); $script:HostValidationLgpoComponentCalls = @(); $script:HostValidationTestState.RunState = $null } $Mode
        $parameters = @{ SkipPasswordChange = $true; SkipSplunk = $true; LogPath = $LogDir }
        if ($null -ne $SuppliedState) { $parameters.State = $SuppliedState }
        $thrown = $null
        try { & $module { param($Bound) Invoke-WindowsHardening @Bound } $parameters } catch { $thrown = $_.Exception.Message }
        return $thrown
    }

    # Install-LGPO throws; caller-supplied state.
    $suppliedLgpoState = & $module { Resolve-HardeningState -State $null }
    $thrown = & $runLgpoFailure 'Throw' $suppliedLgpoState (Join-Path $lgpoRoot 'supplied')
    Assert-True ($thrown -match 'preflight failed' -and $thrown -match 'could not be obtained') 'Install-LGPO throw still stops the run loudly'
    & $assertLgpoFailureEvidence $suppliedLgpoState 'throwing Install-LGPO with supplied state' 'mock Microsoft download unreachable'
    Assert-True ((& $state).InitializeCount -eq 1 -and $suppliedLgpoState.LogFile -like "$lgpoRoot*") 'supplied state is initialized once and logs to the requested path'

    # Install-LGPO throws; runner-created state.
    $thrown = & $runLgpoFailure 'Throw' $null (Join-Path $lgpoRoot 'created')
    Assert-True ($thrown -match 'preflight failed') 'Install-LGPO throw with runner-created state stops the run'
    $createdLgpoState = (& $state).RunState
    Assert-True ($null -ne $createdLgpoState) 'the runner-created state is the one initialized for the report'
    & $assertLgpoFailureEvidence $createdLgpoState 'throwing Install-LGPO with created state' 'mock Microsoft download unreachable'

    # Install-LGPO returns a path whose /? check fails (real Install-LGPO).
    & $module { param($Path) $script:ConfiguredLGPOPath = $Path } $lgpoFakeExe
    try {
        $helpState = & $module { Resolve-HardeningState -State $null }
        $thrown = & $runLgpoFailure 'Real' $helpState (Join-Path $lgpoRoot 'helpcheck')
        Assert-True ($thrown -match 'preflight failed' -and $thrown -match 'failed its help/version check') 'a failing LGPO /? check stops the run loudly'
        & $assertLgpoFailureEvidence $helpState 'LGPO /? failure with supplied state' 'failed its help/version check with exit code 7'
        Assert-True (@((& $state).NativeCalls).Count -eq 1 -and ((& $state).NativeCalls[0] -join ' ') -eq '/?') 'only the /? check ran against the supplied LGPO path'

        $thrown = & $runLgpoFailure 'Real' $null (Join-Path $lgpoRoot 'helpcheck-created')
        Assert-True ($thrown -match 'preflight failed') 'a failing LGPO /? check stops a run with runner-created state'
        & $assertLgpoFailureEvidence ((& $state).RunState) 'LGPO /? failure with created state' 'failed its help/version check with exit code 7'
    } finally {
        & $module { $script:ConfiguredLGPOPath = $null }
    }

    # Other preflight failures keep their old behavior: no dependent report.
    & $setFacts $homeFacts
    $thrown = & $runLgpoFailure 'Real' $null (Join-Path $lgpoRoot 'home')
    Assert-True ($thrown -match 'Home editions' -and $null -eq (& $state).RunState -and (& $state).InstallCount -eq 0) 'non-LGPO preflight failures do not initialize state or record dependent failures'
    & $setFacts $clientResult.HostFacts
    Remove-Item -LiteralPath $lgpoRoot -Recurse -Force -ErrorAction SilentlyContinue

    Write-Output 'PASS: host support, mandatory backup/inventory prerequisites, selected components, firewall filters, staged preservation choices, optional Telnet handling, runner completion, and pre-mutation operation gates'
} finally {
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
}
