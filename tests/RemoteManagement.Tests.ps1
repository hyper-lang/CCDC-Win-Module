# This fragment runs from BackupPreparation.Tests.ps1 -RemoteManagementOnly.

function New-RemoteManagementListenerFixture {
    param([string]$Name, [string]$Transport, [string]$Address)
    $path = 'Microsoft.WSMan.Management\WSMan::localhost\Listener\' + $Name
    $keys = [ordered]@{ Transport = $Transport; Address = $Address }
    [pscustomobject]@{
        Listener = [pscustomobject]@{
            Name = $Name
            PSChildName = $Name
            PSPath = $path
            Keys = $keys
            Transport = $Transport
            Address = $Address
        }
        Properties = @(
            [pscustomobject]@{ Name = 'Address'; Value = $Address; Type = 'System.String'; Keys = $keys }
            [pscustomobject]@{ Name = 'Transport'; Value = $Transport; Type = 'System.String'; Keys = $keys }
        )
    }
}

function Set-RemoteManagementScenario {
    param(
        [object[]]$Listeners = @(),
        [string]$ServiceState = 'Running',
        [string]$StartMode = 'Auto',
        [bool]$ProviderPresent = $true,
        [bool]$StopTimesOut = $false,
        [bool]$TermServiceExists = $true,
        [string]$TermServiceState = 'Running',
        [string]$TermServiceStartMode = 'Auto',
        [bool]$TermServiceStopTimesOut = $false,
        [bool]$RemoteRegistryExists = $true,
        [string]$RemoteRegistryState = 'Stopped',
        [string]$RemoteRegistryStartMode = 'Disabled',
        [bool]$RemoteRegistryDelayedAutoStart = $false,
        [bool]$SshdExists = $false,
        [string]$SshdState = 'Running',
        [string]$SshdStartMode = 'Auto',
        [bool]$SshdDelayedAutoStart = $true,
        [string]$ServiceStopTimeoutName,
        [string]$ServiceSetterFailureName,
        [string]$FailRDPRegistryName,
        [string]$FailListenerName,
        [string]$FailJournalEvent,
        [string]$FailRemotePolicyAction,
        [object[]]$LocalFirewallRules = @(),
        [object[]]$PersistentFirewallRules = @(),
        [string]$FailFirewallJournalEvent,
        [string]$FailFirewallJournalEntryId,
        [string]$FailFirewallMutation,
        [string]$ChangeFirewallRuleAfterStage,
        [switch]$TelnetBaselineUnavailable,
        [string]$TelnetBaselineState = 'Disabled',
        [switch]$TelnetBaselineAbsent,
        [string]$TelnetRuntimeState = 'Disabled',
        [switch]$TelnetRuntimeAbsent,
        [bool]$TelnetRestartRequired = $false,
        [switch]$TelnetQueryFailure,
        [int]$TelnetChangeAfterQuery = 0,
        [string]$TelnetChangeToState,
        [switch]$TelnetDisableFailure,
        [switch]$TelnetDisablePending
    )
    Set-FirewallScenario -LocalRules $LocalFirewallRules -PersistentRules $PersistentFirewallRules
    & $module {
        param($JournalEvent, $JournalEntryId, $JournalFailName, $ChangeRule)
        $script:BackupPreparationTestState.FirewallJournalFailEvent = $JournalEvent
        $script:BackupPreparationTestState.FirewallJournalFailEntryId = $JournalEntryId
        $script:BackupPreparationTestState.FirewallMutationFailure = $JournalFailName
        $script:BackupPreparationTestState.RemoteFirewallChangeAfterStage = $ChangeRule
    } $FailFirewallJournalEvent $FailFirewallJournalEntryId $FailFirewallMutation $ChangeFirewallRuleAfterStage
    & $module {
        param($ListenerValues, $CurrentServiceState, $CurrentStartMode, [bool]$HasProvider, [bool]$TimeoutStop,
            [bool]$HasTermService, $CurrentTermServiceState, $CurrentTermServiceStartMode, [bool]$TimeoutTermService,
            [bool]$HasRemoteRegistry, $CurrentRemoteRegistryState, $CurrentRemoteRegistryStartMode, [bool]$HasRemoteRegistryDelayedAutoStart,
            [bool]$HasSshd, $CurrentSshdState, $CurrentSshdStartMode, [bool]$HasSshdDelayedAutoStart, $TimeoutServiceName, $FailServiceName,
            $FailedRegistryName, $FailedListener, $FailedJournalEvent, $FailedRemotePolicyAction, [bool]$UnavailableTelnetBaseline,
            $BaselineTelnetState, [bool]$AbsentTelnetBaseline, $RuntimeTelnetState, [bool]$AbsentTelnetRuntime,
            [bool]$RequireTelnetRestart, [bool]$FailTelnetQuery, [int]$ChangeTelnetAfterQuery, $ChangeTelnetToState,
            [bool]$FailTelnetDisable, [bool]$PendTelnetDisable)
        $state = $script:BackupPreparationTestState
        $state.WinRMListeners = @($ListenerValues)
        $state.WinRMProviderPresent = $HasProvider
        $state.WinRMServiceInitialState = $CurrentServiceState
        $state.WinRMServiceRuntimeState = $CurrentServiceState
        $state.WinRMServiceStartMode = $CurrentStartMode
        $state.WinRMServiceExists = $true
        $state.WinRMServiceDelayedAutoStartState = [pscustomobject]@{
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'; Name = 'DelayedAutoStart'
            KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent'
        }
        $state.WinRMServiceInventoryDelayedAutoStartState = $state.WinRMServiceDelayedAutoStartState
        $state.WinRMStopTimesOut = $TimeoutStop
        $state.WinRMStopCalls = 0
        $state.WinRMWaitCalls = @()
        $state.WinRMSetServiceCalls = @()
        $state.WinRMStartServiceCalls = 0
        $state.TermServiceExists = $HasTermService
        $state.TermServiceRuntimeState = $CurrentTermServiceState
        $state.TermServiceStartMode = $CurrentTermServiceStartMode
        $state.TermServiceStopTimesOut = $TimeoutTermService
        $state.TermServiceStopCalls = 0
        $state.TermServiceWaitCalls = @()
        $state.TermServiceSetServiceCalls = @()
        $state.TermServiceStartServiceCalls = 0
        $state.RemoteRegistryExists = $HasRemoteRegistry
        $state.RemoteRegistryInventoryRuntimeState = $CurrentRemoteRegistryState
        $state.RemoteRegistryRuntimeState = $CurrentRemoteRegistryState
        $state.RemoteRegistryInventoryStartMode = $CurrentRemoteRegistryStartMode
        $state.RemoteRegistryStartMode = $CurrentRemoteRegistryStartMode
        $state.RemoteRegistryDelayedAutoStartState = [pscustomobject]@{
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Name = 'DelayedAutoStart'
            KeyPresent = $HasRemoteRegistry; Present = ($HasRemoteRegistry -and $HasRemoteRegistryDelayedAutoStart)
            Type = if ($HasRemoteRegistry -and $HasRemoteRegistryDelayedAutoStart) { 'DWord' } else { $null }
            Value = if ($HasRemoteRegistry -and $HasRemoteRegistryDelayedAutoStart) { 1 } else { $null }
            Status = if ($HasRemoteRegistry -and $HasRemoteRegistryDelayedAutoStart) { 'Captured' } else { 'Absent' }
        }
        $state.RemoteRegistryInventoryDelayedAutoStartState = $state.RemoteRegistryDelayedAutoStartState
        $state.RemoteRegistryStopTimesOut = ($TimeoutServiceName -ceq 'RemoteRegistry')
        $state.RemoteRegistrySetFails = ($FailServiceName -ceq 'RemoteRegistry')
        $state.RemoteRegistryStopCalls = 0
        $state.RemoteRegistryWaitCalls = @()
        $state.RemoteRegistrySetServiceCalls = @()
        $state.SshdExists = $HasSshd
        $state.SshdInventoryRuntimeState = $CurrentSshdState
        $state.SshdRuntimeState = $CurrentSshdState
        $state.SshdInventoryStartMode = $CurrentSshdStartMode
        $state.SshdStartMode = $CurrentSshdStartMode
        $state.SshdDelayedAutoStartState = [pscustomobject]@{
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd'; Name = 'DelayedAutoStart'
            KeyPresent = $HasSshd; Present = ($HasSshd -and $HasSshdDelayedAutoStart)
            Type = if ($HasSshd -and $HasSshdDelayedAutoStart) { 'DWord' } else { $null }
            Value = if ($HasSshd -and $HasSshdDelayedAutoStart) { 1 } else { $null }
            Status = if ($HasSshd -and $HasSshdDelayedAutoStart) { 'Captured' } else { 'Absent' }
        }
        $state.SshdInventoryDelayedAutoStartState = $state.SshdDelayedAutoStartState
        $state.SshdStopTimesOut = ($TimeoutServiceName -ceq 'sshd')
        $state.SshdSetFails = ($FailServiceName -ceq 'sshd')
        $state.SshdStopCalls = 0
        $state.SshdWaitCalls = @()
        $state.SshdSetServiceCalls = @()
        $state.RDPRegistryValues = @{
            fDenyTSConnections = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' }
            UserAuthentication = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication'; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        $state.RDPRegistrySetCalls = @()
        $state.RDPRegistryFailName = $FailedRegistryName
        $state.WinRMDisablePSRemotingCalls = @()
        $state.WinRMRemoveItemCalls = @()
        $state.WinRMFailListenerName = $FailedListener
        $state.RemoteJournalFailEvent = $FailedJournalEvent
        $state.RemotePolicyFailureAction = $FailedRemotePolicyAction
        $state.RemotePolicyActions = @()
        $state.RemotePolicyCalls = 0
        $state.RemoteCoordinatorTrace = @()
        $state.RemoteFirewallChangeAfterStage = [string]$state.RemoteFirewallChangeAfterStage
        $state.RemoteStatusWrites = @()
        $state.OptionalDiscovery.Telnet = if ($UnavailableTelnetBaseline) { 'Unavailable' } else { 'Captured' }
        $state.TelnetInventoryFeatureState = $BaselineTelnetState
        $state.TelnetInventoryRestartRequired = $RequireTelnetRestart
        $state.TelnetInventoryFeatureExists = -not $AbsentTelnetBaseline
        $state.TelnetRuntimeState = $RuntimeTelnetState
        $state.TelnetRuntimeRestartRequired = $RequireTelnetRestart
        $state.TelnetRuntimeFeatureExists = -not $AbsentTelnetRuntime
        $state.TelnetQueryFailure = $FailTelnetQuery
        $state.TelnetQueryCount = 0
        $state.TelnetChangeAfterQuery = $ChangeTelnetAfterQuery
        $state.TelnetChangeToState = $ChangeTelnetToState
        $state.TelnetDisableFailure = $FailTelnetDisable
        $state.TelnetDisablePending = $PendTelnetDisable
        $state.TelnetDisableCalls = @()
        $state.TelnetRestartInitiations = 0
    } $Listeners $ServiceState $StartMode $ProviderPresent $StopTimesOut `
        $TermServiceExists $TermServiceState $TermServiceStartMode $TermServiceStopTimesOut `
        $RemoteRegistryExists $RemoteRegistryState $RemoteRegistryStartMode $RemoteRegistryDelayedAutoStart `
        $SshdExists $SshdState $SshdStartMode $SshdDelayedAutoStart $ServiceStopTimeoutName $ServiceSetterFailureName `
        $FailRDPRegistryName $FailListenerName $FailJournalEvent $FailRemotePolicyAction `
        $TelnetBaselineUnavailable.IsPresent $TelnetBaselineState $TelnetBaselineAbsent.IsPresent $TelnetRuntimeState $TelnetRuntimeAbsent.IsPresent `
        $TelnetRestartRequired $TelnetQueryFailure.IsPresent $TelnetChangeAfterQuery $TelnetChangeToState `
        $TelnetDisableFailure.IsPresent $TelnetDisablePending.IsPresent
}

function Invoke-RemoteManagementScenario {
    param(
        [string]$Name,
        [switch]$SkipWinRM,
        [switch]$SkipFirewallRules,
        [switch]$SkipFirewall,
        [switch]$FirewallPrepared,
        [switch]$TeardownRDP,
        [bool]$PreserveSSH = $true,
        [string]$ChangePriorServiceName
    )

    $selection = if ($SkipWinRM) { 'Preserved' } else { 'TeardownSelected' }
    $rdpSelection = if ($TeardownRDP) { 'TeardownSelected' } else { 'Preserved' }
    $backupPath = Join-Path $temporaryRoot ('remote-management-' + ($Name -replace '[^A-Za-z0-9-]', '-'))
    $runState = & $module { Resolve-HardeningState -State $null }
    $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
    $runState.NextStepLabel = 'Step 9/13'
    $token = & $module {
        param($Path, $RDPSelection, $WinRMSelection, [switch]$SkipFirewall, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Remove Remote Management') -BackupPath $Path `
            -ChannelSelections @{ RDP = $RDPSelection; WinRM = $WinRMSelection } `
            -SkipFirewall:$SkipFirewall -State $State -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $backupPath $rdpSelection $selection -SkipFirewall:((($SkipFirewallRules -or $SkipFirewall) -and -not $FirewallPrepared)) $runState
    try {
        if ($ChangePriorServiceName -in @('RemoteRegistry', 'sshd')) {
            & $module {
                param([string]$ServiceName)
                $script:BackupPreparationTestState.($ServiceName + 'RuntimeState') = 'Stopped'
            } $ChangePriorServiceName
        }
        $run = & $module {
            param([bool]$PreserveWinRM, [bool]$PreserveFirewallRules, [bool]$PreserveFirewall, [bool]$PreserveRDP, [bool]$PreserveSSH, [object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            $parameters = @{ SkipRDP = $PreserveRDP; SkipSSH = $PreserveSSH; SkipWinRM = $PreserveWinRM; SkipFirewallRules = $PreserveFirewallRules; SkipFirewall = $PreserveFirewall }
            $parameters.State = $State
            $parameters.StepLabel = $State.NextStepLabel
            Remove-RemoteManagement @parameters
            [pscustomobject]@{
                Total = $State.OperationResults.Total
                Successful = $State.OperationResults.Successful
                Failed = $State.OperationResults.Failed
                Skipped = $State.OperationResults.Skipped
                Warnings = @($State.OperationResults.Warnings)
                Results = @($State.Results.ToArray())
            }
        } ([bool]$SkipWinRM) ([bool]$SkipFirewallRules) ([bool]$SkipFirewall) (-not [bool]$TeardownRDP) $PreserveSSH $runState
    } finally {
        & $module { param($SessionToken, [object]$State) Exit-LocalGpoOwnershipSession -SessionToken $SessionToken -State $State } $token $runState
    }
    $manifest = Get-Content -LiteralPath $token.Session.ManifestPath -Raw | ConvertFrom-Json
    $journal = & $module { param($Value) (Assert-LocalGpoOwnershipJournalState -Manifest $Value).Records } $manifest
    $state = & $module { $script:BackupPreparationTestState }
    [pscustomobject]@{
        Run = $run
        Manifest = $manifest
        Journal = @($journal)
        State = $state
        RunState = $runState
        FirewallMutationCalls = @($state.FirewallMutationCalls)
        FirewallStores = $state.FirewallStoreData
        StatusWrites = @($state.RemoteStatusWrites)
        StatusWritesUseRunState = @($state.RemoteStatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $runState) }).Count -eq 0
    }
}

& $module {
    $script:RemoteManagementOriginalRegistryInventory = (Get-Command Get-LocalGpoRegistryInventory -CommandType Function).ScriptBlock
    $state = $script:BackupPreparationTestState
    $state.WinRMListeners = @()
    $state.WinRMProviderPresent = $true
    $state.WinRMServiceInitialState = 'Running'
    $state.WinRMServiceRuntimeState = 'Running'
    $state.WinRMServiceStartMode = 'Auto'
    $state.WinRMServiceExists = $true
    $state.WinRMServiceDelayedAutoStartState = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'; Name = 'DelayedAutoStart'; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
    $state.WinRMServiceInventoryDelayedAutoStartState = $state.WinRMServiceDelayedAutoStartState
    $state.WinRMStopTimesOut = $false
    $state.WinRMStopCalls = 0
    $state.WinRMWaitCalls = @()
    $state.WinRMSetServiceCalls = @()
    $state.WinRMStartServiceCalls = 0
    $state.TermServiceExists = $true
    $state.TermServiceRuntimeState = 'Running'
    $state.TermServiceStartMode = 'Auto'
    $state.TermServiceStopTimesOut = $false
    $state.TermServiceStopCalls = 0
    $state.TermServiceWaitCalls = @()
    $state.TermServiceSetServiceCalls = @()
    $state.TermServiceStartServiceCalls = 0
    $state.RemoteRegistryExists = $true
    $state.RemoteRegistryInventoryRuntimeState = 'Stopped'
    $state.RemoteRegistryRuntimeState = 'Stopped'
    $state.RemoteRegistryInventoryStartMode = 'Disabled'
    $state.RemoteRegistryStartMode = 'Disabled'
    $state.RemoteRegistryDelayedAutoStartState = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Name = 'DelayedAutoStart'; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
    $state.RemoteRegistryInventoryDelayedAutoStartState = $state.RemoteRegistryDelayedAutoStartState
    $state.RemoteRegistryStopTimesOut = $false
    $state.RemoteRegistrySetFails = $false
    $state.RemoteRegistryStopCalls = 0
    $state.RemoteRegistryWaitCalls = @()
    $state.RemoteRegistrySetServiceCalls = @()
    $state.SshdExists = $false
    $state.SshdInventoryRuntimeState = 'Stopped'
    $state.SshdRuntimeState = 'Stopped'
    $state.SshdInventoryStartMode = 'Disabled'
    $state.SshdStartMode = 'Disabled'
    $state.SshdDelayedAutoStartState = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd'; Name = 'DelayedAutoStart'; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
    $state.SshdInventoryDelayedAutoStartState = $state.SshdDelayedAutoStartState
    $state.SshdStopTimesOut = $false
    $state.SshdSetFails = $false
    $state.SshdStopCalls = 0
    $state.SshdWaitCalls = @()
    $state.SshdSetServiceCalls = @()
    $state.RDPRegistryValues = @{
        fDenyTSConnections = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = 0; Status = 'Captured' }
        UserAuthentication = [pscustomobject]@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication'; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
    }
    $state.RDPRegistrySetCalls = @()
    $state.RDPRegistryFailName = $null
    $state.WinRMDisablePSRemotingCalls = @()
    $state.WinRMRemoveItemCalls = @()
    $state.WinRMFailListenerName = $null
    $state.RemoteJournalFailEvent = $null
    $state.RemoteStatusWrites = @()
    $state.WinRMEndpoints = @(
        [pscustomobject]@{
            Name = 'Microsoft.PowerShell'
            PSVersion = '5.1'
            StartupScript = $null
            RunAsUser = $null
            Permission = 'BUILTIN\Administrators AccessAllowed'
            SecurityDescriptorSddl = 'O:NSG:BAD:P(A;;GA;;;BA)'
            ConfigFilePath = 'C:\Windows\System32\WindowsPowerShell\v1.0\SessionConfig\microsoft.powershell.pssc'
            SessionType = 'Default'
            LanguageMode = 'FullLanguage'
            ThreadOptions = 'Default'
            ApartmentState = 'Unknown'
            ResourceUri = 'http://schemas.microsoft.com/powershell/Microsoft.PowerShell'
        }
    )

    Set-Item -Path Function:script:Get-LocalGpoServiceInventory -Value {
        $state = $script:BackupPreparationTestState
        $serviceStatus = if ($state.WinRMServiceExists) { 'Captured' } else { 'Absent' }
        $runtime = if ($serviceStatus -eq 'Captured') { [pscustomobject]@{ State = [string]$state.WinRMServiceInitialState; ProcessId = 1; ExitCode = 0 } } else { $null }
        $winRMDelay = $state.WinRMServiceInventoryDelayedAutoStartState
        $configuration = if ($serviceStatus -eq 'Captured') {
            [pscustomobject]@{
                DisplayName = 'Windows Remote Management'; StartMode = [string]$state.WinRMServiceStartMode
                StartName = 'NetworkService'; PathName = 'svchost.exe'; ServiceType = 'Share Process'
                DelayedAutoStart = $winRMDelay.Value; DelayedAutoStartKeyPresent = [bool]$winRMDelay.KeyPresent
                DelayedAutoStartPresent = [bool]$winRMDelay.Present; DelayedAutoStartType = $winRMDelay.Type
                DelayedAutoStartStatus = [string]$winRMDelay.Status
            }
        } else { $null }
        $remoteRegistryStatus = if ($state.RemoteRegistryExists) { 'Captured' } else { 'Absent' }
        $remoteRegistryDelay = $state.RemoteRegistryInventoryDelayedAutoStartState
        $remoteRegistryRuntime = if ($state.RemoteRegistryExists) { [pscustomobject]@{ State = [string]$state.RemoteRegistryInventoryRuntimeState; ProcessId = 1; ExitCode = 0 } } else { $null }
        $remoteRegistryConfiguration = if ($state.RemoteRegistryExists) {
            [pscustomobject]@{
                DisplayName = 'Remote Registry'
                StartMode = [string]$state.RemoteRegistryInventoryStartMode
                StartName = 'LocalSystem'
                PathName = 'svchost.exe'
                ServiceType = 'Share Process'
                DelayedAutoStart = $remoteRegistryDelay.Value
                DelayedAutoStartKeyPresent = [bool]$remoteRegistryDelay.KeyPresent
                DelayedAutoStartPresent = [bool]$remoteRegistryDelay.Present
                DelayedAutoStartType = $remoteRegistryDelay.Type
                DelayedAutoStartStatus = [string]$remoteRegistryDelay.Status
            }
        } else { $null }
        $sshdStatus = if ($state.SshdExists) { 'Captured' } else { 'Absent' }
        $sshdDelay = $state.SshdInventoryDelayedAutoStartState
        $sshdRuntime = if ($state.SshdExists) { [pscustomobject]@{ State = [string]$state.SshdInventoryRuntimeState; ProcessId = 1; ExitCode = 0 } } else { $null }
        $sshdConfiguration = if ($state.SshdExists) {
            [pscustomobject]@{
                DisplayName = 'OpenSSH SSH Server'
                StartMode = [string]$state.SshdInventoryStartMode
                StartName = 'LocalSystem'
                PathName = 'sshd.exe'
                ServiceType = 'Own Process'
                DelayedAutoStart = $sshdDelay.Value
                DelayedAutoStartKeyPresent = [bool]$sshdDelay.KeyPresent
                DelayedAutoStartPresent = [bool]$sshdDelay.Present
                DelayedAutoStartType = $sshdDelay.Type
                DelayedAutoStartStatus = [string]$sshdDelay.Status
            }
        } else { $null }
        [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Services = @(
            [pscustomobject]@{ Name = 'WinRM'; Status = $serviceStatus; Runtime = $runtime; Configuration = $configuration; SecurityDescriptor = [pscustomobject]@{ Status = 'NotManaged'; SDDL = $null; Reason = $null } },
            [pscustomobject]@{ Name = 'RemoteRegistry'; Status = $remoteRegistryStatus; Runtime = $remoteRegistryRuntime; Configuration = $remoteRegistryConfiguration; SecurityDescriptor = $null },
            [pscustomobject]@{
                Name = 'TermService'
                Status = if ($state.TermServiceExists) { 'Captured' } else { 'Absent' }
                Runtime = if ($state.TermServiceExists) { [pscustomobject]@{ State = [string]$state.TermServiceRuntimeState } } else { $null }
                Configuration = if ($state.TermServiceExists) { [pscustomobject]@{ StartMode = [string]$state.TermServiceStartMode } } else { $null }
                SecurityDescriptor = $null
            },
            [pscustomobject]@{ Name = 'sshd'; Status = $sshdStatus; Runtime = $sshdRuntime; Configuration = $sshdConfiguration; SecurityDescriptor = $null },
            [pscustomobject]@{ Name = 'TlntSvr'; Status = 'Absent'; Runtime = $null; Configuration = $null; SecurityDescriptor = $null },
            [pscustomobject]@{ Name = 'LanmanServer'; Status = 'Captured'; Runtime = [pscustomobject]@{ State = 'Running' }; Configuration = $null; SecurityDescriptor = $null }
        ) }
    }
    Set-Item -Path Function:script:Get-PSProvider -Value {
        [CmdletBinding()] param([string[]]$PSProvider)
        if (-not $script:BackupPreparationTestState.WinRMProviderPresent) { return @() }
        @([pscustomobject]@{ Name = 'WSMan' })
    }
    Set-Item -Path Function:script:Get-ChildItem -Value {
        [CmdletBinding()] param(
            [string]$LiteralPath,
            [string]$Path,
            [string]$Filter,
            [string[]]$Include,
            [string[]]$Exclude,
            [switch]$File,
            [switch]$Directory,
            [switch]$Recurse,
            [switch]$Force,
            [int]$Depth
        )
        $queryPath = if ($LiteralPath) { $LiteralPath } else { $Path }
        if ($queryPath -notmatch '^(?:WSMan:\\localhost\\Listener|Microsoft\.WSMan\.Management\\WSMan::localhost\\Listener)(?:\\.*)?$') {
            $fileSystemParameters = @{
                Filter = $Filter
                Include = $Include
                Exclude = $Exclude
                File = $File
                Directory = $Directory
                Recurse = $Recurse
                Force = $Force
                ErrorAction = 'Stop'
            }
            if ($Depth -gt 0) { $fileSystemParameters.Depth = $Depth }
            if ($LiteralPath) { return Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $LiteralPath @fileSystemParameters }
            return Microsoft.PowerShell.Management\Get-ChildItem -Path $Path @fileSystemParameters
        }
        if ([string]::Equals($LiteralPath, 'WSMan:\localhost\Listener', [StringComparison]::OrdinalIgnoreCase)) {
            return @($script:BackupPreparationTestState.WinRMListeners | ForEach-Object { $_.Listener })
        }
        $listener = @($script:BackupPreparationTestState.WinRMListeners | Where-Object {
            [string]::Equals([string]$_.Listener.PSPath, $LiteralPath, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($listener.Count -eq 1) { return @($listener[0].Properties) }
        throw "unexpected WSMan listener query: $LiteralPath"
    }
    Set-Item -Path Function:script:Remove-Item -Value {
        [CmdletBinding()] param([string]$LiteralPath, [switch]$Recurse, [switch]$Force)
        if ($LiteralPath -notmatch '^Microsoft\.WSMan\.Management\\WSMan::localhost\\Listener\\') {
            Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            return
        }
        $state = $script:BackupPreparationTestState
        $match = @($state.WinRMListeners | Where-Object { [string]::Equals([string]$_.Listener.PSPath, $LiteralPath, [StringComparison]::OrdinalIgnoreCase) })
        if ($match.Count -ne 1) { throw "unexpected exact listener removal path: $LiteralPath" }
        $state.WinRMRemoveItemCalls += ,([pscustomobject]@{ Name = [string]$match[0].Listener.Name; Path = $LiteralPath })
        if ([string]$match[0].Listener.Name -eq [string]$state.WinRMFailListenerName) { throw 'mock listener deletion failure' }
        $state.WinRMListeners = @($state.WinRMListeners | Where-Object { -not [string]::Equals([string]$_.Listener.PSPath, $LiteralPath, [StringComparison]::OrdinalIgnoreCase) })
    }
    Set-Item -Path Function:script:Get-PSSessionConfiguration -Value {
        [CmdletBinding()] param()
        if (-not $script:BackupPreparationTestState.WinRMProviderPresent) { throw 'mock WSMan endpoint provider missing' }
        @($script:BackupPreparationTestState.WinRMEndpoints)
    }
    Set-Item -Path Function:script:Get-CimInstance -Value {
        [CmdletBinding()] param([string]$ClassName, [string]$Filter)
        if ($ClassName -cne 'Win32_Service') { throw 'unexpected service class query' }
        $state = $script:BackupPreparationTestState
        if ($Filter -ceq "Name='WinRM'") {
            if (-not $state.WinRMServiceExists) { return @() }
            return @([pscustomobject]@{ Name = 'WinRM'; State = [string]$state.WinRMServiceRuntimeState; StartMode = [string]$state.WinRMServiceStartMode })
        }
        if ($Filter -ceq "Name='TermService'") {
            if (-not $state.TermServiceExists) { return @() }
            return @([pscustomobject]@{ Name = 'TermService'; State = [string]$state.TermServiceRuntimeState; StartMode = [string]$state.TermServiceStartMode })
        }
        if ($Filter -ceq "Name='RemoteRegistry'") {
            if (-not $state.RemoteRegistryExists) { return @() }
            return @([pscustomobject]@{ Name = 'RemoteRegistry'; State = [string]$state.RemoteRegistryRuntimeState; StartMode = [string]$state.RemoteRegistryStartMode })
        }
        if ($Filter -ceq "Name='sshd'") {
            if (-not $state.SshdExists) { return @() }
            return @([pscustomobject]@{ Name = 'sshd'; State = [string]$state.SshdRuntimeState; StartMode = [string]$state.SshdStartMode })
        }
        throw "unexpected service filter: $Filter"
    }
    Set-Item -Path Function:script:Get-Service -Value {
        [CmdletBinding()] param([string]$Name)
        if ($Name -ceq 'WinRM') {
            if (-not $script:BackupPreparationTestState.WinRMServiceExists) { return @() }
            $service = [pscustomobject]@{ Name = 'WinRM' }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name Stop -Value {
                $script:BackupPreparationTestState.WinRMStopCalls++
                $script:BackupPreparationTestState.WinRMServiceRuntimeState = 'Stop Pending'
            }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name WaitForStatus -Value {
                param($DesiredStatus, $Timeout)
                $script:BackupPreparationTestState.WinRMWaitCalls += ,([pscustomobject]@{ DesiredStatus = [string]$DesiredStatus; TimeoutSeconds = [int]$Timeout.TotalSeconds })
                if ($script:BackupPreparationTestState.WinRMStopTimesOut) { throw [System.TimeoutException]::new('mock bounded stop timeout') }
                $script:BackupPreparationTestState.WinRMServiceRuntimeState = 'Stopped'
            }
            return @($service)
        }
        if ($Name -ceq 'TermService') {
            if (-not $script:BackupPreparationTestState.TermServiceExists) { return @() }
            $service = [pscustomobject]@{ Name = 'TermService' }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name Stop -Value {
                $script:BackupPreparationTestState.TermServiceStopCalls++
                $script:BackupPreparationTestState.TermServiceRuntimeState = 'Stop Pending'
            }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name WaitForStatus -Value {
                param($DesiredStatus, $Timeout)
                $script:BackupPreparationTestState.TermServiceWaitCalls += ,([pscustomobject]@{ DesiredStatus = [string]$DesiredStatus; TimeoutSeconds = [int]$Timeout.TotalSeconds })
                if ($script:BackupPreparationTestState.TermServiceStopTimesOut) { throw [System.TimeoutException]::new('mock bounded TermService stop timeout') }
                $script:BackupPreparationTestState.TermServiceRuntimeState = 'Stopped'
            }
            return @($service)
        }
        if ($Name -in @('RemoteRegistry', 'sshd')) {
            $state = $script:BackupPreparationTestState
            $exists = if ($Name -ceq 'RemoteRegistry') { $state.RemoteRegistryExists } else { $state.SshdExists }
            if (-not $exists) { return @() }
            $service = [pscustomobject]@{ Name = $Name }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name Stop -Value {
                $serviceName = [string]$this.Name
                $state = $script:BackupPreparationTestState
                if ($serviceName -ceq 'RemoteRegistry') {
                    $state.RemoteRegistryStopCalls++
                    $state.RemoteRegistryRuntimeState = 'Stop Pending'
                } else {
                    $state.SshdStopCalls++
                    $state.SshdRuntimeState = 'Stop Pending'
                }
            }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name WaitForStatus -Value {
                param($DesiredStatus, $Timeout)
                $serviceName = [string]$this.Name
                $state = $script:BackupPreparationTestState
                $wait = [pscustomobject]@{ Name = $serviceName; DesiredStatus = [string]$DesiredStatus; TimeoutSeconds = [int]$Timeout.TotalSeconds }
                if ($serviceName -ceq 'RemoteRegistry') {
                    $state.RemoteRegistryWaitCalls += ,$wait
                    if ($state.RemoteRegistryStopTimesOut) { throw [System.TimeoutException]::new('mock RemoteRegistry bounded stop timeout') }
                    $state.RemoteRegistryRuntimeState = 'Stopped'
                } else {
                    $state.SshdWaitCalls += ,$wait
                    if ($state.SshdStopTimesOut) { throw [System.TimeoutException]::new('mock sshd bounded stop timeout') }
                    $state.SshdRuntimeState = 'Stopped'
                }
            }
            return @($service)
        }
        throw "unexpected service request: $Name"
    }
    Set-Item -Path Function:script:Set-Service -Value {
        [CmdletBinding()] param([string]$Name, [string]$StartupType)
        if ($Name -ceq 'TermService') {
            $script:BackupPreparationTestState.TermServiceSetServiceCalls += ,([pscustomobject]@{ Name = $Name; StartupType = $StartupType })
            throw 'TermService startup configuration must remain unchanged'
        }
        if ($StartupType -cne 'Disabled') { throw 'unexpected service configuration request' }
        if ($Name -ceq 'WinRM') {
            $script:BackupPreparationTestState.WinRMSetServiceCalls += ,([pscustomobject]@{ Name = $Name; StartupType = $StartupType })
            $script:BackupPreparationTestState.WinRMServiceStartMode = 'Disabled'
            return
        }
        $state = $script:BackupPreparationTestState
        $call = [pscustomobject]@{ Name = $Name; StartupType = $StartupType }
        if ($Name -ceq 'RemoteRegistry') {
            $state.RemoteRegistrySetServiceCalls += ,$call
            if ($state.RemoteRegistrySetFails) { throw 'mock RemoteRegistry Set-Service failure' }
            $state.RemoteRegistryStartMode = 'Disabled'
            return
        }
        if ($Name -ceq 'sshd') {
            $state.SshdSetServiceCalls += ,$call
            if ($state.SshdSetFails) { throw 'mock sshd Set-Service failure' }
            $state.SshdStartMode = 'Disabled'
            return
        }
        throw "unexpected service configuration request: $Name"
    }
    Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
        param([string]$Path, [string]$Name)
        $state = $script:BackupPreparationTestState
        if ($Name -ceq 'DelayedAutoStart') {
            if ($Path -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM') { return $state.WinRMServiceDelayedAutoStartState }
            if ($Path -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry') { return $state.RemoteRegistryDelayedAutoStartState }
            if ($Path -ceq 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd') { return $state.SshdDelayedAutoStartState }
            throw "unexpected delayed service-start registry query: $Path\$Name"
        }
        if ($Name -notin @('fDenyTSConnections', 'UserAuthentication')) { throw "unexpected registry state query: $Path\$Name" }
        $record = $state.RDPRegistryValues[$Name]
        if ([string]$record.Path -cne $Path) { throw "unexpected RDP registry path for '$Name': $Path" }
        [pscustomobject]@{
            Path = [string]$record.Path
            Name = [string]$record.Name
            KeyPresent = [bool]$record.KeyPresent
            Present = [bool]$record.Present
            Type = $record.Type
            Value = $record.Value
            Status = [string]$record.Status
        }
    }
    Set-Item -Path Function:script:New-ItemProperty -Value {
        [CmdletBinding()] param([string]$LiteralPath, [string]$Name, $Value, [string]$PropertyType, [switch]$Force)
        if ($PropertyType -cne 'DWord' -or [int]$Value -ne 1 -or $Name -notin @('fDenyTSConnections', 'UserAuthentication')) {
            throw "unexpected direct RDP registry write: $LiteralPath\$Name=$Value ($PropertyType)"
        }
        $state = $script:BackupPreparationTestState
        $state.RDPRegistrySetCalls += ,([pscustomobject]@{ Path = $LiteralPath; Name = $Name; Value = [int]$Value; PropertyType = $PropertyType })
        if ($Name -ceq [string]$state.RDPRegistryFailName) { throw "mock RDP registry setter failure for $Name" }
        $record = $state.RDPRegistryValues[$Name]
        $record.KeyPresent = $true
        $record.Present = $true
        $record.Type = 'DWord'
        $record.Value = [int]$Value
        $record.Status = 'Captured'
    }
    Set-Item -Path Function:script:Start-Service -Value {
        param([string]$Name)
        $script:BackupPreparationTestState.WinRMStartServiceCalls++
        throw 'WinRM discovery must never start the service'
    }
    Set-Item -Path Function:script:Get-WindowsOptionalFeature -Value {
        [CmdletBinding()] param([switch]$Online, [string]$FeatureName)
        if ($FeatureName -cne 'TelnetClient') { throw "unexpected optional feature query: $FeatureName" }
        $state = $script:BackupPreparationTestState
        $state.TelnetQueryCount++
        if ([bool]$state.TelnetQueryFailure) { throw 'mock Telnet feature access denied' }
        if (-not [bool]$state.TelnetRuntimeFeatureExists) { return @() }
        $result = [pscustomobject]@{
            FeatureName = 'TelnetClient'
            State = [string]$state.TelnetRuntimeState
            RestartRequired = [bool]$state.TelnetRuntimeRestartRequired
        }
        if ([int]$state.TelnetChangeAfterQuery -gt 0 -and [int]$state.TelnetQueryCount -eq [int]$state.TelnetChangeAfterQuery) {
            $state.TelnetRuntimeState = [string]$state.TelnetChangeToState
        }
        $result
    }
    Set-Item -Path Function:script:Disable-WindowsOptionalFeature -Value {
        [CmdletBinding()] param([switch]$Online, [string]$FeatureName, [switch]$NoRestart)
        if ($FeatureName -cne 'TelnetClient') { throw "unexpected optional feature disable request: $FeatureName" }
        $state = $script:BackupPreparationTestState
        $state.TelnetDisableCalls += ,([pscustomobject]@{ FeatureName = $FeatureName; Online = [bool]$Online; NoRestart = [bool]$NoRestart })
        if (-not $NoRestart) { $state.TelnetRestartInitiations++ }
        if ([bool]$state.TelnetDisableFailure) { throw 'mock Disable-WindowsOptionalFeature native failure' }
        $afterState = if ([bool]$state.TelnetDisablePending) { 'DisablePending' } else { 'Disabled' }
        $state.TelnetRuntimeState = $afterState
        $state.TelnetRuntimeRestartRequired = [bool]$state.TelnetDisablePending
        [pscustomobject]@{
            FeatureName = 'TelnetClient'
            State = $afterState
            RestartNeeded = [bool]$state.TelnetDisablePending
        }
    }
    Set-Item -Path Function:script:Disable-PSRemoting -Value {
        [CmdletBinding()] param([switch]$Force)
        $state = $script:BackupPreparationTestState
        $state.WinRMDisablePSRemotingCalls += ,([pscustomobject]@{ Force = [bool]$Force })
        if (-not [string]::IsNullOrWhiteSpace([string]$state.RemoteFirewallChangeAfterStage)) {
            $parts = ([string]$state.RemoteFirewallChangeAfterStage).Split('|')
            if ($parts.Count -ne 3) { throw 'invalid remote firewall change fixture identity' }
            $matches = @($state.FirewallStoreData[$parts[0]].Rules | Where-Object {
                [string]::Equals([string]$_.Name, $parts[1], [StringComparison]::OrdinalIgnoreCase) -and
                [string]::Equals([string]$_.InstanceID, $parts[2], [StringComparison]::OrdinalIgnoreCase)
            })
            if ($matches.Count -ne 1) { throw 'remote firewall change fixture identity was not unique' }
            $matches[0].Enabled = -not [bool]$matches[0].Enabled
            $state.RemoteFirewallChangeAfterStage = $null
        }
        if ([bool]$state.WinRMFailDisablePSRemoting) { throw 'mock Disable-PSRemoting failure' }
    }
    Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value {
        param([string[]]$Name)
        return @($Name)
    }
    Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value {
        param([string[]]$Name)
        return @($Name)
    }
    Set-Item -Path Function:script:Invoke-LocalGpoRemoteManagementPolicyAction -Value {
        param($OperationContext, [string]$ActionName)
        $state = $script:BackupPreparationTestState
        $state.RemotePolicyCalls++
        $state.RemotePolicyActions += $ActionName
        $state.RemoteCoordinatorTrace += "Policy.$ActionName"
        if ([string]$state.RemotePolicyFailureAction -ceq $ActionName) {
            throw "simulated remote policy failure: $ActionName"
        }
    }
    $script:RemoteManagementOriginalWinRMTeardown = (Get-Command Invoke-LocalGpoWinRMDirectTeardown -CommandType Function).ScriptBlock
    $script:RemoteManagementOriginalRemoteRegistryTeardown = (Get-Command Invoke-LocalGpoRemoteRegistryDirectTeardown -CommandType Function).ScriptBlock
    $script:RemoteManagementOriginalRDPTeardown = (Get-Command Invoke-LocalGpoRDPDirectTeardown -CommandType Function).ScriptBlock
    $script:RemoteManagementOriginalSshdTeardown = (Get-Command Invoke-LocalGpoSshdDirectTeardown -CommandType Function).ScriptBlock
    $script:RemoteManagementOriginalFirewallCleanup = (Get-Command Invoke-LocalGpoRemoteFirewallChannelCleanup -CommandType Function).ScriptBlock
    $script:RemoteManagementOriginalTelnetDisable = (Get-Command Invoke-LocalGpoTelnetClientDisable -CommandType Function).ScriptBlock
    Set-Item -Path Function:script:Invoke-LocalGpoWinRMDirectTeardown -Value {
        param($OperationContext)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += 'WinRM.Direct'
        & $script:RemoteManagementOriginalWinRMTeardown -OperationContext $OperationContext
    }
    Set-Item -Path Function:script:Invoke-LocalGpoRemoteRegistryDirectTeardown -Value {
        param($OperationContext)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += 'RemoteRegistry.Direct'
        & $script:RemoteManagementOriginalRemoteRegistryTeardown -OperationContext $OperationContext
    }
    Set-Item -Path Function:script:Invoke-LocalGpoRDPDirectTeardown -Value {
        param($OperationContext)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += 'RDP.Direct'
        & $script:RemoteManagementOriginalRDPTeardown -OperationContext $OperationContext
    }
    Set-Item -Path Function:script:Invoke-LocalGpoSshdDirectTeardown -Value {
        param($OperationContext)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += 'SSH.Direct'
        & $script:RemoteManagementOriginalSshdTeardown -OperationContext $OperationContext
    }
    Set-Item -Path Function:script:Invoke-LocalGpoRemoteFirewallChannelCleanup -Value {
        param($OperationContext, [string]$Channel)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += "Firewall.$Channel"
        & $script:RemoteManagementOriginalFirewallCleanup -OperationContext $OperationContext -Channel $Channel
    }
    Set-Item -Path Function:script:Invoke-LocalGpoTelnetClientDisable -Value {
        param($OperationContext)
        $script:BackupPreparationTestState.RemoteCoordinatorTrace += 'Telnet'
        & $script:RemoteManagementOriginalTelnetDisable -OperationContext $OperationContext
    }
    Set-Item -Path Function:script:Get-LocalGpoRegistryInventory -Value {
        $state = $script:BackupPreparationTestState
        $inventory = & $script:RemoteManagementOriginalRegistryInventory
        $values = New-Object 'System.Collections.Generic.List[object]'
        foreach ($value in @($inventory.Values | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$_.Name) -and
            -not ([string]$_.Name -ceq 'fDenyTSConnections' -and [string]$_.Path -ceq 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server') -and
            -not ([string]$_.Name -ceq 'UserAuthentication' -and [string]$_.Path -ceq 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp')
        })) { $values.Add($value) }
        foreach ($target in @(
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections' },
            @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication' }
        )) {
            if ($state.RDPRegistryValues.ContainsKey([string]$target.Name)) {
                $values.Add($state.RDPRegistryValues[[string]$target.Name])
            } else {
                $values.Add([pscustomobject]@{ Path = $target.Path; Name = $target.Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' })
            }
        }
        $inventory.Values = $values.ToArray()
        return $inventory
    }

    $script:RemoteManagementOriginalJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
    Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
        param($Manifest, $Record)
        if ([string]$Record.Event -ceq [string]$script:BackupPreparationTestState.RemoteJournalFailEvent) {
            throw "simulated WinRM ownership journal failure at $($Record.Event)"
        }
        $recordEntryId = if ($null -ne $Record.PSObject.Properties['Entry']) { [string]$Record.Entry.EntryId } else { [string]$Record.EntryId }
        if ([string]$Record.Event -ceq [string]$script:BackupPreparationTestState.FirewallJournalFailEvent -and
            -not [string]::IsNullOrWhiteSpace([string]$script:BackupPreparationTestState.FirewallJournalFailEntryId) -and
            $recordEntryId -ceq [string]$script:BackupPreparationTestState.FirewallJournalFailEntryId) {
            throw "simulated firewall ownership journal failure at $($Record.Event) for $recordEntryId"
        }
        & $script:RemoteManagementOriginalJournalWriter $Manifest $Record
    }
}

& $module {
    Set-Item -Path Function:script:Get-LocalGpoWinRMListenerInventory -Value $script:BackupPreparationOriginalListenerInventory
}

if (-not $TelnetOnly) {
if ($RemoteManagementTimeoutOnly) {
    Set-RemoteManagementScenario -StopTimesOut:$true
    $timeoutOnly = Invoke-RemoteManagementScenario -Name 'WinRM stop timeout isolated'
    $timeoutServiceOnly = @($timeoutOnly.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.WinRM' })[0]
    Assert-True ($timeoutOnly.Run.Failed -eq 1 -and $timeoutOnly.State.WinRMStopCalls -eq 1 -and
        $timeoutOnly.State.WinRMWaitCalls[0].TimeoutSeconds -eq 30 -and $timeoutOnly.State.WinRMSetServiceCalls.Count -eq 0 -and
        $timeoutServiceOnly.ObservedState.Outcome -eq 'TimedOut' -and $timeoutServiceOnly.ObservedState.DisableStatus -eq 'NotAttempted') 'isolated bounded stop timeout does not claim startup disablement'
    return
}

if (-not $RemoteFirewallOnly) {
Set-RemoteManagementScenario
$preserved = Invoke-RemoteManagementScenario -Name 'preserved WinRM' -SkipWinRM
$preservedActions = @($preserved.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners', 'Service.WinRM') })
Assert-True ($preserved.Run.Failed -eq 0 -and $preservedActions.Count -eq 0 -and
    $preserved.State.WinRMDisablePSRemotingCalls.Count -eq 0 -and $preserved.State.WinRMRemoveItemCalls.Count -eq 0 -and
    $preserved.State.WinRMStopCalls -eq 0 -and $preserved.State.WinRMSetServiceCalls.Count -eq 0 -and
    $preserved.State.RDPRegistrySetCalls.Count -eq 0 -and $preserved.State.TermServiceStopCalls -eq 0 -and
    @($preserved.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and ($_.Entry.Channel -eq 'RDP' -or $_.Entry.EntryId -like 'RDP.*' -or $_.Entry.EntryId -eq 'Service.TermService') }).Count -eq 0) 'preserved channels prevent every owned WinRM and RDP teardown action'

$listenerA = New-RemoteManagementListenerFixture -Name 'Listener_0000000001' -Transport 'HTTP' -Address '*'
$listenerB = New-RemoteManagementListenerFixture -Name 'Listener_0000000002' -Transport 'HTTPS' -Address '10.0.0.5'
Set-RemoteManagementScenario -Listeners @($listenerA, $listenerB)
$successful = Invoke-RemoteManagementScenario -Name 'successful WinRM teardown'
$successIntents = @($successful.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners', 'Service.WinRM') })
$successTerminal = @($successful.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners', 'Service.WinRM') })
$listenerIntent = @($successIntents | Where-Object { $_.Entry.EntryId -eq 'WinRM.Listeners' })[0]
$listenerOutcome = @($successTerminal | Where-Object EntryId -eq 'WinRM.Listeners')[0]
$serviceOutcome = @($successTerminal | Where-Object EntryId -eq 'Service.WinRM')[0]
$psRemotingIntent = @($successIntents | Where-Object { $_.Entry.EntryId -eq 'WinRM.PSRemoting' })[0]
Assert-True ($successful.Run.Failed -eq 0 -and $successIntents.Count -eq 3 -and $successTerminal.Count -eq 3 -and
    $successful.State.WinRMDisablePSRemotingCalls.Count -eq 1 -and $successful.State.WinRMRemoveItemCalls.Count -eq 2 -and
    $successful.State.WinRMStopCalls -eq 1 -and $successful.State.WinRMWaitCalls[0].TimeoutSeconds -eq 30 -and
    $successful.State.WinRMSetServiceCalls.Count -eq 1 -and $successful.State.WinRMStartServiceCalls -eq 0) 'allowed WinRM teardown executes and verifies PS remoting, exact listeners, and a bounded service stop'
Assert-True ($successful.StatusWritesUseRunState -and $successful.StatusWrites.Count -gt 0 -and
    @($successful.StatusWrites | Where-Object { $_.Message -match 'Removing 2 exact WinRM listener\(s\)' -and [object]::ReferenceEquals($_.State, $successful.RunState) }).Count -eq 1 -and
    @($successful.StatusWrites | Where-Object { $_.Message -match 'WinRM service is stopped and configured as Disabled' -and [object]::ReferenceEquals($_.State, $successful.RunState) }).Count -eq 1 -and
    $successful.RunState.NextStepLabel -eq 'Step 9/13') 'WinRM listener/service logs and the Step 9 label are written to the exact run State'
Assert-True ($psRemotingIntent.PriorStateReferences[0].RecoveryMode -eq 'NotRestorable' -and
    $psRemotingIntent.ImmediatePriorState.EndpointCount -eq 1 -and
    $psRemotingIntent.ImmediatePriorState.Endpoints[0].SecurityDescriptorSddl -eq 'O:NSG:BAD:P(A;;GA;;;BA)' -and
    @($listenerIntent.IntendedState.ListenerIdentities).Count -eq 2 -and
    @($listenerIntent.ImmediatePriorState.Listeners | Where-Object { $_.Listener.Name -in @('Listener_0000000001', 'Listener_0000000002') }).Count -eq 2 -and
    @($listenerOutcome.ObservedState.Results | Where-Object { $_.DeleteStatus -eq 'Succeeded' -and $_.PresenceAfter -eq 'Absent' }).Count -eq 2 -and
    $serviceOutcome.ObservedState.StopStatus -eq 'Stopped' -and $serviceOutcome.ObservedState.DisableStatus -eq 'Succeeded' -and
    $serviceOutcome.ObservedState.RuntimeState -eq 'Stopped' -and $serviceOutcome.ObservedState.StartMode -eq 'Disabled') 'journal replay retains endpoint limitations, exact immediate listener state/outcomes, and service stop/disable observations'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $successful.Manifest

Set-RemoteManagementScenario -Listeners @($listenerA, $listenerB)
$firewallSuppressed = Invoke-RemoteManagementScenario -Name 'WinRM with firewall suppressed' -SkipFirewallRules
$firewallSuppressedIntents = @($firewallSuppressed.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners', 'Service.WinRM') })
Assert-True ($firewallSuppressed.Run.Failed -eq 0 -and $firewallSuppressed.State.WinRMDisablePSRemotingCalls.Count -eq 0 -and
    @($firewallSuppressedIntents | Where-Object { $_.Entry.EntryId -eq 'WinRM.PSRemoting' }).Count -eq 0 -and
    @($firewallSuppressedIntents | Where-Object { $_.Entry.EntryId -in @('WinRM.Listeners', 'Service.WinRM') }).Count -eq 2) 'firewall suppression prevents Disable-PSRemoting while listener and service teardown continue'

Set-RemoteManagementScenario -Listeners @($listenerA) -ProviderPresent:$false
$missingProvider = Invoke-RemoteManagementScenario -Name 'WinRM provider missing'
$missingProviderIntents = @($missingProvider.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners', 'Service.WinRM') })
Assert-True ($missingProvider.Run.Failed -eq 1 -and $missingProvider.State.WinRMDisablePSRemotingCalls.Count -eq 0 -and
    $missingProvider.State.WinRMRemoveItemCalls.Count -eq 0 -and
    @($missingProviderIntents | Where-Object { $_.Entry.EntryId -in @('WinRM.PSRemoting', 'WinRM.Listeners') }).Count -eq 0 -and
    @($missingProviderIntents | Where-Object { $_.Entry.EntryId -eq 'Service.WinRM' }).Count -eq 1 -and
    @($missingProvider.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'Service.WinRM' }).Count -eq 1) 'missing WSMan provider blocks endpoint and listener mutations without hiding an independently journaled service result'

Set-RemoteManagementScenario -ServiceState 'Stopped' -StartMode 'Auto'
$stoppedService = Invoke-RemoteManagementScenario -Name 'WinRM initially stopped'
$stoppedServiceIntent = @($stoppedService.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.WinRM' })[0]
$stoppedServiceOutcome = @($stoppedService.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'Service.WinRM' })[0]
Assert-True ($stoppedService.Run.Failed -eq 1 -and $stoppedService.State.WinRMStartServiceCalls -eq 0 -and
    $stoppedService.State.WinRMStopCalls -eq 0 -and $stoppedService.State.WinRMSetServiceCalls.Count -eq 1 -and
    $stoppedServiceIntent.ImmediatePriorState.RuntimeState -eq 'Stopped' -and
    $stoppedServiceOutcome.ObservedState.RuntimeState -eq 'Stopped' -and $stoppedServiceOutcome.ObservedState.StartMode -eq 'Disabled') 'stopped WinRM is never started or stopped, while an automatic startup mode is disabled with captured evidence'

Set-RemoteManagementScenario -Listeners @($listenerA, $listenerB) -FailListenerName 'Listener_0000000002'
$partial = Invoke-RemoteManagementScenario -Name 'WinRM partial listener failure'
$partialListener = @($partial.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'WinRM.Listeners' })[0]
Assert-True ($partial.Run.Failed -eq 1 -and $partial.State.WinRMSetServiceCalls.Count -eq 1 -and
    $partialListener.ObservedState.Results.Count -eq 2 -and
    @($partialListener.ObservedState.Results | Where-Object { $_.DeleteStatus -eq 'Succeeded' -and $_.PresenceAfter -eq 'Absent' }).Count -eq 1 -and
    @($partialListener.ObservedState.Results | Where-Object { $_.DeleteStatus -eq 'Failed' -and $_.PresenceAfter -eq 'Present' }).Count -eq 1) 'partial listener deletion is durably reported and independent service shutdown still completes'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $partial.Manifest

Set-RemoteManagementScenario -StopTimesOut:$true
$timeout = Invoke-RemoteManagementScenario -Name 'WinRM stop timeout'
$timeoutService = @($timeout.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.WinRM' })[0]
Assert-True ($timeout.Run.Failed -eq 1 -and $timeout.State.WinRMStopCalls -eq 1 -and
    $timeout.State.WinRMWaitCalls[0].TimeoutSeconds -eq 30 -and $timeout.State.WinRMSetServiceCalls.Count -eq 0 -and
    $timeoutService.ObservedState.Outcome -eq 'TimedOut' -and $timeoutService.ObservedState.DisableStatus -eq 'NotAttempted') 'a bounded WinRM stop timeout is journaled as partial and does not claim startup disablement'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $timeout.Manifest

Set-RemoteManagementScenario -FailJournalEvent 'MutationIntent'
$intentFault = Invoke-RemoteManagementScenario -Name 'WinRM intent journal failure'
Assert-True ($intentFault.Run.Failed -eq 1 -and $intentFault.State.WinRMDisablePSRemotingCalls.Count -eq 0 -and
    $intentFault.State.WinRMRemoveItemCalls.Count -eq 0 -and $intentFault.State.WinRMSetServiceCalls.Count -eq 0 -and
    @($intentFault.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'WinRM.PSRemoting' }).Count -eq 0 -and
    $intentFault.Manifest.Ownership.Status -eq 'Uncertain') 'a failed WinRM mutation intent write prevents the command and every later teardown action'

Set-RemoteManagementScenario -FailJournalEvent 'MutationCompleted'
$outcomeFault = Invoke-RemoteManagementScenario -Name 'WinRM outcome journal failure'
Assert-True ($outcomeFault.Run.Failed -eq 1 -and $outcomeFault.State.WinRMDisablePSRemotingCalls.Count -eq 1 -and
    $outcomeFault.State.WinRMRemoveItemCalls.Count -eq 0 -and $outcomeFault.State.WinRMSetServiceCalls.Count -eq 0 -and
    @($outcomeFault.Journal | Where-Object { $_.Event -eq 'MutationUncertain' -and $_.EntryId -eq 'WinRM.PSRemoting' }).Count -eq 1 -and
    $outcomeFault.Manifest.Ownership.Status -eq 'Uncertain') 'a failed WinRM outcome write records uncertainty and prevents later teardown actions'

Set-RemoteManagementScenario
$rdpSuccess = Invoke-RemoteManagementScenario -Name 'direct RDP teardown' -SkipWinRM -TeardownRDP
$rdpIntents = @($rdpSuccess.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and ($_.Entry.EntryId -like 'RDP.Direct.*' -or $_.Entry.EntryId -eq 'Service.TermService') })
$rdpCompleted = @($rdpSuccess.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and ($_.EntryId -like 'RDP.Direct.*' -or $_.EntryId -eq 'Service.TermService') })
$rdpFdenyIntent = @($rdpIntents | Where-Object { $_.Entry.EntryId -eq 'RDP.Direct.fDenyTSConnections' })[0]
$rdpAuthIntent = @($rdpIntents | Where-Object { $_.Entry.EntryId -eq 'RDP.Direct.UserAuthentication' })[0]
$rdpServiceOutcome = @($rdpCompleted | Where-Object EntryId -eq 'Service.TermService')[0]
Assert-True ($rdpSuccess.Run.Failed -eq 0 -and $rdpIntents.Count -eq 3 -and $rdpCompleted.Count -eq 3 -and
    $rdpSuccess.State.RDPRegistryValues.fDenyTSConnections.Value -eq 1 -and
    $rdpSuccess.State.RDPRegistryValues.UserAuthentication.Value -eq 1 -and
    $rdpSuccess.State.RDPRegistryValues.fDenyTSConnections.Type -eq 'DWord' -and
    $rdpSuccess.State.RDPRegistryValues.UserAuthentication.Type -eq 'DWord' -and
    $rdpSuccess.State.TermServiceRuntimeState -eq 'Stopped' -and $rdpSuccess.State.TermServiceStartMode -eq 'Auto' -and
    $rdpSuccess.State.TermServiceWaitCalls[0].TimeoutSeconds -eq 30 -and $rdpSuccess.State.TermServiceSetServiceCalls.Count -eq 0) 'selected direct RDP teardown sets only the two DWORD values and stops TermService without changing startup'
Assert-True ($rdpSuccess.StatusWritesUseRunState -and
    @($rdpSuccess.StatusWrites | Where-Object { $_.Message -match 'Direct RDP value fDenyTSConnections=1 was verified' -and [object]::ReferenceEquals($_.State, $rdpSuccess.RunState) }).Count -eq 1 -and
    @($rdpSuccess.StatusWrites | Where-Object { $_.Message -match 'TermService is stopped and its startup configuration is unchanged' -and [object]::ReferenceEquals($_.State, $rdpSuccess.RunState) }).Count -eq 1) 'direct RDP and TermService logs use the component run State'
Assert-True ($rdpFdenyIntent.Entry.Identity -eq 'RegistryValue:HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server:fDenyTSConnections' -and
    $rdpAuthIntent.Entry.Identity -eq 'RegistryValue:HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp:UserAuthentication' -and
    $rdpFdenyIntent.Entry.Type -eq 'MachineRegistryValue' -and $rdpAuthIntent.Entry.Type -eq 'MachineRegistryValue' -and
    $rdpAuthIntent.PriorStateReferences[0].StoredValue.Status -eq 'Absent' -and
    $rdpAuthIntent.PriorStateReferences[0].StoredValue.Type -eq $null -and
    $rdpServiceOutcome.ObservedState.StartMode -eq 'Auto' -and $rdpServiceOutcome.ObservedState.RuntimeState -eq 'Stopped') 'direct registry identities remain separate from Registry.pol entries and journal prior absence plus service startup'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $rdpSuccess.Manifest

$traceWinrmRule = New-FirewallRuleFixture -Name 'Trace-WinRM' -InstanceID 'trace-winrm-1' -Store 'localhost' -Enabled $true
$traceWinrmRule.DisplayName = 'Windows Remote Management HTTP-In'
$traceRdpRule = New-FirewallRuleFixture -Name 'Trace-RDP' -InstanceID 'trace-rdp-1' -Store 'PersistentStore' -Enabled $true -Group '@FirewallAPI.dll,-28752'
$traceSshRule = New-FirewallRuleFixture -Name 'Trace-SSH' -InstanceID 'trace-ssh-1' -Store 'localhost' -Enabled $true
$traceSshRule.DisplayName = 'OpenSSH SSH Server'
Set-RemoteManagementScenario -SshdExists:$true -LocalFirewallRules @($traceWinrmRule, $traceSshRule) `
    -PersistentFirewallRules @($traceRdpRule) -FailRemotePolicyAction 'WinRM.Policy.AllowAutoConfig'
$coordinatorPolicyFailure = Invoke-RemoteManagementScenario -Name 'policy actions interleave with channel teardown' `
    -TeardownRDP -PreserveSSH:$false
$expectedRemoteCoordinatorTrace = @(
    'WinRM.Direct', 'Policy.WinRM.Policy.AllowAutoConfig', 'Policy.ServicePolicy.WinRM', 'Firewall.WinRM',
    'RemoteRegistry.Direct', 'Policy.ServicePolicy.RemoteRegistry', 'RDP.Direct',
    'Policy.RDP.Policy.fDenyTSConnections', 'Policy.RDP.Policy.UserAuthentication', 'Firewall.RDP',
    'SSH.Direct', 'Policy.ServicePolicy.sshd', 'Firewall.SSH', 'Telnet'
)
Assert-True ($coordinatorPolicyFailure.Run.Failed -eq 1 -and
    (@($coordinatorPolicyFailure.State.RemoteCoordinatorTrace) -join '|') -eq ($expectedRemoteCoordinatorTrace -join '|') -and
    @($coordinatorPolicyFailure.State.RemotePolicyActions).Count -eq 6 -and
    $coordinatorPolicyFailure.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $coordinatorPolicyFailure.State.TermServiceRuntimeState -eq 'Stopped' -and
    $coordinatorPolicyFailure.State.SshdStartMode -eq 'Disabled' -and
    @($coordinatorPolicyFailure.FirewallMutationCalls | Where-Object Kind -eq 'RemoveRule').Count -eq 3 -and
    $coordinatorPolicyFailure.State.TelnetQueryCount -gt 0) `
    'remote policy actions interleave in WinRM, RemoteRegistry, RDP, SSH, and Telnet order, and an ordinary WinRM policy failure does not suppress later independent work'

Set-RemoteManagementScenario -FailRDPRegistryName 'UserAuthentication'
$rdpSetterFailure = Invoke-RemoteManagementScenario -Name 'direct RDP setter failure' -SkipWinRM -TeardownRDP
$rdpSetterPartial = @($rdpSetterFailure.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'RDP.Direct.UserAuthentication' })[0]
Assert-True ($rdpSetterFailure.Run.Failed -eq 1 -and $rdpSetterFailure.State.RDPRegistryValues.fDenyTSConnections.Value -eq 1 -and
    $rdpSetterFailure.State.RDPRegistryValues.UserAuthentication.Status -eq 'Absent' -and
    $rdpSetterPartial.ObservedState.WriteStatus -eq 'Failed' -and $rdpSetterPartial.ObservedState.State.Status -eq 'Absent' -and
    $rdpSetterFailure.State.TermServiceRuntimeState -eq 'Stopped' -and $rdpSetterFailure.State.TermServiceStartMode -eq 'Auto') 'registry setter failure records the unchanged absent value while independent RDP actions continue'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $rdpSetterFailure.Manifest

Set-RemoteManagementScenario -TermServiceExists:$false
$rdpAbsentService = Invoke-RemoteManagementScenario -Name 'TermService absent' -SkipWinRM -TeardownRDP
Assert-True ($rdpAbsentService.Run.Failed -eq 0 -and $rdpAbsentService.State.RDPRegistrySetCalls.Count -eq 2 -and
    $rdpAbsentService.State.TermServiceStopCalls -eq 0 -and
    @($rdpAbsentService.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.TermService' }).Count -eq 0) 'an absent TermService is skipped while selected direct RDP registry values are applied'

Set-RemoteManagementScenario -TermServiceStopTimesOut:$true
$rdpTimeout = Invoke-RemoteManagementScenario -Name 'TermService stop timeout' -SkipWinRM -TeardownRDP
$rdpTimeoutService = @($rdpTimeout.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.TermService' })[0]
Assert-True ($rdpTimeout.Run.Failed -eq 1 -and $rdpTimeout.State.TermServiceStopCalls -eq 1 -and
    $rdpTimeout.State.TermServiceWaitCalls[0].TimeoutSeconds -eq 30 -and
    $rdpTimeout.State.TermServiceStartMode -eq 'Auto' -and $rdpTimeout.State.TermServiceSetServiceCalls.Count -eq 0 -and
    $rdpTimeoutService.ObservedState.StopStatus -eq 'TimedOut' -and $rdpTimeoutService.ObservedState.Outcome -eq 'TimedOut' -and
    $rdpTimeoutService.ObservedState.StartMode -eq 'Auto') 'TermService timeout is journaled as partial and leaves startup configuration unchanged'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $rdpTimeout.Manifest

Set-RemoteManagementScenario -FailJournalEvent 'MutationIntent'
$rdpIntentFault = Invoke-RemoteManagementScenario -Name 'RDP intent journal failure' -SkipWinRM -TeardownRDP
Assert-True ($rdpIntentFault.Run.Failed -eq 1 -and $rdpIntentFault.State.RDPRegistrySetCalls.Count -eq 0 -and
    $rdpIntentFault.State.TermServiceStopCalls -eq 0 -and $rdpIntentFault.Manifest.Ownership.Status -eq 'Uncertain') 'failed RDP intent journaling prevents registry and service mutations'

Set-RemoteManagementScenario -FailRDPRegistryName 'UserAuthentication' -FailJournalEvent 'MutationPartial'
$rdpPartialJournalFault = Invoke-RemoteManagementScenario -Name 'RDP partial journal failure' -SkipWinRM -TeardownRDP
Assert-True ($rdpPartialJournalFault.Run.Failed -eq 1 -and $rdpPartialJournalFault.State.RDPRegistryValues.fDenyTSConnections.Value -eq 1 -and
    $rdpPartialJournalFault.State.RDPRegistryValues.UserAuthentication.Status -eq 'Absent' -and
    $rdpPartialJournalFault.State.TermServiceStopCalls -eq 0 -and $rdpPartialJournalFault.Manifest.Ownership.Status -eq 'Uncertain') 'failed partial-outcome journaling halts remaining RDP actions and marks the session uncertain'

$directServiceCatalog = & $module {
    Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management' |
        Where-Object EntryId -in @('Service.RemoteRegistry', 'Service.sshd', 'ServicePolicy.RemoteRegistry', 'ServicePolicy.sshd')
}
Assert-True (@($directServiceCatalog | Where-Object { $_.EntryId -eq 'Service.RemoteRegistry' -and $_.Type -eq 'DirectServiceConfiguration' -and $_.Store -eq 'ServiceControlManager' }).Count -eq 1 -and
    @($directServiceCatalog | Where-Object { $_.EntryId -eq 'Service.sshd' -and $_.Type -eq 'DirectServiceConfiguration' -and $_.Channel -eq 'SSH' }).Count -eq 1 -and
    @($directServiceCatalog | Where-Object { $_.EntryId -like 'ServicePolicy.*' -and $_.Type -eq 'SystemServicePolicy' -and $_.Store -eq 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' }).Count -eq 2) 'direct SCM actions have identities and stores distinct from stored System Services policy'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -RemoteRegistryDelayedAutoStart:$true `
    -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' -SshdDelayedAutoStart:$true
$remoteRegistryOnly = Invoke-RemoteManagementScenario -Name 'RemoteRegistry selected SSH preserved' -SkipWinRM -SkipFirewallRules
$remoteRegistryIntent = @($remoteRegistryOnly.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.RemoteRegistry' })[0]
$remoteRegistryOutcome = @($remoteRegistryOnly.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'Service.RemoteRegistry' })[0]
Assert-True ($remoteRegistryOnly.Run.Failed -eq 0 -and $remoteRegistryOnly.State.RemoteRegistryStopCalls -eq 1 -and
    $remoteRegistryOnly.State.RemoteRegistryWaitCalls[0].TimeoutSeconds -eq 30 -and
    $remoteRegistryOnly.State.RemoteRegistrySetServiceCalls.Count -eq 1 -and
    $remoteRegistryOnly.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $remoteRegistryOnly.State.SshdStopCalls -eq 0 -and $remoteRegistryOnly.State.SshdSetServiceCalls.Count -eq 0 -and
    $remoteRegistryOnly.State.SshdRuntimeState -eq 'Running' -and $remoteRegistryOnly.State.SshdStartMode -eq 'Auto' -and
    @($remoteRegistryOnly.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.sshd' }).Count -eq 0) (
        'RemoteRegistry always runs while -SkipSSH preserves the selected OpenSSH service and its startup settings: ' +
        (ConvertTo-Json -InputObject ([pscustomobject]@{
            Run = $remoteRegistryOnly.Run
            RemoteRegistry = [pscustomobject]@{ StopCalls = $remoteRegistryOnly.State.RemoteRegistryStopCalls; WaitCalls = $remoteRegistryOnly.State.RemoteRegistryWaitCalls; SetCalls = $remoteRegistryOnly.State.RemoteRegistrySetServiceCalls; Runtime = $remoteRegistryOnly.State.RemoteRegistryRuntimeState; Startup = $remoteRegistryOnly.State.RemoteRegistryStartMode }
            Sshd = [pscustomobject]@{ StopCalls = $remoteRegistryOnly.State.SshdStopCalls; SetCalls = $remoteRegistryOnly.State.SshdSetServiceCalls; Runtime = $remoteRegistryOnly.State.SshdRuntimeState; Startup = $remoteRegistryOnly.State.SshdStartMode }
            ServiceJournal = @($remoteRegistryOnly.Journal | Where-Object { $_.EntryId -like 'Service.*' } | Select-Object Event, EntryId, Error, ObservedState)
        }) -Compress -Depth 8))
Assert-True ($remoteRegistryIntent.Entry.Type -eq 'DirectServiceConfiguration' -and
    $remoteRegistryIntent.Entry.Identity -eq 'Service:RemoteRegistry' -and
    $remoteRegistryIntent.Entry.Store -eq 'ServiceControlManager' -and
    $remoteRegistryIntent.ImmediatePriorState.DelayedAutoStart.Present -and
    $remoteRegistryIntent.ImmediatePriorState.DelayedAutoStart.Value -eq 1 -and
    $remoteRegistryIntent.IntendedState.DelayedAutoStartAction -eq 'Preserve' -and
    $remoteRegistryOutcome.ObservedState.DelayedAutoStart.Value -eq 1) 'RemoteRegistry intent and result retain exact service identity, delayed-start state, and intended preservation'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $remoteRegistryOnly.Manifest

Set-RemoteManagementScenario -RemoteRegistryExists:$false -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto'
$sshOnly = Invoke-RemoteManagementScenario -Name 'RemoteRegistry absent SSH selected' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
$sshIntent = @($sshOnly.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.sshd' })[0]
Assert-True ($sshOnly.Run.Failed -eq 0 -and $sshOnly.State.RemoteRegistryStopCalls -eq 0 -and $sshOnly.State.RemoteRegistrySetServiceCalls.Count -eq 0 -and
    @($sshOnly.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.RemoteRegistry' }).Count -eq 0 -and
    $sshOnly.State.SshdStopCalls -eq 1 -and $sshOnly.State.SshdSetServiceCalls.Count -eq 1 -and
    $sshOnly.State.SshdRuntimeState -eq 'Stopped' -and $sshOnly.State.SshdStartMode -eq 'Disabled' -and
    $sshIntent.ImmediatePriorState.DelayedAutoStart.Present -and $sshIntent.ImmediatePriorState.DelayedAutoStart.Value -eq 1) 'an absent RemoteRegistry is skipped while selected sshd teardown captures delayed startup'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $sshOnly.Manifest

Set-RemoteManagementScenario -RemoteRegistryState 'Stopped' -RemoteRegistryStartMode 'Disabled' -SshdExists:$false
$sshAbsent = Invoke-RemoteManagementScenario -Name 'both direct services absent or already disabled' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
Assert-True ($sshAbsent.Run.Failed -eq 0 -and $sshAbsent.State.RemoteRegistryStopCalls -eq 0 -and
    $sshAbsent.State.RemoteRegistrySetServiceCalls.Count -eq 0 -and $sshAbsent.State.SshdStopCalls -eq 0 -and
    $sshAbsent.State.SshdSetServiceCalls.Count -eq 0 -and
    @($sshAbsent.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -in @('Service.RemoteRegistry', 'Service.sshd') }).Count -eq 0) 'an absent sshd and already disabled RemoteRegistry require no service mutation records'

Set-RemoteManagementScenario -RemoteRegistryState 'Stopped' -RemoteRegistryStartMode 'Disabled' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -ServiceSetterFailureName 'sshd'
$sshSetterFailure = Invoke-RemoteManagementScenario -Name 'sshd setter failure' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
$sshPartial = @($sshSetterFailure.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.sshd' })[0]
Assert-True ($sshSetterFailure.Run.Failed -eq 1 -and $sshSetterFailure.State.RemoteRegistryStopCalls -eq 0 -and
    $sshSetterFailure.State.SshdStopCalls -eq 1 -and $sshSetterFailure.State.SshdRuntimeState -eq 'Stopped' -and
    $sshSetterFailure.State.SshdStartMode -eq 'Auto' -and $sshPartial.ObservedState.DisableStatus -eq 'Failed') 'an sshd setter failure leaves its startup mode unchanged and records a partial direct-service outcome'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $sshSetterFailure.Manifest

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto'
$changedPriorService = Invoke-RemoteManagementScenario -Name 'RemoteRegistry changed after backup' -SkipWinRM -SkipFirewallRules `
    -PreserveSSH:$false -ChangePriorServiceName 'RemoteRegistry'
Assert-True ($changedPriorService.Run.Failed -eq 1 -and $changedPriorService.State.RemoteRegistryRuntimeState -eq 'Stopped' -and
    $changedPriorService.State.RemoteRegistryStartMode -eq 'Auto' -and $changedPriorService.State.RemoteRegistrySetServiceCalls.Count -eq 0 -and
    @($changedPriorService.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.RemoteRegistry' }).Count -eq 0 -and
    $changedPriorService.State.SshdStopCalls -eq 1 -and $changedPriorService.State.SshdSetServiceCalls.Count -eq 1) 'a service changed since the captured inventory is not mutated and the independent SSH action still runs'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $changedPriorService.Manifest

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -ServiceSetterFailureName 'RemoteRegistry'
$directServiceSetterFailure = Invoke-RemoteManagementScenario -Name 'RemoteRegistry setter failure SSH continues' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
$remoteRegistryPartial = @($directServiceSetterFailure.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.RemoteRegistry' })[0]
Assert-True ($directServiceSetterFailure.Run.Failed -eq 1 -and $directServiceSetterFailure.State.RemoteRegistryRuntimeState -eq 'Stopped' -and
    $directServiceSetterFailure.State.RemoteRegistryStartMode -eq 'Auto' -and $directServiceSetterFailure.State.RemoteRegistrySetServiceCalls.Count -eq 1 -and
    $remoteRegistryPartial.ObservedState.DisableStatus -eq 'Failed' -and $remoteRegistryPartial.ObservedState.Outcome -eq 'Failed' -and
    $directServiceSetterFailure.State.SshdRuntimeState -eq 'Stopped' -and $directServiceSetterFailure.State.SshdStartMode -eq 'Disabled') 'a direct service setter failure is journaled as partial without suppressing independent sshd teardown'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $directServiceSetterFailure.Manifest

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -ServiceStopTimeoutName 'RemoteRegistry'
$directServiceTimeout = Invoke-RemoteManagementScenario -Name 'RemoteRegistry timeout SSH continues' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
$remoteRegistryTimeout = @($directServiceTimeout.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'Service.RemoteRegistry' })[0]
Assert-True ($directServiceTimeout.Run.Failed -eq 1 -and $directServiceTimeout.State.RemoteRegistryStopCalls -eq 1 -and
    $directServiceTimeout.State.RemoteRegistryWaitCalls[0].TimeoutSeconds -eq 30 -and
    $directServiceTimeout.State.RemoteRegistrySetServiceCalls.Count -eq 0 -and
    $remoteRegistryTimeout.ObservedState.StopStatus -eq 'TimedOut' -and $remoteRegistryTimeout.ObservedState.DisableStatus -eq 'NotAttempted' -and
    $directServiceTimeout.State.SshdRuntimeState -eq 'Stopped' -and $directServiceTimeout.State.SshdStartMode -eq 'Disabled') 'a bounded RemoteRegistry stop timeout is partial and allows independent sshd teardown'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $directServiceTimeout.Manifest

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -FailJournalEvent 'MutationIntent'
$directServiceIntentFault = Invoke-RemoteManagementScenario -Name 'RemoteRegistry intent journal fault' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
Assert-True ($directServiceIntentFault.Run.Failed -eq 1 -and $directServiceIntentFault.State.RemoteRegistryRuntimeState -eq 'Running' -and
    $directServiceIntentFault.State.RemoteRegistrySetServiceCalls.Count -eq 0 -and $directServiceIntentFault.State.SshdStopCalls -eq 0 -and
    @($directServiceIntentFault.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'Service.sshd' }).Count -eq 0 -and
    $directServiceIntentFault.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable direct-service intent prevents both the target mutation and every later service action'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -FailJournalEvent 'MutationCompleted'
$directServiceOutcomeFault = Invoke-RemoteManagementScenario -Name 'RemoteRegistry completion journal fault' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
Assert-True ($directServiceOutcomeFault.Run.Failed -eq 1 -and $directServiceOutcomeFault.State.RemoteRegistryRuntimeState -eq 'Stopped' -and
    $directServiceOutcomeFault.State.RemoteRegistryStartMode -eq 'Disabled' -and $directServiceOutcomeFault.State.SshdStopCalls -eq 0 -and
    @($directServiceOutcomeFault.Journal | Where-Object { $_.Event -eq 'MutationUncertain' -and $_.EntryId -eq 'Service.RemoteRegistry' }).Count -eq 1 -and
    $directServiceOutcomeFault.Manifest.Ownership.Status -eq 'Uncertain') 'a failed direct-service completion record stops later service mutation and leaves the run uncertain'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' -SshdExists:$true -SshdState 'Running' -SshdStartMode 'Auto' `
    -ServiceSetterFailureName 'RemoteRegistry' -FailJournalEvent 'MutationPartial'
$directServicePartialFault = Invoke-RemoteManagementScenario -Name 'RemoteRegistry partial journal fault' -SkipWinRM -SkipFirewallRules -PreserveSSH:$false
Assert-True ($directServicePartialFault.Run.Failed -eq 1 -and $directServicePartialFault.State.RemoteRegistryRuntimeState -eq 'Stopped' -and
    $directServicePartialFault.State.RemoteRegistryStartMode -eq 'Auto' -and $directServicePartialFault.State.SshdStopCalls -eq 0 -and
    $directServicePartialFault.Manifest.Ownership.Status -eq 'Uncertain') 'a failed direct-service partial record prevents later SSH mutation'
}

if (-not $RemoteFirewallJournalOnly) {
$duplicateWinrmLocalA = New-FirewallRuleFixture -Name 'Shared-WinRM' -InstanceID 'winrm-local-a' -Store 'localhost' -Enabled $true
$duplicateWinrmLocalA.DisplayName = 'Windows Remote Management HTTP-In'
$duplicateWinrmLocalB = New-FirewallRuleFixture -Name 'Shared-WinRM' -InstanceID 'winrm-local-b' -Store 'localhost' -Enabled $false
$duplicateWinrmLocalB.DisplayName = 'WinRM HTTPS-In'
$duplicateWinrmPersistent = New-FirewallRuleFixture -Name 'Shared-WinRM' -InstanceID 'winrm-persistent-a' -Store 'PersistentStore' -Enabled $true
$duplicateWinrmPersistent.DisplayName = 'Windows Remote Management (HTTPS-In)'
$localizedRdpLocal = New-FirewallRuleFixture -Name 'RDP-Localized-Local' -InstanceID 'rdp-local-a' -Store 'localhost' -Enabled $true -Group '@FirewallAPI.dll,-28752'
$localizedRdpLocal.DisplayName = 'Bureau a distance (TCP-In)'
$localizedRdpPersistent = New-FirewallRuleFixture -Name 'RDP-Localized-Persistent' -InstanceID 'rdp-persistent-a' -Store 'PersistentStore' -Enabled $false -Group '@FirewallAPI.dll,-28752'
$localizedRdpPersistent.DisplayName = 'Localized remote access rule'
$rdpFallbackSuppressed = New-FirewallRuleFixture -Name 'RDP-Fallback-Suppressed' -InstanceID 'rdp-fallback-a' -Store 'localhost' -Enabled $true
$rdpFallbackSuppressed.DisplayName = 'Remote Desktop fallback candidate'
$sshInstalledRule = New-FirewallRuleFixture -Name 'OpenSSH-Server-In-TCP' -InstanceID 'ssh-local-a' -Store 'localhost' -Enabled $true
$sshInstalledRule.DisplayName = 'OpenSSH SSH Server (sshd)'
$unrelatedRule = New-FirewallRuleFixture -Name 'Unrelated-FileShare' -InstanceID 'unrelated-local-a' -Store 'localhost' -Enabled $true
$unrelatedRule.DisplayName = 'File and Printer Sharing'
Set-RemoteManagementScenario -SshdExists:$true -LocalFirewallRules @(
    $duplicateWinrmLocalA, $duplicateWinrmLocalB, $localizedRdpLocal, $rdpFallbackSuppressed, $sshInstalledRule, $unrelatedRule
) -PersistentFirewallRules @($duplicateWinrmPersistent, $localizedRdpPersistent)
$exactFirewallCleanup = Invoke-RemoteManagementScenario -Name 'exact remote firewall instances and localized RDP' -TeardownRDP -PreserveSSH:$false
$exactFirewallIntents = @($exactFirewallCleanup.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -like 'Firewall.RemoteManagement.*' })
$exactFirewallRemovals = @($exactFirewallCleanup.FirewallMutationCalls | Where-Object Kind -eq 'RemoveRule')
$remainingExactRules = @($exactFirewallCleanup.FirewallStores.localhost.Rules) + @($exactFirewallCleanup.FirewallStores.PersistentStore.Rules)
Assert-True ($exactFirewallCleanup.Run.Failed -eq 0 -and $exactFirewallRemovals.Count -eq 6 -and $exactFirewallIntents.Count -eq 6 -and
    @($exactFirewallRemovals | Where-Object { $_.Selector -ne 'InputObject' }).Count -eq 0 -and
    @($exactFirewallRemovals | Where-Object { $_.Name -eq 'Shared-WinRM' -and $_.PolicyStore -eq 'localhost' }).Count -eq 2 -and
    @($exactFirewallRemovals | Where-Object { $_.Name -eq 'Shared-WinRM' -and $_.PolicyStore -eq 'PersistentStore' }).Count -eq 1 -and
    @($remainingExactRules | Where-Object InstanceID -in @('rdp-fallback-a', 'unrelated-local-a')).Count -eq 2 -and
    @($exactFirewallIntents | Where-Object { $_.IntendedState.Action -ne 'Remove' -or $_.IntendedState.PolicyStore -notin @('localhost', 'PersistentStore') }).Count -eq 0) 'remote cleanup removes only selected exact instances from both stores, includes disabled rules, respects localized RDP grouping, and preserves unrelated/fallback rules'
Assert-True ($exactFirewallCleanup.StatusWritesUseRunState -and
    @($exactFirewallCleanup.StatusWrites | Where-Object { $_.Message -match 'Removed exact firewall rule' -and [object]::ReferenceEquals($_.State, $exactFirewallCleanup.RunState) }).Count -eq 6) 'every exact remote firewall cleanup log is written to the component run State'
foreach ($firewallIntent in $exactFirewallIntents) {
    $filterNames = @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')
    Assert-True ($filterNames.Where({ $null -eq $firewallIntent.ImmediatePriorState.Observed.PSObject.Properties[$_] }).Count -eq 0 -and
        $firewallIntent.PriorStateReferences.Count -eq 2 -and
        $firewallIntent.PriorStateReferences[0].StoredRule.PortFilter.Count -gt 0 -and
        $firewallIntent.PriorStateReferences[1].StoredRule.SecurityFilter.Count -gt 0 -and
        $firewallIntent.ImmediatePriorState.Name -eq $firewallIntent.IntendedState.Name -and
        $firewallIntent.ImmediatePriorState.InstanceID -eq $firewallIntent.IntendedState.InstanceID) 'each exact firewall intent retains all filter sets, preparation and stage references, and immediate identity'
}
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $exactFirewallCleanup.Manifest

$rdpFallbackRule = New-FirewallRuleFixture -Name 'RDP-Fallback-Only' -InstanceID 'rdp-fallback-only' -Store 'PersistentStore' -Enabled $true
$rdpFallbackRule.DisplayName = 'Remote Desktop - fallback'
Set-RemoteManagementScenario -LocalFirewallRules @() -PersistentFirewallRules @($rdpFallbackRule)
$rdpFallbackCleanup = Invoke-RemoteManagementScenario -Name 'RDP display-name fallback' -SkipWinRM -TeardownRDP
Assert-True ($rdpFallbackCleanup.Run.Failed -eq 0 -and $rdpFallbackCleanup.FirewallMutationCalls.Count -eq 1 -and
    $rdpFallbackCleanup.FirewallMutationCalls[0].Name -eq 'RDP-Fallback-Only' -and
    $rdpFallbackCleanup.FirewallMutationCalls[0].PolicyStore -eq 'PersistentStore' -and
    $rdpFallbackCleanup.FirewallStores.PersistentStore.Rules.Count -eq 0) 'RDP display-name fallback removes a selected exact rule only when no localized group match exists'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $rdpFallbackCleanup.Manifest

$absentSshRule = New-FirewallRuleFixture -Name 'OpenSSH-Server-In-TCP' -InstanceID 'ssh-without-service' -Store 'localhost' -Enabled $true
$absentSshRule.DisplayName = 'OpenSSH SSH Server'
Set-RemoteManagementScenario -SshdExists:$false -LocalFirewallRules @($absentSshRule)
$absentSshFirewall = Invoke-RemoteManagementScenario -Name 'SSH firewall rule without sshd service' -SkipWinRM -PreserveSSH:$false
Assert-True ($absentSshFirewall.Run.Failed -eq 0 -and $absentSshFirewall.FirewallMutationCalls.Count -eq 0 -and
    @($absentSshFirewall.FirewallStores.localhost.Rules | Where-Object InstanceID -eq 'ssh-without-service').Count -eq 1 -and
    @($absentSshFirewall.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -like 'Firewall.RemoteManagement.SSH.*' }).Count -eq 0) 'SSH firewall matching is disabled when sshd is absent'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $absentSshFirewall.Manifest

$preservedWinrmRule = New-FirewallRuleFixture -Name 'WinRM-Preserved' -InstanceID 'winrm-preserved-a' -Store 'localhost' -Enabled $true
$preservedWinrmRule.DisplayName = 'WinRM HTTPS-In'
$preservedRdpRule = New-FirewallRuleFixture -Name 'RDP-Preserved' -InstanceID 'rdp-preserved-a' -Store 'PersistentStore' -Enabled $true -Group '@FirewallAPI.dll,-28752'
$preservedSshRule = New-FirewallRuleFixture -Name 'SSH-Preserved' -InstanceID 'ssh-preserved-a' -Store 'localhost' -Enabled $true
$preservedSshRule.DisplayName = 'OpenSSH SSH Server'
Set-RemoteManagementScenario -SshdExists:$true -LocalFirewallRules @($preservedWinrmRule, $preservedSshRule) -PersistentFirewallRules @($preservedRdpRule)
$preservedRemoteRules = Invoke-RemoteManagementScenario -Name 'preserved remote channels retain firewall rules' -SkipWinRM -SkipFirewallRules
Assert-True ($preservedRemoteRules.Run.Failed -eq 0 -and $preservedRemoteRules.FirewallMutationCalls.Count -eq 0 -and
    $preservedRemoteRules.FirewallStores.localhost.Rules.Count -eq 2 -and $preservedRemoteRules.FirewallStores.PersistentStore.Rules.Count -eq 1) 'preserved WinRM/RDP/SSH channels retain their rules and produce zero firewall mutations'

$skipFirewallRule = New-FirewallRuleFixture -Name 'WinRM-Skip-Firewall' -InstanceID 'winrm-skip-firewall' -Store 'localhost' -Enabled $true
$skipFirewallRule.DisplayName = 'WinRM HTTP-In'
Set-RemoteManagementScenario -LocalFirewallRules @($skipFirewallRule)
$skipRulesPrepared = Invoke-RemoteManagementScenario -Name 'SkipFirewallRules after firewall preparation' -SkipFirewallRules -FirewallPrepared
Assert-True ($skipRulesPrepared.Run.Failed -eq 0 -and $skipRulesPrepared.Manifest.Selection.FirewallChangesSelected -and
    $skipRulesPrepared.FirewallMutationCalls.Count -eq 0 -and $skipRulesPrepared.FirewallStores.localhost.Rules.Count -eq 1) 'SkipFirewallRules prevents all firewall mutations even when firewall changes were prepared'

Set-RemoteManagementScenario -LocalFirewallRules @($skipFirewallRule)
$skipFirewallPrepared = Invoke-RemoteManagementScenario -Name 'SkipFirewall after firewall preparation' -SkipFirewall -FirewallPrepared
Assert-True ($skipFirewallPrepared.Run.Failed -eq 0 -and $skipFirewallPrepared.Manifest.Selection.FirewallChangesSelected -and
    $skipFirewallPrepared.FirewallMutationCalls.Count -eq 0 -and $skipFirewallPrepared.FirewallStores.localhost.Rules.Count -eq 1) 'SkipFirewall prevents all firewall mutations even when firewall changes were prepared'

Set-RemoteManagementScenario -LocalFirewallRules @()
$noRemoteRules = Invoke-RemoteManagementScenario -Name 'no selected remote firewall rules'
Assert-True ($noRemoteRules.Run.Failed -eq 0 -and $noRemoteRules.FirewallMutationCalls.Count -eq 0 -and
    @($noRemoteRules.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -like 'Firewall.RemoteManagement.*' }).Count -eq 0 -and
    @($noRemoteRules.Manifest.Artifacts | Where-Object { $_.Name -like 'FirewallCleanupStageInventory:*' }).Count -eq 1) 'empty remote firewall stores are durably observed without fabricated cleanup mutations'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $noRemoteRules.Manifest

$nativeFailureRule = New-FirewallRuleFixture -Name 'WinRM-Native-Failure' -InstanceID 'winrm-native-failure' -Store 'localhost' -Enabled $true
$nativeFailureRule.DisplayName = 'WinRM HTTP-In'
Set-RemoteManagementScenario -LocalFirewallRules @($nativeFailureRule) -FailFirewallMutation 'RemoveRule:WinRM-Native-Failure'
$nativeFirewallFailure = Invoke-RemoteManagementScenario -Name 'native remote firewall removal failure'
$nativeFirewallPartial = @($nativeFirewallFailure.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -like 'Firewall.RemoteManagement.WinRM.*' })[0]
Assert-True ($nativeFirewallFailure.Run.Failed -eq 1 -and $nativeFirewallFailure.FirewallMutationCalls.Count -eq 1 -and
    $nativeFirewallFailure.FirewallStores.localhost.Rules.Count -eq 1 -and
    $nativeFirewallPartial.ObservedState.Outcome -eq 'StillPresent' -and $nativeFirewallPartial.ObservedState.Status -eq 'Captured') 'native firewall removal failure records a complete still-present partial outcome'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $nativeFirewallFailure.Manifest
$malformedFirewallReplayRejected = & $module {
    param($Manifest, $MutationId)
    $journalPath = Get-LocalGpoOwnershipJournalPath -Manifest $Manifest
    $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest)
    $target = @($records | Where-Object { $_.Event -eq 'MutationPartial' -and $_.MutationId -eq $MutationId })
    if ($target.Count -ne 1 -or $null -eq $target[0].ObservedState.Observed.Rule) {
        throw 'The partial firewall fixture has no unique captured rule outcome to tamper.'
    }
    $target[0].ObservedState.Observed.Rule.PSObject.Properties['Name'].Value = 'Different-Rule-Instance'
    $lines = @($records | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 20 })
    Write-LocalGpoDurableText -Path $journalPath -Text (($lines -join [Environment]::NewLine) + [Environment]::NewLine) -Replace
    try {
        Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null
        return $false
    } catch {
        return $true
    }
} $nativeFirewallFailure.Manifest $nativeFirewallPartial.MutationId
Assert-True $malformedFirewallReplayRejected 'journal replay rejects a partial firewall outcome whose nested rule identity differs from its exact selected instance'

$changedFirewallRule = New-FirewallRuleFixture -Name 'WinRM-Changed-After-Stage' -InstanceID 'winrm-changed-after-stage' -Store 'localhost' -Enabled $true
$changedFirewallRule.DisplayName = 'WinRM HTTP-In'
Set-RemoteManagementScenario -LocalFirewallRules @($changedFirewallRule) -ChangeFirewallRuleAfterStage 'localhost|WinRM-Changed-After-Stage|winrm-changed-after-stage'
$changedFirewall = Invoke-RemoteManagementScenario -Name 'remote firewall changed after stage'
Assert-True ($changedFirewall.Run.Failed -eq 1 -and $changedFirewall.FirewallMutationCalls.Count -eq 0 -and
    @($changedFirewall.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -like 'Firewall.RemoteManagement.*' }).Count -eq 0 -and
    $changedFirewall.FirewallStores.localhost.Rules.Count -eq 1 -and -not $changedFirewall.FirewallStores.localhost.Rules[0].Enabled) 'changed firewall state is refused before an exact removal intent or mutation'
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $changedFirewall.Manifest
}

$journalFailureRule = New-FirewallRuleFixture -Name 'WinRM-Journal-Failure' -InstanceID 'winrm-journal-failure' -Store 'localhost' -Enabled $true
$journalFailureRule.DisplayName = 'WinRM HTTP-In'
$journalFailureEntryId = & $module {
    param($Name, $InstanceId)
    $segment = ConvertTo-LocalGpoFirewallEntrySegment ("localhost|WinRM|$Name|$InstanceId")
    "Firewall.RemoteManagement.WinRM.localhost.$segment"
} 'WinRM-Journal-Failure' 'winrm-journal-failure'
Set-RemoteManagementScenario -LocalFirewallRules @($journalFailureRule) -FailFirewallJournalEvent 'MutationIntent' -FailFirewallJournalEntryId $journalFailureEntryId
$intentJournalFailure = Invoke-RemoteManagementScenario -Name 'remote firewall intent journal failure'
Assert-True ($intentJournalFailure.Run.Failed -eq 1 -and $intentJournalFailure.FirewallMutationCalls.Count -eq 0 -and
    $intentJournalFailure.FirewallStores.localhost.Rules.Count -eq 1 -and $intentJournalFailure.Manifest.Ownership.Status -eq 'Uncertain') 'firewall intent journal failure prevents the selected removal and faults the ownership session'

Set-RemoteManagementScenario -LocalFirewallRules @($journalFailureRule) -FailFirewallJournalEvent 'MutationCompleted' -FailFirewallJournalEntryId $journalFailureEntryId
$outcomeJournalFailure = Invoke-RemoteManagementScenario -Name 'remote firewall outcome journal failure'
$outcomeJournalFailureDiagnostic = ConvertTo-Json -InputObject ([pscustomobject]@{
    Failed = $outcomeJournalFailure.Run.Failed
    Warnings = $outcomeJournalFailure.Run.Warnings
    StatusWrites = $outcomeJournalFailure.State.RemoteStatusWrites
    FirewallMutationCalls = $outcomeJournalFailure.FirewallMutationCalls
    RemainingLocalRules = $outcomeJournalFailure.FirewallStores.localhost.Rules
    FirewallEntryIntents = @($outcomeJournalFailure.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'FirewallRule' } | Select-Object -ExpandProperty Entry)
    FirewallEntryTerminals = @($outcomeJournalFailure.Journal | Where-Object { $_.EntryId -eq $journalFailureEntryId -and $_.Event -like 'Mutation*' } | Select-Object Event, EntryId, Error)
    OwnershipStatus = $outcomeJournalFailure.Manifest.Ownership.Status
    InjectedFailureEntryId = [string]$outcomeJournalFailure.State.FirewallJournalFailEntryId
    ExpectedEntryId = $journalFailureEntryId
}) -Compress -Depth 6
Assert-True ($outcomeJournalFailure.Run.Failed -eq 1 -and $outcomeJournalFailure.FirewallMutationCalls.Count -eq 1 -and
    $outcomeJournalFailure.FirewallStores.localhost.Rules.Count -eq 0 -and
    @($outcomeJournalFailure.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq $journalFailureEntryId }).Count -eq 1 -and
    @($outcomeJournalFailure.Journal | Where-Object { $_.EntryId -eq $journalFailureEntryId -and $_.Event -eq 'MutationUncertain' }).Count -eq 1 -and
    @($outcomeJournalFailure.Journal | Where-Object { $_.EntryId -eq $journalFailureEntryId -and $_.Event -in @('MutationCompleted', 'MutationPartial', 'MutationFailed') }).Count -eq 0 -and
    $outcomeJournalFailure.Manifest.Ownership.Status -eq 'Uncertain') "firewall outcome journal failure records uncertainty after exact removal and faults later mutations: $outcomeJournalFailureDiagnostic"
& $module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest | Out-Null } $outcomeJournalFailure.Manifest
}

Set-RemoteManagementScenario -TelnetBaselineAbsent -TelnetRuntimeAbsent
$telnetAbsent = Invoke-RemoteManagementScenario -Name 'TelnetClient absent' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetAbsent.Run.Failed -eq 0 -and $telnetAbsent.State.TelnetDisableCalls.Count -eq 0 -and
    @($telnetAbsent.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' }).Count -eq 0) 'an absent TelnetClient feature is a confirmed no-op'

Set-RemoteManagementScenario
$telnetDisabled = Invoke-RemoteManagementScenario -Name 'TelnetClient disabled' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetDisabled.Run.Failed -eq 0 -and $telnetDisabled.State.TelnetDisableCalls.Count -eq 0 -and
    $telnetDisabled.State.TelnetRuntimeState -eq 'Disabled') 'an already disabled TelnetClient feature is left unchanged'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled'
$telnetEnabled = Invoke-RemoteManagementScenario -Name 'TelnetClient enabled' -SkipWinRM -SkipFirewallRules
$telnetIntent = @($telnetEnabled.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' })[0]
$telnetCompletion = @($telnetEnabled.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'TelnetClient.Feature' })[0]
Assert-True ($telnetEnabled.Run.Failed -eq 0 -and $telnetEnabled.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $telnetEnabled.State.TelnetRuntimeState -eq 'Disabled' -and $telnetEnabled.State.TelnetDisableCalls.Count -eq 1 -and
    $telnetEnabled.State.TelnetDisableCalls[0].FeatureName -ceq 'TelnetClient' -and
    $telnetEnabled.State.TelnetDisableCalls[0].NoRestart -and $telnetEnabled.State.TelnetRestartInitiations -eq 0) 'enabled TelnetClient is the exact only optional feature disabled and no restart is initiated'
Assert-True ($telnetEnabled.StatusWritesUseRunState -and
    @($telnetEnabled.StatusWrites | Where-Object { $_.Message -match 'TelnetClient disable state was verified' -and [object]::ReferenceEquals($_.State, $telnetEnabled.RunState) }).Count -eq 1) 'Telnet disable verification log is written to the component run State'
Assert-True ($telnetIntent.IntendedState.Action -eq 'Disable' -and $telnetIntent.IntendedState.FeatureName -ceq 'TelnetClient' -and
    $telnetIntent.IntendedState.DesiredState -eq 'Disabled' -and $telnetIntent.IntendedState.RestartPolicy -eq 'NoRestart' -and
    $telnetIntent.ImmediatePriorState.State -eq 'Enabled' -and $telnetIntent.PriorStateReferences[0].StoredOptionalFeature.State -eq 'Enabled' -and
    $telnetIntent.PriorStateReferences[0].RecoveryMode -eq 'NotRestorable' -and
    -not [string]::IsNullOrWhiteSpace([string]$telnetIntent.PriorStateReferences[0].RecoveryLimitation)) 'Telnet intent records fixed disable intent, captured and immediate prior state, and an explicit recovery limit'
Assert-True ($telnetCompletion.ObservedState.State -eq 'Disabled' -and $telnetCompletion.ObservedState.RestartRequired -eq $false -and
    $telnetCompletion.ObservedState.RestartInitiated -eq $false -and $telnetCompletion.ObservedState.DisableStatus -eq 'Succeeded') 'Telnet outcome records the observed feature and restart requirement'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled' -TelnetDisablePending
$telnetRestartPending = Invoke-RemoteManagementScenario -Name 'TelnetClient restart pending' -SkipWinRM -SkipFirewallRules
$telnetPendingOutcome = @($telnetRestartPending.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -eq 'TelnetClient.Feature' })[0]
Assert-True ($telnetRestartPending.Run.Failed -eq 0 -and $telnetPendingOutcome.ObservedState.State -eq 'DisablePending' -and
    $telnetPendingOutcome.ObservedState.RestartRequired -and -not $telnetPendingOutcome.ObservedState.RestartInitiated -and
    $telnetRestartPending.State.TelnetRestartInitiations -eq 0) 'a verified DisablePending result records the required restart without initiating one'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineUnavailable -TelnetRuntimeState 'Enabled'
$telnetStageRecovery = Invoke-RemoteManagementScenario -Name 'TelnetClient staged prior state' -SkipWinRM -SkipFirewallRules
$stageArtifact = @($telnetStageRecovery.Manifest.Artifacts | Where-Object Name -like 'OptionalFeatureStageInventory:*')[0]
$stageInventory = Get-Content -LiteralPath (Join-Path $telnetStageRecovery.Manifest.BackupPath $stageArtifact.RelativePath) -Raw | ConvertFrom-Json
$baselineFeatureInventory = Get-Content -LiteralPath (Join-Path $telnetStageRecovery.Manifest.BackupPath 'Inventories/optional-features.json') -Raw | ConvertFrom-Json
$stageTelnetIntent = @($telnetStageRecovery.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' })[0]
Assert-True ($baselineFeatureInventory.Features[0].Status -eq 'Unavailable' -and $stageArtifact.Status -eq 'Captured' -and
    $stageInventory.Feature.State -eq 'Enabled' -and $stageTelnetIntent.PriorStateReferences[0].ArtifactName -eq $stageArtifact.Name -and
    $stageTelnetIntent.PriorStateReferences[0].SHA256 -eq $stageArtifact.SHA256 -and
    (Get-FileHash -LiteralPath (Join-Path $telnetStageRecovery.Manifest.BackupPath $stageArtifact.RelativePath) -Algorithm SHA256).Hash -eq $stageArtifact.SHA256 -and
    $telnetStageRecovery.State.TelnetRuntimeState -eq 'Disabled' -and $telnetStageRecovery.Run.Failed -eq 0) 'unavailable baseline evidence is retained and supplemented by a hash-validated stage capture before Telnet disable'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled' -TelnetChangeAfterQuery 1 -TelnetChangeToState 'Disabled'
$telnetChangedState = Invoke-RemoteManagementScenario -Name 'TelnetClient changed since backup' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetChangedState.Run.Failed -eq 1 -and $telnetChangedState.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $telnetChangedState.State.TelnetDisableCalls.Count -eq 0 -and
    @($telnetChangedState.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' }).Count -eq 0) 'a changed TelnetClient state blocks mutation while independent RemoteRegistry teardown completes'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled' -TelnetQueryFailure
$telnetAccessError = Invoke-RemoteManagementScenario -Name 'TelnetClient access error' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetAccessError.Run.Failed -eq 1 -and $telnetAccessError.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $telnetAccessError.State.TelnetDisableCalls.Count -eq 0 -and
    @($telnetAccessError.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' }).Count -eq 0) 'Telnet feature access errors prevent mutation without suppressing independent service teardown'

Set-RemoteManagementScenario -RemoteRegistryState 'Running' -RemoteRegistryStartMode 'Auto' `
    -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled' -TelnetDisableFailure
$telnetNativeFailure = Invoke-RemoteManagementScenario -Name 'TelnetClient native failure' -SkipWinRM -SkipFirewallRules
$telnetNativePartial = @($telnetNativeFailure.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -eq 'TelnetClient.Feature' })[0]
Assert-True ($telnetNativeFailure.Run.Failed -eq 1 -and $telnetNativeFailure.State.RemoteRegistryStartMode -eq 'Disabled' -and
    $telnetNativeFailure.State.TelnetDisableCalls.Count -eq 1 -and $telnetNativeFailure.State.TelnetRuntimeState -eq 'Enabled' -and
    $telnetNativePartial.ObservedState.DisableStatus -eq 'Failed' -and $telnetNativePartial.ObservedState.State -eq 'Enabled' -and
    $telnetNativeFailure.State.TelnetRestartInitiations -eq 0) 'ordinary native feature failure records partial state and leaves independent teardown intact'

Set-RemoteManagementScenario -FailJournalEvent 'MutationIntent' -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled'
$telnetIntentJournalFailure = Invoke-RemoteManagementScenario -Name 'TelnetClient intent journal failure' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetIntentJournalFailure.Run.Failed -eq 1 -and $telnetIntentJournalFailure.State.TelnetDisableCalls.Count -eq 0 -and
    $telnetIntentJournalFailure.Manifest.Ownership.Status -eq 'Uncertain' -and
    @($telnetIntentJournalFailure.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.EntryId -eq 'TelnetClient.Feature' }).Count -eq 0) 'a Telnet intent-journal failure blocks the native feature mutation'

Set-RemoteManagementScenario -FailJournalEvent 'MutationCompleted' -TelnetBaselineState 'Enabled' -TelnetRuntimeState 'Enabled'
$telnetOutcomeJournalFailure = Invoke-RemoteManagementScenario -Name 'TelnetClient outcome journal failure' -SkipWinRM -SkipFirewallRules
Assert-True ($telnetOutcomeJournalFailure.Run.Failed -eq 1 -and $telnetOutcomeJournalFailure.State.TelnetRuntimeState -eq 'Disabled' -and
    $telnetOutcomeJournalFailure.State.TelnetRestartInitiations -eq 0 -and
    @($telnetOutcomeJournalFailure.Journal | Where-Object { $_.Event -eq 'MutationUncertain' -and $_.EntryId -eq 'TelnetClient.Feature' }).Count -eq 1 -and
    $telnetOutcomeJournalFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a Telnet completion-journal failure preserves uncertainty after the no-restart feature change'
