#Requires -Version 5.1

[CmdletBinding()]
param([switch]$DependencyOnly, [string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoRegistryRecovery-' + [guid]::NewGuid().ToString('N'))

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

function Clear-AggregateRecoveryProgress {
    $path = Join-Path $temporaryRoot 'owned-state-recovery.json'
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}

function New-RecoveryFixture {
    param(
        [string]$Scenario = 'Success',
        [bool]$PriorDefinitionPresent = $true,
        [bool]$PriorLivePresent = $true
    )

    $targetPath = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $targetName = 'SMB1'
    $mutationId = [guid]::NewGuid().ToString('N')
    $priorDefinition = [pscustomobject]@{
        Path = $targetPath; Name = $targetName; Present = $PriorDefinitionPresent
        Type = if ($PriorDefinitionPresent) { 'DWord' } else { $null }
        Value = if ($PriorDefinitionPresent) { [uint32]1 } else { $null }
        Status = if ($PriorDefinitionPresent) { 'Captured' } else { 'Absent' }
    }
    $priorLiveValue = [pscustomobject]@{
        Path = 'HKLM:\' + $targetPath; Name = $targetName; KeyPresent = $true; Present = $PriorLivePresent
        Type = if ($PriorLivePresent) { 'DWord' } else { $null }
        Value = if ($PriorLivePresent) { [uint32]7 } else { $null }
        Status = if ($PriorLivePresent) { 'Captured' } else { 'Absent' }
    }
    $intended = [pscustomobject]@{ Present = $true; Type = 'DWord'; Value = [uint32]0 }
    $intendedLive = [pscustomobject]@{
        Path = 'HKLM:\' + $targetPath; Name = $targetName; KeyPresent = $true; Present = $true
        Type = 'DWord'; Value = [uint32]0; Status = 'Captured'
    }
    $entry = [pscustomobject]@{ EntryId = 'SMB.SMB1'; Type = 'MachineRegistryPolValue' }
    $intent = [pscustomobject]@{
        MutationId = $mutationId; MutationSchemaVersion = '1.1.0'; Entry = $entry
        PriorStateReferences = @(
            [pscustomobject]@{ StoredDefinition = $priorDefinition },
            [pscustomobject]@{ StoredValue = $priorLiveValue }
        )
        IntendedState = $intended
    }
    $terminal = [pscustomobject]@{
        Event = 'MutationCompleted'
        ObservedState = [pscustomobject]@{
            Definition = [pscustomobject]@{ Path = $targetPath; Name = $targetName; Present = $true; Type = 'DWord'; Value = [uint32]0; Status = 'Captured' }
            LiveValue = $intendedLive
            Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; RefreshStatus = 'Succeeded' }
        }
    }
    $mutationState = [pscustomobject]@{ Intent = $intent; Terminal = $terminal }
    $mutations = @{}
    $mutations[$mutationId] = $mutationState
    $manifest = [pscustomobject]@{
        BackupPath = $temporaryRoot; RunId = 'fixture run with spaces'
        Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
    }
    $ownershipState = [pscustomobject]@{ Mutations = $mutations; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @() }
    $identity = ($targetPath + '|' + $targetName).ToUpperInvariant()
    $definitions = @{}
    $definitions[$identity] = [pscustomobject]@{
        Path = $targetPath; Name = $targetName; Present = $true; Type = 'DWord'; Value = [uint32]0; Status = 'Captured'
    }
    $liveValues = @{}
    $liveValues[$identity] = $intendedLive
    $unrelatedIdentity = 'SOFTWARE\LOCALGPOTESTS|KEEP'
    $definitions[$unrelatedIdentity] = [pscustomobject]@{
        Path = 'SOFTWARE\LocalGpoTests'; Name = 'Keep'; Present = $true; Type = 'DWord'; Value = [uint32]9; Status = 'Captured'
    }
    $recoveryHistory = [pscustomobject]@{ Records = @(); Entries = @{}; NextSequence = 1 }
    return @{
        Scenario = $Scenario; MutationId = $mutationId; EntryId = 'SMB.SMB1'; TargetPath = $targetPath; TargetName = $targetName
        Manifest = $manifest; OwnershipState = $ownershipState; MutationState = $mutationState
        Definitions = $definitions; LiveValues = $liveValues; RecoveryHistory = $recoveryHistory
        RegistryKeyPresence = @{}
        Events = (New-Object 'System.Collections.Generic.List[string]'); ImportCalls = 0
        UnrelatedIdentity = $unrelatedIdentity
    }
}

function New-ExecutionPolicyRecoveryFixture {
    param(
        [bool]$PriorDefinitionPresent = $false,
        [bool]$PriorLivePresent = $true
    )

    $state = New-RecoveryFixture -PriorDefinitionPresent $false -PriorLivePresent $false
    $targetPath = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
    $targetName = 'ExecutionPolicy'
    $identity = ($targetPath + '|' + $targetName).ToUpperInvariant()
    $priorDefinition = [pscustomobject]@{
        Path = $targetPath; Name = $targetName; Present = $PriorDefinitionPresent
        Type = if ($PriorDefinitionPresent) { 'String' } else { $null }
        Value = if ($PriorDefinitionPresent) { 'AllSigned' } else { $null }
        Status = if ($PriorDefinitionPresent) { 'Captured' } else { 'Absent' }
    }
    $priorLiveValue = [pscustomobject]@{
        Path = 'HKLM:\' + $targetPath; Name = $targetName; KeyPresent = $true; Present = $PriorLivePresent
        Type = if ($PriorLivePresent) { 'String' } else { $null }
        Value = if ($PriorLivePresent) { if ($PriorDefinitionPresent) { 'Bypass' } else { 'AllSigned' } } else { $null }
        Status = if ($PriorLivePresent) { 'Captured' } else { 'Absent' }
    }
    $intended = [pscustomobject]@{ Present = $true; Type = 'String'; Value = 'Restricted' }
    $intendedLive = [pscustomobject]@{
        Path = 'HKLM:\' + $targetPath; Name = $targetName; KeyPresent = $true; Present = $true
        Type = 'String'; Value = 'Restricted'; Status = 'Captured'
    }
    $state.EntryId = 'PowerShell.ExecutionPolicy'
    $state.TargetPath = $targetPath
    $state.TargetName = $targetName
    $state.MutationState.Intent.Entry = [pscustomobject]@{ EntryId = $state.EntryId; Type = 'MachineRegistryPolValue' }
    $state.MutationState.Intent.PriorStateReferences = @(
        [pscustomobject]@{ StoredDefinition = $priorDefinition },
        [pscustomobject]@{ StoredValue = $priorLiveValue }
    )
    $state.MutationState.Intent.IntendedState = $intended
    $state.MutationState.Terminal.ObservedState = [pscustomobject]@{
        Definition = [pscustomobject]@{ Path = $targetPath; Name = $targetName; Present = $true; Type = 'String'; Value = 'Restricted'; Status = 'Captured' }
        LiveValue = $intendedLive
        Refresh = [pscustomobject]@{ ImportStatus = 'Succeeded'; RefreshStatus = 'Succeeded' }
    }
    $state.Definitions.Remove('SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB1')
    $state.Definitions[$identity] = [pscustomobject]@{
        Path = $targetPath; Name = $targetName; Present = $true; Type = 'String'; Value = 'Restricted'; Status = 'Captured'
    }
    $state.LiveValues.Remove('SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB1')
    $state.LiveValues[$identity] = $intendedLive
    return $state
}

function New-RDPDirectRecoveryFixture {
    param([switch]$PartialWrite)

    $state = New-RecoveryFixture -PriorDefinitionPresent $false -PriorLivePresent $false
    $state.OwnershipState.Mutations.Clear()
    $state.Events.Clear()
    $state.RegistryKeyPresence = @{}
    $state.DirectTargets = @(
        [pscustomobject]@{
            EntryId = 'RDP.Direct.fDenyTSConnections'
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            Name = 'fDenyTSConnections'; PriorPresent = $false; PriorType = $null; PriorValue = $null; PriorKeyPresent = $true
        },
        [pscustomobject]@{
            EntryId = 'RDP.Direct.UserAuthentication'
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
            Name = 'UserAuthentication'; PriorPresent = $true; PriorType = 'String'; PriorValue = 'Captured legacy state'; PriorKeyPresent = $true
        }
    )

    $sequence = 0
    foreach ($directTarget in $state.DirectTargets) {
        $sequence++
        $normalized = $directTarget.Path.Substring(6)
        $identity = ($normalized + '|' + $directTarget.Name).ToUpperInvariant()
        $prior = [pscustomobject]@{
            Path = $directTarget.Path; Name = $directTarget.Name; KeyPresent = [bool]$directTarget.PriorKeyPresent
            Present = [bool]$directTarget.PriorPresent; Type = $directTarget.PriorType; Value = $directTarget.PriorValue
            Status = if ($directTarget.PriorPresent) { 'Captured' } else { 'Absent' }
        }
        $immediate = [pscustomobject]@{
            Path = $prior.Path; Name = $prior.Name; KeyPresent = $prior.KeyPresent; Present = $prior.Present
            Type = $prior.Type; Value = $prior.Value; Status = $prior.Status
        }
        $intended = [pscustomobject]@{
            Action = 'Set'; Path = $directTarget.Path; Name = $directTarget.Name; ValueType = 'DWord'; Value = 1
        }
        $forwardState = [pscustomobject]@{
            Path = $directTarget.Path; Name = $directTarget.Name; KeyPresent = $true; Present = $true
            Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
        }
        $writeStatus = if ($PartialWrite -and $directTarget.Name -eq 'fDenyTSConnections') { 'Failed' } else { 'Succeeded' }
        $outcome = if ($writeStatus -eq 'Failed') { 'Failed' } else { 'Set' }
        $terminal = [pscustomobject]@{
            Event = if ($writeStatus -eq 'Failed') { 'MutationPartial' } else { 'MutationCompleted' }
            ObservedState = [pscustomobject]@{
                Action = 'Set'; Path = $directTarget.Path; Name = $directTarget.Name; ValueType = 'DWord'; Value = 1
                WriteStatus = $writeStatus; Outcome = $outcome; State = $forwardState; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            }
        }
        $reference = [pscustomobject]@{
            SchemaVersion = '1.0.0'; ArtifactName = 'RegistryValuesInventory'; RelativePath = 'RegistryValuesInventory.json'
            SHA256 = ('A' * 64); ArtifactStatus = 'Captured'; SelectorType = 'RegistryValue'; Collection = 'Values'
            Match = [pscustomobject]@{ Path = $directTarget.Path; Name = $directTarget.Name }
            StateStatus = [string]$prior.Status; StoredValue = $prior
        }
        $mutationId = 'rdp-direct-' + $sequence
        $state.OwnershipState.Mutations[$mutationId] = [pscustomobject]@{
            Intent = [pscustomobject]@{
                MutationId = $mutationId; MutationSchemaVersion = '1.0.0'; Sequence = $sequence
                OperationId = 'rdp-operation'; OperationName = 'Remove Remote Management'
                Entry = [pscustomobject]@{
                    EntryId = $directTarget.EntryId; Identity = 'RegistryValue:' + $directTarget.Path + ':' + $directTarget.Name
                    Type = 'MachineRegistryValue'; Store = 'LocalRegistry'
                }
                IntendedState = $intended; ImmediatePriorState = $immediate; PriorStateReferences = @($reference)
            }
            Terminal = $terminal
        }
        $state.LiveValues[$identity] = $forwardState
        $state.RegistryKeyPresence[$normalized.ToUpperInvariant()] = $true
    }

    $siblingPath = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    $siblingIdentity = ($siblingPath + '|UnrelatedRdpValue').ToUpperInvariant()
    $state.LiveValues[$siblingIdentity] = [pscustomobject]@{
        Path = 'HKLM:\' + $siblingPath; Name = 'UnrelatedRdpValue'; KeyPresent = $true
        Present = $true; Type = 'DWord'; Value = [uint32]9; Status = 'Captured'
    }
    $state.RegistryKeyPresence[$siblingPath.ToUpperInvariant()] = $true
    $state.UnrelatedRdpIdentity = $siblingIdentity
    return $state
}

function New-RDPRefreshPolicyRecoveryHandler {
    param($State, [string]$PlanStatus = 'Ready', [string]$RefreshStatus = 'Completed')

    $planStatus = $PlanStatus
    $refreshStatus = $RefreshStatus
    $plan = {
        param($Context, $Effect)
        return [pscustomobject]@{ Status = $planStatus; Reason = 'Synthetic service-policy refresh fixture.' }
    }.GetNewClosure()
    $definitions = {
        param($Context, $Effect)
        $State.Events.Add('ServicePolicyDefinitions')
        return [pscustomobject]@{ Status = 'Restored'; Reason = 'Synthetic definitions restored.' }
    }
    $refresh = {
        param($Context, $Effect)
        $State.Events.Add('ServicePolicyRefresh')
        if ($refreshStatus -eq 'Failed') {
            return [pscustomobject]@{ Status = 'Failed'; Reason = 'simulated owned service-policy refresh failure.' }
        }
        foreach ($target in $State.DirectTargets) {
            $normalized = $target.Path.Substring(6)
            $identity = ($normalized + '|' + $target.Name).ToUpperInvariant()
            $State.LiveValues[$identity] = [pscustomobject]@{
                Path = $target.Path; Name = $target.Name; KeyPresent = $true; Present = $true
                Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
            }
        }
        return [pscustomobject]@{ Status = 'Completed'; Reason = 'Synthetic service-policy refresh completed.' }
    }.GetNewClosure()
    $live = { param($Context, $Effect) return [pscustomobject]@{ Status = 'NotApplicable'; Reason = 'No synthetic runtime state.' } }.GetNewClosure()
    $verify = { param($Context, $Effect) return [pscustomobject]@{ Status = 'Restored'; Reason = 'Synthetic service-policy definition verified.' } }.GetNewClosure()
    return [pscustomobject]@{
        Type = 'SystemServicePolicy'; Plan = $plan; RestoreStoredDefinitions = $definitions
        RefreshPolicy = $refresh; RestoreLiveState = $live; Verify = $verify
    }
}

function New-ServiceAggregateRecoveryFixture {
    $state = New-RecoveryFixture
    $state.Events.Clear()
    $state.ServiceSetterFailure = $null
    $state.ServiceRuntimeTimeout = $null
    $state.ServiceRefreshFailure = $false
    $state.ServiceSetterCalls = @()
    $state.ServiceDelayWrites = @()
    $state.ServiceRuntimeWaits = @()

    $securityDescriptor = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
    $delayedAbsent = {
        param([string]$Name)
        return [pscustomobject]@{
            Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name; Name = 'DelayedAutoStart'
            KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent'
        }
    }
    $delayedOne = [pscustomobject]@{
        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'; Name = 'DelayedAutoStart'
        KeyPresent = $true; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
    }
    $delayedZero = [pscustomobject]@{
        Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'; Name = 'DelayedAutoStart'
        KeyPresent = $true; Present = $true; Type = 'DWord'; Value = [uint32]0; Status = 'Captured'
    }
    $state.ServiceBaselines = @{
        RemoteRegistry = [pscustomobject]@{
            Name = 'RemoteRegistry'; Status = 'Captured'; RuntimeState = 'Running'; StartMode = 'Auto'
            DelayedAutoStart = & $delayedAbsent RemoteRegistry; SecurityDescriptor = $securityDescriptor
        }
        WinRM = [pscustomobject]@{
            Name = 'WinRM'; Status = 'Captured'; RuntimeState = 'Running'; StartMode = 'Auto'
            DelayedAutoStart = $delayedOne; SecurityDescriptor = $securityDescriptor
        }
        TermService = [pscustomobject]@{
            Name = 'TermService'; Status = 'Captured'; RuntimeState = 'Running'; StartMode = 'Auto'
            DelayedAutoStart = & $delayedAbsent TermService; SecurityDescriptor = $null
        }
    }
    $state.ServiceObservations = @{
        RemoteRegistry = [pscustomobject]@{
            Name = 'RemoteRegistry'; Status = 'Captured'; RuntimeState = 'Stopped'; StartMode = 'Disabled'
            DelayedAutoStart = & $delayedAbsent RemoteRegistry
        }
        WinRM = [pscustomobject]@{
            Name = 'WinRM'; Status = 'Captured'; RuntimeState = 'Stopped'; StartMode = 'Disabled'
            DelayedAutoStart = $delayedZero
        }
        TermService = [pscustomobject]@{
            Name = 'TermService'; Status = 'Captured'; RuntimeState = 'Stopped'; StartMode = 'Auto'
            DelayedAutoStart = & $delayedAbsent TermService
        }
    }

    $serviceReference = {
        param([string]$Name)
        $baseline = $state.ServiceBaselines[$Name]
        $delay = $baseline.DelayedAutoStart
        return [pscustomobject]@{
            SelectorType = 'Service'; ArtifactName = 'ServiceInventory'; Collection = 'Services'
            StateStatus = 'Captured'; Match = [pscustomobject]@{ Name = $Name }
            StoredService = [pscustomobject]@{
                Name = $Name; Status = 'Captured'
                Configuration = [pscustomobject]@{
                    StartMode = $baseline.StartMode; DelayedAutoStart = $delay.Value
                    DelayedAutoStartKeyPresent = [bool]$delay.KeyPresent; DelayedAutoStartPresent = [bool]$delay.Present
                    DelayedAutoStartType = $delay.Type; DelayedAutoStartStatus = [string]$delay.Status
                }
                Runtime = [pscustomobject]@{ State = $baseline.RuntimeState; ProcessId = 10; ExitCode = 0 }
                SecurityDescriptor = [pscustomobject]@{ Status = if ($Name -eq 'TermService') { 'NotManaged' } else { 'Captured' }; SDDL = $baseline.SecurityDescriptor }
            }
        }
    }

    $priorRemotePolicy = [pscustomobject]@{
        Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $false
        StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent'
    }
    $forwardRemotePolicy = [pscustomobject]@{
        Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
        StartupValue = 4; StartupType = 'Disabled'; SecurityDescriptor = $securityDescriptor
        RawLine = 'RemoteRegistry,4,"' + $securityDescriptor + '"'; Status = 'Captured'
    }
    $state.PriorServicePolicyDefinition = $priorRemotePolicy
    $state.CurrentServicePolicyDefinition = $forwardRemotePolicy
    $policyReference = [pscustomobject]@{
        SelectorType = 'ServicePolicy'; ArtifactName = 'StoredServicePolicyInventory'; Collection = 'Definitions'
        Match = [pscustomobject]@{ ServiceName = 'RemoteRegistry' }; StoredServicePolicyDefinition = $priorRemotePolicy
    }

    $remoteService = $state.ServiceBaselines.RemoteRegistry
    $remoteImmediate = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Name = 'RemoteRegistry'; Identity = 'Service:RemoteRegistry'
        ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Status = 'Captured'
        RuntimeState = 'Running'; StartMode = 'Disabled'; DelayedAutoStart = $remoteService.DelayedAutoStart
    }
    $remoteIntended = [pscustomobject]@{
        Action = 'StopAndDisable'; ServiceName = 'RemoteRegistry'; ServiceIdentity = 'Service:RemoteRegistry'
        ConfigurationPath = $remoteImmediate.ConfigurationPath; DesiredRuntimeState = 'Stopped'
        DesiredStartupType = 'Disabled'; DelayedAutoStartAction = 'Preserve'; StopTimeoutSeconds = 30
    }
    $remoteForward = [pscustomobject]@{
        Action = 'StopAndDisable'; Name = 'RemoteRegistry'; Identity = 'Service:RemoteRegistry'
        ConfigurationPath = $remoteImmediate.ConfigurationPath; Status = 'Captured'; StopStatus = 'Stopped'; DisableStatus = 'Succeeded'
        Outcome = 'Disabled'; RuntimeState = 'Stopped'; StartMode = 'Disabled'; DelayedAutoStart = $remoteService.DelayedAutoStart
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $state.OwnershipState.Mutations['service-policy-remote-registry'] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'service-policy-remote-registry'; Sequence = 2; OperationId = 'service-policy-operation'
            OperationName = 'Remove Remote Management'
            Entry = [pscustomobject]@{ EntryId = 'ServicePolicy.RemoteRegistry'; Identity = 'SystemServicePolicy:RemoteRegistry'; Type = 'SystemServicePolicy'; Store = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' }
            IntendedState = [pscustomobject]@{ ServiceName = 'RemoteRegistry'; StartupType = 'Disabled'; StartupValue = 4 }
            PriorStateReferences = @($policyReference, (& $serviceReference RemoteRegistry))
        }
        Terminal = [pscustomobject]@{
            Event = 'MutationCompleted'
            ObservedState = [pscustomobject]@{
                Definition = $forwardRemotePolicy
                Import = [pscustomobject]@{ Tool = 'LGPO'; Status = 'Succeeded'; ExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
            }
        }
    }
    $state.OwnershipState.Mutations['direct-service-remote-registry'] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'direct-service-remote-registry'; Sequence = 3; OperationId = 'remote-service-operation'
            OperationName = 'Remove Remote Management'
            Entry = [pscustomobject]@{ EntryId = 'Service.RemoteRegistry'; Identity = 'Service:RemoteRegistry'; Type = 'DirectServiceConfiguration'; Store = 'ServiceControlManager' }
            IntendedState = $remoteIntended; ImmediatePriorState = $remoteImmediate
            PriorStateReferences = @((& $serviceReference RemoteRegistry), $policyReference)
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = $remoteForward }
    }

    $winRM = $state.ServiceBaselines.WinRM
    $winRMImmediate = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Name = 'WinRM'; Status = 'Captured'
        RuntimeState = 'Running'; StartMode = 'Auto'; DelayedAutoStart = $winRM.DelayedAutoStart
    }
    $state.OwnershipState.Mutations['winrm-service'] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'winrm-service'; Sequence = 4; OperationId = 'winrm-operation'; OperationName = 'Remove Remote Management'
            Entry = [pscustomobject]@{ EntryId = 'Service.WinRM'; Identity = 'Service:WinRM'; Type = 'WinRMService'; Store = 'ServiceControlManager' }
            IntendedState = [pscustomobject]@{ Action = 'StopAndDisable'; ServiceName = 'WinRM'; DesiredStartupType = 'Disabled'; StopTimeoutSeconds = 30 }
            ImmediatePriorState = $winRMImmediate; PriorStateReferences = @((& $serviceReference WinRM))
        }
        Terminal = [pscustomobject]@{
            Event = 'MutationCompleted'
            ObservedState = [pscustomobject]@{
                Name = 'WinRM'; Outcome = 'Disabled'; StopStatus = 'Stopped'; DisableStatus = 'Succeeded'
                RuntimeState = 'Stopped'; StartMode = 'Disabled'; DelayedAutoStart = $delayedZero
                ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            }
        }
    }

    $termService = $state.ServiceBaselines.TermService
    $termImmediate = [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Name = 'TermService'; Status = 'Captured'
        RuntimeState = 'Running'; StartMode = 'Auto'
    }
    $state.OwnershipState.Mutations['termservice-stop'] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'termservice-stop'; Sequence = 5; OperationId = 'rdp-operation'; OperationName = 'Remove Remote Management'
            Entry = [pscustomobject]@{ EntryId = 'Service.TermService'; Identity = 'Service:TermService'; Type = 'Service'; Store = 'ServiceControlManager' }
            IntendedState = [pscustomobject]@{ Action = 'Stop'; ServiceName = 'TermService'; StopTimeoutSeconds = 30 }
            ImmediatePriorState = $termImmediate; PriorStateReferences = @((& $serviceReference TermService))
        }
        Terminal = [pscustomobject]@{
            Event = 'MutationCompleted'
            ObservedState = [pscustomobject]@{
                Action = 'Stop'; Name = 'TermService'; Status = 'Captured'; StopStatus = 'Stopped'; Outcome = 'Stopped'
                RuntimeState = 'Stopped'; StartMode = 'Auto'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            }
        }
    }
    return $state
}

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = & $loaderPath -UpstreamModulePath $upstreamRoot
. (Join-Path $PSScriptRoot 'AggregateRecoveryDependencies.Fixture.ps1')
$originalMembershipMutationCatalog = & $module { (Get-Command Get-LocalGpoOperationMutationDefinitions -CommandType Function).ScriptBlock }
try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null

    if (-not $DependencyOnly) {
    # Exercise the real JSONL parser against a fixture containing a captured
    # policy definition and a different captured tattooed live value.
    $journalFixtureRoot = Join-Path $temporaryRoot 'journal-fixture'
    New-Item -ItemType Directory -Path $journalFixtureRoot -Force | Out-Null
    $fixture = New-RecoveryFixture
    $fixture.Manifest.BackupPath = $journalFixtureRoot
    $recoveryId = [guid]::NewGuid().ToString('N')
    $ownerIntent = $fixture.MutationState.Intent
    $journalRecords = @(
        [pscustomobject]@{
            SchemaVersion = '1.0.0'; Sequence = 1; RunId = $fixture.Manifest.RunId
            SessionId = $fixture.Manifest.Ownership.SessionId; RecoveryId = $recoveryId
            Event = 'RecoveryStarted'; MutationIds = @($fixture.MutationId)
        },
        [pscustomobject]@{
            SchemaVersion = '1.0.0'; Sequence = 2; RunId = $fixture.Manifest.RunId
            SessionId = $fixture.Manifest.Ownership.SessionId; RecoveryId = $recoveryId
            Event = 'RecoveryIntent'; MutationId = $fixture.MutationId; EntryId = 'SMB.SMB1'
            PriorDefinition = $ownerIntent.PriorStateReferences[0].StoredDefinition
            PriorLiveValue = $ownerIntent.PriorStateReferences[1].StoredValue
            IntendedState = $ownerIntent.IntendedState
        }
    )
    $journalPath = Join-Path $journalFixtureRoot 'registry-policy-recovery.jsonl'
    $journalText = [string]::Join([Environment]::NewLine, @($journalRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 10 -Compress })) + [Environment]::NewLine
    [IO.File]::WriteAllText($journalPath, $journalText, [Text.Encoding]::UTF8)
    $parsedFixture = & $module {
        param($Manifest, $OwnershipState)
        Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $Manifest -OwnershipState $OwnershipState
    } $fixture.Manifest $fixture.OwnershipState
    Assert-True ($parsedFixture.Entries[$fixture.MutationId].Intent.PriorDefinition.Value -eq 1 -and
        $parsedFixture.Entries[$fixture.MutationId].Intent.PriorLiveValue.Value -eq 7 -and
        $parsedFixture.Entries[$fixture.MutationId].Terminal -eq $null) 'recovery journal fixture retains distinct policy and live prior states and an interrupted intent'
    $tamperedRecord = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $journalRecords[1] -Depth 10)
    $tamperedRecord.PriorLiveValue.Value = [uint32]8
    $tamperedText = [string]::Join([Environment]::NewLine, @(
        (ConvertTo-Json -InputObject $journalRecords[0] -Depth 10 -Compress)
        (ConvertTo-Json -InputObject $tamperedRecord -Depth 10 -Compress)
    )) + [Environment]::NewLine
    [IO.File]::WriteAllText($journalPath, $tamperedText, [Text.Encoding]::UTF8)
    Assert-Throws {
        & $module {
            param($Manifest, $OwnershipState)
            Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $Manifest -OwnershipState $OwnershipState
        } $fixture.Manifest $fixture.OwnershipState
    } 'does not match its owned mutation history' 'tampered recovery journal prior-state data is rejected'

    & $module {
        $script:RegistryPolicyRecoveryTestState = $null
        $script:RegistryPolicyRecoveryOriginalOrderingAssessment = (Get-Command Get-LocalGpoRecoveryOrderingAssessment -CommandType Function).ScriptBlock
        $script:RegistryPolicyRecoveryOriginalHistoryCandidate = (Get-Command Get-LocalGpoOwnershipHistoryCandidate -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value {
            param([string]$ManifestPath, [string]$LGPOPath)
            return [pscustomobject]@{
                Manifest = $script:RegistryPolicyRecoveryTestState.Manifest
                JournalState = $script:RegistryPolicyRecoveryTestState.OwnershipState
                ManifestPath = [IO.Path]::GetFullPath($ManifestPath)
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoOperationMutationDefinitions -Value {
            param()
            $state = $script:RegistryPolicyRecoveryTestState
            return @([pscustomobject]@{
                EntryId = $state.EntryId; Type = 'MachineRegistryPolValue'
                Identity = 'MachineRegistryPol:' + $state.TargetPath + '\' + $state.TargetName
            })
        }
        Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) return 'C:\Tools\LGPO.exe' }
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value {
            param($Manifest, $OwnershipState)
            return $script:RegistryPolicyRecoveryTestState.RecoveryHistory
        }
        Set-Item -Path Function:script:Get-LocalGpoRecoveryOrderingAssessment -Value {
            param([string]$ManifestPath, $Manifest, $OwnershipState, [string[]]$CurrentMutationIds)
            $state = $script:RegistryPolicyRecoveryTestState
            if ([bool]$state.UseRealOrderingAssessment) {
                return & $script:RegistryPolicyRecoveryOriginalOrderingAssessment -ManifestPath $ManifestPath -Manifest $Manifest `
                    -OwnershipState $OwnershipState -CurrentMutationIds $CurrentMutationIds
            }
            if ($null -ne $state.OrderingAssessment) { return $state.OrderingAssessment }
            return [pscustomobject]@{ Status = 'Clear'; Unresolved = $false; UnresolvedReasons = @(); Blockers = @{}; CurrentHistoryStatus = 'NoHistory'; ScopeIdentity = '' }
        }
        Set-Item -Path Function:script:Get-LocalGpoOwnershipHistoryCandidate -Value {
            param([string]$ManifestPath, [string]$RecoveryScopePath, $ExpectedMachineIdentity)
            $candidateManifest = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $candidateManifest.PSObject.Properties['TestHistoryFixture'] -and [bool]$candidateManifest.TestHistoryFixture) {
                $runRelativePath = Split-Path -Leaf (Split-Path -Parent $ManifestPath)
                if ([string]$candidateManifest.RunId -cne $runRelativePath -or
                    [string]$candidateManifest.TestLifecycleStatus -notin @('Completed', 'Partial', 'Interrupted', 'Recovered')) {
                    throw 'The on-disk test ownership manifest failed run identity or lifecycle validation.'
                }
                if ($null -ne $candidateManifest.PSObject.Properties['TestAggregateProgressFixture'] -and
                    [bool]$candidateManifest.TestAggregateProgressFixture) {
                    $aggregateEffects = @($candidateManifest.TestAggregateEffects)
                    $validatedProgress = Read-LocalGpoAggregateRecoveryProgress -Manifest $candidateManifest `
                        -Effects $aggregateEffects -Dependencies @()
                    $historyEffects = New-Object 'System.Collections.Generic.List[object]'
                    foreach ($aggregateEffect in $aggregateEffects) {
                        $resourceIdentities = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $aggregateEffect.Intent)
                        foreach ($mapping in @($validatedProgress.FirewallInstanceMappings | Where-Object {
                            [string]$_.EffectId -ceq [string]$aggregateEffect.EffectId
                        })) {
                            $resourceIdentities = @(Add-LocalGpoOwnershipHistoryFirewallMappingResources `
                                -ResourceIdentities $resourceIdentities -Mapping $mapping)
                        }
                        $historyEffects.Add([pscustomobject]@{
                            MutationId = [string]$aggregateEffect.MutationId
                            EntryId = [string]$aggregateEffect.Intent.Entry.EntryId
                            LifecycleStatus = [string]$candidateManifest.TestLifecycleStatus
                            ResourceIdentities = @($resourceIdentities)
                        })
                    }
                    $directResourceIdentities = @($candidateManifest.TestResourceIdentities)
                    if ($directResourceIdentities.Count -gt 0) {
                        $historyEffects.Add([pscustomobject]@{
                            MutationId = 'on-disk-later-policy-mutation'; EntryId = 'Later.Policy'
                            LifecycleStatus = [string]$candidateManifest.TestLifecycleStatus
                            ResourceIdentities = $directResourceIdentities
                        })
                    }
                    return [pscustomobject]@{
                        Status = 'Validated'; ResolutionStatus = 'Complete'; RunRelativePath = $runRelativePath
                        Run = [pscustomobject]@{
                            SourceRunId = [string]$candidateManifest.RunId
                            SourceSessionId = [string]$candidateManifest.Ownership.SessionId
                            SourceOwnershipStatus = 'Closed'
                        }
                        Effects = $historyEffects.ToArray()
                        Diagnostics = @(); FirewallInstanceMappings = @($validatedProgress.FirewallInstanceMappings)
                    }
                }
                return [pscustomobject]@{
                    Status = 'Validated'; ResolutionStatus = 'Complete'; RunRelativePath = $runRelativePath
                    Run = [pscustomobject]@{
                        SourceRunId = [string]$candidateManifest.RunId
                        SourceSessionId = [string]$candidateManifest.Ownership.SessionId
                        SourceOwnershipStatus = 'Closed'
                    }
                    Effects = @([pscustomobject]@{
                        MutationId = 'on-disk-later-mutation'; EntryId = 'Later.Entry'
                        LifecycleStatus = [string]$candidateManifest.TestLifecycleStatus
                        ResourceIdentities = @($candidateManifest.TestResourceIdentities)
                    })
                    Diagnostics = @(); FirewallInstanceMappings = @()
                }
            }
            return & $script:RegistryPolicyRecoveryOriginalHistoryCandidate -ManifestPath $ManifestPath `
                -RecoveryScopePath $RecoveryScopePath -ExpectedMachineIdentity $ExpectedMachineIdentity
        }
        Set-Item -Path Function:script:Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Value {
            param($Manifest, $Record)
            $state = $script:RegistryPolicyRecoveryTestState
            $history = $state.RecoveryHistory
            $history.Records = @($history.Records) + @($Record)
            if ($Record.Event -eq 'RecoveryIntent') {
                $history.Entries[[string]$Record.MutationId] = [pscustomobject]@{ Intent = $Record; Terminal = $null }
            } elseif ($Record.Event -in @('RecoveryCompleted', 'RecoveryPartial', 'RecoveryFailed', 'RecoveryUncertain', 'RecoveryUnsupported')) {
                $prior = $history.Entries[[string]$Record.MutationId]
                $history.Entries[[string]$Record.MutationId] = [pscustomobject]@{ Intent = $prior.Intent; Terminal = $Record }
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoMachineRegistryPolicyDefinition -Value {
            param([string]$RegistryPath, [string]$ValueName, [string]$LGPOPath)
            $state = $script:RegistryPolicyRecoveryTestState
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
            $identity = ($normalized + '|' + $ValueName).ToUpperInvariant()
            if ($state.Definitions.ContainsKey($identity)) { return $state.Definitions[$identity] }
            return [pscustomobject]@{ Path = $normalized; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $state = $script:RegistryPolicyRecoveryTestState
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path $Path
            $identity = ($normalized + '|' + $Name).ToUpperInvariant()
            if ($state.LiveValues.ContainsKey($identity)) { return $state.LiveValues[$identity] }
            $keyIdentity = $normalized.ToUpperInvariant()
            $keyPresent = $state.RegistryKeyPresence.ContainsKey($keyIdentity) -and [bool]$state.RegistryKeyPresence[$keyIdentity]
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $keyPresent; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Set-LocalGpoRegistryRecoveryLiveValue -Value {
            param($State)
            $testState = $script:RegistryPolicyRecoveryTestState
            $testState.Events.Add('SetLive')
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$State.Path)
            $identity = ($normalized + '|' + [string]$State.Name).ToUpperInvariant()
            if ([bool]$State.Present) {
                $testState.LiveValues[$identity] = [pscustomobject]@{
                    Path = $State.Path; Name = $State.Name; KeyPresent = [bool]$State.KeyPresent; Present = $true
                    Type = [string]$State.Type; Value = $State.Value; Status = 'Captured'
                }
                $testState.RegistryKeyPresence[$normalized.ToUpperInvariant()] = $true
            } else {
                $testState.LiveValues.Remove($identity)
                $testState.RegistryKeyPresence[$normalized.ToUpperInvariant()] = [bool]$State.KeyPresent
            }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoMachineRegistryPolicyImport -Value {
            param(
                [string]$RegistryPath, [string]$ValueName, [string]$Type, [AllowNull()]$Value,
                [switch]$Clear, [string]$LGPOPath, [hashtable]$Progress, [int]$RefreshTimeoutSeconds
            )
            $state = $script:RegistryPolicyRecoveryTestState
            $state.ImportCalls++
            $state.Events.Add('Import')
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
            $identity = ($normalized + '|' + $ValueName).ToUpperInvariant()
            if ($state.Scenario -in @('PartialImport', 'ImportFailureNoApply')) {
                if ($state.Scenario -eq 'PartialImport') {
                    if ($state.MutationState.Intent.PriorStateReferences[0].StoredDefinition.Present) {
                        $state.Definitions[$identity] = $state.MutationState.Intent.PriorStateReferences[0].StoredDefinition
                    } else { $state.Definitions.Remove($identity) }
                }
                $Progress.ImportStatus = 'Failed'; $Progress.ImportExitCode = 23
                throw 'mock partial LGPO import failure'
            }
            if ($Clear) { $state.Definitions.Remove($identity) }
            else {
                $state.Definitions[$identity] = [pscustomobject]@{
                    Path = $normalized; Name = $ValueName; Present = $true; Type = $Type; Value = $Value; Status = 'Captured'
                }
            }
            $Progress.ImportStatus = 'Succeeded'; $Progress.ImportExitCode = 0
            $Progress.RefreshStatus = 'Started'; $state.Events.Add('Refresh')
            if ($state.MutationState.Intent.PriorStateReferences[0].StoredDefinition.Present) {
                $prior = $state.MutationState.Intent.PriorStateReferences[0].StoredDefinition
                $state.LiveValues[$identity] = [pscustomobject]@{
                    Path = 'HKLM:\' + $normalized; Name = $ValueName; KeyPresent = $true; Present = $true
                    Type = [string]$prior.Type; Value = $prior.Value; Status = 'Captured'
                }
            } else { $state.LiveValues.Remove($identity) }
            if ($state.Scenario -eq 'RefreshFailure') {
                $Progress.RefreshStatus = 'Failed'; $Progress.RefreshExitCode = $null
                throw 'mock policy refresh failure'
            }
            $Progress.RefreshStatus = 'Succeeded'; $Progress.RefreshExitCode = 0
            return [pscustomobject]@{ ImportExitCode = 0; RefreshExitCode = 0 }
        }
    }

    function Invoke-RecoveryFixture {
        param($State, [switch]$WhatIf)
        & $module {
            param($TestState, $ManifestPath, $WhatIf)
            $script:RegistryPolicyRecoveryTestState = $TestState
            $arguments = @{ ManifestPath = $ManifestPath; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($WhatIf) { $arguments.WhatIf = $true }
            Restore-LocalGpoOwnedRegistryPolicy @arguments
        } $State (Join-Path $temporaryRoot 'run-manifest.json') ([bool]$WhatIf)
    }

    function Invoke-AggregateRecoveryFixture {
        param($State, $Arguments, [switch]$ActiveSession)
        & $module {
            param($TestState, $CommandArguments, $SetActiveSession)
            $script:RegistryPolicyRecoveryTestState = $TestState
            if ($SetActiveSession) {
                $script:LocalGpoOwnershipSession = [pscustomobject]@{ ManifestPath = $CommandArguments.ManifestPath }
                try { Restore-LocalGpoHardening @CommandArguments }
                finally { $script:LocalGpoOwnershipSession = $null }
            } else { Restore-LocalGpoHardening @CommandArguments }
        } $State $Arguments ([bool]$ActiveSession)
    }

    function New-OrderingAssessmentFixture {
        param([string]$LifecycleStatus, [string]$ResourceIdentity = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1', [string]$Reason)
        $fixture = New-RecoveryFixture
        $blockers = @{}
        if (($LifecycleStatus -notin @('Recovered', 'Failed')) -and
            (-not [string]::IsNullOrWhiteSpace($LifecycleStatus) -or -not [string]::IsNullOrWhiteSpace($Reason))) {
            $items = New-Object 'System.Collections.Generic.List[object]'
            $items.Add([pscustomobject]@{
                CurrentMutationId = [string]$fixture.MutationId; CurrentEntryId = [string]$fixture.EntryId
                LaterRunId = 'later-run'; LaterSessionId = [guid]::NewGuid().ToString('D')
                LaterMutationId = 'later-mutation'; LaterEntryId = 'Later.Entry'
                LaterLifecycleStatus = if ([string]::IsNullOrWhiteSpace($LifecycleStatus)) { 'Unresolved' } else { $LifecycleStatus }
                ResourceIdentity = $ResourceIdentity; Reason = $Reason
            })
            $blockers[[string]$fixture.MutationId] = $items
        }
        $fixture.OrderingAssessment = [pscustomobject]@{
            Status = if ($blockers.Count -gt 0) { if ([string]::IsNullOrWhiteSpace($LifecycleStatus)) { 'Unresolved' } else { 'Blocked' } } else { 'Clear' }
            Unresolved = [string]::IsNullOrWhiteSpace($LifecycleStatus) -and $blockers.Count -gt 0
            UnresolvedReasons = if ([string]::IsNullOrWhiteSpace($Reason)) { @() } else { @($Reason) }
            Blockers = $blockers; CurrentHistoryStatus = 'Complete'; ScopeIdentity = 'fixture-scope'
        }
        return $fixture
    }

    function New-OnDiskOrderingAssessmentFixture {
        param(
            [Parameter(Mandatory = $true)][string]$Name,
            [string]$LifecycleStatus = 'Completed',
            [string[]]$ResourceIdentities = @(),
            [switch]$MissingManifest,
            [switch]$TamperedManifest,
            [switch]$RecreatedFirewallInstanceMapping
        )

        $fixture = New-RecoveryFixture
        $fixture.MutationState.Intent.Entry | Add-Member -MemberType NoteProperty -Name Identity `
            -Value 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1' -Force
        $fixture.MutationState.Intent.IntendedState | Add-Member -MemberType NoteProperty -Name Path -Value $fixture.TargetPath -Force
        $fixture.MutationState.Intent.IntendedState | Add-Member -MemberType NoteProperty -Name Name -Value $fixture.TargetName -Force
        if ($RecreatedFirewallInstanceMapping) {
            $mappedFirewallMutationId = 'older-mapped-firewall-mutation'
            $mappedFirewallOperationId = [guid]::NewGuid().ToString('N')
            $fixture.OwnershipState.Mutations[$mappedFirewallMutationId] = [pscustomobject]@{
                Intent = [pscustomobject]@{
                    MutationId = $mappedFirewallMutationId; Sequence = 2; OperationId = $mappedFirewallOperationId
                    OperationName = 'Add Firewall Ports'
                    Entry = [pscustomobject]@{
                        EntryId = 'Firewall.Rule.owned'; Identity = 'FirewallRule:localhost:owned-rule:recreated-instance'
                        Type = 'FirewallRule'; Store = 'localhost'; ResourceName = 'owned-rule'; ResourceInstanceId = 'recreated-instance'
                    }
                    IntendedState = [pscustomobject]@{ Action = 'Add' }
                    PriorStateReferences = @()
                }
                Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = [pscustomobject]@{ Outcome = 'Created' } }
            }
        }
        # Keep the fixture path short: aggregate progress writes append '.<guid>.previous' and
        # [IO.File]::Replace fails with PATH_NOT_FOUND near MAX_PATH on Windows, so the case name
        # (used only for diagnostics) must not be part of the directory name.
        $scopePath = Join-Path $temporaryRoot ('od-' + [guid]::NewGuid().ToString('N'))
        $currentRunPath = Join-Path $scopePath 'older-run'
        New-Item -ItemType Directory -Path $currentRunPath -Force | Out-Null
        $fixture.Manifest.BackupPath = [IO.Path]::GetFullPath($currentRunPath)
        $fixture.Manifest | Add-Member -MemberType NoteProperty -Name StartedAtUtc -Value ([DateTime]::UtcNow.AddMinutes(-10).ToString('o')) -Force
        $machineIdentity = [pscustomobject]@{
            ComputerName = 'RECOVERY-TEST'; Domain = 'WORKGROUP'; PartOfDomain = $false; DomainRole = 0
            MachineGuid = '11111111-2222-3333-4444-555555555555'; OSCaption = 'Windows Test'; OSVersion = '10.0'
            OSBuildNumber = '1'; Architecture = 'x64'
        }
        $fixture.Manifest | Add-Member -MemberType NoteProperty -Name MachineIdentity -Value $machineIdentity -Force
        $scope = & $module { param([string]$Path) Get-LocalGpoRecoveryScopeIdentity -BackupPath $Path } $currentRunPath
        $fixture.Manifest | Add-Member -MemberType NoteProperty -Name RecoveryScope -Value $scope -Force
        $history = [pscustomobject]@{
            SchemaVersion = '1.1.0'; Status = 'NoHistory'; ScopeIdentity = [string]$scope.Identity
            Runs = @(); Effects = @(); Diagnostics = @(); SHA256 = ''
        }
        $history.SHA256 = [string](& $module { param($Value) Get-LocalGpoOwnershipHistoryDocumentHash -History $Value } $history)
        $fixture.Manifest | Add-Member -MemberType NoteProperty -Name OwnershipHistory -Value $history -Force
        $manifestPath = Join-Path $currentRunPath 'run-manifest.json'
        [IO.File]::WriteAllText($manifestPath, (ConvertTo-Json -InputObject $fixture.Manifest -Depth 32) + [Environment]::NewLine)
        $fixture.UseRealOrderingAssessment = $true

        $laterRunPath = Join-Path $scopePath ('later-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $laterRunPath -Force | Out-Null
        $laterManifestPath = Join-Path $laterRunPath 'run-manifest.json'
        if (-not $MissingManifest) {
            $laterRunId = Split-Path -Leaf $laterRunPath
            $laterManifest = [pscustomobject]@{
                RunId = if ($TamperedManifest) { 'tampered-run-id' } else { $laterRunId }
                StartedAtUtc = [DateTime]::UtcNow.AddMinutes(-1).ToString('o')
                Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
                TestHistoryFixture = $true; TestLifecycleStatus = $LifecycleStatus
                TestResourceIdentities = @($ResourceIdentities)
            }
            if ($RecreatedFirewallInstanceMapping) {
                $laterManifest | Add-Member -MemberType NoteProperty -Name BackupPath -Value ([IO.Path]::GetFullPath($laterRunPath)) -Force
                $laterManifest | Add-Member -MemberType NoteProperty -Name TestAggregateProgressFixture -Value $true -Force
                $laterManifest.TestLifecycleStatus = 'Partial'
                $laterManifest.TestResourceIdentities = @($ResourceIdentities)

                $laterMutationId = 'later-firewall-mutation'
                $laterOperationId = [guid]::NewGuid().ToString('N')
                $ruleName = 'owned-rule'
                $originalInstanceId = 'original-instance'
                $recreatedInstanceId = 'recreated-instance'
                $inventoryDirectory = Join-Path $laterRunPath 'Inventories'
                New-Item -ItemType Directory -Path $inventoryDirectory -Force | Out-Null
                $inventoryPath = Join-Path $inventoryDirectory 'firewall-rules.json'
                [IO.File]::WriteAllText($inventoryPath, '{"SchemaVersion":"test-artifact-boundary"}' + [Environment]::NewLine)
                $inventoryHash = [string](Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256 -ErrorAction Stop).Hash
                $laterIntent = [pscustomobject]@{
                    MutationId = $laterMutationId; OperationId = $laterOperationId
                    Entry = [pscustomobject]@{
                        EntryId = 'Firewall.Rule.owned'; Identity = "FirewallRule:localhost:${ruleName}:${originalInstanceId}"
                        Type = 'FirewallRule'; Store = 'localhost'; ResourceName = $ruleName; ResourceInstanceId = $originalInstanceId
                    }
                    IntendedState = [pscustomobject]@{ Action = 'Restore' }
                    PriorStateReferences = @([pscustomobject]@{
                        ArtifactName = 'FirewallRulesInventory'; SHA256 = $inventoryHash; ArtifactStatus = 'Captured'
                    })
                }
                $laterEffect = [pscustomobject]@{
                    EffectId = 'Mutation:' + $laterMutationId; Kind = 'Mutation'; MutationId = $laterMutationId
                    Type = 'FirewallRule'; OperationId = $laterOperationId; Intent = $laterIntent
                }
                $creationObservation = New-AggregateFirewallRuleObservation -Name $ruleName -InstanceID $recreatedInstanceId -Revision 'recreated'
                $desiredObservation = New-AggregateFirewallRuleObservation -Name $ruleName -InstanceID $originalInstanceId -Revision 'desired'
                foreach ($observation in @($creationObservation, $desiredObservation)) {
                    $observation.Observed | Add-Member -MemberType NoteProperty -Name ApplicationFilter `
                        -Value @([pscustomobject]@{ Program = 'Any'; Package = 'Any'; PolicyAppId = 'Any' }) -Force
                    $observation.Observed | Add-Member -MemberType NoteProperty -Name ServiceFilter `
                        -Value @([pscustomobject]@{ Service = 'Any' }) -Force
                    $observation.Observed | Add-Member -MemberType NoteProperty -Name InterfaceTypeFilter `
                        -Value @([pscustomobject]@{ InterfaceType = @('Any') }) -Force
                    $observation.Observed | Add-Member -MemberType NoteProperty -Name InterfaceFilter `
                        -Value @([pscustomobject]@{ InterfaceAlias = @('Any') }) -Force
                    $observation.Observed | Add-Member -MemberType NoteProperty -Name SecurityFilter `
                        -Value @([pscustomobject]@{
                            Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false
                            LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any'
                        }) -Force
                }
                $mapping = [pscustomobject]@{
                    EffectId = [string]$laterEffect.EffectId; OperationId = $laterOperationId
                    ResourceIdentity = "FirewallRule:localhost:${ruleName}:${originalInstanceId}"
                    PolicyStore = 'localhost'; Name = $ruleName; OriginalInstanceID = $originalInstanceId
                    RecreatedInstanceID = $recreatedInstanceId; EvidenceArtifactName = 'FirewallRulesInventory'
                    EvidenceSHA256 = $inventoryHash; CreatedAtUtc = [DateTime]::UtcNow.ToString('o')
                    CreationObservation = $creationObservation
                    DesiredObservation = $desiredObservation
                }
                $laterManifest | Add-Member -MemberType NoteProperty -Name TestAggregateEffects -Value @($laterEffect)
                $progressPayload = [pscustomobject]@{
                    RunId = [string]$laterManifest.RunId; SessionId = [string]$laterManifest.Ownership.SessionId
                    RecoveryId = [guid]::NewGuid().ToString('D'); Sequence = 1
                    UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
                    Effects = @([pscustomobject]@{
                        EffectId = [string]$laterEffect.EffectId; Kind = 'Mutation'; MutationId = $laterMutationId
                        Status = 'Partial'; Reason = 'The firewall rule was recreated during a partial recovery.'
                        UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
                    })
                    Dependencies = @(); FirewallInstanceMappings = @($mapping)
                }
                $payloadJson = ConvertTo-Json -InputObject $progressPayload -Depth 24 -Compress
                $progressDocument = [pscustomobject]@{
                    SchemaVersion = '1.5.0'; PayloadJson = $payloadJson
                    SHA256 = [string](& $module { param([string]$Value) Get-LocalGpoAggregateRecoveryPayloadHash -PayloadJson $Value } $payloadJson)
                }
                $progressPath = Join-Path $laterRunPath 'owned-state-recovery.json'
                [IO.File]::WriteAllText($progressPath, (ConvertTo-Json -InputObject $progressDocument -Depth 28) + [Environment]::NewLine)
            }
            [IO.File]::WriteAllText($laterManifestPath, (ConvertTo-Json -InputObject $laterManifest -Depth 12) + [Environment]::NewLine)
        }
        return [pscustomobject]@{
            Fixture = $fixture; ScopePath = $scopePath; ManifestPath = $manifestPath
            LaterRunPath = $laterRunPath; LaterManifestPath = $laterManifestPath
            ProgressPath = Join-Path $currentRunPath 'owned-state-recovery.json'
            PolicyRecoveryPath = Join-Path $currentRunPath 'registry-policy-recovery.jsonl'
        }
    }

    function Invoke-OnDiskRegistryPolicyOrderingFixture {
        param($Fixture, [string]$ManifestPath, [switch]$WhatIf)
        & $module {
            param($TestState, $Path, $SimulateWhatIf)
            $script:RegistryPolicyRecoveryTestState = $TestState
            $arguments = @{ ManifestPath = $Path; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($SimulateWhatIf) { $arguments.WhatIf = $true }
            Restore-LocalGpoOwnedRegistryPolicy @arguments
        } $Fixture $ManifestPath ([bool]$WhatIf)
    }

    function Invoke-OnDiskAggregateOrderingFixture {
        param($Fixture, [string]$ManifestPath, [switch]$WhatIf)
        $arguments = @{ ManifestPath = $ManifestPath; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
        if ($WhatIf) { $arguments.WhatIf = $true }
        return Invoke-AggregateRecoveryFixture -State $Fixture -Arguments $arguments
    }

    function Add-FirewallProfileRecoveryMutation {
        param(
            [Parameter(Mandatory = $true)]$State,
            [string]$Name = 'Domain',
            [string]$PriorInboundAction = 'NotConfigured',
            [string]$PriorOutboundAction = 'Block',
            [string]$TerminalEvent = 'MutationCompleted'
        )

        $priorProfile = [pscustomobject]@{
            Name = $Name; Enabled = $false; DefaultInboundAction = $PriorInboundAction; DefaultOutboundAction = $PriorOutboundAction
            AllowLocalFirewallRules = $true; AllowLocalIPsecRules = $false
            LogAllowed = $false; LogBlocked = $true; LogFileName = 'C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log'; LogMaxSizeKilobytes = 4096
            PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local'
        }
        $profileRecord = [pscustomobject]@{
            Identity = "FirewallProfile:localhost:$Name"
            Profile = $priorProfile
            SourceIdentity = [pscustomobject]@{
                PolicyStore = 'localhost'; Name = $Name
                PolicyStoreSource = 'localhost'; PolicyStoreSourceType = 'Local'
            }
        }
        $stores = foreach ($policyStore in @('localhost', 'PersistentStore', 'ActiveStore')) {
            $profileItems = New-Object 'System.Collections.Generic.List[object]'
            if ($policyStore -eq 'localhost') { $profileItems.Add($profileRecord) }
            $profiles = $profileItems.ToArray()
            [pscustomobject]@{
                PolicyStore = $policyStore; Status = 'Captured'
                Profiles = [pscustomobject]@{ Status = if ($profiles.Count -eq 0) { 'Absent' } else { 'Captured' }; Count = $profiles.Count; Items = $profiles }
                Rules = [pscustomobject]@{ Status = 'Absent'; Count = 0; Items = @() }
            }
        }
        $inventory = [pscustomobject]@{ SchemaVersion = '1.1.0'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Stores = @($stores) }
        $inventoryFileName = 'FirewallRulesInventory-' + [guid]::NewGuid().ToString('N') + '.json'
        $inventoryPath = Join-Path $temporaryRoot $inventoryFileName
        [IO.File]::WriteAllText($inventoryPath, (ConvertTo-Json -InputObject $inventory -Depth 18), (New-Object System.Text.UTF8Encoding($false)))
        $hash = [string](Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash
        $artifact = [pscustomobject]@{
            Name = 'FirewallRulesInventory'; Status = 'Captured'; SHA256 = $hash; RelativePath = $inventoryFileName
        }
        $State.Manifest | Add-Member -MemberType NoteProperty -Name Artifacts -Value @($artifact) -Force
        $State.Manifest | Add-Member -MemberType NoteProperty -Name Selection -Value ([pscustomobject]@{
            SelectedOperations = @('Configure Firewall')
            FirewallChangesSelected = $true
            ChannelSelections = [pscustomobject]@{ RDP = 'Preserved'; WinRM = 'Preserved' }
        }) -Force

        $catalogDefinition = & $module {
            param($Manifest, $Name)
            $source = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                -Collection 'Profiles' -PolicyStore 'localhost' -Match @{ Name = $Name }
            return New-LocalGpoMutationDefinition -EntryId ('Firewall.Profile.' + (ConvertTo-LocalGpoFirewallEntrySegment -Value $Name)) `
                -Identity ('FirewallProfile:localhost:' + $Name) -Type FirewallProfile -Store 'localhost' `
                -PriorStateSources @($source) -ResourceName $Name -FirewallControlled
        } $State.Manifest $Name
        $priorReferences = & $module {
            param($Manifest, $Definition)
            Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $Definition
        } $State.Manifest $catalogDefinition

        $immediateProfile = $priorProfile | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $forwardProfile = $priorProfile | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $forwardProfile.Enabled = $true
        $forwardProfile.DefaultInboundAction = 'Block'
        $forwardProfile.DefaultOutboundAction = 'Allow'
        $State.FirewallProfileCurrent = $forwardProfile | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $State.FirewallProfileBaseline = $priorProfile
        $State.FirewallProfileSetCalls = New-Object 'System.Collections.Generic.List[object]'
        $State.FirewallProfileSetMode = 'Complete'
        $State.FirewallProfileInterrupted = $false

        $immediate = [pscustomobject]@{
            ResourceType = 'FirewallProfile'; PolicyStore = 'localhost'; Name = $Name; InstanceID = ''
            Status = 'Captured'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            Observed = [pscustomobject]@{ Profile = $immediateProfile }
        }
        $forward = [pscustomobject]@{
            ResourceType = 'FirewallProfile'; PolicyStore = 'localhost'; Name = $Name; InstanceID = ''
            Status = 'Captured'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
            Observed = [pscustomobject]@{ Profile = $forwardProfile }
        }
        $entryId = [string]$catalogDefinition.EntryId
        $mutationId = 'firewall-profile-' + [guid]::NewGuid().ToString('N')
        $State.OwnershipState.Mutations[$mutationId] = [pscustomobject]@{
            Intent = [pscustomobject]@{
                MutationId = $mutationId; Sequence = $State.OwnershipState.Mutations.Count + 1
                OperationId = 'configure-firewall-operation'; OperationName = 'Configure Firewall'
                Entry = [pscustomobject]@{
                    SchemaVersion = [string]$catalogDefinition.SchemaVersion; EntryId = $entryId
                    Identity = [string]$catalogDefinition.Identity; Type = 'FirewallProfile'; Store = 'localhost'
                    ResourceName = $Name; ResourceInstanceId = ''
                }
                IntendedState = [pscustomobject]@{
                    Action = 'Configure'; PolicyStore = 'localhost'; Name = $Name; Enabled = $true
                    DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'
                }
                ImmediatePriorState = $immediate; PriorStateReferences = @($priorReferences)
            }
            Terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = $forward }
        }
        return [pscustomobject]@{ MutationId = $mutationId; EntryId = $entryId; InventoryPath = $inventoryPath; BaselineProfile = $priorProfile }
    }

    function Add-AggregateTestMutation {
        param($State, [string]$MutationId, [int]$Sequence, [string]$Type = 'Service', [string]$TerminalEvent = 'MutationCompleted')
        $State.OwnershipState.Mutations[$MutationId] = [pscustomobject]@{
            Intent = [pscustomobject]@{
                MutationId = $MutationId; Sequence = $Sequence; OperationId = 'test-operation-' + $MutationId
                OperationName = 'Instrumented recovery test'
                Entry = [pscustomobject]@{ EntryId = 'Test.' + $MutationId; Type = $Type }
                IntendedState = [pscustomobject]@{ Value = 'Hardened' }; PriorStateReferences = @()
            }
            Terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = [pscustomobject]@{ Value = 'Hardened' } }
        }
    }

    function New-InstrumentedAggregateRecoveryHandler {
        param($State)
        $handler = [pscustomobject]@{
            Type = 'Service'
            State = $State
            Plan = $null
            RestoreStoredDefinitions = $null
            RefreshPolicy = $null
            RestoreLiveState = $null
            Verify = $null
        }
        $handler.Plan = {
            param($Context, $Effect)
            $id = [string]$Effect.MutationId
            $s = $handler.State
            $s.Events.Add("$id|Plan")
            if ($s.PlanOutcomes.ContainsKey($id)) { return $s.PlanOutcomes[$id] }
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'Instrumented plan authorized this effect.'; Observation = [pscustomobject]@{ Revision = 1 } }
        }.GetNewClosure()
        $handler.RestoreStoredDefinitions = {
            param($Context, $Effect)
            $id = [string]$Effect.MutationId
            $s = $handler.State
            $s.Events.Add("$id|RestoreStoredDefinitions")
            if ($s.PhaseOutcomes.ContainsKey("$id|RestoreStoredDefinitions")) {
                $spec = $s.PhaseOutcomes["$id|RestoreStoredDefinitions"]
                if ([bool]$spec.Throw) { throw [string]$spec.Reason }
                if ($null -ne $spec.Result) { return $spec.Result }
            }
            $s.Mutated[$id] = $true
            return [pscustomobject]@{ Status = 'Restored'; Reason = "RestoreStoredDefinitions observed for $id."; Observation = [pscustomobject]@{ MutationId = $id; Phase = 'RestoreStoredDefinitions' } }
        }.GetNewClosure()
        $handler.RefreshPolicy = {
            param($Context, $Effect)
            $id = [string]$Effect.MutationId
            $s = $handler.State
            $s.Events.Add("$id|RefreshPolicy")
            if ($s.PhaseOutcomes.ContainsKey("$id|RefreshPolicy")) {
                $spec = $s.PhaseOutcomes["$id|RefreshPolicy"]
                if ([bool]$spec.Throw) { throw [string]$spec.Reason }
                if ($null -ne $spec.Result) { return $spec.Result }
            }
            return [pscustomobject]@{ Status = 'Completed'; Reason = "RefreshPolicy observed for $id."; Observation = [pscustomobject]@{ MutationId = $id; Phase = 'RefreshPolicy' } }
        }.GetNewClosure()
        $handler.RestoreLiveState = {
            param($Context, $Effect)
            $id = [string]$Effect.MutationId
            $s = $handler.State
            $s.Events.Add("$id|RestoreLiveState")
            if ($s.PhaseOutcomes.ContainsKey("$id|RestoreLiveState")) {
                $spec = $s.PhaseOutcomes["$id|RestoreLiveState"]
                if ([bool]$spec.Throw) { throw [string]$spec.Reason }
                if ($null -ne $spec.Result) { return $spec.Result }
            }
            return [pscustomobject]@{ Status = 'Completed'; Reason = "RestoreLiveState observed for $id."; Observation = [pscustomobject]@{ MutationId = $id; Phase = 'RestoreLiveState' } }
        }.GetNewClosure()
        $handler.Verify = {
            param($Context, $Effect)
            $id = [string]$Effect.MutationId
            $s = $handler.State
            $s.Events.Add("$id|Verify")
            if ($s.PhaseOutcomes.ContainsKey("$id|Verify")) {
                $spec = $s.PhaseOutcomes["$id|Verify"]
                if ([bool]$spec.Throw) { throw [string]$spec.Reason }
                if ($null -ne $spec.Result) { return $spec.Result }
            }
            return [pscustomobject]@{ Status = 'Restored'; Reason = "Verify observed for $id."; Observation = [pscustomobject]@{ MutationId = $id; Phase = 'Verify' } }
        }.GetNewClosure()
        return $handler
    }

    function Set-InstrumentedAggregateRecoveryHandler {
        param($Handler)
        & $module { param($Value) $script:LocalGpoRecoveryHandlers['Service'] = $Value } $Handler
    }

    # Root cause of the native 5.1 ordering failure: a one-element blocker list must stay an array.
    $blockerListProbe = & $module {
        $mkBlocker = { param($Id) [pscustomobject]@{ CurrentMutationId = $Id; LaterRunId = 'later'; LaterMutationId = 'm'; LaterLifecycleStatus = 'Completed'; ResourceIdentity = 'r' } }
        $one = New-Object 'System.Collections.Generic.List[object]'; $one.Add((& $mkBlocker 'A'))
        $two = New-Object 'System.Collections.Generic.List[object]'; $two.Add((& $mkBlocker 'B')); $two.Add((& $mkBlocker 'B'))
        $ordering = [pscustomobject]@{ Blockers = @{ A = $one; B = $two } }
        [pscustomobject]@{
            Single = Get-LocalGpoRecoveryOrderingBlockerList -Ordering $ordering -MutationId 'A'
            Double = Get-LocalGpoRecoveryOrderingBlockerList -Ordering $ordering -MutationId 'B'
            None = Get-LocalGpoRecoveryOrderingBlockerList -Ordering $ordering -MutationId 'C'
        }
    }
    Assert-True ($blockerListProbe.Single -is [object[]] -and $blockerListProbe.Single.Length -eq 1 -and $blockerListProbe.Single[0].CurrentMutationId -ceq 'A') 'a single ordering blocker is returned as a one-element array (5.1 scalar PSCustomObject has no .Count)'
    Assert-True ($blockerListProbe.Double -is [object[]] -and $blockerListProbe.Double.Length -eq 2) 'multiple ordering blockers are returned as an array'
    Assert-True ($blockerListProbe.None -is [object[]] -and $blockerListProbe.None.Length -eq 0) 'no ordering blockers returns an empty array, not null'
    $journalIndexSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\Private\Backup.ps1'))
    Assert-True ($journalIndexSource -notmatch '\$(intentRecord|terminalRecord) = if \(') 'history journal record lookups are wrapped in @(if ...) so a single record keeps .Count on 5.1'

    $fixture = New-RecoveryFixture
    $result = Invoke-RecoveryFixture -State $fixture
    $ownedIdentity = ($fixture.TargetPath + '|' + $fixture.TargetName).ToUpperInvariant()
    Assert-True ($result.Status -eq 'Complete' -and $fixture.Definitions[$ownedIdentity].Value -eq 1) 'round trip restores the captured machine policy definition'
    Assert-True ($fixture.LiveValues[$ownedIdentity].Value -eq 7 -and $fixture.Definitions[$fixture.UnrelatedIdentity].Value -eq 9) 'round trip restores the distinct tattooed live value and preserves unrelated policy'
    Assert-True (($fixture.Events -join ',') -eq 'Import,Refresh,SetLive') 'live value is restored only after policy import and refresh'

    foreach ($orderingCase in @(
        [pscustomobject]@{ Name = 'completed'; Lifecycle = 'Completed'; Resource = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1'; Reason = '' },
        [pscustomobject]@{ Name = 'partial'; Lifecycle = 'Partial'; Resource = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1'; Reason = '' },
        [pscustomobject]@{ Name = 'interrupted'; Lifecycle = 'Interrupted'; Resource = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1'; Reason = '' },
        [pscustomobject]@{ Name = 'recreated firewall instance'; Lifecycle = 'Completed'; Resource = 'FirewallRule:localhost:owned-rule:recreated-instance'; Reason = '' },
        [pscustomobject]@{ Name = 'missing history'; Lifecycle = ''; Resource = ''; Reason = 'A later recovery-scope run has no ownership manifest.' },
        [pscustomobject]@{ Name = 'tampered history'; Lifecycle = ''; Resource = ''; Reason = 'A later recovery-scope run failed manifest or journal validation.' }
    )) {
        $orderingFixture = New-OrderingAssessmentFixture -LifecycleStatus $orderingCase.Lifecycle `
            -ResourceIdentity $orderingCase.Resource -Reason $orderingCase.Reason
        $orderingResult = Invoke-RecoveryFixture -State $orderingFixture
        $orderingTerminal = $orderingFixture.RecoveryHistory.Entries[$orderingFixture.MutationId].Terminal
        Assert-True ($orderingResult.Status -eq 'Uncertain' -and $orderingFixture.ImportCalls -eq 0 -and
            @($orderingFixture.Events | Where-Object { $_ -in @('Import', 'Refresh', 'SetLive') }).Count -eq 0 -and
            $orderingTerminal.Event -eq 'RecoveryUncertain' -and @($orderingTerminal.OrderingBlockers).Count -gt 0) `
            "policy-only recovery blocks a later $($orderingCase.Name) owner before import or live writes and keeps durable retry evidence"
    }
    foreach ($orderingCase in @(
        [pscustomobject]@{ Name = 'recovered'; Lifecycle = 'Recovered' },
        [pscustomobject]@{ Name = 'disjoint'; Lifecycle = '' }
    )) {
        $orderingFixture = New-OrderingAssessmentFixture -LifecycleStatus $orderingCase.Lifecycle
        $orderingResult = Invoke-RecoveryFixture -State $orderingFixture
        Assert-True ($orderingResult.Status -eq 'Complete' -and $orderingFixture.ImportCalls -eq 1 -and
            $orderingFixture.LiveValues[($orderingFixture.TargetPath + '|' + $orderingFixture.TargetName).ToUpperInvariant()].Value -eq 7) `
            "policy-only recovery succeeds when later ownership is $($orderingCase.Name) or provably disjoint"
    }
    $orderingWhatIfFixture = New-OrderingAssessmentFixture -LifecycleStatus 'Interrupted'
    $orderingWhatIfResult = Invoke-RecoveryFixture -State $orderingWhatIfFixture -WhatIf
    Assert-True ($orderingWhatIfResult.Status -eq 'Uncertain' -and $orderingWhatIfFixture.ImportCalls -eq 0 -and
        $orderingWhatIfFixture.RecoveryHistory.Records.Count -eq 0 -and @($orderingWhatIfFixture.Events).Count -eq 0) `
        'policy-only ordering WhatIf performs no imports, refreshes, live writes, or journal writes'

    $fixture = New-RecoveryFixture -PriorDefinitionPresent $false -PriorLivePresent $false
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Complete' -and -not $fixture.Definitions.ContainsKey($ownedIdentity) -and -not $fixture.LiveValues.ContainsKey($ownedIdentity)) 'recovery removes introduced policy and restores prior live-value absence'

    $fixture = New-ExecutionPolicyRecoveryFixture -PriorDefinitionPresent $false -PriorLivePresent $true
    $result = Invoke-RecoveryFixture -State $fixture
    $executionPolicyIdentity = ($fixture.TargetPath + '|' + $fixture.TargetName).ToUpperInvariant()
    $executionPolicyRecoveryTerminal = $fixture.RecoveryHistory.Entries[$fixture.MutationId].Terminal
    Assert-True ($result.Status -eq 'Complete' -and -not $fixture.Definitions.ContainsKey($executionPolicyIdentity) -and
        $fixture.LiveValues[$executionPolicyIdentity].Type -eq 'String' -and $fixture.LiveValues[$executionPolicyIdentity].Value -eq 'AllSigned' -and
        $executionPolicyRecoveryTerminal.Event -eq 'RecoveryCompleted' -and
        -not $executionPolicyRecoveryTerminal.ObservedState.Definition.Present -and
        $executionPolicyRecoveryTerminal.ObservedState.LiveValue.Value -eq 'AllSigned') 'execution-policy recovery removes a previously absent stored definition, restores a divergent tattooed live REG_SZ value, and durably observes both'

    $fixture = New-ExecutionPolicyRecoveryFixture -PriorDefinitionPresent $true -PriorLivePresent $true
    $result = Invoke-RecoveryFixture -State $fixture
    $executionPolicyIdentity = ($fixture.TargetPath + '|' + $fixture.TargetName).ToUpperInvariant()
    $executionPolicyRecoveryTerminal = $fixture.RecoveryHistory.Entries[$fixture.MutationId].Terminal
    Assert-True ($result.Status -eq 'Complete' -and $fixture.Definitions[$executionPolicyIdentity].Value -eq 'AllSigned' -and
        $fixture.LiveValues[$executionPolicyIdentity].Value -eq 'Bypass' -and
        $executionPolicyRecoveryTerminal.ObservedState.Definition.Value -eq 'AllSigned' -and
        $executionPolicyRecoveryTerminal.ObservedState.LiveValue.Value -eq 'Bypass') 'execution-policy recovery restores a prior stored AllSigned definition separately from the prior live Bypass value and records the verified terminal result'

    $fixture = New-RecoveryFixture -Scenario PartialImport
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Partial' -and $fixture.ImportCalls -eq 1 -and $fixture.Definitions[$ownedIdentity].Value -eq 1) 'partial imports are reported and their observed policy state is retained'
    Assert-True ($fixture.Definitions[$fixture.UnrelatedIdentity].Value -eq 9) 'partial import recovery preserves unrelated policy'

    $fixture = New-RecoveryFixture -Scenario ImportFailureNoApply
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Failed' -and $result.FailedCount -eq 1 -and $fixture.Definitions[$ownedIdentity].Value -eq 0) 'a failed import with no applied prior state is reported as failed'

    $fixture = New-RecoveryFixture -Scenario RefreshFailure
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Partial' -and $result.PartialCount -eq 1) 'refresh failure is reported as partial recovery after policy mutation'
    Assert-True ($fixture.RecoveryHistory.Entries[$fixture.MutationId].Terminal.RefreshStatus -eq 'Failed') 'refresh failure is retained in recovery history'

    $fixture = New-RecoveryFixture
    $originalRecoveryId = [guid]::NewGuid().ToString('N')
    $openIntent = [pscustomobject]@{
        Event = 'RecoveryIntent'; RecoveryId = $originalRecoveryId; MutationId = $fixture.MutationId; EntryId = 'SMB.SMB1'
        PriorDefinition = $fixture.MutationState.Intent.PriorStateReferences[0].StoredDefinition
        PriorLiveValue = $fixture.MutationState.Intent.PriorStateReferences[1].StoredValue
        IntendedState = $fixture.MutationState.Intent.IntendedState
    }
    $fixture.RecoveryHistory.Records = @([pscustomobject]@{ Event = 'RecoveryStarted'; RecoveryId = $originalRecoveryId; MutationIds = @($fixture.MutationId) }, $openIntent)
    $fixture.RecoveryHistory.Entries[$fixture.MutationId] = [pscustomobject]@{ Intent = $openIntent; Terminal = [pscustomobject]@{ RecoveryId = $originalRecoveryId } }
    $result = Invoke-RecoveryFixture -State $fixture
    $recoveryIntentRecords = @($fixture.RecoveryHistory.Records | Where-Object Event -eq 'RecoveryIntent')
    Assert-True ($result.Status -eq 'Complete' -and $recoveryIntentRecords.Count -eq 1 -and
        $fixture.RecoveryHistory.Entries[$fixture.MutationId].Terminal.RecoveryId -eq $originalRecoveryId) 'interrupted recovery resumes its existing intent without a duplicate'

    $fixture = New-RecoveryFixture
    $originalRecoveryId = [guid]::NewGuid().ToString('N')
    $openIntent = [pscustomobject]@{
        Event = 'RecoveryIntent'; RecoveryId = $originalRecoveryId; MutationId = $fixture.MutationId; EntryId = 'SMB.SMB1'
        PriorDefinition = $fixture.MutationState.Intent.PriorStateReferences[0].StoredDefinition
        PriorLiveValue = $fixture.MutationState.Intent.PriorStateReferences[1].StoredValue
        IntendedState = $fixture.MutationState.Intent.IntendedState
    }
    $fixture.RecoveryHistory.Records = @([pscustomobject]@{ Event = 'RecoveryStarted'; RecoveryId = $originalRecoveryId; MutationIds = @($fixture.MutationId) }, $openIntent)
    $fixture.RecoveryHistory.Entries[$fixture.MutationId] = [pscustomobject]@{ Intent = $openIntent; Terminal = [pscustomobject]@{ RecoveryId = $originalRecoveryId } }
    $fixture.Definitions[$ownedIdentity] = $fixture.MutationState.Intent.PriorStateReferences[0].StoredDefinition
    $fixture.LiveValues[$ownedIdentity] = [pscustomobject]@{
        Path = 'HKLM:\' + $fixture.TargetPath; Name = $fixture.TargetName; KeyPresent = $true
        Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
    }
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Complete' -and $fixture.Definitions[$ownedIdentity].Value -eq 1 -and
        $fixture.LiveValues[$ownedIdentity].Value -eq 7 -and
        $fixture.RecoveryHistory.Entries[$fixture.MutationId].Terminal.RecoveryId -eq $originalRecoveryId) 'a retry after policy refresh reapplies tattooed live state from the open recovery intent'

    $fixture = New-RecoveryFixture
    $fixture.MutationState.Intent.IntendedState.Value = [uint32]1
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Failed' -and $fixture.ImportCalls -eq 0) 'tampered hardening intent is rejected before restore mutation'

    $fixture = New-RecoveryFixture
    $fixture.Definitions[$ownedIdentity].Value = [uint32]4
    $fixture.LiveValues[$ownedIdentity].Value = [uint32]4
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Uncertain' -and $fixture.ImportCalls -eq 0) 'unrecognized current values are treated as conflicts without overwrite'

    $fixture = New-RecoveryFixture
    $result = Invoke-RecoveryFixture -State $fixture
    $importCalls = $fixture.ImportCalls
    $repeatResult = Invoke-RecoveryFixture -State $fixture
    Assert-True ($repeatResult.Status -eq 'Complete' -and $repeatResult.Entries[0].Status -eq 'AlreadyRestored' -and $fixture.ImportCalls -eq $importCalls) 'repeated recovery recognizes the verified completed state'

    $fixture = New-RecoveryFixture
    $result = Invoke-RecoveryFixture -State $fixture -WhatIf
    Assert-True ($result.Status -eq 'Planned' -and $result.PlannedCount -eq 1 -and $fixture.ImportCalls -eq 0 -and $fixture.RecoveryHistory.Records.Count -eq 0) 'WhatIf reports planned recovery without writing a recovery journal'

    $fixture = New-RecoveryFixture
    $fixture.MutationState.Intent.PriorStateReferences[1].StoredValue.Type = 'UnsupportedKind'
    $result = Invoke-RecoveryFixture -State $fixture
    Assert-True ($result.Status -eq 'Unsupported' -and $fixture.ImportCalls -eq 0) 'unsupported captured live-value types stop before mutation'

    # The aggregate dispatcher accounts for the entire replayed ownership
    # history and dispatches the reversible state types with concrete handlers.
    $fixture = New-RecoveryFixture
    $aggregateArguments = @{ ManifestPath = Join-Path $temporaryRoot 'run-manifest.json'; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $aggregateIdentity = ($fixture.TargetPath + '|' + $fixture.TargetName).ToUpperInvariant()
    Assert-True ($aggregate.Status -eq 'Complete' -and $aggregate.Effects.Count -eq 1 -and
        $aggregate.Effects[0].Status -eq 'Restored' -and $fixture.LiveValues[$aggregateIdentity].Value -eq 7) `
        ("aggregate recovery dispatches registry policy and reaches final captured live-state verification (status=$($aggregate.Status), effect=$($aggregate.Effects[0].Status), reason=$($aggregate.Effects[0].Reason), errors=$($aggregate.Errors -join '; '), live=$($fixture.LiveValues[$aggregateIdentity].Value))")
    $historyJournalReader = & $module { (Get-Command Get-LocalGpoRegistryPolicyRecoveryJournalState -CommandType Function).ScriptBlock }
    & $module {
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value {
            param($Manifest, $OwnershipState)
            return [pscustomobject]@{ Entries = @{}; Records = @(); NextSequence = 1 }
        }
    }
    try {
        $aggregateRecoveryEvidence = & $module {
            param($Manifest, $OwnershipState)
            Get-LocalGpoOwnershipHistoryRecoveryStates -Manifest $Manifest -OwnershipState $OwnershipState
        } $fixture.Manifest $fixture.OwnershipState
        Assert-True ($aggregateRecoveryEvidence.States[$fixture.MutationId].Event -eq 'RecoveryCompleted') `
            'ownership history recognizes a completed aggregate recovery progress record without policy-only journal evidence'
    } finally {
        & $module { param($Original) Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value $Original } $historyJournalReader
    }

    $orderedAggregateFixture = New-OrderingAssessmentFixture -LifecycleStatus 'Completed'
    Clear-AggregateRecoveryProgress
    $orderedAggregate = Invoke-AggregateRecoveryFixture -State $orderedAggregateFixture -Arguments $aggregateArguments
    $orderedAggregateProgress = Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json
    $orderedAggregatePayload = $orderedAggregateProgress.PayloadJson | ConvertFrom-Json
    Assert-True ($orderedAggregate.Status -eq 'Uncertain' -and $orderedAggregateFixture.ImportCalls -eq 0 -and
        @($orderedAggregateFixture.Events | Where-Object { $_ -in @('Import', 'Refresh', 'SetLive') }).Count -eq 0 -and
        $orderedAggregatePayload.Effects[0].Status -eq 'Uncertain' -and $orderedAggregatePayload.Effects[0].Reason -match 'later run') `
        'public aggregate recovery blocks a later completed owner before policy import and persists ordering evidence for retry'

    foreach ($orderingCase in @(
        [pscustomobject]@{ Name = 'partial'; Lifecycle = 'Partial'; Resource = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1'; Reason = '' },
        [pscustomobject]@{ Name = 'interrupted'; Lifecycle = 'Interrupted'; Resource = 'RegistryValue:SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS\SMB1'; Reason = '' },
        [pscustomobject]@{ Name = 'recreated firewall instance'; Lifecycle = 'Completed'; Resource = 'FirewallRule:localhost:owned-rule:recreated-instance'; Reason = '' },
        [pscustomobject]@{ Name = 'missing history'; Lifecycle = ''; Resource = ''; Reason = 'A later recovery-scope run has no ownership manifest.' },
        [pscustomobject]@{ Name = 'tampered history'; Lifecycle = ''; Resource = ''; Reason = 'A later recovery-scope run failed manifest or journal validation.' }
    )) {
        $orderingFixture = New-OrderingAssessmentFixture -LifecycleStatus $orderingCase.Lifecycle `
            -ResourceIdentity $orderingCase.Resource -Reason $orderingCase.Reason
        Clear-AggregateRecoveryProgress
        $orderingAggregate = Invoke-AggregateRecoveryFixture -State $orderingFixture -Arguments $aggregateArguments
        $orderingProgress = Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json
        $orderingPayload = $orderingProgress.PayloadJson | ConvertFrom-Json
        Assert-True ($orderingAggregate.Status -eq 'Uncertain' -and $orderingFixture.ImportCalls -eq 0 -and
            @($orderingFixture.Events | Where-Object { $_ -in @('Import', 'Refresh', 'SetLive') }).Count -eq 0 -and
            $orderingPayload.Effects[0].Status -eq 'Uncertain' -and $orderingPayload.Effects[0].Reason -match 'Recovery ordering') `
            "public aggregate recovery blocks a later $($orderingCase.Name) owner before policy import and retains durable retry evidence"
    }

    foreach ($orderingCase in @(
        [pscustomobject]@{ Name = 'recovered'; Lifecycle = 'Recovered' },
        [pscustomobject]@{ Name = 'disjoint'; Lifecycle = '' }
    )) {
        $orderingFixture = New-OrderingAssessmentFixture -LifecycleStatus $orderingCase.Lifecycle
        Clear-AggregateRecoveryProgress
        $orderingAggregate = Invoke-AggregateRecoveryFixture -State $orderingFixture -Arguments $aggregateArguments
        Assert-True ($orderingAggregate.Status -eq 'Complete' -and $orderingFixture.ImportCalls -eq 1) `
            "public aggregate recovery succeeds when later ownership is $($orderingCase.Name) or provably disjoint"
    }

    $orderedWhatIfFixture = New-OrderingAssessmentFixture -LifecycleStatus 'Interrupted'
    Clear-AggregateRecoveryProgress
    $orderedWhatIfArguments = $aggregateArguments.Clone(); $orderedWhatIfArguments.WhatIf = $true
    $orderedWhatIfAggregate = Invoke-AggregateRecoveryFixture -State $orderedWhatIfFixture -Arguments $orderedWhatIfArguments
    Assert-True ($orderedWhatIfAggregate.Status -eq 'Planned' -and $orderedWhatIfFixture.ImportCalls -eq 0 -and
        @($orderedWhatIfFixture.Events).Count -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'public aggregate WhatIf discovers ordering conflicts without policy, live-state, or progress writes'

    $canonicalOrderingResource = 'RegistryValue:SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1'
    foreach ($publicRecoveryCommand in @('RegistryPolicy', 'Aggregate')) {
        foreach ($orderingCase in @(
            [pscustomobject]@{ Name = 'completed overlap'; Lifecycle = 'Completed'; Resource = @($canonicalOrderingResource); Missing = $false; Tampered = $false; Blocked = $true },
            [pscustomobject]@{ Name = 'partial overlap'; Lifecycle = 'Partial'; Resource = @($canonicalOrderingResource); Missing = $false; Tampered = $false; Blocked = $true },
            [pscustomobject]@{ Name = 'interrupted overlap'; Lifecycle = 'Interrupted'; Resource = @($canonicalOrderingResource); Missing = $false; Tampered = $false; Blocked = $true },
            [pscustomobject]@{ Name = 'recovered overlap'; Lifecycle = 'Recovered'; Resource = @($canonicalOrderingResource); Missing = $false; Tampered = $false; Blocked = $false },
            [pscustomobject]@{ Name = 'disjoint completed run'; Lifecycle = 'Completed'; Resource = @('RegistryValue:SYSTEM\OTHER\KEY\VALUE'); Missing = $false; Tampered = $false; Blocked = $false },
            [pscustomobject]@{ Name = 'missing later manifest'; Lifecycle = ''; Resource = @(); Missing = $true; Tampered = $false; Blocked = $true },
            [pscustomobject]@{ Name = 'tampered later manifest'; Lifecycle = 'Completed'; Resource = @($canonicalOrderingResource); Missing = $false; Tampered = $true; Blocked = $true }
        )) {
            $onDiskOrderingFixture = New-OnDiskOrderingAssessmentFixture -Name ($publicRecoveryCommand + '-' + $orderingCase.Name) `
                -LifecycleStatus $orderingCase.Lifecycle -ResourceIdentities $orderingCase.Resource `
                -MissingManifest:$orderingCase.Missing -TamperedManifest:$orderingCase.Tampered
            if ($publicRecoveryCommand -eq 'RegistryPolicy') {
                $onDiskResult = Invoke-OnDiskRegistryPolicyOrderingFixture -Fixture $onDiskOrderingFixture.Fixture `
                    -ManifestPath $onDiskOrderingFixture.ManifestPath
            } else {
                $onDiskResult = Invoke-OnDiskAggregateOrderingFixture -Fixture $onDiskOrderingFixture.Fixture `
                    -ManifestPath $onDiskOrderingFixture.ManifestPath
            }

            if ($orderingCase.Blocked) {
                $onDiskEffectStatuses = if ($publicRecoveryCommand -eq 'Aggregate') {
                    @($onDiskResult.Effects | ForEach-Object { [string]$_.Status })
                } else {
                    @($onDiskResult.Entries | ForEach-Object { [string]$_.Status })
                }
                Assert-True ($onDiskResult.Status -ne 'Complete' -and $onDiskOrderingFixture.Fixture.ImportCalls -eq 0 -and
                    @($onDiskOrderingFixture.Fixture.Events).Count -eq 0 -and @($onDiskEffectStatuses | Where-Object { $_ -notin @('Uncertain', 'Failed') }).Count -eq 0) `
                    "$publicRecoveryCommand public recovery discovers the on-disk $($orderingCase.Name) through the real ordering assessment and blocks before policy or live writes"
                if ($publicRecoveryCommand -eq 'Aggregate') {
                    $onDiskProgress = Get-Content -LiteralPath $onDiskOrderingFixture.ProgressPath -Raw | ConvertFrom-Json
                    $onDiskProgressPayload = $onDiskProgress.PayloadJson | ConvertFrom-Json
                    $onDiskProgressEffect = @($onDiskProgressPayload.Effects | Where-Object EffectId -eq ('Mutation:' + $onDiskOrderingFixture.Fixture.MutationId))[0]
                    Assert-True ($null -ne $onDiskProgressEffect -and $onDiskProgressEffect.Status -eq 'Uncertain' -and
                        $onDiskProgressEffect.Reason -match 'Recovery ordering') `
                        "$publicRecoveryCommand persists ordering evidence for retry after the on-disk $($orderingCase.Name)"
                } else {
                    $onDiskPolicyTerminal = $onDiskOrderingFixture.Fixture.RecoveryHistory.Entries[$onDiskOrderingFixture.Fixture.MutationId].Terminal
                    Assert-True ($null -ne $onDiskPolicyTerminal -and $onDiskPolicyTerminal.Event -eq 'RecoveryUncertain') `
                        "$publicRecoveryCommand retains policy-only recovery evidence for retry after the on-disk $($orderingCase.Name)"
                }
            } else {
                Assert-True ($onDiskResult.Status -eq 'Complete' -and $onDiskOrderingFixture.Fixture.ImportCalls -eq 1) `
                    "$publicRecoveryCommand public recovery proceeds when on-disk ownership is $($orderingCase.Name)"
            }
        }
    }

    $mappedFirewallOrderingFixture = New-OnDiskOrderingAssessmentFixture -Name 'recreated-firewall-instance-public-recovery' `
        -LifecycleStatus 'Partial' -ResourceIdentities @($canonicalOrderingResource) -RecreatedFirewallInstanceMapping
    $mappedLaterCandidate = & $module {
        param($Path, $ScopePath, $MachineIdentity)
        Get-LocalGpoOwnershipHistoryCandidate -ManifestPath $Path -RecoveryScopePath $ScopePath `
            -ExpectedMachineIdentity $MachineIdentity
    } $mappedFirewallOrderingFixture.LaterManifestPath $mappedFirewallOrderingFixture.ScopePath `
        $mappedFirewallOrderingFixture.Fixture.Manifest.MachineIdentity
    $recreatedRuleResource = 'FirewallRule:localhost:owned-rule:recreated-instance'
    $mappedFirewallEffect = @($mappedLaterCandidate.Effects | Where-Object {
        [string]$_.MutationId -ceq 'later-firewall-mutation'
    })[0]
    $mappedEvidence = @($mappedLaterCandidate.FirewallInstanceMappings | Where-Object {
        [string]$_.RecreatedInstanceID -ceq 'recreated-instance'
    })[0]
    $mappedArtifactPath = Join-Path $mappedFirewallOrderingFixture.LaterRunPath 'Inventories/firewall-rules.json'
    $mappedArtifactHash = [string](Get-FileHash -LiteralPath $mappedArtifactPath -Algorithm SHA256 -ErrorAction Stop).Hash
    Assert-True ($mappedLaterCandidate.Status -eq 'Validated' -and $null -ne $mappedEvidence -and
        $mappedEvidence.EvidenceArtifactName -eq 'FirewallRulesInventory' -and
        [string]::Equals([string]$mappedEvidence.EvidenceSHA256, $mappedArtifactHash, [StringComparison]::OrdinalIgnoreCase) -and
        @($mappedFirewallEffect.ResourceIdentities | Where-Object { $_ -ceq $recreatedRuleResource }).Count -eq 1) `
        'on-disk recreated firewall InstanceID evidence passes the production progress schema and artifact-binding validator and adds the recreated canonical resource'

    foreach ($publicRecoveryCommand in @('RegistryPolicy', 'Aggregate')) {
        if ($publicRecoveryCommand -eq 'RegistryPolicy') {
            $mappedPublicResult = Invoke-OnDiskRegistryPolicyOrderingFixture -Fixture $mappedFirewallOrderingFixture.Fixture `
                -ManifestPath $mappedFirewallOrderingFixture.ManifestPath
            $mappedPolicyTerminal = $mappedFirewallOrderingFixture.Fixture.RecoveryHistory.Entries[
                $mappedFirewallOrderingFixture.Fixture.MutationId
            ].Terminal
            Assert-True ($mappedPublicResult.Status -eq 'Uncertain' -and
                $mappedFirewallOrderingFixture.Fixture.ImportCalls -eq 0 -and
                @($mappedFirewallOrderingFixture.Fixture.Events).Count -eq 0 -and
                $mappedPolicyTerminal.Event -eq 'RecoveryUncertain' -and @($mappedPolicyTerminal.OrderingBlockers).Count -gt 0) `
                'public policy-only recovery blocks before writes and retains retry evidence when the same validated later run includes a recreated firewall mapping and an overlapping registry owner'
        } else {
            $mappedPublicResult = Invoke-OnDiskAggregateOrderingFixture -Fixture $mappedFirewallOrderingFixture.Fixture `
                -ManifestPath $mappedFirewallOrderingFixture.ManifestPath
            $mappedAggregateProgress = Get-Content -LiteralPath $mappedFirewallOrderingFixture.ProgressPath -Raw | ConvertFrom-Json
            $mappedAggregatePayload = $mappedAggregateProgress.PayloadJson | ConvertFrom-Json
            $mappedFirewallBlock = @($mappedAggregatePayload.Effects | Where-Object {
                [string]$_.EffectId -ceq 'Mutation:older-mapped-firewall-mutation'
            })[0]
            Assert-True ($mappedPublicResult.Status -eq 'Uncertain' -and
                $mappedFirewallOrderingFixture.Fixture.ImportCalls -eq 0 -and
                @($mappedFirewallOrderingFixture.Fixture.Events).Count -eq 0 -and
                $mappedFirewallBlock.Status -eq 'Uncertain' -and $mappedFirewallBlock.Reason -match [regex]::Escape($recreatedRuleResource)) `
                'public aggregate recovery blocks the older firewall mutation on the validated recreated InstanceID before writes and persists retry evidence'
        }
    }

    foreach ($publicRecoveryCommand in @('RegistryPolicy', 'Aggregate')) {
        $onDiskWhatIfFixture = New-OnDiskOrderingAssessmentFixture -Name ($publicRecoveryCommand + '-whatif') `
            -LifecycleStatus 'Interrupted' -ResourceIdentities @($canonicalOrderingResource)
        if ($publicRecoveryCommand -eq 'RegistryPolicy') {
            $onDiskWhatIfResult = Invoke-OnDiskRegistryPolicyOrderingFixture -Fixture $onDiskWhatIfFixture.Fixture `
                -ManifestPath $onDiskWhatIfFixture.ManifestPath -WhatIf
            Assert-True ($onDiskWhatIfResult.Status -eq 'Uncertain' -and $onDiskWhatIfFixture.Fixture.ImportCalls -eq 0 -and
                @($onDiskWhatIfFixture.Fixture.Events).Count -eq 0 -and $onDiskWhatIfFixture.Fixture.RecoveryHistory.Records.Count -eq 0 -and
                -not (Test-Path -LiteralPath $onDiskWhatIfFixture.PolicyRecoveryPath -PathType Leaf)) `
                'policy-only WhatIf discovers a real on-disk later overlap and performs no policy, live-state, or recovery-journal writes'
        } else {
            $onDiskWhatIfResult = Invoke-OnDiskAggregateOrderingFixture -Fixture $onDiskWhatIfFixture.Fixture `
                -ManifestPath $onDiskWhatIfFixture.ManifestPath -WhatIf
            Assert-True ($onDiskWhatIfResult.Status -eq 'Planned' -and $onDiskWhatIfFixture.Fixture.ImportCalls -eq 0 -and
                @($onDiskWhatIfFixture.Fixture.Events).Count -eq 0 -and
                -not (Test-Path -LiteralPath $onDiskWhatIfFixture.ProgressPath -PathType Leaf)) `
                'aggregate WhatIf discovers a real on-disk later overlap and performs no policy, live-state, or progress writes'
        }
    }

    $firewallProfileRecoveryOriginals = & $module {
        [pscustomobject]@{
            GetProfile = (Get-Command Get-NetFirewallProfile -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            SetProfile = (Get-Command Set-NetFirewallProfile -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            ProgressWriter = (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock
        }
    }
    & $module {
        Set-Item -Path Function:script:Get-NetFirewallProfile -Value {
            [CmdletBinding()]
            param([string]$PolicyStore)
            if ($PolicyStore -cne 'localhost') { throw "Unexpected profile store '$PolicyStore'." }
            return $script:RegistryPolicyRecoveryTestState.FirewallProfileCurrent
        }
        Set-Item -Path Function:script:Set-NetFirewallProfile -Value {
            [CmdletBinding()]
            param(
                [string]$PolicyStore, [string]$Profile, [bool]$Enabled,
                [string]$DefaultInboundAction, [string]$DefaultOutboundAction
            )
            $state = $script:RegistryPolicyRecoveryTestState
            if ($PolicyStore -cne 'localhost' -or $Profile -cne 'Domain') { throw 'Profile recovery targeted an unexpected store or profile.' }
            $state.FirewallProfileSetCalls.Add([pscustomobject]@{ BoundParameterNames = @($PSBoundParameters.Keys) })
            if ($state.FirewallProfileSetMode -eq 'FailBeforeWrite') { throw 'simulated firewall profile setter failure' }
            if ($state.FirewallProfileSetMode -eq 'PartialWrite') {
                $state.FirewallProfileCurrent.Enabled = [bool]$state.FirewallProfileBaseline.Enabled
                $state.FirewallProfileCurrent.DefaultInboundAction = [string]$state.FirewallProfileBaseline.DefaultInboundAction
                throw 'simulated partial firewall profile write'
            }
            $state.FirewallProfileCurrent.Enabled = $Enabled
            $state.FirewallProfileCurrent.DefaultInboundAction = $DefaultInboundAction
            $state.FirewallProfileCurrent.DefaultOutboundAction = $DefaultOutboundAction
        }
    }

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $profileFixture.FirewallProfileSetMode = 'PartialWrite'
    $profileFixture.FirewallProfileCurrent.AllowLocalFirewallRules = $false
    $profileFixture.FirewallProfileCurrent.AllowLocalIPsecRules = $true
    $profileFixture.FirewallProfileCurrent.LogAllowed = $true
    $profileFixture.FirewallProfileCurrent.LogBlocked = $false
    $profileFixture.FirewallProfileCurrent.LogFileName = 'C:\\Temp\\firewall-recovery-test.log'
    $profileFixture.FirewallProfileCurrent.LogMaxSizeKilobytes = 8192
    Clear-AggregateRecoveryProgress
    $partialProfileAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $partialProfileEffect = @($partialProfileAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($partialProfileAggregate.Status -eq 'Partial' -and $partialProfileEffect.Status -eq 'Partial' -and
        @($partialProfileEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Completed' -and $_.Outcome -eq 'Partial' }).Count -eq 1 -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 1) `
        'a partial firewall profile write is recorded as unresolved recovery work with durable phase evidence'
    $profileFixture.FirewallProfileSetMode = 'Complete'
    $profileRetryAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $profileRetryEffect = @($profileRetryAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    $profileSetParameters = @($profileFixture.FirewallProfileSetCalls[1].BoundParameterNames)
    Assert-True ($profileRetryAggregate.Status -eq 'Complete' -and $profileRetryEffect.Status -eq 'Restored' -and
        $profileFixture.FirewallProfileCurrent.Enabled -eq $false -and
        $profileFixture.FirewallProfileCurrent.DefaultInboundAction -ceq 'NotConfigured' -and
        $profileFixture.FirewallProfileCurrent.DefaultOutboundAction -ceq 'Block' -and
        $profileFixture.FirewallProfileCurrent.AllowLocalFirewallRules -eq $false -and
        $profileFixture.FirewallProfileCurrent.AllowLocalIPsecRules -eq $true -and
        $profileFixture.FirewallProfileCurrent.LogAllowed -eq $true -and $profileFixture.FirewallProfileCurrent.LogBlocked -eq $false -and
        $profileFixture.FirewallProfileCurrent.LogFileName -ceq 'C:\\Temp\\firewall-recovery-test.log' -and
        $profileFixture.FirewallProfileCurrent.LogMaxSizeKilobytes -eq 8192 -and
        @($profileSetParameters | Where-Object { $_ -in @('Enabled', 'DefaultInboundAction', 'DefaultOutboundAction') }).Count -eq 3 -and
        @($profileSetParameters | Where-Object { $_ -match 'AllowLocal|Log' }).Count -eq 0) `
        ("profile retry restores owned fields only and preserves unowned settings (status=$($profileRetryAggregate.Status); effect=$($profileRetryEffect.Status); enabled=$($profileFixture.FirewallProfileCurrent.Enabled); inbound=$($profileFixture.FirewallProfileCurrent.DefaultInboundAction); outbound=$($profileFixture.FirewallProfileCurrent.DefaultOutboundAction); merge=$($profileFixture.FirewallProfileCurrent.AllowLocalFirewallRules)/$($profileFixture.FirewallProfileCurrent.AllowLocalIPsecRules); logging=$($profileFixture.FirewallProfileCurrent.LogAllowed)/$($profileFixture.FirewallProfileCurrent.LogBlocked)/$($profileFixture.FirewallProfileCurrent.LogFileName)/$($profileFixture.FirewallProfileCurrent.LogMaxSizeKilobytes); setCalls=$($profileFixture.FirewallProfileSetCalls.Count); params=$($profileSetParameters -join ','))")

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $profileFixture.FirewallProfileCurrent.DefaultInboundAction = 'Allow'
    Clear-AggregateRecoveryProgress
    $externalProfileAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $externalProfileEffect = @($externalProfileAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($externalProfileAggregate.Status -eq 'Uncertain' -and $externalProfileEffect.Status -eq 'Conflict' -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 0 -and $profileFixture.FirewallProfileCurrent.DefaultInboundAction -ceq 'Allow') `
        'an external owned-field change is preserved and blocks profile recovery before any write'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $profileFixture.OwnershipState.Mutations[$profileMutation.MutationId].Intent.ImmediatePriorState.Observed.Profile.DefaultInboundAction = 'Allow'
    Clear-AggregateRecoveryProgress
    $immediateMismatchAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $immediateMismatchEffect = @($immediateMismatchAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($immediateMismatchAggregate.Status -eq 'Uncertain' -and $immediateMismatchEffect.Status -eq 'Conflict' -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 0) `
        'a drifted immediate prior profile observation cannot authorize restoration over the preparation baseline'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $profileFixture.OwnershipState.Mutations[$profileMutation.MutationId].Terminal.ObservedState.Observed.Profile.DefaultOutboundAction = 'Block'
    Clear-AggregateRecoveryProgress
    $invalidForwardAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $invalidForwardEffect = @($invalidForwardAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($invalidForwardAggregate.Status -eq 'Failed' -and $invalidForwardEffect.Status -eq 'Failed' -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 0) `
        'a completed firewall profile forward outcome must match every intended owned field'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    [IO.File]::AppendAllText($profileMutation.InventoryPath, 'tampered')
    Clear-AggregateRecoveryProgress
    $tamperedProfileAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $tamperedProfileEffect = @($tamperedProfileAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($tamperedProfileAggregate.Status -eq 'Failed' -and $tamperedProfileEffect.Status -eq 'Failed' -and
        $tamperedProfileEffect.Reason -match 'SHA-256' -and $profileFixture.FirewallProfileSetCalls.Count -eq 0) `
        'profile recovery rejects a tampered preparation inventory hash before mutation'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $alreadyRestoredProfile = $profileMutation.BaselineProfile | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    $profileFixture.FirewallProfileCurrent = $alreadyRestoredProfile
    Clear-AggregateRecoveryProgress
    $alreadyRestoredAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $alreadyRestoredEffect = @($alreadyRestoredAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    Assert-True ($alreadyRestoredAggregate.Status -eq 'Complete' -and $alreadyRestoredEffect.Status -eq 'AlreadyRestored' -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 0) 'an already-restored profile is verified without another write'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    Clear-AggregateRecoveryProgress
    $profileWhatIfArguments = $aggregateArguments.Clone(); $profileWhatIfArguments.WhatIf = $true
    $profileWhatIfAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $profileWhatIfArguments
    Assert-True ($profileWhatIfAggregate.Status -eq 'Planned' -and $profileFixture.FirewallProfileSetCalls.Count -eq 0 -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'aggregate WhatIf plans profile recovery without writes or persisted recovery progress'

    $profileFixture = New-RecoveryFixture -Scenario RefreshFailure
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    Clear-AggregateRecoveryProgress
    $profileRefreshFailureAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $profileRefreshFailureEffect = @($profileRefreshFailureAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    $failedRegistryEffect = @($profileRefreshFailureAggregate.Effects | Where-Object Type -eq 'MachineRegistryPolValue')[0]
    Assert-True ($profileRefreshFailureAggregate.Status -eq 'Partial' -and $profileRefreshFailureEffect.Status -eq 'Restored' -and
        $failedRegistryEffect.Status -eq 'Partial' -and $null -eq $failedRegistryEffect.Phases.PSObject.Properties['RestoreLiveState'] -and
        -not ($profileFixture.Events -contains 'SetLive') -and
        $null -ne $profileRefreshFailureEffect.Phases.PSObject.Properties['RefreshPolicy'] -and
        [string]$profileRefreshFailureEffect.Phases.RefreshPolicy.Outcome -eq 'Succeeded') `
        'firewall recovery can finish independently while a failed policy refresh blocks the final registry live-state restore and aggregate Complete'

    $profileFixture = New-RecoveryFixture
    $profileFixture.OwnershipState.Mutations.Clear()
    $profileMutation = Add-FirewallProfileRecoveryMutation -State $profileFixture
    $profileOriginalProgressWriter = $firewallProfileRecoveryOriginals.ProgressWriter
    & $module {
        param($OriginalWriter)
        $script:FirewallProfileRecoveryOriginalProgressWriter = $OriginalWriter
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $state = $script:RegistryPolicyRecoveryTestState
            $profileEffect = @($Payload.Effects | Where-Object { [string]$_.Type -eq 'FirewallProfile' })
            if (-not [bool]$state.FirewallProfileInterrupted -and $profileEffect.Count -eq 1) {
                $lastPhase = @($profileEffect[0].PhaseHistory | Where-Object { [string]$_.Phase -eq 'RestoreLiveState' } | Select-Object -Last 1)
                if ($lastPhase.Count -eq 1 -and [string]$lastPhase[0].State -eq 'Completed') {
                    $state.FirewallProfileInterrupted = $true
                    throw 'simulated interruption after firewall write and before phase evidence flush'
                }
            }
            & $script:FirewallProfileRecoveryOriginalProgressWriter $Manifest $Payload
        }
    } $profileOriginalProgressWriter
    Clear-AggregateRecoveryProgress
    $interruptedProfileAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $durableProfileProgress = (Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $durableProfileEffect = @($durableProfileProgress.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    $durableRestoreStarted = @($durableProfileEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Started' }).Count -gt 0
    $retryInterruptedProfileAggregate = Invoke-AggregateRecoveryFixture -State $profileFixture -Arguments $aggregateArguments
    $retryInterruptedProfileEffect = @($retryInterruptedProfileAggregate.Effects | Where-Object MutationId -eq $profileMutation.MutationId)[0]
    & $module { param($OriginalWriter) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $OriginalWriter } $profileOriginalProgressWriter
    Assert-True ($interruptedProfileAggregate.Status -eq 'Failed' -and $durableRestoreStarted -and
        $retryInterruptedProfileAggregate.Status -eq 'Complete' -and $retryInterruptedProfileEffect.Status -eq 'AlreadyRestored' -and
        $profileFixture.FirewallProfileSetCalls.Count -eq 1) `
        'a retry resumes after a durable started phase and recognizes the profile write completed before interruption'

    & $module {
        param($Originals)
        if ($null -eq $Originals.GetProfile) { Remove-Item Function:script:Get-NetFirewallProfile -ErrorAction SilentlyContinue } else { Set-Item Function:script:Get-NetFirewallProfile -Value $Originals.GetProfile }
        if ($null -eq $Originals.SetProfile) { Remove-Item Function:script:Set-NetFirewallProfile -ErrorAction SilentlyContinue } else { Set-Item Function:script:Set-NetFirewallProfile -Value $Originals.SetProfile }
        Set-Item Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Originals.ProgressWriter
        Remove-Variable FirewallProfileRecoveryOriginalProgressWriter -Scope Script -ErrorAction SilentlyContinue
    } $firewallProfileRecoveryOriginals

    $fixture = New-RecoveryFixture -Scenario RefreshFailure
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $failedRegistryPhase = @($aggregate.Effects[0].PhaseHistory | Where-Object { $_.Phase -eq 'RestoreStoredDefinitions' -and $_.State -eq 'Completed' })[0]
    Assert-True ($aggregate.Status -eq 'Partial' -and $aggregate.Effects[0].Status -eq 'Partial' -and
        $failedRegistryPhase.Outcome -eq 'Partial' -and $failedRegistryPhase.Observation.Reason -match 'policy refresh failure' -and
        $null -eq $aggregate.Effects[0].Phases.PSObject.Properties['RefreshPolicy'] -and
        $null -eq $aggregate.Effects[0].Phases.PSObject.Properties['RestoreLiveState'] -and
        $null -eq $aggregate.Effects[0].Phases.PSObject.Properties['Verify'] -and -not ($fixture.Events -contains 'SetLive')) `
        'a registry policy refresh failure after definition import is retained and blocks deferred live restore and verification'

    $fixture = New-RecoveryFixture
    $policyOnlyResult = Invoke-RecoveryFixture -State $fixture
    $importsAfterPolicyOnly = $fixture.ImportCalls
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($policyOnlyResult.Status -eq 'Complete' -and $aggregate.Status -eq 'Complete' -and
        $aggregate.Effects[0].Status -eq 'AlreadyRestored' -and $fixture.ImportCalls -eq $importsAfterPolicyOnly) `
        'aggregate recovery accepts validated state already restored by the public policy-only command'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($aggregate.Status -eq 'Complete' -and $aggregate.Effects.Count -eq 0) 'an empty validated ownership history completes cleanly'

    $fixture = New-RecoveryFixture
    $manualMutation = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'manual-service-mutation'; Sequence = 2; OperationId = 'operation-service'
            OperationName = 'Remove Remote Management'; Entry = [pscustomobject]@{ EntryId = 'Other.Configuration'; Type = 'Configuration' }
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted' }
    }
    $fixture.OwnershipState.Mutations['manual-service-mutation'] = $manualMutation
    $priorServicePolicyDefinition = [pscustomobject]@{
        Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $false
        StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent'
    }
    $ownedServicePolicyDefinition = [pscustomobject]@{
        Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
        StartupValue = 4; StartupType = 'Disabled'; SecurityDescriptor = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'
        RawLine = 'RemoteRegistry,4,"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"'; Status = 'Captured'
    }
    $fixture.OwnershipState.Mutations['service-policy-mutation'] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            MutationId = 'service-policy-mutation'; Sequence = 4; OperationId = 'operation-service-policy'
            OperationName = 'Remove Remote Management'; Entry = [pscustomobject]@{
                EntryId = 'ServicePolicy.RemoteRegistry'; Identity = 'SystemServicePolicy:RemoteRegistry'
                Type = 'SystemServicePolicy'; Store = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            }
            IntendedState = [pscustomobject]@{ ServiceName = 'RemoteRegistry'; StartupType = 'Disabled'; StartupValue = 4 }
            PriorStateReferences = @(
                [pscustomobject]@{
                    SelectorType = 'ServicePolicy'; ArtifactName = 'StoredServicePolicyInventory'; Collection = 'Definitions'
                    Match = [pscustomobject]@{ ServiceName = 'RemoteRegistry' }; StoredServicePolicyDefinition = $priorServicePolicyDefinition
                },
                [pscustomobject]@{
                    SelectorType = 'Service'; ArtifactName = 'ServiceInventory'; Collection = 'Services'; StateStatus = 'Captured'
                    Match = [pscustomobject]@{ Name = 'RemoteRegistry' }
                    StoredService = [pscustomobject]@{
                        Name = 'RemoteRegistry'; Status = 'Captured'
                        Configuration = [pscustomobject]@{
                            StartMode = 'Auto'; DelayedAutoStart = $null; DelayedAutoStartKeyPresent = $true
                            DelayedAutoStartPresent = $false; DelayedAutoStartType = $null; DelayedAutoStartStatus = 'Absent'
                        }
                        Runtime = [pscustomobject]@{ State = 'Running'; ProcessId = 10; ExitCode = 0 }
                        SecurityDescriptor = [pscustomobject]@{ Status = 'Captured'; SDDL = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)' }
                    }
                }
            )
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = [pscustomobject]@{
            Definition = $ownedServicePolicyDefinition
            Import = [pscustomobject]@{ Tool = 'LGPO'; Status = 'Succeeded'; ExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 }
        } }
    }
    $snapshotActionId = [guid]::NewGuid().ToString('N')
    $fixture.OwnershipState.SnapshotActions = @{}
    $fixture.OwnershipState.SnapshotActions[$snapshotActionId] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            SnapshotActionId = $snapshotActionId; Sequence = 3; OperationId = 'snapshot-operation'; OperationName = 'Create VSS Snapshot'
            Entry = [pscustomobject]@{ EntryId = 'FixedVolumes.Snapshots' }
            IntendedState = [pscustomobject]@{ DiscoveryStatus = 'Succeeded'; Volumes = @() }
        }
        Terminal = [pscustomobject]@{
            Event = 'SnapshotActionPartial'
            Outcomes = @(
                [pscustomobject]@{ VolumeIdentity = '\\?\Volume{11111111-1111-1111-1111-111111111111}\'; Status = 'Created'; SnapshotId = '22222222-2222-2222-2222-222222222222' },
                [pscustomobject]@{ VolumeIdentity = '\\?\Volume{33333333-3333-3333-3333-333333333333}\'; Status = 'Failed'; SnapshotId = $null }
            )
        }
    }
    $fixture.PriorServicePolicyDefinition = $priorServicePolicyDefinition
    $fixture.CurrentServicePolicyDefinition = $ownedServicePolicyDefinition
    $originalServiceRecoveryFunctions = & $module {
        [pscustomobject]@{
            Restore = (Get-Command Restore-LocalGpoServicePolicyDefinitions -CommandType Function).ScriptBlock
            TemplatePath = (Get-Command Get-LocalGpoMachineServiceSecurityTemplatePath -CommandType Function).ScriptBlock
            CurrentDefinition = (Get-Command Get-LocalGpoCurrentServicePolicyDefinition -CommandType Function).ScriptBlock
            BoundedRefresh = (Get-Command Invoke-LocalGpoBoundedPolicyRefresh -CommandType Function).ScriptBlock
        }
    }
    $priorWindir = $env:windir
    $env:windir = $temporaryRoot
    $serviceTemplatePath = Join-Path $temporaryRoot 'service-policy-template.inf'
    [IO.File]::WriteAllText($serviceTemplatePath, '[Service General Setting]' + [Environment]::NewLine)
    & $module {
        param($TemplatePath)
        $script:RegistryPolicyRecoveryServiceTemplatePath = $TemplatePath
        Set-Item -Path Function:script:Get-LocalGpoMachineServiceSecurityTemplatePath -Value { return [string]$script:RegistryPolicyRecoveryServiceTemplatePath }
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value {
            param([string]$ServiceName)
            return $script:RegistryPolicyRecoveryTestState.CurrentServicePolicyDefinition
        }
        Set-Item -Path Function:script:Restore-LocalGpoServicePolicyDefinitions -Value {
            param([string]$MachineGptTmplPath, [object[]]$PriorDefinitions, [object[]]$ExpectedCurrentDefinitions, [string]$GptIniPath, [int]$RefreshTimeoutSeconds, [switch]$DeferPolicyRefresh)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('ServiceDefinitionRestore')
            $state.CurrentServicePolicyDefinition = $state.PriorServicePolicyDefinition
            if (-not $DeferPolicyRefresh) { throw 'Aggregate service-policy restoration did not defer its refresh.' }
            return [pscustomobject]@{ Status = 'Restored'; Entries = @([pscustomobject]@{ ServiceName = 'RemoteRegistry'; Status = 'Restored' }) }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('ServiceRefresh')
            $identity = ($state.TargetPath + '|' + $state.TargetName).ToUpperInvariant()
            $state.LiveValues[$identity] = [pscustomobject]@{
                Path = 'HKLM:\' + $state.TargetPath; Name = $state.TargetName; KeyPresent = $true
                Present = $true; Type = 'DWord'; Value = [uint32]123; Status = 'Captured'
            }
            return [pscustomobject]@{ ExitCode = 0; Output = 'service policy refreshed' }
        }
    } $serviceTemplatePath
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    & $module {
        param($Originals)
        Set-Item -Path Function:script:Restore-LocalGpoServicePolicyDefinitions -Value $Originals.Restore
        Set-Item -Path Function:script:Get-LocalGpoMachineServiceSecurityTemplatePath -Value $Originals.TemplatePath
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value $Originals.CurrentDefinition
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value $Originals.BoundedRefresh
    } $originalServiceRecoveryFunctions
    $env:windir = $priorWindir
    $orderedAggregateEvents = @($fixture.Events)
    Assert-True ($aggregate.Status -eq 'Partial' -and
        @($aggregate.Effects | Where-Object Status -eq 'Restored').Count -eq 2 -and
        @($aggregate.Effects | Where-Object Status -eq 'ManualRequired').Count -eq 2) `
        ("mixed registry, stored service policy, configuration, and snapshot effects are reported with manual effects preventing Complete (status=$($aggregate.Status); effects=$(@($aggregate.Effects | ForEach-Object { $_.Type + ':' + $_.Status + ':' + $_.Reason }) -join ' | '); errors=$($aggregate.Errors -join '; '))")
    Assert-True ($orderedAggregateEvents.IndexOf('ServiceRefresh') -lt $orderedAggregateEvents.IndexOf('SetLive') -and
        $fixture.LiveValues[$aggregateIdentity].Value -eq 7) `
        'registry live-value restoration runs after the service-policy refresh and preserves the divergent captured value'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryOriginals = & $module {
        [pscustomobject]@{
            CurrentObservation = (Get-Command Get-LocalGpoServiceRecoveryCurrentObservation -CommandType Function).ScriptBlock
            RegistryReader = (Get-Command Get-LocalGpoRegistryValueState -CommandType Function).ScriptBlock
            SetService = (Get-Command Set-Service -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            GetService = (Get-Command Get-Service -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            NewItemProperty = (Get-Command New-ItemProperty -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            RemoveItemProperty = (Get-Command Remove-ItemProperty -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            RestoreServicePolicy = (Get-Command Restore-LocalGpoServicePolicyDefinitions -CommandType Function).ScriptBlock
            ServiceTemplatePath = (Get-Command Get-LocalGpoMachineServiceSecurityTemplatePath -CommandType Function).ScriptBlock
            CurrentServicePolicy = (Get-Command Get-LocalGpoCurrentServicePolicyDefinition -CommandType Function).ScriptBlock
            BoundedRefresh = (Get-Command Invoke-LocalGpoBoundedPolicyRefresh -CommandType Function).ScriptBlock
        }
    }
    $priorWindir = $env:windir
    $env:windir = $temporaryRoot
    & $module {
        $script:ServiceRecoveryOriginalRegistryReader = (Get-Command Get-LocalGpoRegistryValueState -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-LocalGpoServiceRecoveryCurrentObservation -Value {
            param($Target)
            $state = $script:RegistryPolicyRecoveryTestState
            if (-not $state.ServiceObservations.ContainsKey([string]$Target.Name)) { throw "missing test service '$($Target.Name)'" }
            return $state.ServiceObservations[[string]$Target.Name]
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $state = $script:RegistryPolicyRecoveryTestState
            if ($Name -ceq 'DelayedAutoStart') {
                $serviceName = [regex]::Match($Path, 'Services\\(?<Name>[^\\]+)$').Groups['Name'].Value
                if ($state.ServiceObservations.ContainsKey($serviceName)) { return $state.ServiceObservations[$serviceName].DelayedAutoStart }
            }
            return & $script:ServiceRecoveryOriginalRegistryReader -Path $Path -Name $Name
        }
        Set-Item -Path Function:script:Set-Service -Value {
            [CmdletBinding()] param([string]$Name, [string]$StartupType)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('SetService:' + $Name)
            $state.ServiceSetterCalls += ,([pscustomobject]@{ Name = $Name; StartupType = $StartupType })
            if ([string]$state.ServiceSetterFailure -ceq $Name) { throw "simulated Set-Service failure for $Name" }
            $mode = if ($StartupType -eq 'Automatic') { 'Auto' } else { $StartupType }
            $state.ServiceObservations[$Name].StartMode = $mode
        }
        Set-Item -Path Function:script:New-ItemProperty -Value {
            [CmdletBinding()] param([string]$LiteralPath, [string]$Name, $Value, [string]$PropertyType, [switch]$Force)
            if ($Name -cne 'DelayedAutoStart' -or $PropertyType -cne 'DWord') { throw "unexpected recovery registry write $LiteralPath\$Name" }
            $state = $script:RegistryPolicyRecoveryTestState
            $serviceName = [regex]::Match($LiteralPath, 'Services\\(?<Name>[^\\]+)$').Groups['Name'].Value
            $state.ServiceDelayWrites += ,([pscustomobject]@{ Name = $serviceName; Value = [uint32]$Value; Type = $PropertyType })
            $state.ServiceObservations[$serviceName].DelayedAutoStart = [pscustomobject]@{
                Path = $LiteralPath; Name = $Name; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = [uint32]$Value; Status = 'Captured'
            }
        }
        Set-Item -Path Function:script:Remove-ItemProperty -Value {
            [CmdletBinding()] param([string]$LiteralPath, [string]$Name, [switch]$Force)
            if ($Name -cne 'DelayedAutoStart') { throw "unexpected recovery registry removal $LiteralPath\$Name" }
            $state = $script:RegistryPolicyRecoveryTestState
            $serviceName = [regex]::Match($LiteralPath, 'Services\\(?<Name>[^\\]+)$').Groups['Name'].Value
            $state.ServiceDelayWrites += ,([pscustomobject]@{ Name = $serviceName; Value = $null; Type = 'Absent' })
            $state.ServiceObservations[$serviceName].DelayedAutoStart = [pscustomobject]@{
                Path = $LiteralPath; Name = $Name; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent'
            }
        }
        Set-Item -Path Function:script:Get-Service -Value {
            [CmdletBinding()] param([string]$Name)
            $state = $script:RegistryPolicyRecoveryTestState
            if (-not $state.ServiceObservations.ContainsKey($Name)) { return @() }
            $status = if ($state.ServiceObservations[$Name].RuntimeState -eq 'Running') { [System.ServiceProcess.ServiceControllerStatus]::Running } else { [System.ServiceProcess.ServiceControllerStatus]::Stopped }
            $service = [pscustomobject]@{ Name = $Name; Status = $status }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name Start -Value {
                $script:RegistryPolicyRecoveryTestState.ServiceObservations[$this.Name].RuntimeState = 'Start Pending'
                $this.Status = [System.ServiceProcess.ServiceControllerStatus]::StartPending
            }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name Stop -Value {
                $script:RegistryPolicyRecoveryTestState.ServiceObservations[$this.Name].RuntimeState = 'Stop Pending'
                $this.Status = [System.ServiceProcess.ServiceControllerStatus]::StopPending
            }
            Add-Member -InputObject $service -MemberType ScriptMethod -Name WaitForStatus -Value {
                param($DesiredStatus, $Timeout)
                $state = $script:RegistryPolicyRecoveryTestState
                $state.ServiceRuntimeWaits += ,([pscustomobject]@{ Name = $this.Name; DesiredState = [string]$DesiredStatus; TimeoutSeconds = [int]$Timeout.TotalSeconds })
                if ([string]$state.ServiceRuntimeTimeout -ceq $this.Name) { throw [System.TimeoutException]::new('simulated bounded service recovery timeout') }
                $runtime = [string]$DesiredStatus
                $state.ServiceObservations[$this.Name].RuntimeState = $runtime
                $this.Status = $DesiredStatus
            }
            return ,$service
        }
        Set-Item -Path Function:script:Get-LocalGpoMachineServiceSecurityTemplatePath -Value { return (Join-Path $env:windir 'System32/GroupPolicy/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') }
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value {
            param([string]$ServiceName)
            return $script:RegistryPolicyRecoveryTestState.CurrentServicePolicyDefinition
        }
        Set-Item -Path Function:script:Restore-LocalGpoServicePolicyDefinitions -Value {
            param([string]$MachineGptTmplPath, [object[]]$PriorDefinitions, [object[]]$ExpectedCurrentDefinitions, [string]$GptIniPath, [int]$RefreshTimeoutSeconds, [switch]$DeferPolicyRefresh)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('ServiceDefinitions')
            if (-not $DeferPolicyRefresh) { throw 'Aggregate service definitions must be restored before the final refresh.' }
            $state.CurrentServicePolicyDefinition = $state.PriorServicePolicyDefinition
            return [pscustomobject]@{ Status = 'Restored'; Entries = @([pscustomobject]@{ ServiceName = 'RemoteRegistry'; Status = 'Restored' }) }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('ServicePolicyRefresh')
            if ($state.ServiceRefreshFailure) { throw 'simulated final service-policy refresh failure' }
            $identity = ($state.TargetPath + '|' + $state.TargetName).ToUpperInvariant()
            $state.LiveValues[$identity] = [pscustomobject]@{ Path = 'HKLM:\' + $state.TargetPath; Name = $state.TargetName; KeyPresent = $true; Present = $true; Type = 'DWord'; Value = [uint32]123; Status = 'Captured' }
            return [pscustomobject]@{ ExitCode = 0; Output = 'final service policy refresh' }
        }
    }
    Clear-AggregateRecoveryProgress
    $serviceAggregate = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    $servicePolicyEffect = @($serviceAggregate.Effects | Where-Object Type -eq 'SystemServicePolicy')[0]
    $remoteServiceEffect = @($serviceAggregate.Effects | Where-Object Type -eq 'DirectServiceConfiguration')[0]
    $winRMServiceEffect = @($serviceAggregate.Effects | Where-Object Type -eq 'WinRMService')[0]
    $termServiceEffect = @($serviceAggregate.Effects | Where-Object { $_.Type -eq 'Service' -and $_.MutationId -eq 'termservice-stop' })[0]
    $remoteVerification = @($remoteServiceEffect.PhaseHistory | Where-Object { $_.Phase -eq 'Verify' -and $_.State -eq 'Completed' })[0].Observation
    $orderedServiceEvents = @($serviceRecoveryFixture.Events)
    Assert-True ($serviceAggregate.Status -eq 'Complete' -and $servicePolicyEffect.Status -eq 'Restored' -and
        $remoteServiceEffect.Status -eq 'Restored' -and $winRMServiceEffect.Status -eq 'Restored' -and $termServiceEffect.Status -eq 'Restored') `
        ("aggregate recovery independently restores stored service policy, live configuration, and runtime for overlapping RemoteRegistry, WinRM, and stop-only TermService effects (status=$($serviceAggregate.Status); effects=$(@($serviceAggregate.Effects | ForEach-Object { $_.Type + ':' + $_.Status + ':' + $_.Reason }) -join ' | '); errors=$($serviceAggregate.Errors -join '; '))")
    Assert-True ($orderedServiceEvents.IndexOf('ServiceDefinitions') -lt $orderedServiceEvents.IndexOf('ServicePolicyRefresh') -and
        $orderedServiceEvents.IndexOf('ServicePolicyRefresh') -lt $orderedServiceEvents.IndexOf('SetService:RemoteRegistry') -and
        $orderedServiceEvents.IndexOf('SetLive') -gt $orderedServiceEvents.IndexOf('ServicePolicyRefresh')) `
        'stored service definitions are restored before one final policy refresh, and registry live values are restored after every service refresh'
    Assert-True ($remoteVerification.LiveConfiguration.Status -eq 'Restored' -and $remoteVerification.Runtime.Status -eq 'Restored' -and
        $serviceRecoveryFixture.ServiceObservations.WinRM.DelayedAutoStart.Present -and
        $serviceRecoveryFixture.ServiceObservations.WinRM.DelayedAutoStart.Value -eq 1 -and
        @($serviceRecoveryFixture.ServiceDelayWrites | Where-Object { $_.Name -eq 'WinRM' -and $_.Value -eq 1 }).Count -eq 1) `
        'WinRM recovery restores delayed-start registry presence/value separately from its startup mode and runtime'
    Assert-True (@($serviceRecoveryFixture.ServiceSetterCalls | Where-Object Name -eq 'TermService').Count -eq 0 -and
        $serviceRecoveryFixture.ServiceObservations.TermService.StartMode -eq 'Auto' -and
        $winRMServiceEffect.PhaseHistory[-1].Reason -match 'endpoint and listener recovery are not implied') `
        'TermService recovery never changes startup mode, and WinRM service recovery does not claim endpoint or listener restoration'
    Assert-True (@($serviceRecoveryFixture.ServiceRuntimeWaits | Where-Object { $_.TimeoutSeconds -eq 30 }).Count -eq 3) `
        'recovered service start transitions use bounded 30 second waits'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryFixture.ServiceRefreshFailure = $true
    Clear-AggregateRecoveryProgress
    $failedServiceRefresh = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($failedServiceRefresh.Status -eq 'Failed' -and
        @($failedServiceRefresh.Effects | Where-Object { $_.Type -eq 'MachineRegistryPolValue' -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        @($serviceRecoveryFixture.Events | Where-Object { $_ -eq 'SetLive' }).Count -eq 0) `
        'a failed final service-policy refresh blocks service and deferred registry live-state completion'
    $serviceRecoveryFixture.ServiceRefreshFailure = $false
    $refreshRetry = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($refreshRetry.Status -eq 'Complete') 'an unsuccessful final service-policy refresh can be safely retried'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryFixture.ServiceSetterFailure = 'WinRM'
    Clear-AggregateRecoveryProgress
    $setterFailure = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($setterFailure.Status -eq 'Failed' -and
        @($setterFailure.Effects | Where-Object { $_.Type -eq 'WinRMService' -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        @($setterFailure.Effects | Where-Object { $_.MutationId -eq 'termservice-stop' -and $_.Status -eq 'Restored' }).Count -eq 1) `
        'a service setter failure remains visible while independent TermService recovery continues'
    $serviceRecoveryFixture.ServiceSetterFailure = $null
    $setterRetry = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($setterRetry.Status -eq 'Complete') 'a failed service setter remains retryable from validated forward observations'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryFixture.ServiceRuntimeTimeout = 'TermService'
    Clear-AggregateRecoveryProgress
    $runtimeTimeout = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($runtimeTimeout.Status -eq 'Failed' -and
        @($runtimeTimeout.Effects | Where-Object { $_.MutationId -eq 'termservice-stop' -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        @($serviceRecoveryFixture.ServiceRuntimeWaits | Where-Object { $_.Name -eq 'TermService' -and $_.TimeoutSeconds -eq 30 }).Count -eq 1 -and
        $serviceRecoveryFixture.ServiceObservations.TermService.RuntimeState -eq 'Start Pending') `
        'a bounded TermService runtime timeout remains failed and cannot be reported as restored'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryFixture.ServiceObservations.RemoteRegistry.StartMode = 'Manual'
    $beforeExternalSetter = @($serviceRecoveryFixture.ServiceSetterCalls).Count
    Clear-AggregateRecoveryProgress
    $externalServiceChange = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($externalServiceChange.Status -eq 'Uncertain' -and
        @($externalServiceChange.Effects | Where-Object { $_.Type -eq 'DirectServiceConfiguration' -and $_.Status -eq 'Conflict' }).Count -eq 1 -and
        @($serviceRecoveryFixture.ServiceSetterCalls | Where-Object Name -eq 'RemoteRegistry').Count -eq $beforeExternalSetter) `
        'an unrecognized external startup-mode change is a conflict and is never overwritten'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    Clear-AggregateRecoveryProgress
    $serviceWhatIf = $aggregateArguments.Clone(); $serviceWhatIf.WhatIf = $true
    $serviceWhatIfResult = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $serviceWhatIf
    Assert-True ($serviceWhatIfResult.Status -eq 'Planned' -and $serviceRecoveryFixture.ServiceSetterCalls.Count -eq 0 -and
        $serviceRecoveryFixture.ServiceDelayWrites.Count -eq 0 -and $serviceRecoveryFixture.ServiceRuntimeWaits.Count -eq 0 -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'service WhatIf verifies plans without changing stored policy, service configuration, runtime, or recovery progress'

    $serviceRecoveryFixture = New-ServiceAggregateRecoveryFixture
    $serviceRecoveryOriginalWriter = & $module { (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock }
    & $module {
        param($OriginalWriter)
        $script:ServiceRecoveryOriginalWriter = $OriginalWriter
        $script:ServiceRecoveryInterrupted = $false
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $direct = @($Payload.Effects | Where-Object { $_.Type -eq 'DirectServiceConfiguration' })
            $completedLive = @($direct | Where-Object {
                $null -ne $_.Phases.PSObject.Properties['RestoreLiveState'] -and
                $null -ne $_.Phases.RestoreLiveState -and
                $_.Phases.RestoreLiveState.State -eq 'Completed' })
            if ($completedLive.Count -gt 0 -and -not $script:ServiceRecoveryInterrupted) {
                $script:ServiceRecoveryInterrupted = $true
                throw 'simulated interruption after direct service state changed but before phase completion persisted'
            }
            & $script:ServiceRecoveryOriginalWriter -Manifest $Manifest -Payload $Payload
        }
    } $serviceRecoveryOriginalWriter
    $serviceRecoveryFixture.OwnershipState.Mutations.Remove($serviceRecoveryFixture.MutationId)
    Clear-AggregateRecoveryProgress
    $interruptedServiceRecovery = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    & $module { param($OriginalWriter) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $OriginalWriter } $serviceRecoveryOriginalWriter
    $serviceProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    $interruptedServiceProgress = (Get-Content -LiteralPath $serviceProgressPath -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $interruptedDirectEntry = @($interruptedServiceProgress.Effects | Where-Object Type -eq 'DirectServiceConfiguration')[0]
    $interruptedStarted = @($interruptedDirectEntry.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Started' }).Count -gt 0
    $serviceRecoveryRetry = Invoke-AggregateRecoveryFixture -State $serviceRecoveryFixture -Arguments $aggregateArguments
    Assert-True ($interruptedServiceRecovery.Status -eq 'Failed' -and $interruptedStarted -and $serviceRecoveryRetry.Status -eq 'Complete') `
        ("an interrupted direct-service restore retries from current state and only completes after re-planning and final verification (first=$($interruptedServiceRecovery.Status); started=$interruptedStarted; retry=$($serviceRecoveryRetry.Status); effects=$(@($serviceRecoveryRetry.Effects | ForEach-Object { $_.Type + ':' + $_.MutationId + ':' + $_.Status + ':' + $_.Reason }) -join ' | '); errors=$($serviceRecoveryRetry.Errors -join '; '))")
    & $module {
        param($Originals)
        Set-Item -Path Function:script:Get-LocalGpoServiceRecoveryCurrentObservation -Value $Originals.CurrentObservation
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value $Originals.RegistryReader
        if ($null -eq $Originals.SetService) { Remove-Item Function:script:Set-Service -ErrorAction SilentlyContinue } else { Set-Item Function:script:Set-Service -Value $Originals.SetService }
        if ($null -eq $Originals.GetService) { Remove-Item Function:script:Get-Service -ErrorAction SilentlyContinue } else { Set-Item Function:script:Get-Service -Value $Originals.GetService }
        if ($null -eq $Originals.NewItemProperty) { Remove-Item Function:script:New-ItemProperty -ErrorAction SilentlyContinue } else { Set-Item Function:script:New-ItemProperty -Value $Originals.NewItemProperty }
        if ($null -eq $Originals.RemoveItemProperty) { Remove-Item Function:script:Remove-ItemProperty -ErrorAction SilentlyContinue } else { Set-Item Function:script:Remove-ItemProperty -Value $Originals.RemoveItemProperty }
        Set-Item -Path Function:script:Restore-LocalGpoServicePolicyDefinitions -Value $Originals.RestoreServicePolicy
        Set-Item -Path Function:script:Get-LocalGpoMachineServiceSecurityTemplatePath -Value $Originals.ServiceTemplatePath
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value $Originals.CurrentServicePolicy
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value $Originals.BoundedRefresh
    } $serviceRecoveryOriginals
    $env:windir = $priorWindir

    $fixture = New-RecoveryFixture
    $fixture.MutationState.Intent.Entry.Type = 'Service'
    Clear-AggregateRecoveryProgress
    & $module { $null = $script:LocalGpoRecoveryHandlers.Remove('Service') }
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($aggregate.Status -eq 'Uncertain' -and $aggregate.Effects[0].Status -eq 'Unresolved') 'a missing effect handler remains unresolved and blocks Complete'
    & $module { Register-LocalGpoBuiltInRecoveryHandlers }

    $fixture = New-RecoveryFixture
    Clear-AggregateRecoveryProgress
    $whatIfArguments = $aggregateArguments.Clone(); $whatIfArguments.WhatIf = $true
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $whatIfArguments
    $aggregateProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    Assert-True ($aggregate.Status -eq 'Planned' -and $fixture.ImportCalls -eq 0 -and
        $fixture.RecoveryHistory.Records.Count -eq 0 -and -not (Test-Path -LiteralPath $aggregateProgressPath)) `
        'aggregate WhatIf performs no policy mutation and persists no recovery progress'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    $mutationEvents = @{
        'plan-conflict' = 'MutationUncertain'
        'plan-unsupported' = 'MutationUncertain'
        'plan-uncertain' = 'MutationUncertain'
        'plan-independent' = 'MutationCompleted'
    }
    foreach ($id in @('plan-conflict', 'plan-unsupported', 'plan-uncertain', 'plan-independent')) {
        Add-AggregateTestMutation -State $fixture -MutationId $id -Sequence ($fixture.OwnershipState.Mutations.Count + 1) -TerminalEvent $mutationEvents[$id]
    }
    $journalPath = Join-Path $temporaryRoot 'ownership-journal.jsonl'
    $journalRecords = @(
        [pscustomobject]@{
            SchemaVersion = '1.0.0'; Sequence = 1; RunId = $fixture.Manifest.RunId
            SessionId = $fixture.Manifest.Ownership.SessionId; RecoveryId = [guid]::NewGuid().ToString('N')
            Event = 'RecoveryStarted'; MutationIds = @()
        }
    )
    foreach ($mut in $fixture.OwnershipState.Mutations.Keys | Sort-Object { [int]$fixture.OwnershipState.Mutations[$_].Intent.Sequence }) {
        $m = $fixture.OwnershipState.Mutations[$mut]
        $journalRecords += [pscustomobject]@{
            SchemaVersion = '1.0.0'; Sequence = $journalRecords.Count + 1; RunId = $fixture.Manifest.RunId
            SessionId = $fixture.Manifest.Ownership.SessionId; RecoveryId = [guid]::NewGuid().ToString('N')
            Event = 'MutationIntent'; MutationId = $mut; EntryId = $m.Intent.EntryId; Type = $m.Intent.Type
            PriorDefinition = $m.Intent.PriorStateReferences[0].StoredDefinition
            PriorLiveValue = $m.Intent.PriorStateReferences[1].StoredValue
            IntendedState = $m.Intent.IntendedState
        }
    }
    $journalText = [string]::Join([Environment]::NewLine, @($journalRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 10 -Compress })) + [Environment]::NewLine
    [IO.File]::WriteAllText($journalPath, $journalText, [Text.Encoding]::UTF8)
    $instrumented = @{
        Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}
        PlanOutcomes = @{}; PhaseOutcomes = @{}
    }
    $instrumented.PlanOutcomes['plan-conflict'] = [pscustomobject]@{ Status = 'Conflict'; Reason = 'A newer definition was observed.'; Observation = [pscustomobject]@{ Revision = 2 } }
    $instrumented.PlanOutcomes['plan-unsupported'] = [pscustomobject]@{ Status = 'Unsupported'; Reason = 'No safe handler exists for this state.'; Observation = [pscustomobject]@{ Revision = 2 } }
    $instrumented.PlanOutcomes['plan-uncertain'] = [pscustomobject]@{ Status = 'Uncertain'; Reason = 'The prior state cannot be established.'; Observation = [pscustomobject]@{ Revision = 2 } }
    $instrumentedHandler = New-InstrumentedAggregateRecoveryHandler -State $instrumented
    Set-InstrumentedAggregateRecoveryHandler -Handler $instrumentedHandler
    $script:TestPlanOutcomes = $instrumented.PlanOutcomes
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $planConflict = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:plan-conflict')[0]
    $planUnsupported = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:plan-unsupported')[0]
    $planUncertain = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:plan-uncertain')[0]
Assert-True ($aggregate.Status -eq 'Uncertain' -and $planConflict.Status -eq 'Conflict' -and
        $planUnsupported.Status -eq 'Unsupported' -and $planUncertain.Status -eq 'Uncertain') `
        'conflicting, unsupported, and uncertain plans retain their outcomes while independent authorized work proceeds'
    $durableProgress = Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json
    $durableConflict = @($durableProgress.PayloadJson | ConvertFrom-Json).Effects | Where-Object EffectId -eq 'Mutation:plan-conflict'
    Assert-True ($durableConflict.PlanDecision -eq 'Conflict' -and $durableConflict.PlanHistory[-1].Observation.Revision -eq 2 -and
        @($durableConflict.PhaseHistory).Count -eq 0) 'plan decisions and rejected-state observations are durable without unauthorized phase records'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    foreach ($id in @('definition-throw', 'refresh-returned-failure', 'healthy-independent')) { Add-AggregateTestMutation -State $fixture -MutationId $id -Sequence ($fixture.OwnershipState.Mutations.Count + 1) }
    Clear-AggregateRecoveryProgress
    $instrumented = @{
        Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}
        PlanOutcomes = @{}; PhaseOutcomes = @{}
    }
    $instrumented.PlanOutcomes['definition-throw'] = [pscustomobject]@{ Status = 'Ready'; Reason = 'plan authorized'; Observation = [pscustomobject]@{ Revision = 1 } }
    $instrumented.PlanOutcomes['refresh-returned-failure'] = [pscustomobject]@{ Status = 'Ready'; Reason = 'plan authorized'; Observation = [pscustomobject]@{ Revision = 1 } }
    $instrumented.PlanOutcomes['healthy-independent'] = [pscustomobject]@{ Status = 'Ready'; Reason = 'plan authorized'; Observation = [pscustomobject]@{ Revision = 1 } }
    & $module { $script:TestPlanOutcomes = $null }
    $instrumented.PhaseOutcomes['definition-throw|RestoreStoredDefinitions'] = @{ Throw = $true; Reason = 'simulated definition write failure'; Result = $null }
    $instrumented.PhaseOutcomes['refresh-returned-failure|RefreshPolicy'] = @{
        Throw = $false; Reason = $null; Result = [pscustomobject]@{ Status = 'Failed'; Reason = 'simulated policy refresh failure'; Observation = [pscustomobject]@{ RefreshExitCode = 23 } }
    }
    $instrumentedHandler = New-InstrumentedAggregateRecoveryHandler -State $instrumented
    Set-InstrumentedAggregateRecoveryHandler -Handler $instrumentedHandler
    $script:TestPlanOutcomes = $instrumented.PlanOutcomes
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $definitionFailed = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:definition-throw')[0]
    $refreshFailed = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:refresh-returned-failure')[0]
    $independent = @($aggregate.Effects | Where-Object EffectId -eq 'Mutation:healthy-independent')[0]
    Assert-True ($aggregate.Status -eq 'Failed' -and $definitionFailed.Status -eq 'Failed' -and
        $refreshFailed.Status -eq 'Failed' -and $independent.Status -eq 'Restored' -and
        $instrumented.Mutated.ContainsKey('refresh-returned-failure')) `
        'thrown definition and returned refresh failures are retained while independent work completes after definition mutation'
    Assert-True (@($instrumented.Events | Where-Object { $_ -like 'definition-throw|*' }).Count -eq 2 -and
        @($instrumented.Events | Where-Object { $_ -like 'refresh-returned-failure|*' }).Count -eq 3 -and
        @($instrumented.Events | Where-Object { $_ -like 'healthy-independent|*' }).Count -eq 5) `
        'failed definitions block refresh, live restore, and verification; failed refresh blocks live restore and verification'
    $refreshPhase = @($refreshFailed.PhaseHistory | Where-Object { $_.Phase -eq 'RefreshPolicy' -and $_.State -eq 'Completed' })[0]
    Assert-True ($refreshPhase.Outcome -eq 'Failed' -and $refreshPhase.Observation.RefreshExitCode -eq 23 -and
        -not ($instrumented.Events -contains 'definition-throw|Verify') -and -not ($instrumented.Events -contains 'refresh-returned-failure|Verify')) `
        'phase observations remain durable and verification cannot mask an earlier failure'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Add-AggregateTestMutation -State $fixture -MutationId 'generic-whatif' -Sequence 1
    $instrumented = @{ Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}; PlanOutcomes = @{}; PhaseOutcomes = @{} }
    Set-InstrumentedAggregateRecoveryHandler -Handler (New-InstrumentedAggregateRecoveryHandler -State $instrumented)
    Clear-AggregateRecoveryProgress
    $whatIfArguments = $aggregateArguments.Clone(); $whatIfArguments.WhatIf = $true
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $whatIfArguments
    Assert-True ($aggregate.Status -eq 'Planned' -and $aggregate.Effects[0].Status -eq 'Planned' -and
        $instrumented.Events.Count -eq 1 -and -not $instrumented.Mutated.ContainsKey('generic-whatif') -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'generic WhatIf evaluates plans without dispatching handlers or persisting recovery progress'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Add-AggregateTestMutation -State $fixture -MutationId 'declined-confirmation' -Sequence 1
    $instrumented = @{ Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}; PlanOutcomes = @{}; PhaseOutcomes = @{} }
    Set-InstrumentedAggregateRecoveryHandler -Handler (New-InstrumentedAggregateRecoveryHandler -State $instrumented)
    $originalAggregateShouldProcess = & $module { (Get-Command Test-LocalGpoAggregateRecoveryShouldProcess -CommandType Function).ScriptBlock }
    & $module { Set-Item -Path Function:script:Test-LocalGpoAggregateRecoveryShouldProcess -Value { return $false } }
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    & $module { param($Implementation) Set-Item -Path Function:script:Test-LocalGpoAggregateRecoveryShouldProcess -Value $Implementation } $originalAggregateShouldProcess
    Assert-True ($aggregate.Status -eq 'Planned' -and $aggregate.Effects[0].Status -eq 'Planned' -and
        $instrumented.Events.Count -eq 1 -and -not $instrumented.Mutated.ContainsKey('declined-confirmation') -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'declined ShouldProcess marks every authorized effect Planned and dispatches no mutation phases'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Add-AggregateTestMutation -State $fixture -MutationId 'interrupted-phase' -Sequence 1
    $instrumented = @{ Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}; PlanOutcomes = @{}; PhaseOutcomes = @{} }
    Set-InstrumentedAggregateRecoveryHandler -Handler (New-InstrumentedAggregateRecoveryHandler -State $instrumented)
    $originalAggregateProgressWriter = & $module { (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock }
    & $module {
        param($OriginalWriter)
        $script:AggregateProgressWriteCount = 0
        $script:AggregateOriginalProgressWriter = $OriginalWriter
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $script:AggregateProgressWriteCount++
            if ($script:AggregateProgressWriteCount -eq 3) { throw 'simulated process interruption after phase start was persisted' }
            & $script:AggregateOriginalProgressWriter -Manifest $Manifest -Payload $Payload
        }
    } $originalAggregateProgressWriter
    Clear-AggregateRecoveryProgress
    $interruptedAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    & $module { param($Implementation) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Implementation } $originalAggregateProgressWriter
    $interruptedProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    $interruptedProgress = Get-Content -LiteralPath $interruptedProgressPath -Raw | ConvertFrom-Json
    $interruptedPayload = $interruptedProgress.PayloadJson | ConvertFrom-Json
    $interruptedEffect = @($interruptedPayload.Effects | Where-Object EffectId -eq 'Mutation:interrupted-phase')[0]
    Assert-True ($interruptedAggregate.Status -eq 'Failed' -and $interruptedEffect.Status -eq 'InProgress' -and
        $interruptedEffect.PhaseHistory[-1].State -eq 'Started') 'an interrupted phase leaves durable started evidence instead of claiming completion'
    $retryAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $retryProgress = Get-Content -LiteralPath $interruptedProgressPath -Raw | ConvertFrom-Json
    $retryPayload = $retryProgress.PayloadJson | ConvertFrom-Json
    $retryEffect = @($retryPayload.Effects | Where-Object EffectId -eq 'Mutation:interrupted-phase')[0]
    Assert-True ($retryAggregate.Status -eq 'Complete' -and $retryEffect.Status -eq 'Restored' -and
        @($retryEffect.PhaseHistory | Where-Object { $_.State -eq 'Started' -and $_.AttemptId -ne $retryEffect.PhaseHistory[-1].AttemptId }).Count -gt 0) `
        'retry re-plans and records a new completed phase attempt while retaining the interrupted attempt'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Add-AggregateTestMutation -State $fixture -MutationId 'external-change-after-recovery' -Sequence 1
    $instrumented = @{ Events = (New-Object 'System.Collections.Generic.List[string]'); Mutated = @{}; PlanOutcomes = @{}; PhaseOutcomes = @{} }
    Set-InstrumentedAggregateRecoveryHandler -Handler (New-InstrumentedAggregateRecoveryHandler -State $instrumented)
    Clear-AggregateRecoveryProgress
    $completedAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $eventsBeforeExternalChange = $instrumented.Events.Count
    $instrumented.PlanOutcomes['external-change-after-recovery'] = [pscustomobject]@{
        Status = 'Conflict'; Reason = 'A later external change was observed.'; Observation = [pscustomobject]@{ Revision = 3 }
    }
    $changedAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $changedEffect = @($changedAggregate.Effects | Where-Object EffectId -eq 'Mutation:external-change-after-recovery')[0]
    Assert-True ($completedAggregate.Status -eq 'Complete' -and $changedAggregate.Status -eq 'Uncertain' -and
        $changedEffect.Status -eq 'Conflict' -and $instrumented.Events.Count -eq ($eventsBeforeExternalChange + 1) -and
        $changedEffect.PlanHistory[-1].Observation.Revision -eq 3 -and $changedEffect.PhaseHistory.Count -gt 0) `
        'a retry rechecks current state, retains prior phase evidence, and refuses work after a subsequent external change'
    & $module { Register-LocalGpoBuiltInRecoveryHandlers }

    $fixture = New-RecoveryFixture
    Clear-AggregateRecoveryProgress
    $originalDeferredRestore = & $module { (Get-Command Complete-LocalGpoDeferredRegistryPolicyRecovery -CommandType Function).ScriptBlock }
    & $module {
        Set-Item -Path Function:script:Complete-LocalGpoDeferredRegistryPolicyRecovery -Value { throw 'simulated aggregate interruption' }
    }
    $interruptedAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    & $module { param($Implementation) Set-Item -Path Function:script:Complete-LocalGpoDeferredRegistryPolicyRecovery -Value $Implementation } $originalDeferredRestore
    $retryAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($interruptedAggregate.Status -eq 'Failed' -and $retryAggregate.Status -eq 'Complete' -and
        @($fixture.RecoveryHistory.Records | Where-Object Event -eq 'RecoveryIntent').Count -eq 1 -and
        $fixture.LiveValues[$aggregateIdentity].Value -eq 7) `
        'aggregate retry resumes the existing registry recovery intent after an interrupted final phase'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    $fixture.OwnershipState.Operations['open-operation'] = [pscustomobject]@{
        Intent = [pscustomobject]@{ OperationId = 'open-operation'; OperationName = 'Configure Firewall'; Sequence = 1 }
        Terminal = $null
    }
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($aggregate.Status -eq 'Uncertain' -and $aggregate.Effects.Count -eq 1 -and
        $aggregate.Effects[0].EffectId -eq 'Operation:open-operation') 'open operation intents are included as uncertain recovery effects'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    $fixture.OwnershipState.Operations.Clear()
    $openSnapshotId = [guid]::NewGuid().ToString('N')
    $fixture.OwnershipState.SnapshotActions = @{}
    $fixture.OwnershipState.SnapshotActions[$openSnapshotId] = [pscustomobject]@{
        Intent = [pscustomobject]@{
            SnapshotActionId = $openSnapshotId; Sequence = 1; OperationId = 'open-snapshot-operation'
            OperationName = 'Create VSS Snapshot'; Entry = [pscustomobject]@{ EntryId = 'FixedVolumes.Snapshots' }
            IntendedState = [pscustomobject]@{
                DiscoveryStatus = 'Succeeded'
                Volumes = @([pscustomobject]@{ VolumeIdentity = '\\?\Volume{44444444-4444-4444-4444-444444444444}\'; CreationRequested = $true })
            }
        }
        Terminal = $null
    }
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($aggregate.Status -eq 'Uncertain' -and $aggregate.Effects.Count -eq 1 -and
        $aggregate.Effects[0].EffectId -like ('Snapshot:' + $openSnapshotId + ':*') -and
        $aggregate.Effects[0].Status -eq 'Uncertain') 'open snapshot actions are inventoried per requested volume with unresolved outcomes'

    $fixture = New-RecoveryFixture
    Clear-AggregateRecoveryProgress
    $activeSessionResult = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments -ActiveSession
    Assert-True ($activeSessionResult.Status -eq 'Failed' -and $fixture.ImportCalls -eq 0) 'aggregate recovery refuses an active in-process ownership session'

    $fixture = New-RecoveryFixture
    $fixture.OwnershipState.Mutations.Clear()
    Clear-AggregateRecoveryProgress
    $aggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $aggregateProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    $aggregateProgress = Get-Content -LiteralPath $aggregateProgressPath -Raw | ConvertFrom-Json
    $aggregateProgress.SHA256 = ('0' * 64)
    Set-Content -LiteralPath $aggregateProgressPath -Value (ConvertTo-Json -InputObject $aggregateProgress -Depth 24) -Encoding UTF8
    $tamperedAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($tamperedAggregate.Status -eq 'Failed' -and $tamperedAggregate.Errors[0] -match 'SHA-256') 'tampered aggregate recovery progress is rejected before dispatch'

    $rdpOriginals = & $module {
        [pscustomobject]@{
            ServicePolicyHandler = $script:LocalGpoRecoveryHandlers['SystemServicePolicy']
            BoundedRefresh = (Get-Command Invoke-LocalGpoBoundedPolicyRefresh -CommandType Function).ScriptBlock
            ProgressWriter = (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock
        }
    }
    & $module {
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            $state = $script:RegistryPolicyRecoveryTestState
            $state.Events.Add('FinalPolicyRefresh')
            foreach ($target in $state.DirectTargets) {
                $normalized = $target.Path.Substring(6)
                $identity = ($normalized + '|' + $target.Name).ToUpperInvariant()
                $state.LiveValues[$identity] = [pscustomobject]@{
                    Path = $target.Path; Name = $target.Name; KeyPresent = $true; Present = $true
                    Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
                }
                $state.RegistryKeyPresence[$normalized.ToUpperInvariant()] = $true
            }
            return [pscustomobject]@{ ExitCode = 0; Output = 'final policy refresh fixture' }
        }
    }

    $fixture = New-RDPDirectRecoveryFixture -PartialWrite
    Clear-AggregateRecoveryProgress
    $rdpAggregate = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $fdenyIdentity = ('SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections').ToUpperInvariant()
    $userAuthIdentity = ('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication').ToUpperInvariant()
    Assert-True ($rdpAggregate.Status -eq 'Complete' -and
        -not $fixture.LiveValues.ContainsKey($fdenyIdentity) -and $fixture.RegistryKeyPresence['SYSTEM\CURRENTCONTROLSET\CONTROL\TERMINAL SERVER'] -and
        $fixture.LiveValues[$userAuthIdentity].Type -eq 'String' -and $fixture.LiveValues[$userAuthIdentity].Value -eq 'Captured legacy state' -and
        $fixture.LiveValues[$fixture.UnrelatedRdpIdentity].Value -eq 9 -and
        @($fixture.Events | Where-Object { $_ -eq 'SetLive' }).Count -eq 2) `
        'aggregate RDP recovery restores captured value absence and original type/value after a partial write while preserving an unrelated sibling value'
    $partialRdpEffect = @($rdpAggregate.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' })[0]
    Assert-True ($partialRdpEffect.Status -eq 'Restored' -and
        @($partialRdpEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.Outcome -eq 'Succeeded' }).Count -eq 1) `
        'a hash-validated partial direct RDP write is recoverable from its captured forward observation'

    $fixture = New-RDPDirectRecoveryFixture
    $fixture.OwnershipState.Mutations['rdp-direct-1'].Intent.ImmediatePriorState.Value = [uint32]7
    Clear-AggregateRecoveryProgress
    $mismatchedBaseline = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($mismatchedBaseline.Status -eq 'Failed' -and
        @($mismatchedBaseline.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        @($fixture.Events | Where-Object { $_ -eq 'SetLive' }).Count -eq 1) `
        'direct RDP recovery rejects an immediate observation that differs from the hash-validated baseline without restoring that value'

    $fixture = New-RDPDirectRecoveryFixture
    $fixture.OwnershipState.Mutations['rdp-direct-1'].Terminal.ObservedState.State.Value = [uint32]2
    $fixture.LiveValues[('SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections').ToUpperInvariant()] = [pscustomobject]@{
        Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections'
        KeyPresent = $true; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
    }
    Clear-AggregateRecoveryProgress
    $invalidForwardState = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($invalidForwardState.Status -eq 'Failed' -and
        @($invalidForwardState.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        $fixture.LiveValues[('SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections').ToUpperInvariant()].Value -eq 1) `
        'direct RDP recovery rejects a forward journal observation inconsistent with the package DWORD=1 outcome contract'

    $fixture = New-RDPDirectRecoveryFixture
    $fdenyTarget = $fixture.DirectTargets[0]
    $fixture.LiveValues[('SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections').ToUpperInvariant()] = [pscustomobject]@{
        Path = $fdenyTarget.Path; Name = $fdenyTarget.Name; KeyPresent = $true; Present = $true
        Type = 'DWord'; Value = [uint32]2; Status = 'Captured'
    }
    Clear-AggregateRecoveryProgress
    $externalRdpChange = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $externalRdpEffect = @($externalRdpChange.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' })[0]
    Assert-True ($externalRdpChange.Status -eq 'Uncertain' -and $externalRdpEffect.Status -eq 'Conflict' -and
        $fixture.LiveValues[('SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections').ToUpperInvariant()].Value -eq 2) `
        'a divergent external RDP registry change remains untouched and prevents aggregate Complete'

    $fixture = New-RDPDirectRecoveryFixture
    Add-AggregateTestMutation -State $fixture -MutationId 'owned-service-policy-refresh' -Sequence 3 -Type SystemServicePolicy
    $failedRefreshHandler = New-RDPRefreshPolicyRecoveryHandler -State $fixture -RefreshStatus Failed
    & $module { param($Handler) $script:LocalGpoRecoveryHandlers['SystemServicePolicy'] = $Handler } $failedRefreshHandler
    & $module { $script:TestPlanOutcomes = $null }
    Clear-AggregateRecoveryProgress
    $failedDirectRefresh = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $failedRdpEffect = @($failedDirectRefresh.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' })[0]
    Assert-True ($failedDirectRefresh.Status -eq 'Failed' -and $failedRdpEffect.Status -eq 'Failed' -and
        @($failedRdpEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RefreshPolicy' -and $_.Outcome -eq 'Failed' }).Count -eq 1 -and
        @($failedRdpEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' }).Count -eq 0 -and
        @($fixture.Events | Where-Object { $_ -eq 'SetLive' -or $_ -eq 'FinalPolicyRefresh' }).Count -eq 0) `
        'failed owned policy refreshes remain durable and cannot authorize direct RDP value restoration'

    $fixture = New-RDPDirectRecoveryFixture
    Add-AggregateTestMutation -State $fixture -MutationId 'pending-service-policy-refresh' -Sequence 3 -Type SystemServicePolicy
    $pendingRefreshHandler = New-RDPRefreshPolicyRecoveryHandler -State $fixture -PlanStatus Conflict
    & $module { param($Handler) $script:LocalGpoRecoveryHandlers['SystemServicePolicy'] = $Handler } $pendingRefreshHandler
    & $module { $script:TestPlanOutcomes = $null }
    Clear-AggregateRecoveryProgress
    $pendingDirectRefresh = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    $pendingRdpEffect = @($pendingDirectRefresh.Effects | Where-Object { $_.MutationId -eq 'rdp-direct-1' })[0]
    Assert-True ($pendingDirectRefresh.Status -eq 'Uncertain' -and $pendingRdpEffect.Status -eq 'Failed' -and
        $pendingRdpEffect.Reason -match 'no ready recovery plan' -and
        @($fixture.Events | Where-Object { $_ -eq 'SetLive' -or $_ -eq 'FinalPolicyRefresh' }).Count -eq 0) `
        'an unresolved policy refresh plan blocks direct RDP restoration instead of treating a missing refresh as success'

    $fixture = New-RDPDirectRecoveryFixture
    Add-AggregateTestMutation -State $fixture -MutationId 'retry-service-policy-refresh' -Sequence 3 -Type SystemServicePolicy
    $retryRefreshHandler = New-RDPRefreshPolicyRecoveryHandler -State $fixture
    & $module { param($Handler) $script:LocalGpoRecoveryHandlers['SystemServicePolicy'] = $Handler } $retryRefreshHandler
    $originalProgressWriter = $rdpOriginals.ProgressWriter
    & $module {
        param($Writer)
        $script:RDPRecoveryOriginalProgressWriter = $Writer
        $script:RDPRecoveryInterruptAfterDirectWrite = $false
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            if (-not $script:RDPRecoveryInterruptAfterDirectWrite) {
                $restoredDirect = @($Payload.Effects | Where-Object {
                    [string]$_.Type -eq 'MachineRegistryValue' -and
                    $null -ne $_.Phases.PSObject.Properties['RestoreLiveState'] -and
                    $null -ne $_.Phases.RestoreLiveState -and
                    [string]$_.Phases.RestoreLiveState.State -eq 'Completed' -and
                    [string]$_.Phases.RestoreLiveState.Outcome -eq 'Succeeded'
                })
                if ($restoredDirect.Count -gt 0) {
                    $script:RDPRecoveryInterruptAfterDirectWrite = $true
                    throw 'simulated interruption after direct RDP value restoration and before phase completion was persisted'
                }
            }
            & $script:RDPRecoveryOriginalProgressWriter -Manifest $Manifest -Payload $Payload
        }
    } $originalProgressWriter
    Clear-AggregateRecoveryProgress
    $interruptedRdpRecovery = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Writer } $originalProgressWriter
    $retryRdpRecovery = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($interruptedRdpRecovery.Status -eq 'Failed' -and $retryRdpRecovery.Status -eq 'Complete' -and
        -not $fixture.LiveValues.ContainsKey($fdenyIdentity) -and
        $fixture.LiveValues[$userAuthIdentity].Type -eq 'String' -and $fixture.LiveValues[$userAuthIdentity].Value -eq 'Captured legacy state' -and
        $fixture.Events.IndexOf('FinalPolicyRefresh') -lt $fixture.Events.LastIndexOf('SetLive')) `
        'an interrupted direct RDP restore retries after a later policy refresh re-overwrites its value, then restores both captured states'
    $repeatedRdpRecovery = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $aggregateArguments
    Assert-True ($repeatedRdpRecovery.Status -eq 'Complete' -and -not $fixture.LiveValues.ContainsKey($fdenyIdentity) -and
        $fixture.LiveValues[$userAuthIdentity].Value -eq 'Captured legacy state') `
        'repeated aggregate recovery re-applies direct RDP baselines after another policy refresh and completes idempotently'

    $fixture = New-RDPDirectRecoveryFixture
    Clear-AggregateRecoveryProgress
    $whatIfDirectArguments = $aggregateArguments.Clone(); $whatIfDirectArguments.WhatIf = $true
    $whatIfDirect = Invoke-AggregateRecoveryFixture -State $fixture -Arguments $whatIfDirectArguments
    Assert-True ($whatIfDirect.Status -eq 'Planned' -and @($fixture.Events | Where-Object { $_ -eq 'SetLive' }).Count -eq 0 -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'direct RDP WhatIf remains a no-write plan and does not persist aggregate recovery progress'
    }

    $groupSid = 'S-1-5-32-544'
    $principalSid = 'S-1-5-21-100-200-300-1101'
    $membershipEffects = @(
        (New-AggregateMembershipEffect -MutationId 'membership-remove-first' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'membership-add-middle' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'membership-remove-last' -Sequence 3 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false)
    )
    $membershipState = New-AggregateMembershipState -Effects $membershipEffects
    Set-AggregateMembershipCurrent -State $membershipState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    Clear-AggregateRecoveryProgress
    $membershipAggregate = Invoke-AggregateMembershipFixture -State $membershipState
    $membershipFirstLive = $membershipState.Events.IndexOf('membership-remove-first|RestoreLiveState')
    $membershipMiddlePlan = $membershipState.Events.IndexOf('membership-add-middle|Plan')
    $membershipLastLive = $membershipState.Events.IndexOf('membership-remove-last|RestoreLiveState')
    $membershipMiddleLive = $membershipState.Events.IndexOf('membership-add-middle|RestoreLiveState')
    $membershipProgress = Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json
    $membershipPayload = $membershipProgress.PayloadJson | ConvertFrom-Json
    Assert-True ($membershipAggregate.Status -eq 'Complete' -and
        @($membershipAggregate.Effects | Where-Object Status -eq 'Restored').Count -eq 3 -and
        $membershipState.Membership["LocalGroupMembership:${groupSid}:$($principalSid.ToUpperInvariant())"] -and
        $membershipLastLive -lt $membershipMiddlePlan -and $membershipMiddleLive -lt $membershipFirstLive -and
        $membershipPayload.Dependencies[0].Status -eq 'Complete' -and
        @($membershipPayload.Dependencies[0].Edges | Where-Object Status -eq 'Completed').Count -eq 2) `
        'repeated membership effects recover in reverse order, defer predecessor planning until successor restoration, and persist completed dependency edges'

    $creationRemovalEffects = @(
        (New-AggregateMembershipEffect -MutationId 'membership-create' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'membership-remove-created' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false)
    )
    $creationRemovalState = New-AggregateMembershipState -Effects $creationRemovalEffects
    Set-AggregateMembershipCurrent -State $creationRemovalState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    Clear-AggregateRecoveryProgress
    $creationRemovalAggregate = Invoke-AggregateMembershipFixture -State $creationRemovalState
    Assert-True ($creationRemovalAggregate.Status -eq 'Complete' -and
        @($creationRemovalAggregate.Effects | Where-Object Status -eq 'AlreadyRestored').Count -eq 2 -and
        @($creationRemovalState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0) `
        'a creation/removal chain verifies its composed absent baseline without replaying intermediate membership states'

    $invalidEvidenceEffects = @(
        (New-AggregateMembershipEffect -MutationId 'invalid-evidence-first' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'invalid-evidence-last' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true)
    )
    $invalidEvidenceEffects[1].Terminal.ObservedState.PrincipalSid = 'S-1-5-21-999-888-777-6666'
    $invalidEvidenceState = New-AggregateMembershipState -Effects $invalidEvidenceEffects
    Set-AggregateMembershipCurrent -State $invalidEvidenceState -GroupSid $groupSid -PrincipalSid $principalSid -Present $true
    Clear-AggregateRecoveryProgress
    $invalidEvidenceAggregate = Invoke-AggregateMembershipFixture -State $invalidEvidenceState
    Assert-True ($invalidEvidenceAggregate.Status -eq 'Uncertain' -and
        @($invalidEvidenceAggregate.Effects | Where-Object { $_.EffectId -like 'Mutation:invalid-evidence-*' -and $_.Status -eq 'Conflict' }).Count -eq 2 -and
        @($invalidEvidenceState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0) `
        'malformed ownership evidence blocks every exact-resource successor and predecessor instead of falling back to eager independent planning'

    $independentPrincipalSid = 'S-1-5-21-100-200-300-1102'
    $partialEffects = @(
        (New-AggregateMembershipEffect -MutationId 'partial-remove-first' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'partial-add-middle' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'partial-remove-last' -Sequence 3 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'independent-add-first' -Sequence 4 -GroupSid $groupSid -PrincipalSid $independentPrincipalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'independent-remove-middle' -Sequence 5 -GroupSid $groupSid -PrincipalSid $independentPrincipalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'independent-add-last' -Sequence 6 -GroupSid $groupSid -PrincipalSid $independentPrincipalSid -BeforePresent $false -AfterPresent $true)
    )
    $partialState = New-AggregateMembershipState -Effects $partialEffects
    Set-AggregateMembershipCurrent -State $partialState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    Set-AggregateMembershipCurrent -State $partialState -GroupSid $groupSid -PrincipalSid $independentPrincipalSid -Present $true
    $partialState.FailLiveMutationIds.Add('partial-remove-last') | Out-Null
    Clear-AggregateRecoveryProgress
    $partialAggregate = Invoke-AggregateMembershipFixture -State $partialState
    Assert-True ($partialAggregate.Status -eq 'Failed' -and
        @($partialAggregate.Effects | Where-Object EffectId -eq 'Mutation:partial-remove-last')[0].Status -eq 'Partial' -and
        @($partialAggregate.Effects | Where-Object EffectId -eq 'Mutation:partial-remove-first')[0].Status -eq 'Failed' -and
        @($partialAggregate.Effects | Where-Object { $_.EffectId -like 'Mutation:independent-*' -and $_.Status -eq 'Restored' }).Count -eq 3) `
        'a partial successor failure blocks only its dependent membership effects while independent resource chains continue'
    $partialState.FailLiveMutationIds.Remove('partial-remove-last') | Out-Null
    $partialRetryAggregate = Invoke-AggregateMembershipFixture -State $partialState
    Assert-True ($partialRetryAggregate.Status -eq 'Complete' -and
        @($partialRetryAggregate.Effects | Where-Object { $_.EffectId -like 'Mutation:partial-*' -and $_.Status -eq 'AlreadyRestored' }).Count -eq 3 -and
        $partialState.Membership["LocalGroupMembership:${groupSid}:$($principalSid.ToUpperInvariant())"]) `
        'a retry recognizes the composed baseline after a partial successor write instead of replaying unnecessary intermediate states'

    $externalEffects = @(
        (New-AggregateMembershipEffect -MutationId 'external-remove-first' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'external-add-middle' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'external-remove-last' -Sequence 3 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false)
    )
    $externalState = New-AggregateMembershipState -Effects $externalEffects
    Set-AggregateMembershipCurrent -State $externalState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    $externalState.ExternalEditAfterMutationId = 'external-remove-last'
    Clear-AggregateRecoveryProgress
    $externalAggregate = Invoke-AggregateMembershipFixture -State $externalState
    Assert-True ($externalAggregate.Status -eq 'Failed' -and
        @($externalAggregate.Effects | Where-Object EffectId -eq 'Mutation:external-remove-last')[0].Status -eq 'Failed' -and
        @($externalAggregate.Effects | Where-Object EffectId -eq 'Mutation:external-remove-first')[0].Status -eq 'Failed' -and
        $externalState.Events.IndexOf('external-remove-last|RestoreLiveState') -ge 0 -and
        $externalState.Events.IndexOf('external-remove-first|Plan') -lt 0) `
        'an external identity change after successor recovery is detected before predecessor planning and prevents false completion'

    $interruptedMembershipEffects = @(
        (New-AggregateMembershipEffect -MutationId 'interrupted-remove-first' -Sequence 1 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false),
        (New-AggregateMembershipEffect -MutationId 'interrupted-add-middle' -Sequence 2 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $false -AfterPresent $true),
        (New-AggregateMembershipEffect -MutationId 'interrupted-remove-last' -Sequence 3 -GroupSid $groupSid -PrincipalSid $principalSid -BeforePresent $true -AfterPresent $false)
    )
    $interruptedMembershipState = New-AggregateMembershipState -Effects $interruptedMembershipEffects
    Set-AggregateMembershipCurrent -State $interruptedMembershipState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    $originalDependencyProgressWriter = & $module { (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock }
    & $module {
        param($OriginalWriter)
        $script:AggregateDependencyProgressWriteCount = 0
        $script:AggregateDependencyOriginalWriter = $OriginalWriter
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $script:AggregateDependencyProgressWriteCount++
            & $script:AggregateDependencyOriginalWriter -Manifest $Manifest -Payload $Payload
            if ($script:AggregateDependencyProgressWriteCount -eq 4) { throw 'simulated interruption after dependency phase start was persisted' }
        }
    } $originalDependencyProgressWriter
    Clear-AggregateRecoveryProgress
    $interruptedMembershipAggregate = Invoke-AggregateMembershipFixture -State $interruptedMembershipState
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Writer } $originalDependencyProgressWriter
    $dependencyProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    $interruptedDependencyPayload = (Get-Content -LiteralPath $dependencyProgressPath -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $interruptedDependencyEffect = @($interruptedDependencyPayload.Effects | Where-Object EffectId -eq 'Mutation:interrupted-remove-last')[0]
    Assert-True ($interruptedMembershipAggregate.Status -eq 'Failed' -and
        $interruptedDependencyPayload.Dependencies[0].Status -eq 'InProgress' -and
        $interruptedDependencyEffect.PhaseHistory[-1].State -eq 'Started') `
        'interrupted dependency recovery durably retains its active chain and started phase'
    $interruptedMembershipRecoveryId = $interruptedMembershipAggregate.RecoveryId
    $retriedMembershipAggregate = Invoke-AggregateMembershipFixture -State $interruptedMembershipState
    $retriedDependencyPayload = (Get-Content -LiteralPath $dependencyProgressPath -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $retriedDependencyEffect = @($retriedDependencyPayload.Effects | Where-Object EffectId -eq 'Mutation:interrupted-remove-last')[0]
    Assert-True ($retriedMembershipAggregate.Status -eq 'Complete' -and
        $retriedMembershipAggregate.RecoveryId -eq $interruptedMembershipRecoveryId -and
        @($retriedDependencyEffect.PhaseHistory | Where-Object { $_.State -eq 'Started' }).Count -gt 1 -and
        $retriedDependencyPayload.Dependencies[0].Status -eq 'Complete') `
        'a retry reuses the dependency recovery identity, replans live state, and completes persisted successor-first progress'

    $whatIfMembershipState = New-AggregateMembershipState -Effects $membershipEffects
    Set-AggregateMembershipCurrent -State $whatIfMembershipState -GroupSid $groupSid -PrincipalSid $principalSid -Present $false
    Clear-AggregateRecoveryProgress
    $whatIfMembership = Invoke-AggregateMembershipFixture -State $whatIfMembershipState -WhatIf
    Assert-True ($whatIfMembership.Status -eq 'Planned' -and
        @($whatIfMembership.Effects | Where-Object Status -eq 'Planned').Count -eq 3 -and
        $whatIfMembershipState.Events.Count -eq 1 -and
        -not $whatIfMembershipState.Membership["LocalGroupMembership:${groupSid}:$($principalSid.ToUpperInvariant())"] -and
        -not (Test-Path -LiteralPath $dependencyProgressPath)) `
        'dependency WhatIf runs only the successor plan and leaves membership and durable progress untouched'

    & $module {
        param($ProductionCatalog)
        Set-Item -Path Function:script:Get-LocalGpoOperationMutationDefinitions -Value $ProductionCatalog
    } $originalMembershipMutationCatalog

    $productionMemberSid = 'S-1-5-21-100-200-300-1101'
    $productionMember = New-ProductionMembershipMemberRecord -Sid $productionMemberSid -Name 'CONTOSO\LegacyUser'
    $productionMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $productionRemovalFirst = Add-ProductionMembershipRecoveryEffect -Fixture $productionMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    $productionCcdcAddition = Add-ProductionMembershipRecoveryEffect -Fixture $productionMembershipFixture `
        -OperationName 'Add Competition Users' -PrincipalSid $productionMemberSid -BeforePresent $false -AfterPresent $true -MemberName 'CONTOSO\LegacyUser' -Outcome 'Added'
    $productionRemovalLast = Add-ProductionMembershipRecoveryEffect -Fixture $productionMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $productionMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $productionUnrelatedSid = 'S-1-5-21-100-200-300-1199'
    Set-AggregateMembershipCurrent -State $productionMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionUnrelatedSid -Present $true
    Clear-AggregateRecoveryProgress
    $productionMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $productionMembershipFixture
    $productionMembershipEvents = @($productionMembershipFixture.State.Events)
    $productionMembershipFinalKey = "LocalGroupMembership:${groupSid}:$($productionMemberSid.ToUpperInvariant())"
    $productionUnrelatedKey = "LocalGroupMembership:${groupSid}:$($productionUnrelatedSid.ToUpperInvariant())"
    $productionMembershipEffects = @($productionMembershipAggregate.Effects | Where-Object { $_.EffectId -in @(
        $productionRemovalFirst.EffectId, $productionCcdcAddition.EffectId, $productionRemovalLast.EffectId
    ) })
    Assert-True ($productionMembershipAggregate.Status -eq 'Partial' -and
        @($productionMembershipEffects | Where-Object Status -eq 'Restored').Count -eq 3 -and
        [bool]$productionMembershipFixture.State.Membership[$productionMembershipFinalKey] -and
        [bool]$productionMembershipFixture.State.Membership[$productionUnrelatedKey] -and
        $productionMembershipEvents.Count -eq 3 -and
        $productionMembershipEvents[0] -like 'Add:*' -and $productionMembershipEvents[1] -like 'Remove:*' -and
        $productionMembershipEvents[2] -like 'Add:*' -and $productionMembershipFixture.State.AccountPresent -and
        @($productionMembershipAggregate.Effects | Where-Object { $_.Type -eq 'LocalAccountCreation' -and $_.Status -eq 'ManualRequired' }).Count -eq 1 -and
        @($productionMembershipAggregate.Effects | Where-Object { $_.Type -eq 'AccountPassword' -and $_.Status -eq 'NotRestorable' }).Count -eq 1) `
        ("production recovery unwinds an overlapping removal/addition chain to its composed target, preserves unrelated membership and the CCDC account, and retains account/password recovery limits (status={0}; errors={1}; membership={2}; unrelated={3}; events={4}; effects={5})" -f `
            $productionMembershipAggregate.Status, (@($productionMembershipAggregate.Errors) -join '; '),
            [bool]$productionMembershipFixture.State.Membership[$productionMembershipFinalKey],
            [bool]$productionMembershipFixture.State.Membership[$productionUnrelatedKey], ($productionMembershipEvents -join ','),
            (@($productionMembershipAggregate.Effects | ForEach-Object { "$($_.EffectId)=$($_.Status):$($_.Reason)" }) -join ' | '))

    $productionDirectCcdcFixture = New-ProductionMembershipRecoveryFixture
    $productionDirectCcdc = Add-ProductionMembershipRecoveryEffect -Fixture $productionDirectCcdcFixture `
        -OperationName 'Add Competition Users' -PrincipalSid $productionDirectCcdcFixture.State.AccountSid `
        -BeforePresent $false -AfterPresent $true -MemberName 'MACHINE\ccdcuser1' -Outcome 'Added'
    Set-AggregateMembershipCurrent -State $productionDirectCcdcFixture.State -GroupSid $groupSid `
        -PrincipalSid $productionDirectCcdcFixture.State.AccountSid -Present $true
    Clear-AggregateRecoveryProgress
    $productionDirectCcdcAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $productionDirectCcdcFixture
    $productionDirectCcdcKey = "LocalGroupMembership:${groupSid}:$($productionDirectCcdcFixture.State.AccountSid.ToUpperInvariant())"
    Assert-True ($productionDirectCcdcAggregate.Status -eq 'Partial' -and
        @($productionDirectCcdcAggregate.Effects | Where-Object { $_.EffectId -eq $productionDirectCcdc.EffectId -and $_.Status -eq 'Restored' }).Count -eq 1 -and
        -not [bool]$productionDirectCcdcFixture.State.Membership[$productionDirectCcdcKey] -and
        $productionDirectCcdcFixture.State.AccountPresent -and
        @($productionDirectCcdcFixture.State.Events | Where-Object { $_ -like 'Remove:*' }).Count -eq 1) `
        'production recovery removes only the actual CCDC Administrators addition and retains its account'

    $alreadyPresentCcdcFixture = New-ProductionMembershipRecoveryFixture
    $alreadyPresentCcdc = Add-ProductionMembershipRecoveryEffect -Fixture $alreadyPresentCcdcFixture `
        -OperationName 'Add Competition Users' -PrincipalSid $alreadyPresentCcdcFixture.State.AccountSid `
        -BeforePresent $true -AfterPresent $true -MemberName 'MACHINE\ccdcuser1' -Outcome 'AlreadyPresent'
    Set-AggregateMembershipCurrent -State $alreadyPresentCcdcFixture.State -GroupSid $groupSid `
        -PrincipalSid $alreadyPresentCcdcFixture.State.AccountSid -Present $true
    Clear-AggregateRecoveryProgress
    $alreadyPresentCcdcAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $alreadyPresentCcdcFixture
    $alreadyPresentCcdcKey = "LocalGroupMembership:${groupSid}:$($alreadyPresentCcdcFixture.State.AccountSid.ToUpperInvariant())"
    Assert-True ($alreadyPresentCcdcAggregate.Status -eq 'Partial' -and
        @($alreadyPresentCcdcAggregate.Effects | Where-Object { $_.EffectId -eq $alreadyPresentCcdc.EffectId -and $_.Status -eq 'NoEffect' }).Count -eq 1 -and
        [bool]$alreadyPresentCcdcFixture.State.Membership[$alreadyPresentCcdcKey] -and
        @($alreadyPresentCcdcFixture.State.Events).Count -eq 0) `
        'an AlreadyPresent CCDC membership outcome is not mistaken for an owned addition or removed during recovery'

    $protectedMembershipFixture = New-ProductionMembershipRecoveryFixture `
        -PreparedAdministratorsMembers @((New-ProductionMembershipMemberRecord -Sid 'S-1-5-21-100-200-300-500' -Name 'MACHINE\Administrator'))
    $protectedMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $protectedMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid 'S-1-5-21-100-200-300-500' `
        -BeforePresent $true -AfterPresent $false -MemberName 'MACHINE\Administrator'
    Set-AggregateMembershipCurrent -State $protectedMembershipFixture.State -GroupSid $groupSid `
        -PrincipalSid 'S-1-5-21-100-200-300-500' -Present $false
    Clear-AggregateRecoveryProgress
    $protectedMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $protectedMembershipFixture
    Assert-True ($protectedMembershipAggregate.Status -eq 'Uncertain' -and
        @($protectedMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $protectedMembershipEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        @($protectedMembershipFixture.State.Events).Count -eq 0) `
        'the production handler refuses to restore a protected principal removed by an invalid ownership record'

    $missingGroupFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $missingGroupEffect = Add-ProductionMembershipRecoveryEffect -Fixture $missingGroupFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $missingGroupFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $missingGroupFixture.State.MissingGroupSids.Add($groupSid) | Out-Null
    Clear-AggregateRecoveryProgress
    $missingGroupAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $missingGroupFixture
    Assert-True ($missingGroupAggregate.Status -eq 'Uncertain' -and
        @($missingGroupAggregate.Effects | Where-Object { $_.EffectId -eq $missingGroupEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        @($missingGroupFixture.State.Events).Count -eq 0) `
        'a missing local group remains unresolved and is never recreated'

    $missingPrincipalFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $missingPrincipalEffect = Add-ProductionMembershipRecoveryEffect -Fixture $missingPrincipalFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $missingPrincipalFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $missingPrincipalFixture.State.MissingPrincipalSids.Add($productionMemberSid) | Out-Null
    Clear-AggregateRecoveryProgress
    $missingPrincipalAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $missingPrincipalFixture
    Assert-True ($missingPrincipalAggregate.Status -eq 'Uncertain' -and
        @($missingPrincipalAggregate.Effects | Where-Object { $_.EffectId -eq $missingPrincipalEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        @($missingPrincipalFixture.State.Events).Count -eq 0) `
        'a missing principal remains unresolved and is never recreated'

    $rdpProductionMember = New-ProductionMembershipMemberRecord -Sid $productionMemberSid -Name 'CONTOSO\RdpUser'
    $rdpMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedRdpMembers @($rdpProductionMember)
    $rdpMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $rdpMembershipFixture `
        -OperationName 'Remove RDP Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\RdpUser'
    Set-AggregateMembershipCurrent -State $rdpMembershipFixture.State -GroupSid 'S-1-5-32-555' -PrincipalSid $productionMemberSid -Present $false
    Clear-AggregateRecoveryProgress
    $rdpMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $rdpMembershipFixture
    Assert-True ($rdpMembershipAggregate.Status -eq 'Complete' -and
        @($rdpMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $rdpMembershipEffect.EffectId -and $_.Status -eq 'Restored' }).Count -eq 1 -and
        [bool]$rdpMembershipFixture.State.Membership["LocalGroupMembership:S-1-5-32-555:$($productionMemberSid.ToUpperInvariant())"] -and
        @($rdpMembershipFixture.State.Events | Where-Object { $_ -like 'Add:*S-1-5-32-555*' }).Count -eq 1) `
        'production recovery restores an owned Remote Desktop Users removal through its validated stage artifact'

    $missingCcdcAccountFixture = New-ProductionMembershipRecoveryFixture
    $missingCcdcAccountEffect = Add-ProductionMembershipRecoveryEffect -Fixture $missingCcdcAccountFixture `
        -OperationName 'Add Competition Users' -PrincipalSid $missingCcdcAccountFixture.State.AccountSid `
        -BeforePresent $false -AfterPresent $true -MemberName 'MACHINE\ccdcuser1' -Outcome 'Added'
    Set-AggregateMembershipCurrent -State $missingCcdcAccountFixture.State -GroupSid $groupSid `
        -PrincipalSid $missingCcdcAccountFixture.State.AccountSid -Present $true
    $missingCcdcAccountFixture.State.AccountPresent = $false
    Clear-AggregateRecoveryProgress
    $missingCcdcAccountAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $missingCcdcAccountFixture
    Assert-True ($missingCcdcAccountAggregate.Status -eq 'Uncertain' -and
        @($missingCcdcAccountAggregate.Effects | Where-Object { $_.EffectId -eq $missingCcdcAccountEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        $missingCcdcAccountFixture.State.Membership["LocalGroupMembership:${groupSid}:$($missingCcdcAccountFixture.State.AccountSid.ToUpperInvariant())"] -and
        -not $missingCcdcAccountFixture.State.AccountPresent -and
        @($missingCcdcAccountFixture.State.Events).Count -eq 0) `
        'a missing ccdcuser1 account blocks reversal of its membership addition and is never recreated'

    foreach ($tamperTarget in @('Preparation', 'OperationStage')) {
        $tamperedMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
        $tamperedMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $tamperedMembershipFixture `
            -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
        Set-AggregateMembershipCurrent -State $tamperedMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
        $artifactName = if ($tamperTarget -eq 'Preparation') { 'MembershipInventory' } else { [string]$tamperedMembershipEffect.Intent.IntendedState.StageInventoryArtifactName }
        $artifact = @($tamperedMembershipFixture.Manifest.Artifacts | Where-Object Name -ceq $artifactName)[0]
        $artifactPath = Join-Path $tamperedMembershipFixture.Manifest.BackupPath $artifact.RelativePath
        [IO.File]::AppendAllText($artifactPath, 'tampered')
        Clear-AggregateRecoveryProgress
        $tamperedMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $tamperedMembershipFixture
        Assert-True ($tamperedMembershipAggregate.Status -eq 'Uncertain' -and
            @($tamperedMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $tamperedMembershipEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
            @($tamperedMembershipFixture.State.Events).Count -eq 0) `
            "tampered $tamperTarget membership evidence cannot authorize a reversal"
    }

    $invalidMembershipOutcomeFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $invalidMembershipOutcome = Add-ProductionMembershipRecoveryEffect -Fixture $invalidMembershipOutcomeFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false `
        -MemberName 'CONTOSO\LegacyUser' -Outcome 'Unexpected'
    Set-AggregateMembershipCurrent -State $invalidMembershipOutcomeFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    Clear-AggregateRecoveryProgress
    $invalidMembershipOutcomeAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $invalidMembershipOutcomeFixture
    Assert-True ($invalidMembershipOutcomeAggregate.Status -eq 'Uncertain' -and
        @($invalidMembershipOutcomeAggregate.Effects | Where-Object { $_.EffectId -eq $invalidMembershipOutcome.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        @($invalidMembershipOutcomeFixture.State.Events).Count -eq 0) `
        'an invalid membership terminal outcome cannot authorize a reversal'

    foreach ($corruptMembershipEvidence in @('ImmediateObservation', 'IntendedTransition')) {
        $corruptMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
        $corruptMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $corruptMembershipFixture `
            -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false `
            -MemberName 'CONTOSO\LegacyUser'
        if ($corruptMembershipEvidence -eq 'ImmediateObservation') {
            $corruptMembershipEffect.Intent.IntendedState.ImmediatePriorMembership.Present = $false
        } else {
            $corruptMembershipEffect.Intent.IntendedState.IntendedRemoval.Present = $true
        }
        Set-AggregateMembershipCurrent -State $corruptMembershipFixture.State -GroupSid $groupSid `
            -PrincipalSid $productionMemberSid -Present $false
        Clear-AggregateRecoveryProgress
        $corruptMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $corruptMembershipFixture
        Assert-True ($corruptMembershipAggregate.Status -eq 'Uncertain' -and
            @($corruptMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $corruptMembershipEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
            @($corruptMembershipFixture.State.Events).Count -eq 0) `
            "an inconsistent membership $corruptMembershipEvidence cannot authorize a reversal"
    }

    $partialMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $partialMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $partialMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $partialMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $partialMembershipFixture.State.FailAfterWrite = $true
    Clear-AggregateRecoveryProgress
    $partialMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $partialMembershipFixture
    Assert-True ($partialMembershipAggregate.Status -eq 'Failed' -and
        @($partialMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $partialMembershipEffect.EffectId -and $_.Status -eq 'Failed' }).Count -eq 1) `
        'a partial membership write is reported as failed even when its callback changed the group'
    $partialMembershipRetry = Invoke-ProductionMembershipRecoveryFixture -Fixture $partialMembershipFixture
    Assert-True ($partialMembershipRetry.Status -eq 'Complete' -and
        @($partialMembershipRetry.Effects | Where-Object { $_.EffectId -eq $partialMembershipEffect.EffectId -and $_.Status -eq 'AlreadyRestored' }).Count -eq 1) `
        'a retry recognizes the target after an interrupted partial membership write without replaying it'

    $externalMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $externalMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $externalMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $externalMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $externalMembershipFixture.State.ExternalFlipAfterWrite = $true
    Clear-AggregateRecoveryProgress
    $externalMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $externalMembershipFixture
    Assert-True ($externalMembershipAggregate.Status -eq 'Failed' -and
        @($externalMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $externalMembershipEffect.EffectId -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        -not [bool]$externalMembershipFixture.State.Membership["LocalGroupMembership:${groupSid}:$($productionMemberSid.ToUpperInvariant())"]) `
        'an external membership change between write and immediate verification remains unresolved instead of completing'

    $interruptedProductionMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $interruptedProductionMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $interruptedProductionMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $interruptedProductionMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    $interruptedProductionMembershipFixture.State.InterruptAfterWrite = $true
    Clear-AggregateRecoveryProgress
    $interruptedProductionMembership = Invoke-ProductionMembershipRecoveryFixture -Fixture $interruptedProductionMembershipFixture
    $interruptedProductionProgress = (Get-Content -LiteralPath (Join-Path $interruptedProductionMembershipFixture.Manifest.BackupPath 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $interruptedProductionEntry = @($interruptedProductionProgress.Effects | Where-Object EffectId -eq $interruptedProductionMembershipEffect.EffectId)[0]
    $interruptedProductionRetry = Invoke-ProductionMembershipRecoveryFixture -Fixture $interruptedProductionMembershipFixture
    Assert-True ($interruptedProductionMembership.Status -eq 'Failed' -and
        @($interruptedProductionEntry.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Started' }).Count -eq 1 -and
        @($interruptedProductionEntry.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Completed' }).Count -eq 0 -and
        $interruptedProductionRetry.Status -eq 'Complete' -and
        @($interruptedProductionRetry.Effects | Where-Object { $_.EffectId -eq $interruptedProductionMembershipEffect.EffectId -and $_.Status -eq 'AlreadyRestored' }).Count -eq 1) `
        'an interrupted production membership restore retains its started journal and retries to a verified target'

    $whatIfProductionMembershipFixture = New-ProductionMembershipRecoveryFixture -PreparedAdministratorsMembers @($productionMember)
    $whatIfProductionMembershipEffect = Add-ProductionMembershipRecoveryEffect -Fixture $whatIfProductionMembershipFixture `
        -OperationName 'Remove Admin Users' -PrincipalSid $productionMemberSid -BeforePresent $true -AfterPresent $false -MemberName 'CONTOSO\LegacyUser'
    Set-AggregateMembershipCurrent -State $whatIfProductionMembershipFixture.State -GroupSid $groupSid -PrincipalSid $productionMemberSid -Present $false
    Clear-AggregateRecoveryProgress
    $whatIfProductionMembershipAggregate = Invoke-ProductionMembershipRecoveryFixture -Fixture $whatIfProductionMembershipFixture -WhatIf
    Assert-True ($whatIfProductionMembershipAggregate.Status -eq 'Planned' -and
        @($whatIfProductionMembershipAggregate.Effects | Where-Object { $_.EffectId -eq $whatIfProductionMembershipEffect.EffectId -and $_.Status -eq 'Planned' }).Count -eq 1 -and
        @($whatIfProductionMembershipFixture.State.Events).Count -eq 0 -and
        -not [bool]$whatIfProductionMembershipFixture.State.Membership["LocalGroupMembership:${groupSid}:$($productionMemberSid.ToUpperInvariant())"] -and
        -not (Test-Path -LiteralPath (Join-Path $whatIfProductionMembershipFixture.Manifest.BackupPath 'owned-state-recovery.json'))) `
        'production membership WhatIf validates ownership without changing membership or writing progress'

    $renamedIPv6Fixture = New-ProductionNetworkProtocolRecoveryFixture
    $renamedIPv6Effect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $renamedIPv6Fixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $renamedIPv6Fixture.State.IPv6Enabled = $false
    $renamedIPv6Fixture.State.AdapterName = 'Renamed Ethernet'
    $renamedIPv6Aggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $renamedIPv6Fixture
    Assert-True ($renamedIPv6Aggregate.Status -eq 'Complete' -and
        @($renamedIPv6Aggregate.Effects | Where-Object { $_.EffectId -eq $renamedIPv6Effect.EffectId -and $_.Status -eq 'Restored' }).Count -eq 1 -and
        $renamedIPv6Fixture.State.IPv6Enabled -and
        $renamedIPv6Fixture.State.Events -contains 'EnableIPv6:Renamed Ethernet' -and
        $renamedIPv6Fixture.State.UnrelatedIPv6Enabled -and $renamedIPv6Fixture.State.UnrelatedNetbiosOptions -eq 1) `
        'production IPv6 recovery resolves a renamed adapter by InterfaceGuid and changes no unrelated adapter or configuration'

    $netbiosRestartFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $netbiosRestartEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $netbiosRestartFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2 -WmiReturnValue 0
    $netbiosRestartFixture.State.NetbiosOptions = 2
    $netbiosRestartFixture.State.AdapterName = 'Renamed Ethernet'
    $netbiosRestartFixture.State.RestoreNetbiosReturnValue = 1
    $netbiosRestartAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $netbiosRestartFixture
    $netbiosRestartProgress = (Get-Content -LiteralPath (Join-Path $netbiosRestartFixture.Manifest.BackupPath 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $netbiosRestartProgressEffect = @($netbiosRestartProgress.Effects | Where-Object EffectId -eq $netbiosRestartEffect.EffectId)[0]
    $netbiosRestoreObservation = @($netbiosRestartProgressEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Completed' })[0].Observation
    Assert-True ($netbiosRestartAggregate.Status -eq 'Complete' -and
        @($netbiosRestartAggregate.Effects | Where-Object { $_.EffectId -eq $netbiosRestartEffect.EffectId -and $_.Status -eq 'Restored' }).Count -eq 1 -and
        $netbiosRestartFixture.State.NetbiosOptions -eq 0 -and [bool]$netbiosRestoreObservation.RestartRequired -and
        $netbiosRestoreObservation.State.TcpipNetbiosOptions -eq 0 -and
        $netbiosRestoreObservation.WmiReturnValue -eq 1 -and
        $netbiosRestartFixture.State.UnrelatedNetbiosOptions -eq 1) `
        'production NetBIOS recovery restores the exact prior options through SettingID and reports WMI restart requirement separately'

    $netbiosPriorOneFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 1
    $netbiosPriorOneEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $netbiosPriorOneFixture -Setting NetBIOS -BeforeValue 1 -AfterValue 2 -WmiReturnValue 1
    $netbiosPriorOneFixture.State.NetbiosOptions = 2
    $netbiosPriorOneAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $netbiosPriorOneFixture
    Assert-True ($netbiosPriorOneAggregate.Status -eq 'Complete' -and
        @($netbiosPriorOneAggregate.Effects | Where-Object { $_.EffectId -eq $netbiosPriorOneEffect.EffectId -and $_.Status -eq 'Restored' }).Count -eq 1 -and
        $netbiosPriorOneFixture.State.NetbiosOptions -eq 1) `
        'production NetBIOS recovery restores a prior manual-mode value without changing its SettingID target'

    $noOpNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture
    $noOpNetworkEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $noOpNetworkFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $noOpNetworkFixture.State.IPv6Enabled = $true
    $noOpNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $noOpNetworkFixture
    Assert-True ($noOpNetworkAggregate.Status -eq 'Complete' -and
        @($noOpNetworkAggregate.Effects | Where-Object { $_.EffectId -eq $noOpNetworkEffect.EffectId -and $_.Status -eq 'AlreadyRestored' }).Count -eq 1 -and
        @($noOpNetworkFixture.State.Events).Count -eq 0) `
        'an already-restored network binding is a no-op and is not rewritten'

    $externalNetbiosFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $externalNetbiosEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $externalNetbiosFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $externalNetbiosFixture.State.NetbiosOptions = 1
    $externalNetbiosAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $externalNetbiosFixture
    Assert-True ($externalNetbiosAggregate.Status -eq 'Uncertain' -and
        @($externalNetbiosAggregate.Effects | Where-Object { $_.EffectId -eq $externalNetbiosEffect.EffectId -and $_.Status -eq 'Conflict' }).Count -eq 1 -and
        $externalNetbiosFixture.State.NetbiosOptions -eq 1 -and @($externalNetbiosFixture.State.Events).Count -eq 0) `
        'an external NetBIOS edit to a third valid value is preserved and recovery stays unresolved'

    foreach ($identityChange in @('Missing', 'Replacement', 'Ambiguous')) {
        $identityFixture = New-ProductionNetworkProtocolRecoveryFixture
        $identityEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $identityFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
        $identityFixture.State.IPv6Enabled = $false
        if ($identityChange -eq 'Missing') { $identityFixture.State.ReplaceAdapter = $true }
        elseif ($identityChange -eq 'Replacement') { $identityFixture.State.ReplaceDescription = $true }
        else { $identityFixture.State.DuplicateAdapter = $true }
        $identityAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $identityFixture
        Assert-True ($identityAggregate.Status -eq 'Uncertain' -and
            @($identityAggregate.Effects | Where-Object { $_.EffectId -eq $identityEffect.EffectId -and $_.Status -in @('Unresolved', 'Conflict') }).Count -eq 1 -and
            -not $identityFixture.State.IPv6Enabled -and @($identityFixture.State.Events).Count -eq 0) `
            "$identityChange adapter identity evidence refuses a guessed IPv6 binding restore"
    }

    foreach ($identityChange in @('Missing', 'Replacement', 'Ambiguous')) {
        $configurationIdentityFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
        $configurationIdentityEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $configurationIdentityFixture `
            -Setting NetBIOS -BeforeValue 0 -AfterValue 2
        $configurationIdentityFixture.State.NetbiosOptions = 2
        if ($identityChange -eq 'Missing') { $configurationIdentityFixture.State.ReplaceAdapter = $true }
        elseif ($identityChange -eq 'Replacement') { $configurationIdentityFixture.State.ReplaceDescription = $true }
        else { $configurationIdentityFixture.State.DuplicateConfiguration = $true }
        $configurationIdentityAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $configurationIdentityFixture
        Assert-True ($configurationIdentityAggregate.Status -eq 'Uncertain' -and
            @($configurationIdentityAggregate.Effects | Where-Object { $_.EffectId -eq $configurationIdentityEffect.EffectId -and $_.Status -in @('Unresolved', 'Conflict') }).Count -eq 1 -and
            $configurationIdentityFixture.State.NetbiosOptions -eq 2 -and @($configurationIdentityFixture.State.Events).Count -eq 0) `
            "$identityChange SettingID evidence refuses a guessed NetBIOS configuration restore"
    }

    foreach ($tamperTarget in @('Preparation', 'OperationStage')) {
        $tamperedNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
        $tamperedNetworkEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $tamperedNetworkFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
        $tamperedNetworkFixture.State.NetbiosOptions = 2
        $artifactName = if ($tamperTarget -eq 'Preparation') { 'NetworkProtocolInventory' } else { [string]$tamperedNetworkEffect.Intent.PriorStateReferences[1].ArtifactName }
        $artifact = @($tamperedNetworkFixture.Manifest.Artifacts | Where-Object Name -ceq $artifactName)[0]
        [IO.File]::AppendAllText((Join-Path $tamperedNetworkFixture.Manifest.BackupPath $artifact.RelativePath), 'tampered')
        $tamperedNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $tamperedNetworkFixture
        Assert-True ($tamperedNetworkAggregate.Status -eq 'Uncertain' -and
            @($tamperedNetworkAggregate.Effects | Where-Object { $_.EffectId -eq $tamperedNetworkEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
            $tamperedNetworkFixture.State.NetbiosOptions -eq 2 -and @($tamperedNetworkFixture.State.Events).Count -eq 0) `
            "tampered $tamperTarget network-protocol evidence cannot authorize recovery"
    }

    $badNetworkObservationFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $badNetworkObservationEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $badNetworkObservationFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $badNetworkObservationEffect.Terminal.ObservedState.ReturnValue = 65
    $badNetworkObservationFixture.State.NetbiosOptions = 2
    $badNetworkObservationAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $badNetworkObservationFixture
    Assert-True ($badNetworkObservationAggregate.Status -eq 'Uncertain' -and
        @($badNetworkObservationAggregate.Effects | Where-Object { $_.EffectId -eq $badNetworkObservationEffect.EffectId -and $_.Status -eq 'Unresolved' }).Count -eq 1 -and
        $badNetworkObservationFixture.State.NetbiosOptions -eq 2 -and @($badNetworkObservationFixture.State.Events).Count -eq 0) `
        'a failed durable SetTcpipNetbios forward return code cannot authorize recovery'

    $partialNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture
    $partialNetworkEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $partialNetworkFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $partialNetworkFixture.State.IPv6Enabled = $false
    $partialNetworkFixture.State.FailAfterBindingWrite = $true
    $partialNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $partialNetworkFixture
    $partialNetworkRetry = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $partialNetworkFixture
    Assert-True ($partialNetworkAggregate.Status -eq 'Failed' -and
        @($partialNetworkAggregate.Effects | Where-Object { $_.EffectId -eq $partialNetworkEffect.EffectId -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        $partialNetworkRetry.Status -eq 'Complete' -and
        @($partialNetworkRetry.Effects | Where-Object { $_.EffectId -eq $partialNetworkEffect.EffectId -and $_.Status -eq 'AlreadyRestored' }).Count -eq 1 -and
        $partialNetworkFixture.State.IPv6Enabled) `
        'a partial IPv6 restore failure remains failed, then a retry verifies the prior state without replay'

    $interruptedNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $interruptedNetworkEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $interruptedNetworkFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $interruptedNetworkFixture.State.NetbiosOptions = 2
    $interruptedNetworkFixture.State.InterruptAfterWrite = $true
    $interruptedNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $interruptedNetworkFixture
    $interruptedNetworkProgress = (Get-Content -LiteralPath (Join-Path $interruptedNetworkFixture.Manifest.BackupPath 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $interruptedNetworkProgressEffect = @($interruptedNetworkProgress.Effects | Where-Object EffectId -eq $interruptedNetworkEffect.EffectId)[0]
    $interruptedNetworkRetry = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $interruptedNetworkFixture
    Assert-True ($interruptedNetworkAggregate.Status -eq 'Failed' -and
        @($interruptedNetworkProgressEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Started' }).Count -eq 1 -and
        @($interruptedNetworkProgressEffect.PhaseHistory | Where-Object { $_.Phase -eq 'RestoreLiveState' -and $_.State -eq 'Completed' }).Count -eq 0 -and
        $interruptedNetworkRetry.Status -eq 'Complete' -and $interruptedNetworkFixture.State.NetbiosOptions -eq 0) `
        'an interrupted NetBIOS restore keeps its started phase and retries to the verified prior value'

    $failedWmiReturnFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $failedWmiReturnEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $failedWmiReturnFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $failedWmiReturnFixture.State.NetbiosOptions = 2
    $failedWmiReturnFixture.State.RestoreNetbiosReturnValue = 65
    $failedWmiReturnAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $failedWmiReturnFixture
    $failedWmiReturnRetry = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $failedWmiReturnFixture
    Assert-True ($failedWmiReturnAggregate.Status -eq 'Failed' -and
        @($failedWmiReturnAggregate.Effects | Where-Object { $_.EffectId -eq $failedWmiReturnEffect.EffectId -and $_.Status -eq 'Failed' }).Count -eq 1 -and
        $failedWmiReturnRetry.Status -eq 'Complete' -and $failedWmiReturnFixture.State.NetbiosOptions -eq 0) `
        'a failed SetTcpipNetbios recovery return code is reported and a retry verifies the already-restored prior value'

    $overlappingNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $overlapIPv6Effect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $overlappingNetworkFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $overlappingNetworkFixture.State.IPv6Enabled = $false
    $overlapNetbiosEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $overlappingNetworkFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $overlappingNetworkFixture.State.NetbiosOptions = 2
    $overlapNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $overlappingNetworkFixture
    Assert-True ($overlapNetworkAggregate.Status -eq 'Complete' -and
        @($overlapNetworkAggregate.Effects | Where-Object { $_.EffectId -in @($overlapIPv6Effect.EffectId, $overlapNetbiosEffect.EffectId) -and $_.Status -eq 'Restored' }).Count -eq 2 -and
        $overlappingNetworkFixture.State.IPv6Enabled -and $overlappingNetworkFixture.State.NetbiosOptions -eq 0 -and
        $overlappingNetworkFixture.State.UnrelatedIPv6Enabled -and $overlappingNetworkFixture.State.UnrelatedNetbiosOptions -eq 1) `
        'overlapping IPv6 and NetBIOS effects on one adapter restore independently and preserve unrelated interfaces'

    $networkWhatIfFixture = New-ProductionNetworkProtocolRecoveryFixture -PreparedNetbiosOptions 0
    $networkWhatIfEffect = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $networkWhatIfFixture -Setting NetBIOS -BeforeValue 0 -AfterValue 2
    $networkWhatIfFixture.State.NetbiosOptions = 2
    $networkWhatIfAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $networkWhatIfFixture -WhatIf
    Assert-True ($networkWhatIfAggregate.Status -eq 'Planned' -and
        @($networkWhatIfAggregate.Effects | Where-Object { $_.EffectId -eq $networkWhatIfEffect.EffectId -and $_.Status -eq 'Planned' }).Count -eq 1 -and
        $networkWhatIfFixture.State.NetbiosOptions -eq 2 -and @($networkWhatIfFixture.State.Events).Count -eq 0 -and
        -not (Test-Path -LiteralPath (Join-Path $networkWhatIfFixture.Manifest.BackupPath 'owned-state-recovery.json'))) `
        'production network-protocol WhatIf validates artifact ownership without writes or progress'

    $repeatedNetworkFixture = New-ProductionNetworkProtocolRecoveryFixture
    $repeatedNetworkFirst = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $repeatedNetworkFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $repeatedNetworkLast = Add-ProductionNetworkProtocolRecoveryEffect -Fixture $repeatedNetworkFixture -Setting IPv6Binding -BeforeValue $true -AfterValue $false
    $repeatedNetworkFixture.State.IPv6Enabled = $false
    $repeatedNetworkAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $repeatedNetworkFixture
    $repeatedNetworkProgress = (Get-Content -LiteralPath (Join-Path $repeatedNetworkFixture.Manifest.BackupPath 'owned-state-recovery.json') -Raw | ConvertFrom-Json)
    $repeatedNetworkPayload = $repeatedNetworkProgress.PayloadJson | ConvertFrom-Json
    Assert-True ($repeatedNetworkAggregate.Status -eq 'Uncertain' -and
        $repeatedNetworkProgress.SchemaVersion -eq '1.5.0' -and
        @($repeatedNetworkPayload.Dependencies | Where-Object { $_.ResourceIdentity -eq ('NetworkAdapterBinding:' + $repeatedNetworkFixture.AdapterIdentity + ':ms_tcpip6') -and $_.ResourceType -eq 'NetworkAdapterBinding' }).Count -eq 1 -and
        @($repeatedNetworkPayload.Dependencies[0].Edges | Where-Object { $_.PredecessorEffectId -eq $repeatedNetworkFirst.EffectId -and $_.SuccessorEffectId -eq $repeatedNetworkLast.EffectId }).Count -eq 1 -and
        @($repeatedNetworkAggregate.Effects | Where-Object { $_.EffectId -in @($repeatedNetworkFirst.EffectId, $repeatedNetworkLast.EffectId) -and $_.Status -eq 'Conflict' }).Count -eq 2 -and
        @($repeatedNetworkFixture.State.Events).Count -eq 0) `
        'repeated network effects persist exact resource and successor ordering, while discontinuous ownership evidence remains unresolved'

    $unrelatedConfigurationFixture = New-ProductionNetworkProtocolRecoveryFixture
    $unrelatedConfigurationId = [guid]::NewGuid().ToString('N')
    $unrelatedConfigurationIntent = [pscustomobject]@{
        MutationId = $unrelatedConfigurationId; Sequence = 1; OperationId = [guid]::NewGuid().ToString('N')
        OperationName = 'Other Configuration Operation'
        Entry = [pscustomobject]@{ EntryId = 'Other.Configuration'; Type = 'Configuration'; Store = 'SystemConfiguration'; Identity = 'SystemConfiguration:OtherValue' }
        IntendedState = [pscustomobject]@{ Value = 'Changed' }; ImmediatePriorState = $null; PriorStateReferences = @()
    }
    $unrelatedConfigurationTerminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = [pscustomobject]@{ Value = 'Changed' } }
    $unrelatedConfigurationFixture.Mutations[$unrelatedConfigurationId] = [pscustomobject]@{ Intent = $unrelatedConfigurationIntent; Terminal = $unrelatedConfigurationTerminal }
    $unrelatedConfigurationAggregate = Invoke-ProductionNetworkProtocolRecoveryFixture -Fixture $unrelatedConfigurationFixture
    Assert-True ($unrelatedConfigurationAggregate.Status -eq 'Partial' -and
        @($unrelatedConfigurationAggregate.Effects | Where-Object { $_.EffectId -eq ('Mutation:' + $unrelatedConfigurationId) -and $_.Status -eq 'ManualRequired' }).Count -eq 1 -and
        @($unrelatedConfigurationFixture.State.Events).Count -eq 0) `
        'unrelated Configuration effects retain their manual outcome and are excluded from network resource scheduling'

    $firewallName = 'Aggregate-Dependency-Rule'
    $firewallInstanceId = 'aggregate-rule-instance-1'
    $firewallBaseline = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'baseline'
    $firewallMiddle = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'middle'
    $firewallLatest = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'latest'
    $firewallRepeatedEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-repeat-first' -Sequence 1 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallBaseline -AfterState $firewallMiddle),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-repeat-last' -Sequence 2 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallMiddle -AfterState $firewallLatest)
    )
    $firewallRepeatedState = New-AggregateFirewallRuleState -Effects $firewallRepeatedEffects
    Set-AggregateFirewallRuleCurrent -State $firewallRepeatedState -Name $firewallName -InstanceID $firewallInstanceId -Observation $firewallLatest
    Clear-AggregateRecoveryProgress
    $firewallRepeatedAggregate = Invoke-AggregateFirewallRuleFixture -State $firewallRepeatedState
    $firewallRepeatedProgress = (Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $firewallRepeatedPayloadChain = $firewallRepeatedProgress.Dependencies[0]
    Assert-True ($firewallRepeatedAggregate.Status -eq 'Complete' -and
        @($firewallRepeatedAggregate.Effects | Where-Object Status -eq 'Restored').Count -eq 2 -and
        (Test-AggregateFirewallRuleObservationEqual -Left $firewallRepeatedState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"] -Right $firewallBaseline) -and
        $firewallRepeatedState.Events.IndexOf('firewall-repeat-last|RestoreLiveState') -lt $firewallRepeatedState.Events.IndexOf('firewall-repeat-first|Plan') -and
        $firewallRepeatedPayloadChain.ResourceIdentity -ceq "FirewallRule:localhost:${firewallName}:${firewallInstanceId}" -and
        $firewallRepeatedPayloadChain.Status -eq 'Complete' -and
        @($firewallRepeatedPayloadChain.Edges | Where-Object Status -eq 'Completed').Count -eq 1) `
        ("aggregate firewall rule effects validate exact store/name/InstanceID evidence, restore successors first, and verify their composed baseline (status={0}; errors={1}; effects={2}; order={3}; identity={4}; chain={5}; edges={6}; finalEqual={7})" -f `
            $firewallRepeatedAggregate.Status, (@($firewallRepeatedAggregate.Errors) -join ';'),
            (@($firewallRepeatedAggregate.Effects | ForEach-Object { "$($_.EffectId)=$($_.Status)" }) -join ','),
            ($firewallRepeatedState.Events -join ','), $firewallRepeatedPayloadChain.ResourceIdentity, $firewallRepeatedPayloadChain.Status,
            (@($firewallRepeatedPayloadChain.Edges | ForEach-Object Status) -join ','),
            (Test-AggregateFirewallRuleObservationEqual -Left $firewallRepeatedState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"] -Right $firewallBaseline))

    $collectionName = 'Aggregate-Duplicate-Collection'
    $collectionIdOne = 'duplicate-instance-one'
    $collectionIdTwo = 'duplicate-instance-two'
    $collectionBaseOne = New-AggregateFirewallRuleObservation -Name $collectionName -InstanceID $collectionIdOne -Revision 'base-one'
    $collectionMiddleOne = New-AggregateFirewallRuleObservation -Name $collectionName -InstanceID $collectionIdOne -Revision 'middle-one'
    $collectionBaseTwo = New-AggregateFirewallRuleObservation -Name $collectionName -InstanceID $collectionIdTwo -Revision 'base-two'
    $collectionMiddleTwo = New-AggregateFirewallRuleObservation -Name $collectionName -InstanceID $collectionIdTwo -Revision 'middle-two'
    $collectionLatestTwo = New-AggregateFirewallRuleObservation -Name $collectionName -InstanceID $collectionIdTwo -Revision 'latest-two'
    $collectionBefore = @{}; $collectionBefore[$collectionIdOne] = $collectionBaseOne; $collectionBefore[$collectionIdTwo] = $collectionBaseTwo
    $collectionAfter = @{}; $collectionAfter[$collectionIdOne] = $collectionMiddleOne; $collectionAfter[$collectionIdTwo] = $collectionMiddleTwo
    $collectionEffects = @(
        (New-AggregateFirewallDuplicateCollectionEffect -MutationId 'duplicate-collection' -Sequence 40 -Name $collectionName -InstanceIDs @($collectionIdOne, $collectionIdTwo) -BeforeState $collectionBefore -AfterState $collectionAfter),
        (New-AggregateFirewallRuleEffect -MutationId 'duplicate-individual-successor' -Sequence 41 -Name $collectionName -InstanceID $collectionIdTwo -BeforeState $collectionMiddleTwo -AfterState $collectionLatestTwo)
    )
    $collectionState = New-AggregateFirewallRuleState -Effects $collectionEffects
    Set-AggregateFirewallRuleCurrent -State $collectionState -Name $collectionName -InstanceID $collectionIdOne -Observation $collectionMiddleOne
    Set-AggregateFirewallRuleCurrent -State $collectionState -Name $collectionName -InstanceID $collectionIdTwo -Observation $collectionLatestTwo
    Clear-AggregateRecoveryProgress
    $collectionAggregate = Invoke-AggregateFirewallGraphFixture -State $collectionState
    $collectionPayload = (Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    Assert-True ($collectionAggregate.Status -eq 'Complete' -and
        @($collectionAggregate.Effects | Where-Object Status -eq 'Restored').Count -eq 2 -and
        (Test-AggregateFirewallRuleObservationEqual -Left $collectionState.RuleStates["FirewallRule:localhost:${collectionName}:${collectionIdOne}"] -Right $collectionBaseOne) -and
        (Test-AggregateFirewallRuleObservationEqual -Left $collectionState.RuleStates["FirewallRule:localhost:${collectionName}:${collectionIdTwo}"] -Right $collectionBaseTwo) -and
        $collectionState.Events.IndexOf('duplicate-individual-successor|RestoreLiveState') -lt $collectionState.Events.IndexOf('duplicate-collection|RestoreLiveState') -and
        @($collectionPayload.Dependencies[0].Resources).Count -eq 2 -and
        @($collectionPayload.Dependencies[0].Edges | Where-Object Status -eq 'Completed').Count -eq 1 -and
        @($collectionState.Events | Where-Object { $_ -eq 'duplicate-collection|RestoreLiveState' }).Count -eq 1) `
        'a hash-verified duplicate collection shares one exact resource with an individual successor and restores the collection effect once'

    $malformedCollectionEffects = @(
        (New-AggregateFirewallDuplicateCollectionEffect -MutationId 'duplicate-malformed-collection' -Sequence 50 -Name $collectionName -InstanceIDs @($collectionIdOne, $collectionIdTwo) -BeforeState $collectionBefore -AfterState $collectionAfter -InvalidPriorHash 'not-a-sha256'),
        (New-AggregateFirewallRuleEffect -MutationId 'duplicate-malformed-successor' -Sequence 51 -Name $collectionName -InstanceID $collectionIdTwo -BeforeState $collectionMiddleTwo -AfterState $collectionLatestTwo)
    )
    $malformedCollectionState = New-AggregateFirewallRuleState -Effects $malformedCollectionEffects
    Set-AggregateFirewallRuleCurrent -State $malformedCollectionState -Name $collectionName -InstanceID $collectionIdOne -Observation $collectionMiddleOne
    Set-AggregateFirewallRuleCurrent -State $malformedCollectionState -Name $collectionName -InstanceID $collectionIdTwo -Observation $collectionLatestTwo
    Clear-AggregateRecoveryProgress
    $malformedCollectionAggregate = Invoke-AggregateFirewallGraphFixture -State $malformedCollectionState
    Assert-True ($malformedCollectionAggregate.Status -eq 'Uncertain' -and
        @($malformedCollectionAggregate.Effects | Where-Object { $_.Status -eq 'Conflict' }).Count -eq 2 -and
        @($malformedCollectionState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0 -and
        (@($malformedCollectionAggregate.Errors) -join ';') -match 'hash-verified') `
        'malformed collection hash evidence blocks its entire shared-resource component before mutation'

    $rpcSourceName = 'Aggregate-RPC-Source'
    $rpcSourceId = 'aggregate-rpc-source-id'
    $rpcRuleId = 'aggregate-rpc-generated-id'
    $residualRuleId = 'aggregate-rpc-residual-id'
    $rpcNames = & $module { param($Name, $InstanceID) Get-LocalGpoFirewallRpcTransformNames -PolicyStore 'localhost' -Name $Name -InstanceID $InstanceID } $rpcSourceName $rpcSourceId
    $rpcSourceBase = New-AggregateFirewallRuleObservation -Name $rpcSourceName -InstanceID $rpcSourceId -Revision 'rpc-source-base'
    $rpcSourceMiddle = New-AggregateFirewallRuleObservation -Name $rpcSourceName -InstanceID $rpcSourceId -Revision 'rpc-source-middle'
    $rpcSourceAbsent = New-AggregateFirewallRuleObservation -Name $rpcSourceName -InstanceID $rpcSourceId -Status Absent
    $rpcGeneratedAbsent = New-AggregateFirewallRuleObservation -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -Status Absent
    $rpcGeneratedCreated = New-AggregateFirewallRuleObservation -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -Revision 'rpc-created'
    $rpcGeneratedLatest = New-AggregateFirewallRuleObservation -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -Revision 'rpc-latest'
    $residualAbsent = New-AggregateFirewallRuleObservation -Name $rpcNames.ResidualRuleName -InstanceID $residualRuleId -Status Absent
    $rpcOverlapEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'rpc-source-first' -Sequence 60 -Name $rpcSourceName -InstanceID $rpcSourceId -BeforeState $rpcSourceBase -AfterState $rpcSourceMiddle),
        (New-AggregateFirewallRpcTransformationEffect -MutationId 'rpc-transform-middle' -Sequence 61 -Name $rpcSourceName -InstanceID $rpcSourceId -RpcRuleName $rpcNames.RpcRuleName -ResidualRuleName $rpcNames.ResidualRuleName -BeforeOriginal $rpcSourceMiddle -AfterOriginal $rpcSourceAbsent -BeforeRpcRule $rpcGeneratedAbsent -AfterRpcRule $rpcGeneratedCreated -BeforeResidualRule $residualAbsent -AfterResidualRule $residualAbsent),
        (New-AggregateFirewallRuleEffect -MutationId 'rpc-generated-last' -Sequence 62 -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -BeforeState $rpcGeneratedCreated -AfterState $rpcGeneratedLatest)
    )
    $rpcOverlapState = New-AggregateFirewallRuleState -Effects $rpcOverlapEffects
    Set-AggregateFirewallRuleCurrent -State $rpcOverlapState -Name $rpcSourceName -InstanceID $rpcSourceId -Observation $rpcSourceAbsent
    Set-AggregateFirewallRuleCurrent -State $rpcOverlapState -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -Observation $rpcGeneratedLatest
    Set-AggregateFirewallRuleCurrent -State $rpcOverlapState -Name $rpcNames.ResidualRuleName -InstanceID $residualRuleId -Observation $residualAbsent
    Clear-AggregateRecoveryProgress
    $rpcOverlapAggregate = Invoke-AggregateFirewallGraphFixture -State $rpcOverlapState
    $rpcOverlapPayload = (Get-Content -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json') -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    Assert-True ($rpcOverlapAggregate.Status -eq 'Complete' -and
        @($rpcOverlapAggregate.Effects | Where-Object Status -eq 'Restored').Count -eq 3 -and
        @($rpcOverlapPayload.Dependencies[0].Resources).Count -eq 3 -and
        @($rpcOverlapPayload.Dependencies[0].Edges).Count -eq 2 -and
        @($rpcOverlapState.Events | Where-Object { $_ -eq 'rpc-transform-middle|RestoreLiveState' }).Count -eq 1 -and
        $rpcOverlapState.Events.IndexOf('rpc-generated-last|RestoreLiveState') -lt $rpcOverlapState.Events.IndexOf('rpc-transform-middle|RestoreLiveState') -and
        $rpcOverlapState.Events.IndexOf('rpc-transform-middle|RestoreLiveState') -lt $rpcOverlapState.Events.IndexOf('rpc-source-first|RestoreLiveState') -and
        (Test-AggregateFirewallRuleObservationEqual -Left $rpcOverlapState.RuleStates["FirewallRule:localhost:${rpcSourceName}:${rpcSourceId}"] -Right $rpcSourceBase) -and
        (Test-AggregateFirewallRuleObservationEqual -Left $rpcOverlapState.RuleStates["FirewallRule:localhost:$($rpcNames.RpcRuleName):${rpcRuleId}"] -Right $rpcGeneratedAbsent)) `
        'an RPC transformation and individual firewall effects share validated rule identities across two resources, recover once, and unwind successors first'

    $rpcWhatIfState = New-AggregateFirewallRuleState -Effects $rpcOverlapEffects
    Set-AggregateFirewallRuleCurrent -State $rpcWhatIfState -Name $rpcSourceName -InstanceID $rpcSourceId -Observation $rpcSourceAbsent
    Set-AggregateFirewallRuleCurrent -State $rpcWhatIfState -Name $rpcNames.RpcRuleName -InstanceID $rpcRuleId -Observation $rpcGeneratedLatest
    Set-AggregateFirewallRuleCurrent -State $rpcWhatIfState -Name $rpcNames.ResidualRuleName -InstanceID $residualRuleId -Observation $residualAbsent
    Clear-AggregateRecoveryProgress
    $rpcWhatIfAggregate = Invoke-AggregateFirewallGraphFixture -State $rpcWhatIfState -WhatIf
    Assert-True ($rpcWhatIfAggregate.Status -eq 'Planned' -and
        @($rpcWhatIfAggregate.Effects | Where-Object Status -eq 'Planned').Count -eq 3 -and
        @($rpcWhatIfState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0 -and
        (Test-AggregateFirewallRuleObservationEqual -Left $rpcWhatIfState.RuleStates["FirewallRule:localhost:${rpcSourceName}:${rpcSourceId}"] -Right $rpcSourceAbsent) -and
        -not (Test-Path -LiteralPath (Join-Path $temporaryRoot 'owned-state-recovery.json'))) `
        'RPC and individual-firewall WhatIf performs no live mutation and creates no durable recovery progress'

    $firewallAbsent = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Status Absent
    $firewallCreated = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'created'
    $firewallCreationRemovalEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-create' -Sequence 1 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallAbsent -AfterState $firewallCreated),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-remove-created' -Sequence 2 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallCreated -AfterState $firewallAbsent)
    )
    $firewallCreationRemovalState = New-AggregateFirewallRuleState -Effects $firewallCreationRemovalEffects
    Set-AggregateFirewallRuleCurrent -State $firewallCreationRemovalState -Name $firewallName -InstanceID $firewallInstanceId -Observation $firewallAbsent
    Clear-AggregateRecoveryProgress
    $firewallCreationRemovalAggregate = Invoke-AggregateFirewallRuleFixture -State $firewallCreationRemovalState
    Assert-True ($firewallCreationRemovalAggregate.Status -eq 'Complete' -and
        @($firewallCreationRemovalAggregate.Effects | Where-Object Status -eq 'AlreadyRestored').Count -eq 2 -and
        @($firewallCreationRemovalState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0) `
        'an aggregate firewall create/remove chain verifies its composed absent baseline without replaying historical rule state'

    $invalidFirewallEvidenceScenarios = @(
        'StoreObservation', 'NameObservation', 'InstanceObservation', 'Identity', 'UnsupportedStore'
    )
    foreach ($invalidScenario in $invalidFirewallEvidenceScenarios) {
        $invalidFirewallBaseline = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'baseline'
        $invalidFirewallMiddle = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'middle'
        $invalidFirewallLatest = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'latest'
        $invalidFirewallEffects = @(
            (New-AggregateFirewallRuleEffect -MutationId "invalid-firewall-$invalidScenario-first" -Sequence 1 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $invalidFirewallBaseline -AfterState $invalidFirewallMiddle),
            (New-AggregateFirewallRuleEffect -MutationId "invalid-firewall-$invalidScenario-last" -Sequence 2 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $invalidFirewallMiddle -AfterState $invalidFirewallLatest)
        )
        switch ($invalidScenario) {
            'StoreObservation' { $invalidFirewallEffects[1].Terminal.ObservedState.PolicyStore = 'PersistentStore' }
            'NameObservation' { $invalidFirewallEffects[1].Terminal.ObservedState.Name = 'Different-Rule-Name' }
            'InstanceObservation' { $invalidFirewallEffects[1].Terminal.ObservedState.InstanceID = 'different-instance-id' }
            'Identity' { $invalidFirewallEffects[1].Intent.Entry.Identity = "localhost:Different-Rule-Name:${firewallInstanceId}" }
            'UnsupportedStore' {
                foreach ($invalidEffect in $invalidFirewallEffects) {
                    $invalidEffect.Intent.Entry.Store = 'DomainPolicy'
                    $invalidEffect.Intent.Entry.Identity = "DomainPolicy:${firewallName}:${firewallInstanceId}"
                }
            }
        }
        $invalidFirewallState = New-AggregateFirewallRuleState -Effects $invalidFirewallEffects
        Set-AggregateFirewallRuleCurrent -State $invalidFirewallState -PolicyStore $invalidFirewallEffects[0].Intent.Entry.Store `
            -Name $firewallName -InstanceID $firewallInstanceId -Observation $invalidFirewallLatest
        Clear-AggregateRecoveryProgress
        $invalidFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $invalidFirewallState
        Assert-True ($invalidFirewallAggregate.Status -eq 'Uncertain' -and
            @($invalidFirewallAggregate.Effects | Where-Object { $_.EffectId -like 'Mutation:invalid-firewall-*' -and $_.Status -eq 'Conflict' }).Count -eq 2 -and
            @($invalidFirewallState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0) `
            "invalid aggregate firewall $invalidScenario ownership evidence blocks the entire overlapping rule chain"
    }

    $failingFirewallName = 'A-Failing-Firewall-Rule'
    $failingFirewallInstance = 'a-failing-rule-1'
    $independentFirewallName = 'Z-Independent-Firewall-Rule'
    $independentFirewallInstance = 'z-independent-rule-1'
    $failingFirewallBase = New-AggregateFirewallRuleObservation -Name $failingFirewallName -InstanceID $failingFirewallInstance -Revision 'base'
    $failingFirewallMiddle = New-AggregateFirewallRuleObservation -Name $failingFirewallName -InstanceID $failingFirewallInstance -Revision 'middle'
    $failingFirewallLatest = New-AggregateFirewallRuleObservation -Name $failingFirewallName -InstanceID $failingFirewallInstance -Revision 'latest'
    $independentFirewallBase = New-AggregateFirewallRuleObservation -Name $independentFirewallName -InstanceID $independentFirewallInstance -Revision 'base'
    $independentFirewallMiddle = New-AggregateFirewallRuleObservation -Name $independentFirewallName -InstanceID $independentFirewallInstance -Revision 'middle'
    $independentFirewallLatest = New-AggregateFirewallRuleObservation -Name $independentFirewallName -InstanceID $independentFirewallInstance -Revision 'latest'
    $partialFirewallEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-failure-first' -Sequence 1 -Name $failingFirewallName -InstanceID $failingFirewallInstance -BeforeState $failingFirewallBase -AfterState $failingFirewallMiddle),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-failure-last' -Sequence 2 -Name $failingFirewallName -InstanceID $failingFirewallInstance -BeforeState $failingFirewallMiddle -AfterState $failingFirewallLatest),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-independent-first' -Sequence 3 -Name $independentFirewallName -InstanceID $independentFirewallInstance -BeforeState $independentFirewallBase -AfterState $independentFirewallMiddle),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-independent-last' -Sequence 4 -Name $independentFirewallName -InstanceID $independentFirewallInstance -BeforeState $independentFirewallMiddle -AfterState $independentFirewallLatest)
    )
    $partialFirewallState = New-AggregateFirewallRuleState -Effects $partialFirewallEffects
    Set-AggregateFirewallRuleCurrent -State $partialFirewallState -Name $failingFirewallName -InstanceID $failingFirewallInstance -Observation $failingFirewallLatest
    Set-AggregateFirewallRuleCurrent -State $partialFirewallState -Name $independentFirewallName -InstanceID $independentFirewallInstance -Observation $independentFirewallLatest
    $partialFirewallState.FailLiveMutationIds.Add('firewall-failure-last') | Out-Null
    Clear-AggregateRecoveryProgress
    $partialFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $partialFirewallState
    Assert-True ($partialFirewallAggregate.Status -eq 'Failed' -and
        @($partialFirewallAggregate.Effects | Where-Object EffectId -eq 'Mutation:firewall-failure-last')[0].Status -eq 'Partial' -and
        @($partialFirewallAggregate.Effects | Where-Object EffectId -eq 'Mutation:firewall-failure-first')[0].Status -eq 'Failed' -and
        @($partialFirewallAggregate.Effects | Where-Object { $_.EffectId -like 'Mutation:firewall-independent-*' -and $_.Status -eq 'Restored' }).Count -eq 2) `
        'a firewall successor failure blocks only its predecessor chain while an independent rule chain continues'
    $partialFirewallState.FailLiveMutationIds.Remove('firewall-failure-last') | Out-Null
    $partialFirewallRetry = Invoke-AggregateFirewallRuleFixture -State $partialFirewallState
    Assert-True ($partialFirewallRetry.Status -eq 'Complete' -and
        (Test-AggregateFirewallRuleObservationEqual -Left $partialFirewallState.RuleStates["FirewallRule:localhost:${failingFirewallName}:${failingFirewallInstance}"] -Right $failingFirewallBase) -and
        (Test-AggregateFirewallRuleObservationEqual -Left $partialFirewallState.RuleStates["FirewallRule:localhost:${independentFirewallName}:${independentFirewallInstance}"] -Right $independentFirewallBase)) `
        'a firewall retry resumes from the successor boundary and independently recognizes already composed final targets'

    $externalFirewallEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-external-first' -Sequence 1 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallBaseline -AfterState $firewallMiddle),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-external-last' -Sequence 2 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallMiddle -AfterState $firewallLatest)
    )
    $externalFirewallState = New-AggregateFirewallRuleState -Effects $externalFirewallEffects
    Set-AggregateFirewallRuleCurrent -State $externalFirewallState -Name $firewallName -InstanceID $firewallInstanceId -Observation $firewallLatest
    $externalFirewallState.ExternalEditAfterMutationId = 'firewall-external-last'
    $externalFirewallState.ExternalEditObservation = New-AggregateFirewallRuleObservation -Name $firewallName -InstanceID $firewallInstanceId -Revision 'external-edit'
    Clear-AggregateRecoveryProgress
    $externalFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $externalFirewallState
    Assert-True ($externalFirewallAggregate.Status -eq 'Failed' -and
        @($externalFirewallAggregate.Effects | Where-Object EffectId -eq 'Mutation:firewall-external-first')[0].Status -eq 'Failed' -and
        $externalFirewallState.Events.IndexOf('firewall-external-last|RestoreLiveState') -ge 0 -and
        $externalFirewallState.Events.IndexOf('firewall-external-first|Plan') -lt 0 -and
        [string]$externalFirewallState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"].Observed.Rule.DisplayName -eq 'external-edit') `
        ("an external firewall edit after successor recovery blocks predecessor planning and prevents false Complete status (status={0}; effects={1}; events={2}; current={3})" -f `
            $externalFirewallAggregate.Status, (@($externalFirewallAggregate.Effects | ForEach-Object { "$($_.EffectId)=$($_.Status)" }) -join ','),
            ($externalFirewallState.Events -join ','), [string]$externalFirewallState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"].Observed.Rule.DisplayName)

    $interruptedFirewallEffects = @(
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-interrupted-first' -Sequence 1 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallBaseline -AfterState $firewallMiddle),
        (New-AggregateFirewallRuleEffect -MutationId 'firewall-interrupted-last' -Sequence 2 -Name $firewallName -InstanceID $firewallInstanceId -BeforeState $firewallMiddle -AfterState $firewallLatest)
    )
    $interruptedFirewallState = New-AggregateFirewallRuleState -Effects $interruptedFirewallEffects
    Set-AggregateFirewallRuleCurrent -State $interruptedFirewallState -Name $firewallName -InstanceID $firewallInstanceId -Observation $firewallLatest
    $originalFirewallProgressWriter = & $module { (Get-Command Write-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock }
    & $module {
        param($OriginalWriter)
        $script:FirewallDependencyInterrupted = $false
        $script:FirewallDependencyOriginalWriter = $OriginalWriter
        Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            & $script:FirewallDependencyOriginalWriter -Manifest $Manifest -Payload $Payload
            if (-not $script:FirewallDependencyInterrupted) {
                $interrupted = @($Payload.Effects | Where-Object {
                    [string]$_.EffectId -eq 'Mutation:firewall-interrupted-last' -and
                    $null -ne $_.Phases.PSObject.Properties['RestoreLiveState'] -and
                    $null -ne $_.Phases.RestoreLiveState -and
                    [string]$_.Phases.RestoreLiveState.State -eq 'Completed' -and
                    [string]$_.Phases.RestoreLiveState.Outcome -eq 'Succeeded'
                })
                if ($interrupted.Count -gt 0) {
                    $script:FirewallDependencyInterrupted = $true
                    throw 'simulated interruption after firewall successor live restoration was persisted'
                }
            }
        }
    } $originalFirewallProgressWriter
    Clear-AggregateRecoveryProgress
    $interruptedFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $interruptedFirewallState
    & $module { param($Writer) Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Writer } $originalFirewallProgressWriter
    $firewallDependencyProgressPath = Join-Path $temporaryRoot 'owned-state-recovery.json'
    $interruptedFirewallPayload = (Get-Content -LiteralPath $firewallDependencyProgressPath -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    $interruptedFirewallEffect = @($interruptedFirewallPayload.Effects | Where-Object EffectId -eq 'Mutation:firewall-interrupted-last')[0]
    $interruptedFirewallRecoveryId = $interruptedFirewallAggregate.RecoveryId
    $retriedFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $interruptedFirewallState
    $retriedFirewallPayload = (Get-Content -LiteralPath $firewallDependencyProgressPath -Raw | ConvertFrom-Json).PayloadJson | ConvertFrom-Json
    Assert-True ($interruptedFirewallAggregate.Status -eq 'Failed' -and
        $interruptedFirewallEffect.PhaseHistory[-1].State -eq 'Completed' -and
        $retriedFirewallAggregate.Status -eq 'Complete' -and $retriedFirewallAggregate.RecoveryId -eq $interruptedFirewallRecoveryId -and
        @($retriedFirewallPayload.Dependencies[0].Edges | Where-Object Status -eq 'Completed').Count -eq 1 -and
        (Test-AggregateFirewallRuleObservationEqual -Left $interruptedFirewallState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"] -Right $firewallBaseline)) `
        'an interrupted firewall chain retry uses persisted phase progress and completes at the composed baseline'

    $whatIfFirewallState = New-AggregateFirewallRuleState -Effects $firewallRepeatedEffects
    Set-AggregateFirewallRuleCurrent -State $whatIfFirewallState -Name $firewallName -InstanceID $firewallInstanceId -Observation $firewallLatest
    Clear-AggregateRecoveryProgress
    $whatIfFirewallAggregate = Invoke-AggregateFirewallRuleFixture -State $whatIfFirewallState -WhatIf
    Assert-True ($whatIfFirewallAggregate.Status -eq 'Planned' -and
        @($whatIfFirewallAggregate.Effects | Where-Object Status -eq 'Planned').Count -eq 2 -and
        @($whatIfFirewallState.Events | Where-Object { $_ -like '*|RestoreLiveState' }).Count -eq 0 -and
        (Test-AggregateFirewallRuleObservationEqual -Left $whatIfFirewallState.RuleStates["FirewallRule:localhost:${firewallName}:${firewallInstanceId}"] -Right $firewallLatest) -and
        -not (Test-Path -LiteralPath $firewallDependencyProgressPath)) `
        'firewall dependency WhatIf reads only the successor plan and leaves rules and durable progress untouched'

    if (-not $DependencyOnly) {
        & $module {
            param($Handler, $Refresh, $Writer)
            $script:LocalGpoRecoveryHandlers['SystemServicePolicy'] = $Handler
            Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value $Refresh
            Set-Item -Path Function:script:Write-LocalGpoAggregateRecoveryProgress -Value $Writer
        } $rdpOriginals.ServicePolicyHandler $rdpOriginals.BoundedRefresh $rdpOriginals.ProgressWriter
        Write-Host 'Registry-policy recovery assertions passed.' -ForegroundColor Green
    } else {
        Write-Host 'Aggregate recovery dependency assertions passed.' -ForegroundColor Green
    }
} finally {
    if ($null -ne $module) { Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
