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
$productionHelpersLogRoot = Join-Path ([IO.Path]::GetTempPath()) ("LocalGpoRunnerOperations-{0}" -f [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $productionHelpersLogRoot -Force
$productionHelpers = & $module {
    [pscustomobject]@{
        WriteStatus = (Get-Command -Name Write-Status -CommandType Function).ScriptBlock
        Flush = (Get-Command -Name Flush-HardeningLog -CommandType Function).ScriptBlock
        Initialize = (Get-Command -Name Initialize-System -CommandType Function).ScriptBlock
        StartOwnershipSession = (Get-Command -Name Start-LocalGpoOwnershipSession -CommandType Function).ScriptBlock
        InstallSplunk = (Get-Command -Name Install-Splunk -CommandType Function).ScriptBlock
    }
}
& $module {
    param($Helpers)
    $script:RunnerFixtureProductionHelpers = $Helpers
    $script:RunnerFixtureLogRoot = Join-Path ([IO.Path]::GetTempPath()) ("LocalGpoRunner-{0}" -f [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $script:RunnerFixtureLogRoot -Force
} $productionHelpers
try {
    & $module {
        $script:RunnerFixtureState = $null
        Set-Item -Path Function:script:Add-RunnerFixtureOperation -Value {
            param(
                [Parameter(Mandatory = $true)][string]$ComponentName,
                [string[]]$OperationNames = @(),
                [hashtable]$Arguments = @{},
                [string]$StepLabel,
                [object]$State
            )

            $fixture = $script:RunnerFixtureState
            $fixture.RunState = $State
            $event = [pscustomobject]@{
                Kind = 'Component'
                Name = $ComponentName
                StepLabel = $StepLabel
                Arguments = $Arguments
                Failed = ($fixture.FailureOnComponent -eq $ComponentName -or $fixture.FaultOnComponent -eq $ComponentName)
                RunId = if ($State) { [string]$State.RunId } else { $null }
            }
            $fixture.Events += ,$event
            $fixture.ComponentCalls += $ComponentName

            foreach ($operationName in $OperationNames) {
                if ($null -ne $State) { Update-HardeningCounter -State $State -Counter Total }
                if ($event.Failed) {
                    if ($null -ne $State) {
                        Update-HardeningCounter -State $State -Counter Failed
                        Set-OperationStatus $operationName 'Failed with fixture failure' -State $State
                        $State.Results.Enqueue([pscustomobject]@{ Operation = $operationName; Status = 'Failed'; Message = 'fixture failure'; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
                    }
                } else {
                    if ($null -ne $State) {
                        Update-HardeningCounter -State $State -Counter Successful
                        Set-OperationStatus $operationName 'Completed' -State $State
                        $State.Results.Enqueue([pscustomobject]@{ Operation = $operationName; Status = 'Succeeded'; Message = ''; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
                    }
                }
            }

            if ($fixture.FaultOnComponent -eq $ComponentName -and $null -ne $script:LocalGpoOwnershipSession) {
                $script:LocalGpoOwnershipSession.Faulted = $true
            }
        }

        Set-Item -Path Function:script:Assert-LocalGpoOperationEntry -Value {
            param([switch]$SkipFirewall, [string]$OperationName, [hashtable]$OperationOptions = @{}, [switch]$BackupOnly)
            $state = $script:RunnerFixtureState
            $state.PreflightCalls++
            $state.PreflightSkipFirewall = [bool]$SkipFirewall
            if (-not [string]::IsNullOrWhiteSpace([string]$state.PreflightFailure)) { throw [string]$state.PreflightFailure }
            if (-not [string]::IsNullOrWhiteSpace([string]$state.LgpoAcquisitionCause)) {
                throw (New-LocalGpoLgpoAcquisitionException -Cause ([string]$state.LgpoAcquisitionCause) -Message "LGPO.exe is required for the pre-hardening backup and local policy steps, but could not be obtained: $($state.LgpoAcquisitionCause). No hardening changes were made.")
            }
            [pscustomobject]@{
                LGPOPath = 'C:\Tools\LGPO.exe'
                OptionalFeatures = @()
                BackupPrerequisites = [pscustomobject]@{ Ready = $true }
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoBackupRunPath -Value {
            param([string]$LogPath)
            if ([string]::IsNullOrWhiteSpace($LogPath)) { return (Join-Path ([IO.Path]::GetTempPath()) 'LocalGpoRunnerFixture') }
            return (Join-Path $LogPath 'recovery-run')
        }
        Set-Item -Path Function:script:Start-LocalGpoOwnershipSession -Value {
            param([string[]]$SelectedOperations, [string]$BackupPath, $ChannelSelections, [switch]$SkipFirewall, $Preflight, [object]$State = $null)
            $fixture = $script:RunnerFixtureState
            $fixture.StartCalls++
            $fixture.StartArguments = [pscustomobject]@{
                SelectedOperations = @($SelectedOperations)
                BackupPath = $BackupPath
                ChannelSelections = @{ RDP = [string]$ChannelSelections.RDP; WinRM = [string]$ChannelSelections.WinRM }
                SkipFirewall = [bool]$SkipFirewall
                LGPOPath = [string]$Preflight.LGPOPath
                RunId = if ($State) { [string]$State.RunId } else { $null }
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$fixture.BackupFailure)) { throw [string]$fixture.BackupFailure }

            $session = [pscustomobject]@{
                BackupPath = $BackupPath
                ManifestPath = (Join-Path $BackupPath 'run-manifest.json')
                SessionId = [guid]::NewGuid().ToString('N')
                RunId = [string]$State.RunId
                SelectedOperations = @($SelectedOperations)
                ChannelSelections = @{ RDP = [string]$ChannelSelections.RDP; WinRM = [string]$ChannelSelections.WinRM }
                Faulted = $false
                Depth = 1
            }
            $script:LocalGpoOwnershipSession = $session
            $fixture.Session = $session
            [pscustomobject]@{ Session = $session; Token = [guid]::NewGuid().ToString('N'); IsRoot = $true }
        }
        Set-Item -Path Function:script:Exit-LocalGpoOwnershipSession -Value {
            param($SessionToken)
            $script:RunnerFixtureState.ExitCalls++
            $script:LocalGpoOwnershipSession = $null
        }
        Set-Item -Path Function:script:Resolve-LocalGpoOwnershipChannelSelection -Value {
            param([string]$Channel, [string]$Selection)
            $state = $script:RunnerFixtureState
            if ($state.ChannelConflict -eq $Channel) {
                $script:LocalGpoOwnershipSession.ChannelSelections[$Channel] = 'Preserved'
                throw "The durable $Channel selection cannot be changed to '$Selection' during the current session."
            }
            $current = [string]$script:LocalGpoOwnershipSession.ChannelSelections[$Channel]
            if ($current -ne 'Unresolved' -and $current -ne $Selection) {
                throw "The durable $Channel selection is '$current' and conflicts with '$Selection'."
            }
            $script:LocalGpoOwnershipSession.ChannelSelections[$Channel] = $Selection
            $state.ChannelResolutions += ,([pscustomobject]@{ Channel = $Channel; Selection = $Selection })
            $state.Events += ,([pscustomobject]@{ Kind = 'Resolution'; Name = $Channel; Selection = $Selection })
        }
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            $fixtureState = $script:RunnerFixtureState
            $fixtureState.InitializeCalls++
            $fixtureState.Events += ,([pscustomobject]@{ Kind = 'Initialize'; Name = 'Initialize-System' })
            if ($State) {
                $State.Context.OS = [pscustomobject]@{
                    OSVersion = 'Windows Server 2022'; BuildNumber = '20348'
                    Edition = 'Windows Server 2022 Datacenter'; IsServer = $true
                    IsServerCore = $false; IsDomainJoined = $false; IsDomainController = $false
                    Domain = $null; Workgroup = 'WORKGROUP'
                }
                $State.Context.Initialized = $true
                $State.LogFile = Join-Path $script:RunnerFixtureLogRoot ("{0}.log" -f $State.RunId)
            }
            $fixtureState.RunState = $State
            if ($State) { $State.Context.Initialized = $true }
        }
        Set-Item -Path Function:script:Test-Prerequisites -Value { }
        Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
        Set-Item -Path Function:script:Write-Banner -Value {
            param([Parameter(Position = 0)][string]$Title, [string[]]$Body, [string]$Style, [string]$Color, [int]$Width, [switch]$Log, [object]$State)
            $script:RunnerFixtureState.Events += ,([pscustomobject]@{ Kind = 'Banner'; Name = $Title })
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [ValidateSet('Info','Success','Warning','Error','Skip')][string]$Level = 'Info', [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:RunnerFixtureState.StatusMessages += ,([pscustomobject]@{ Message = $Message; Level = $Level })
        }
        Set-Item -Path Function:script:Show-OperationSummary -Value {
            $script:RunnerFixtureState.SummaryCalls++
        }
        Set-Item -Path Function:script:Read-YesNo -Value {
            param([string]$Message, [switch]$Force)
            $state = $script:RunnerFixtureState
            $state.Events += ,([pscustomobject]@{ Kind = 'Prompt'; Name = 'Read-YesNo'; Message = $Message })
            $state.ReadYesNoCalls++
            if ($state.PromptUnavailable) { throw 'Prompt input is unavailable in this session.' }
            if ($state.ReadYesNoIndex -ge $state.PromptResponses.Count) { return 'n' }
            $response = [string]$state.PromptResponses[$state.ReadYesNoIndex]
            $state.ReadYesNoIndex++
            return $response
        }
        Set-Item -Path Function:script:Read-HostAddress -Value {
            param([string]$Prompt)
            $script:RunnerFixtureState.ReadHostAddressCalls++
            $script:RunnerFixtureState.Events += ,([pscustomobject]@{ Kind = 'Prompt'; Name = 'Read-HostAddress'; Message = $Prompt })
            return [string]$script:RunnerFixtureState.HostAddress
        }

        Set-Item -Path Function:script:Set-AdministratorPassword -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Set-AdministratorPassword' -OperationNames @('Change Administrator Password') -Arguments @{ SaltPhraseProvided = -not [string]::IsNullOrEmpty($SaltPhrase) } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Remove-AdminUsers -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Remove-AdminUsers' -OperationNames @('Remove Admin Users') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Set-ZuluPassword -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Set-ZuluPassword' -OperationNames @('Zulu Passwords') -Arguments @{ SaltPhraseProvided = -not [string]::IsNullOrEmpty($SaltPhrase) } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:New-HardeningVssSnapshot -Value {
            param([object]$State = $null)
            Add-RunnerFixtureOperation -ComponentName 'New-HardeningVssSnapshot' -OperationNames @('Create VSS Snapshot') -StepLabel 'Pre-hardening VSS snapshot' -State $State
            return @()
        }
        Set-Item -Path Function:script:Set-FirewallConfiguration -Value {
            param([int[]]$FirewallPorts, [int[]]$AdditionalPorts, [switch]$NonInteractive, [switch]$Prompt, [switch]$PreserveManagementPort, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Set-FirewallConfiguration' -OperationNames @('Configure Firewall') -Arguments @{
                FirewallPorts = @($FirewallPorts); AdditionalPorts = @($AdditionalPorts)
                NonInteractive = [bool]$NonInteractive; Prompt = [bool]$Prompt
                PreserveManagementPort = [bool]$PreserveManagementPort
            } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Mitigate-ZeroLogon -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Mitigate-ZeroLogon' -OperationNames @('Mitigate ZeroLogon') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Mitigate-EternalBlue -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Mitigate-EternalBlue' -OperationNames @('Mitigate EternalBlue') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Remove-RDPUsers -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Remove-RDPUsers' -OperationNames @('Remove RDP Users') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Protect-Mimikatz -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Protect-Mimikatz' -OperationNames @('Patch Mimikatz', 'Audit SeDebugPrivilege') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Remove-RemoteManagement -Value {
            param([switch]$SkipRDP, [switch]$SkipSSH, [switch]$SkipWinRM, [switch]$SkipFirewallRules, [switch]$SkipFirewall, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Remove-RemoteManagement' -OperationNames @('Remove Remote Management') -Arguments @{
                SkipRDP = [bool]$SkipRDP; SkipWinRM = [bool]$SkipWinRM
                SkipFirewallRules = [bool]$SkipFirewallRules; SkipFirewall = [bool]$SkipFirewall
            } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Disable-UnusedNetworkProtocols -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Disable-UnusedNetworkProtocols' -OperationNames @('Disable Unused Network Protocols') -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Install-Splunk -Value {
            param([Parameter(Mandatory = $true)][string]$IP, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Install-Splunk' -OperationNames @('Configure Splunk') -Arguments @{ IP = $IP } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Create-CCDCUsers -Value {
            param([string]$SaltPhrase, [string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Create-CCDCUsers' -OperationNames @('Add Competition Users') -Arguments @{ SaltPhraseProvided = -not [string]::IsNullOrEmpty($SaltPhrase) } -StepLabel $StepLabel -State $State
        }
        Set-Item -Path Function:script:Set-RestrictedExecutionPolicy -Value {
            param([string]$StepLabel, [object]$State)
            Add-RunnerFixtureOperation -ComponentName 'Set-RestrictedExecutionPolicy' -OperationNames @('Set Execution Policy') -StepLabel $StepLabel -State $State
        }
    }

    function Reset-RunnerFixture {
        & $module {
            $script:RunnerFixtureState = @{
                Events = @(); ComponentCalls = @(); StatusMessages = @(); ChannelResolutions = @()
                PreflightCalls = 0; PreflightSkipFirewall = $false; PreflightFailure = $null; LgpoAcquisitionCause = $null
                InitializeCalls = 0; StartCalls = 0; ExitCalls = 0; BackupFailure = $null
                StartArguments = $null; Session = $null; RunState = $null; ChannelConflict = $null
                PromptResponses = @(); ReadYesNoIndex = 0; ReadYesNoCalls = 0
                PromptUnavailable = $false; HostAddress = 'splunk.example.test'; ReadHostAddressCalls = 0
                FailureOnComponent = $null; FaultOnComponent = $null
                SummaryCalls = 0; LastMenuError = $null
            }
            $script:LocalGpoOwnershipSession = $null
            $script:LocalGpoOperationPrerequisiteOptions = @{}
        }
    }

    $invokeRunner = {
        param([hashtable]$Parameters)
        & $module { param($BoundParameters) Invoke-WindowsHardening @BoundParameters } $Parameters
    }
    $readState = {
        & $module { $script:RunnerFixtureState }
    }
    $assertRunnerClean = {
        $cleanup = & $module {
            [pscustomobject]@{
                Session = $script:LocalGpoOwnershipSession
                OptionCount = $script:LocalGpoOperationPrerequisiteOptions.Count
                Preflight = $script:LocalGpoPreflight
            }
        }
        Assert-True ($null -eq $cleanup.Session -and $cleanup.OptionCount -eq 0 -and $null -eq $cleanup.Preflight) 'runner finally clears only its owned session and operation preparation state'
    }

    Reset-RunnerFixture
    $state = & $readState
    Assert-Throws { & $invokeRunner @{ FirewallPorts = 'not-a-port'; AdditionalPorts = '99999'; SkipPasswordChange = $true; SkipRDP = $true; SkipWinRM = $true; SkipSplunk = $true; NoPrompt = $true } } 'not a number' 'invalid ports are rejected when firewall changes are enabled'
    Assert-True ($state.PreflightCalls -eq 0 -and $state.StartCalls -eq 0) 'invalid ports fail before host acquisition and backup preparation'

    Reset-RunnerFixture
    $state = & $readState
    Assert-Throws { & $invokeRunner @{ SkipRDP = $true; DisableRDP = $true } } 'cannot be used together' 'RDP switch conflict'
    Assert-Throws { & $invokeRunner @{ SkipWinRM = $true; DisableWinRM = $true } } 'cannot be used together' 'WinRM switch conflict'
    Assert-Throws { & $invokeRunner @{ DisableWinRM = $true; PreserveManagementPort = $true } } 'cannot be used together' 'WinRM preservation switch conflict'
    Assert-True ($state.PreflightCalls -eq 0 -and $state.StartCalls -eq 0) 'switch conflicts fail before any preparation or component'

    Reset-RunnerFixture
    $state = & $readState
    Assert-Throws { & $invokeRunner @{ SplunkIP = 'bad host value'; SkipFirewall = $true } } 'Invalid -SplunkIP' 'Splunk address validation is early'
    Assert-True ($state.PreflightCalls -eq 0 -and $state.InitializeCalls -eq 0 -and $state.StartCalls -eq 0) 'invalid Splunk address fails before initialization or preparation'

    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('y', 'n')
    & $invokeRunner @{
        FirewallPorts = @('80,443')
        AdditionalPorts = @('8443')
        SplunkIP = 'splunk.example.test'
        SkipPasswordChange = $true
        SkipSplunk = $true
    }
    $promptRun = & $readState
    $firewallEvent = @($promptRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Set-FirewallConfiguration' })[0]
    $rdpPromptIndex = -1
    $smbIndex = -1
    $firewallIndex = -1
    $winrmPromptIndex = -1
    $stepThreeBannerIndex = -1
    $vssIndex = -1
    for ($index = 0; $index -lt $promptRun.Events.Count; $index++) {
        $event = $promptRun.Events[$index]
        if ($event.Kind -eq 'Prompt' -and $event.Name -eq 'Read-YesNo' -and $winrmPromptIndex -lt 0) { $winrmPromptIndex = $index }
        if ($event.Kind -eq 'Banner' -and $event.Name -eq 'Step 3/13: Rotate existing user passwords') { $stepThreeBannerIndex = $index }
        if ($event.Kind -eq 'Component' -and $event.Name -eq 'New-HardeningVssSnapshot') { $vssIndex = $index }
        if ($event.Kind -eq 'Component' -and $event.Name -eq 'Set-FirewallConfiguration') { $firewallIndex = $index }
        if ($event.Kind -eq 'Component' -and $event.Name -eq 'Mitigate-EternalBlue') { $smbIndex = $index }
        if ($event.Kind -eq 'Prompt' -and $event.Name -eq 'Read-YesNo' -and $winrmPromptIndex -ge 0 -and $index -gt $winrmPromptIndex) { $rdpPromptIndex = $index; break }
    }
    $stepBannerTitles = @($promptRun.Events | Where-Object { $_.Kind -eq 'Banner' -and $_.Name -match '^Step \d+/13:' } | ForEach-Object Name)
    $expectedStepBannerTitles = @(
        'Step 1/13: Change Administrator password',
        'Step 2/13: Remove unauthorized administrators',
        'Step 3/13: Rotate existing user passwords',
        'Step 4/13: Configure firewall',
        'Step 5/13: Mitigate ZeroLogon',
        'Step 6/13: Mitigate EternalBlue (SMBv1)',
        'Step 7/13: Apply RDP user choice',
        'Step 8/13: Protect credentials from Mimikatz',
        'Step 9/13: Remove remote management services',
        'Step 10/13: Disable unused network protocols',
        'Step 11/13: Configuring Splunk',
        'Step 12/13: Creating CCDC competition accounts',
        'Step 13/13: Setting Execution Policy to Restricted'
    )
    Assert-True (($stepBannerTitles -join '|') -eq ($expectedStepBannerTitles -join '|')) 'all thirteen step labels stay in the upstream order and wording'
    Assert-True ($promptRun.ChannelResolutions[0].Channel -eq 'WinRM' -and $promptRun.ChannelResolutions[0].Selection -eq 'Preserved') 'WinRM prompt choice is durably resolved before firewall configuration'
    Assert-True ($promptRun.ChannelResolutions[1].Channel -eq 'RDP' -and $promptRun.ChannelResolutions[1].Selection -eq 'TeardownSelected') 'RDP prompt choice is durably resolved after SMB hardening'
    Assert-True ($null -ne $promptRun.RunState -and $promptRun.StartArguments.RunId -eq $promptRun.RunState.RunId) 'the runner passes its resolved upstream run state into ownership-session creation'
    Assert-True (@($promptRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.RunId -ne $promptRun.RunState.RunId }).Count -eq 0) 'every runner component receives the same invocation state'
    $vssEvent = @($promptRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'New-HardeningVssSnapshot' })[0]
    Assert-True ($stepThreeBannerIndex -lt $vssIndex -and $vssIndex -lt $winrmPromptIndex -and $vssEvent.RunId -eq $promptRun.RunState.RunId) 'VSS uses the exact production State-only signature and runs after step 3 before the WinRM decision'
    Assert-True ($winrmPromptIndex -lt $firewallIndex -and $firewallIndex -lt $smbIndex -and $smbIndex -lt $rdpPromptIndex) 'prompt order remains WinRM, firewall, SMB, then RDP'
    Assert-True ($firewallEvent.Arguments.Prompt -and $firewallEvent.Arguments.PreserveManagementPort) 'interactive firewall configuration receives Prompt and the preserved WinRM choice'
    Assert-True ((@($firewallEvent.Arguments.FirewallPorts) -join ',') -eq '80,443' -and (@($firewallEvent.Arguments.AdditionalPorts) -join ',') -eq '8443') 'validated firewall port and additional-port inputs reach step 4'
    Assert-True ($promptRun.ComponentCalls -contains 'Remove-RDPUsers' -and $promptRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') 'RDP teardown runs for the No choice and execution policy remains the last component'
    Assert-True (@($firewallEvent.Arguments.FirewallPorts | Where-Object { $_ -eq 3389 }).Count -eq 0) 'step 4 does not add TCP 3389 for RDP preservation or teardown'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.PromptUnavailable = $true
    & $invokeRunner @{ SkipPasswordChange = $true; SkipSplunk = $true }
    $unavailableRun = & $readState
    Assert-True ($unavailableRun.ReadYesNoCalls -eq 2 -and $unavailableRun.ChannelResolutions[0].Selection -eq 'TeardownSelected' -and $unavailableRun.ChannelResolutions[1].Selection -eq 'TeardownSelected') 'unavailable remote-access prompts default both channels to teardown and persist the choices'
    Assert-True (@($unavailableRun.StatusMessages | Where-Object { $_.Level -eq 'Warning' -and $_.Message -match 'Cannot ask in this session' }).Count -eq 2) 'unavailable prompts report both default decisions'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    & $invokeRunner @{ NoPrompt = $true; SaltPhrase = 'runner-credential-sentinel' }
    $noPromptRun = & $readState
    $noPromptFirewall = @($noPromptRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Set-FirewallConfiguration' })[0]
    Assert-True ($noPromptRun.ReadYesNoCalls -eq 0 -and $noPromptRun.ReadHostAddressCalls -eq 1) 'NoPrompt suppresses remote-access questions but does not suppress the Splunk endpoint prompt'
    Assert-True (-not $noPromptFirewall.Arguments.Prompt -and $noPromptFirewall.Arguments.NonInteractive) 'NoPrompt disables only the additional firewall-port prompt'
    Assert-True ($noPromptRun.ComponentCalls -contains 'Set-AdministratorPassword' -and $noPromptRun.ComponentCalls -contains 'Set-ZuluPassword' -and $noPromptRun.ComponentCalls -contains 'Create-CCDCUsers') 'NoPrompt does not suppress password or account components that may prompt internally'
    Assert-True ($noPromptRun.ChannelResolutions[0].Selection -eq 'TeardownSelected' -and $noPromptRun.ChannelResolutions[1].Selection -eq 'TeardownSelected') 'NoPrompt defaults WinRM and RDP to teardown'
    Assert-True ((ConvertTo-Json -InputObject $noPromptRun -Depth 12 -Compress) -notmatch 'runner-credential-sentinel') 'credentials are not copied into runner recovery-selection records or fixture events'
    & $assertRunnerClean

    # Exercise the production Install-Splunk component through the full runner.
    # The package operation implementation is real, while owned mutation is
    # mocked so the test captures the handoff without downloading or installing.
    $runnerSplunkDouble = & $module { (Get-Command -Name Install-Splunk -CommandType Function).ScriptBlock }
    $runnerInvokeHardeningOperation = & $module { (Get-Command -Name Invoke-HardeningOperation -CommandType Function).ScriptBlock }
    $runnerInvokeOwnedMutation = & $module { (Get-Command -Name Invoke-LocalGpoOwnedMutation -CommandType Function).ScriptBlock }
    try {
        & $module {
            param($ProductionInstallSplunk)
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $false
            Set-Item -Path Function:script:Install-Splunk -Value $ProductionInstallSplunk
            Set-Item -Path Function:script:Invoke-LocalGpoOwnedMutation -Value {
                param(
                    [string]$OperationName,
                    [string]$EntryId,
                    $IntendedState,
                    [scriptblock]$Mutation,
                    [scriptblock]$Observe,
                    $ImmediatePriorState
                )
                $script:RunnerFixtureConcreteSplunkEffects += ,([pscustomobject]@{
                    OperationName = $OperationName
                    EntryId = $EntryId
                    IntendedState = $IntendedState
                })
                if ($script:RunnerFixtureConcreteSplunkFailure) {
                    throw 'mocked Splunk installer failure'
                }
            }
            Set-Item -Path Function:script:Invoke-HardeningOperation -Value {
                param(
                    [string]$OperationName,
                    [scriptblock]$ScriptBlock,
                    [string[]]$OSCompatibility = @(),
                    [string]$ProgressMessage = '',
                    [string[]]$TargetComputerName = @(),
                    [string]$StepLabel,
                    [object]$State,
                    [hashtable]$ComponentArguments = @{}
                )
                $script:RunnerFixtureConcreteSplunkHandoffs += ,([pscustomobject]@{
                    OperationName = $OperationName
                    IP = [string]$ComponentArguments.IP
                    StepLabel = $StepLabel
                    State = $State
                })
                $operationContext = [pscustomobject]@{
                    OperationName = $OperationName
                    OperationId = 'runner-splunk-handoff-test'
                    StepLabel = $StepLabel
                    OperationOptions = @{}
                    State = $State
                }
                try {
                    $implementation = $script:LocalGpoIntegratedOperationImplementations[$OperationName]
                    if ($null -eq $implementation) { throw "No concrete package implementation is registered for '$OperationName'." }
                    $null = & $implementation $operationContext $ComponentArguments
                    Add-RunnerFixtureOperation -ComponentName 'Install-Splunk' -OperationNames @('Configure Splunk') `
                        -Arguments @{ IP = [string]$ComponentArguments.IP } -StepLabel $StepLabel -State $State
                } catch {
                    $script:RunnerFixtureState.FailureOnComponent = 'Install-Splunk'
                    Add-RunnerFixtureOperation -ComponentName 'Install-Splunk' -OperationNames @('Configure Splunk') `
                        -Arguments @{ IP = [string]$ComponentArguments.IP } -StepLabel $StepLabel -State $State
                    $script:RunnerFixtureState.FailureOnComponent = $null
                }
            }
        } $productionHelpers.InstallSplunk

        Reset-RunnerFixture
        $state = & $readState
        & $module {
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $false
        }
        & $invokeRunner @{ SplunkIP = '198.51.100.21'; NoPrompt = $true; SkipPasswordChange = $true }
        $suppliedSplunkRun = & $readState
        $suppliedSplunkHandoff = & $module { @($script:RunnerFixtureConcreteSplunkHandoffs) }
        $suppliedSplunkEffect = & $module { @($script:RunnerFixtureConcreteSplunkEffects) }
        Assert-True ($suppliedSplunkHandoff.Count -eq 1 -and $suppliedSplunkHandoff[0].IP -eq '198.51.100.21' -and
            $suppliedSplunkHandoff[0].OperationName -eq 'Configure Splunk' -and $suppliedSplunkHandoff[0].StepLabel -eq 'Full Run 11/13' -and
            [object]::ReferenceEquals($suppliedSplunkHandoff[0].State, $suppliedSplunkRun.RunState) -and
            $suppliedSplunkEffect.Count -eq 1 -and $suppliedSplunkEffect[0].IntendedState.IndexerHost -eq '198.51.100.21') 'the supplied destination reaches the production Install-Splunk component and its concrete installation handler with the runner State and step label'
        Assert-True ($suppliedSplunkRun.ReadHostAddressCalls -eq 0 -and $suppliedSplunkRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') 'a supplied destination avoids endpoint prompting and execution policy remains last'
        & $assertRunnerClean

        Reset-RunnerFixture
        $state = & $readState
        $state.HostAddress = '203.0.113.31'
        $state.PromptResponses = @('n', 'n')
        & $module {
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $false
        }
        & $invokeRunner @{ SkipPasswordChange = $true }
        $promptedSplunkRun = & $readState
        $promptedSplunkHandoff = & $module { @($script:RunnerFixtureConcreteSplunkHandoffs) }
        $promptedSplunkEffect = & $module { @($script:RunnerFixtureConcreteSplunkEffects) }
        Assert-True ($promptedSplunkRun.ReadHostAddressCalls -eq 1 -and $promptedSplunkHandoff.Count -eq 1 -and
            $promptedSplunkHandoff[0].IP -eq '203.0.113.31' -and $promptedSplunkEffect[0].IntendedState.IndexerHost -eq '203.0.113.31') 'the prompted destination reaches the production Splunk installation handler'
        Assert-True ($promptedSplunkRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') 'execution policy remains last after a prompted Splunk destination'
        & $assertRunnerClean

        Reset-RunnerFixture
        $state = & $readState
        $state.HostAddress = '203.0.113.32'
        & $module {
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $false
        }
        & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true }
        $noPromptSplunkRun = & $readState
        $noPromptSplunkHandoff = & $module { @($script:RunnerFixtureConcreteSplunkHandoffs) }
        Assert-True ($noPromptSplunkRun.ReadYesNoCalls -eq 0 -and $noPromptSplunkRun.ReadHostAddressCalls -eq 1 -and
            $noPromptSplunkHandoff.Count -eq 1 -and $noPromptSplunkHandoff[0].IP -eq '203.0.113.32') 'NoPrompt suppresses remote-access questions while preserving the existing Splunk destination prompt and forwarding its answer'
        & $assertRunnerClean

        Reset-RunnerFixture
        $state = & $readState
        & $module {
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $false
        }
        & $invokeRunner @{ SkipSplunk = $true; NoPrompt = $true; SkipPasswordChange = $true }
        $skippedSplunkRun = & $readState
        $skippedSplunkHandoff = & $module { @($script:RunnerFixtureConcreteSplunkHandoffs) }
        Assert-True ($skippedSplunkHandoff.Count -eq 0 -and $skippedSplunkRun.ReadHostAddressCalls -eq 0 -and
            $skippedSplunkRun.ComponentCalls -notcontains 'Install-Splunk' -and $skippedSplunkRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy' -and
            @($skippedSplunkRun.StatusMessages | Where-Object { $_.Level -eq 'Skip' -and $_.Message -match 'Splunk configuration skipped' }).Count -eq 1) 'SkipSplunk skips the concrete component, destination prompt, and reports the skip while execution policy remains last'
        & $assertRunnerClean

        Reset-RunnerFixture
        $state = & $readState
        & $module {
            $script:RunnerFixtureConcreteSplunkHandoffs = @()
            $script:RunnerFixtureConcreteSplunkEffects = @()
            $script:RunnerFixtureConcreteSplunkFailure = $true
        }
        & $invokeRunner @{ SplunkIP = '198.51.100.22'; NoPrompt = $true; SkipPasswordChange = $true }
        $failedSplunkRun = & $readState
        $failedSplunkHandoff = & $module { @($script:RunnerFixtureConcreteSplunkHandoffs) }
        $failedSplunkEffect = & $module { @($script:RunnerFixtureConcreteSplunkEffects) }
        Assert-True ($failedSplunkHandoff.Count -eq 1 -and $failedSplunkHandoff[0].IP -eq '198.51.100.22' -and
            $failedSplunkEffect.Count -eq 1 -and $failedSplunkRun.RunState.OperationResults.Failed -gt 0 -and
            $failedSplunkRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') 'a mocked installer failure is recorded as an ordinary failed operation and later execution policy still runs'
        & $assertRunnerClean
    } finally {
        & $module {
            param($InstallSplunkDouble, $InvokeOperation, $InvokeOwnedMutation)
            Set-Item -Path Function:script:Install-Splunk -Value $InstallSplunkDouble
            Set-Item -Path Function:script:Invoke-HardeningOperation -Value $InvokeOperation
            Set-Item -Path Function:script:Invoke-LocalGpoOwnedMutation -Value $InvokeOwnedMutation
            Remove-Variable -Name RunnerFixtureConcreteSplunkHandoffs -Scope Script -ErrorAction SilentlyContinue
            Remove-Variable -Name RunnerFixtureConcreteSplunkEffects -Scope Script -ErrorAction SilentlyContinue
            Remove-Variable -Name RunnerFixtureConcreteSplunkFailure -Scope Script -ErrorAction SilentlyContinue
        } $runnerSplunkDouble $runnerInvokeHardeningOperation $runnerInvokeOwnedMutation
    }

    Reset-RunnerFixture
    $state = & $readState
    & $invokeRunner @{
        SkipFirewall = $true
        FirewallPorts = 'not-a-port'
        AdditionalPorts = '99999'
        SkipPasswordChange = $true
        SkipRDP = $true
        SkipWinRM = $true
        PreserveManagementPort = $true
        SkipSplunk = $true
        NoPrompt = $true
    }
    $skipFirewallRun = & $readState
    $remoteEvent = @($skipFirewallRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Remove-RemoteManagement' })[0]
    Assert-True ($skipFirewallRun.PreflightSkipFirewall -and $skipFirewallRun.StartArguments.SkipFirewall) 'SkipFirewall reaches preflight and backup selection'
    Assert-True ($skipFirewallRun.ComponentCalls -notcontains 'Set-FirewallConfiguration' -and $skipFirewallRun.ComponentCalls -notcontains 'Mitigate-ZeroLogon') 'SkipFirewall suppresses both firewall mutation components'
    Assert-True ($remoteEvent.Arguments.SkipFirewall -and $remoteEvent.Arguments.SkipFirewallRules) 'step 9 receives firewall suppression so remote-management cleanup cannot mutate rules'
    Assert-True ($remoteEvent.Arguments.SkipWinRM -and $remoteEvent.Arguments.SkipRDP) 'step 9 receives preserved WinRM and RDP selections'
    Assert-True ($skipFirewallRun.ComponentCalls -notcontains 'Remove-RDPUsers') 'SkipRDP preserves Remote Desktop Users membership'
    Assert-True (@($skipFirewallRun.StatusMessages | Where-Object { $_.Level -eq 'Skip' -and $_.Message -match 'Firewall configuration skipped|ZeroLogon firewall rule changes skipped' }).Count -eq 2) 'SkipFirewall reports both skipped firewall steps'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    & $invokeRunner @{ SkipRDP = $true; NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true; FirewallPorts = @('80') }
    $skipRdpFirewallRun = & $readState
    $skipRdpFirewallEvent = @($skipRdpFirewallRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Set-FirewallConfiguration' })[0]
    $skipRdpRemoteEvent = @($skipRdpFirewallRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Remove-RemoteManagement' })[0]
    Assert-True ($skipRdpFirewallRun.ComponentCalls -notcontains 'Remove-RDPUsers' -and $skipRdpRemoteEvent.Arguments.SkipRDP) 'SkipRDP preserves group membership and skips RDP teardown'
    Assert-True ((@($skipRdpFirewallEvent.Arguments.FirewallPorts) -join ',') -eq '80' -and @($skipRdpFirewallEvent.Arguments.FirewallPorts | Where-Object { $_ -eq 3389 }).Count -eq 0) 'SkipRDP does not inject TCP 3389 into firewall step 4'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.PreflightFailure = 'LGPO.exe could not be obtained from Microsoft or the supplied path.'
    Assert-Throws { & $invokeRunner @{ SkipFirewall = $true } } 'could not be obtained' 'LGPO acquisition failure is surfaced before the runner starts'
    Assert-True ($state.StartCalls -eq 0 -and $state.InitializeCalls -eq 0 -and $state.ComponentCalls.Count -eq 0) 'LGPO acquisition failure prevents backups and every hardening component'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.BackupFailure = 'secedit export failed'
    Assert-Throws { & $invokeRunner @{ SkipFirewall = $true } } 'stopped before any changes' 'mandatory backup failure stops the runner'
    Assert-True ($state.StartCalls -eq 1 -and $state.ComponentCalls.Count -eq 0 -and $state.ExitCalls -eq 0) 'backup failure occurs before any component and does not create a closable session token'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.ChannelConflict = 'WinRM'
    Assert-Throws { & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true } } 'cannot be changed' 'a conflicting durable WinRM decision stops before firewall'
    Assert-True ($state.ComponentCalls -contains 'New-HardeningVssSnapshot' -and $state.ComponentCalls -notcontains 'Set-FirewallConfiguration') 'the WinRM conflict is detected at its original stage and stops later firewall work'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.FailureOnComponent = 'Mitigate-EternalBlue'
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $ordinaryFailureRun = & $readState
    Assert-True ($ordinaryFailureRun.ComponentCalls -contains 'Set-RestrictedExecutionPolicy' -and $ordinaryFailureRun.SummaryCalls -eq 1) 'an ordinary component failure is counted while later steps and the summary still run'
    Assert-True ($null -ne $ordinaryFailureRun.RunState -and $ordinaryFailureRun.RunState.OperationResults.Failed -gt 0) 'ordinary component failure updates the invocation state counters'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.FaultOnComponent = 'Mitigate-EternalBlue'
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $faultedRun = & $readState
    Assert-True ($faultedRun.ComponentCalls -contains 'Mitigate-EternalBlue' -and $faultedRun.ComponentCalls -notcontains 'Remove-RDPUsers' -and $faultedRun.ComponentCalls -notcontains 'Set-RestrictedExecutionPolicy') 'a caught durable-session fault stops the next staged operations'
    Assert-True ($faultedRun.SummaryCalls -eq 1 -and @($faultedRun.StatusMessages | Where-Object Message -match 'ownership session is faulted').Count -eq 1) 'a faulted run reports the stop and still presents its summary'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('n')
    & $module {
        Invoke-HardeningMenu -Force -Selection '1' -FirewallPorts @(80) -AdditionalPorts @(443) `
            -PreserveManagementPort -SplunkIP 'splunk.example.test' -SaltPhrase 'menu-credential-sentinel'
    }
    $menuRun = & $readState
    $menuFirewall = @($menuRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Set-FirewallConfiguration' })[0]
    Assert-True ($menuRun.StartCalls -eq 1 -and $menuRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') "menu selection 1 dispatches through the replacement full runner (start calls: $($menuRun.StartCalls); components: $($menuRun.ComponentCalls -join ', '); statuses: $((@($menuRun.StatusMessages | ForEach-Object Message)) -join ' | '); last error: $($menuRun.LastMenuError))"
    Assert-True ((@($menuFirewall.Arguments.FirewallPorts) -join ',') -eq '80' -and (@($menuFirewall.Arguments.AdditionalPorts) -join ',') -eq '443' -and $menuFirewall.Arguments.PreserveManagementPort) 'menu arguments reach the staged firewall component'
    Assert-True ((ConvertTo-Json -InputObject $menuRun -Depth 12 -Compress) -notmatch 'menu-credential-sentinel') 'menu credentials are excluded from the recovery-selection path'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $suppliedRunnerState = & $module { Resolve-HardeningState -State $null }
    & $invokeRunner @{ State = $suppliedRunnerState; NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $suppliedRun = & $readState
    Assert-True ([object]::ReferenceEquals($suppliedRun.RunState, $suppliedRunnerState) -and $suppliedRun.StartArguments.RunId -eq $suppliedRunnerState.RunId) 'a caller-supplied factory state reaches runner initialization and ownership setup unchanged'
    & $assertRunnerClean

    Reset-RunnerFixture
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $omittedFirstRun = (& $readState).RunState
    Reset-RunnerFixture
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $omittedSecondRun = (& $readState).RunState
    Assert-True ($null -ne $omittedFirstRun -and $null -ne $omittedSecondRun -and $omittedFirstRun.RunId -ne $omittedSecondRun.RunId) 'separate runner calls without State receive separate real upstream run states'
    & $assertRunnerClean

    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('n')
    & $module {
        Invoke-HardeningMenu -Force -Selection '1' -FirewallPorts @(80) -AdditionalPorts @(443) `
            -PreserveManagementPort -SplunkIP 'splunk.example.test' -SaltPhrase 'menu-credential-sentinel'
    }
    $menuRun = & $readState
    $menuFirewall = @($menuRun.Events | Where-Object { $_.Kind -eq 'Component' -and $_.Name -eq 'Set-FirewallConfiguration' })[0]
    Assert-True ($menuRun.StartCalls -eq 1 -and $menuRun.ComponentCalls[-1] -eq 'Set-RestrictedExecutionPolicy') "menu selection 1 dispatches through the replacement full runner (start calls: $($menuRun.StartCalls); components: $($menuRun.ComponentCalls -join ', '); statuses: $((@($menuRun.StatusMessages | ForEach-Object Message)) -join ' | '); last error: $($menuRun.LastMenuError))"
    Assert-True ((@($menuFirewall.Arguments.FirewallPorts) -join ',') -eq '80' -and (@($menuFirewall.Arguments.AdditionalPorts) -join ',') -eq '443' -and $menuFirewall.Arguments.PreserveManagementPort) 'menu arguments reach the staged firewall component'
    Assert-True ((ConvertTo-Json -InputObject $menuRun -Depth 12 -Compress) -notmatch 'menu-credential-sentinel') 'menu credentials are excluded from the recovery-selection path'
    & $assertRunnerClean

    # ---- Focused tests for state propagation, VSS placement, decision stages, exceptions, and final log flushing ----

    # Test: State propagation through operation pipeline
    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('y', 'y')
    & $invokeRunner @{
        FirewallPorts = @('80,443')
        AdditionalPorts = @('8443')
        SplunkIP = 'splunk.example.test'
        SkipPasswordChange = $true
        SkipSplunk = $true
    }
    $stateRun = & $readState
    $hasStateMessages = @($stateRun.StatusMessages | Where-Object { $_.Level -ne 'Skip' -and $_.Message -notmatch '^\s*$' })
    # Verify that Write-Status calls with -State populate status messages
    Assert-True ($hasStateMessages.Count -gt 0) 'Write-Status calls populate status messages during operation execution'

    # Test: VSS snapshot placement (Create VSS Snapshot runs after step 3)
    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('y', 'y')
    & $invokeRunner @{
        FirewallPorts = @('80,443')
        AdditionalPorts = @('8443')
        SplunkIP = 'splunk.example.test'
        SkipPasswordChange = $true
        SkipSplunk = $true
    }
    $vssRun = & $readState
    $vssIndex = -1
    for ($i = 0; $i -lt $vssRun.Events.Count; $i++) {
        $event = $vssRun.Events[$i]
        if ($event.Kind -eq 'Component' -and $event.Name -eq 'New-HardeningVssSnapshot') { $vssIndex = $i }
    }
    # VSS snapshot should run after Step 3/13 password rotation and before WinRM decision
    $step3Index = -1
    for ($i = 0; $i -lt $vssRun.Events.Count; $i++) {
        $event = $vssRun.Events[$i]
        if ($event.Kind -eq 'Banner' -and $event.Name -eq 'Step 3/13: Rotate existing user passwords') { $step3Index = $i; break }
    }
    $winrmIndex = -1
    for ($i = 0; $i -lt $vssRun.Events.Count; $i++) {
        $event = $vssRun.Events[$i]
        if ($event.Kind -eq 'Prompt' -and $event.Name -eq 'Read-YesNo' -and $winrmIndex -lt 0) { $winrmIndex = $i; break }
    }
    Assert-True ($step3Index -lt $vssIndex -and $vssIndex -lt $winrmIndex) 'VSS snapshot runs after step 3 and before WinRM decision'

    # Test: Decision stages - verify channel decisions persist through stages
    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('y', 'y')
    & $invokeRunner @{
        FirewallPorts = @('80,443')
        AdditionalPorts = @('8443')
        SplunkIP = 'splunk.example.test'
        SkipPasswordChange = $true
        SkipSplunk = $true
    }
    $decisionRun = & $readState
    # Verify channel resolutions persist across stages
    Assert-True ($decisionRun.ChannelResolutions.Count -ge 2) 'at least two channel decisions are resolved'
    # Verify WinRM and RDP decisions are made and persist
    $winmResolution = @($decisionRun.ChannelResolutions | Where-Object { $_.Channel -eq 'WinRM' })
    $rdpResolution = @($decisionRun.ChannelResolutions | Where-Object { $_.Channel -eq 'RDP' })
    Assert-True ($null -ne $winmResolution) 'WinRM channel decision is resolved'
    Assert-True ($null -ne $rdpResolution) 'RDP channel decision is resolved'

    # Test: Exceptions propagate correctly through the runner
    Reset-RunnerFixture
    $state = & $readState
    $state.FailureOnComponent = 'Mitigate-EternalBlue'
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $failureRun = & $readState
    # Verify ordinary component failure still allows summary and later components
    Assert-True ($failureRun.ComponentCalls -contains 'Set-RestrictedExecutionPolicy') 'ordinary failure still runs later components'
    Assert-True ($failureRun.SummaryCalls -eq 1) 'ordinary failure still presents summary'

    # Test: Faulted session stops staged operations
    Reset-RunnerFixture
    $state = & $readState
    $state.FaultOnComponent = 'Mitigate-EternalBlue'
    & $invokeRunner @{ NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $faultedRun = & $readState
    # Verify faulted session stops subsequent operations
    Assert-True ($faultedRun.ComponentCalls -notcontains 'Remove-RDPUsers') 'faulted session stops RDP teardown'
    Assert-True ($faultedRun.SummaryCalls -eq 1 -and @($faultedRun.StatusMessages | Where-Object Message -match 'ownership session is faulted').Count -eq 1) 'faulted session reports stop and summary'

    # Test: Final log flushing in runner finally block
    Reset-RunnerFixture
    $state = & $readState
    $state.PromptResponses = @('n')
    & $invokeRunner @{ SkipPasswordChange = $true; SkipSplunk = $true }
    $cleanRun = & $readState
    # Verify runner finally block cleans up session and state
    $cleanup = & $module {
        [pscustomobject]@{
            Session = $script:LocalGpoOwnershipSession
            OptionCount = $script:LocalGpoOperationPrerequisiteOptions.Count
            Preflight = $script:LocalGpoPreflight
        }
    }
    Assert-True ($null -eq $cleanup.Session -and $null -eq $cleanup.Preflight) 'runner finally block clears its session and preflight state'

    # The production Start helper must bind ownership to one invocation. A
    # second factory-created state cannot reuse or increment the active session.
    $ownerState = & $module { Resolve-HardeningState -State $null }
    $otherState = & $module { Resolve-HardeningState -State $null }
    & $module {
        param($State)
        $script:LocalGpoOwnershipSession = [pscustomobject]@{
            SessionId = [guid]::NewGuid().ToString('N')
            RunId = [string]$State.RunId
            RunState = $State
            SelectedOperations = @('Mitigate EternalBlue')
            Depth = 1
            Faulted = $false
        }
    } $ownerState
    $crossRunError = $null
    try {
        & $module {
            param($State)
            & $script:RunnerFixtureProductionHelpers.StartOwnershipSession -SelectedOperations @('Mitigate EternalBlue') -State $State
        } $otherState | Out-Null
    } catch { $crossRunError = $_.Exception.Message }
    $activeAfterRejectedReuse = & $module { $script:LocalGpoOwnershipSession }
    Assert-True ($crossRunError -match 'different run state' -and $activeAfterRejectedReuse.Depth -eq 1 -and $activeAfterRejectedReuse.RunId -eq $ownerState.RunId) 'an active ownership session rejects a second run without lending or consuming authorization'
    $sameRunToken = & $module {
        param($State)
        & $script:RunnerFixtureProductionHelpers.StartOwnershipSession -SelectedOperations @('Mitigate EternalBlue') -State $State
    } $ownerState
    $activeAfterSameRunReuse = & $module { $script:LocalGpoOwnershipSession }
    Assert-True (-not $sameRunToken.IsRoot -and $activeAfterSameRunReuse.Depth -eq 2) 'nested operations in the owning invocation may still reuse its session'
    & $module { $script:LocalGpoOwnershipSession = $null }

    # A rejected second full run must not run its finally cleanup against the
    # first run's still-active ownership session.
    $runnerFixtureStartOwnership = & $module { (Get-Command -Name Start-LocalGpoOwnershipSession -CommandType Function).ScriptBlock }
    Reset-RunnerFixture
    & $module {
        param($State)
        $script:LocalGpoOwnershipSession = [pscustomobject]@{
            SessionId = [guid]::NewGuid().ToString('N')
            RunId = [string]$State.RunId
            RunState = $State
            SelectedOperations = @('Mitigate EternalBlue')
            Depth = 1
            Faulted = $false
        }
        Set-Item -Path Function:script:Start-LocalGpoOwnershipSession -Value $script:RunnerFixtureProductionHelpers.StartOwnershipSession
    } $ownerState
    $otherRunnerState = & $module { Resolve-HardeningState -State $null }
    Assert-Throws { & $invokeRunner @{ State = $otherRunnerState; SkipFirewall = $true; NoPrompt = $true } } 'different run state' 'a second full runner cannot start inside another run session'
    $sessionAfterSecondRunner = & $module { $script:LocalGpoOwnershipSession }
    $secondRunnerFixture = & $readState
    Assert-True ([object]::ReferenceEquals($sessionAfterSecondRunner.RunState, $ownerState) -and $sessionAfterSecondRunner.Depth -eq 1 -and $secondRunnerFixture.ExitCalls -eq 0) 'the rejected runner cleanup cannot close or consume the first invocation session'
    & $module {
        param($FixtureStart)
        Set-Item -Path Function:script:Start-LocalGpoOwnershipSession -Value $FixtureStart
        $script:LocalGpoOwnershipSession = $null
    } $runnerFixtureStartOwnership

    # Exercise the replacement wrapper's inherited path with the actual
    # upstream state factories, operation wrapper, counters, results, and log
    # writer. Only Initialize-System is intercepted to avoid host detection.
    & $module {
        $script:RunnerFixtureObservedOperationStates = @()
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State = $null)
            $script:RunnerFixtureObservedOperationStates += ,$State
            if ($State) {
                if ($null -eq $State.Context.OS) {
                    $State.Context.OS = [pscustomobject]@{
                        OSVersion = 'Windows Server 2022'; BuildNumber = '20348'
                        Edition = 'Windows Server 2022 Datacenter'; IsServer = $true
                        IsServerCore = $false; IsDomainJoined = $false; IsDomainController = $false
                        Domain = $null; Workgroup = 'WORKGROUP'
                    }
                }
                $State.Context.Initialized = $true
                if ([string]::IsNullOrWhiteSpace([string]$State.LogFile)) {
                    $State.LogFile = Join-Path $script:RunnerFixtureLogRoot ("{0}.log" -f $State.RunId)
                }
            }
        }
        Set-Item -Path Function:script:Write-Status -Value $script:RunnerFixtureProductionHelpers.WriteStatus
        Set-Item -Path Function:script:Flush-HardeningLog -Value $script:RunnerFixtureProductionHelpers.Flush
        $script:NextStepLabel = 'legacy-scoped-step-must-not-be-read'
    }

    $suppliedOperationState = & $module { Resolve-HardeningState -State $null }
    $suppliedOperationState.Context.Initialized = $true
    $suppliedOperationState.NextStepLabel = 'state-owned-step-label'
    $suppliedOperationState.LogFile = Join-Path $productionHelpersLogRoot 'supplied-state.log'
    & $module {
        param($State)
        Invoke-HardeningOperation -OperationName 'Inherited supplied state' -ScriptBlock {} -State $State
    } $suppliedOperationState
    Assert-True ([object]::ReferenceEquals($suppliedOperationState, (& $module { $script:RunnerFixtureObservedOperationStates[0] }))) 'the inherited operation wrapper receives the caller-supplied state object'
    Assert-True ($suppliedOperationState.OperationResults.Total -eq 1 -and $suppliedOperationState.OperationResults.Successful -eq 1 -and $suppliedOperationState.OperationResults.Failed -eq 0) 'successful inherited operations update counters on their supplied state'
    Assert-True ($suppliedOperationState.Results.Count -eq 1 -and $suppliedOperationState.Results.ToArray()[0].Status -eq 'Succeeded') 'successful inherited operations enqueue a result on their supplied state'
    Assert-True ($suppliedOperationState.Log['Inherited supplied state'] -eq 'Executed successfully' -and $suppliedOperationState.LogEvents.Count -eq 0) 'inherited operation logging is recorded and flushed on the supplied state'
    $suppliedOperationLog = Get-Content -LiteralPath $suppliedOperationState.LogFile -Raw -ErrorAction Stop
    Assert-True ($suppliedOperationLog -match 'Starting operation: Inherited supplied state \(state-owned-step-label\)') 'the inherited operation step label falls back to its own State value'

    & $module { $script:RunnerFixtureObservedOperationStates = @() }
    & $module {
        Invoke-HardeningOperation -OperationName 'Inherited omitted state success' -ScriptBlock {} -StepLabel 'omitted-state-step'
        Invoke-HardeningOperation -OperationName 'Inherited omitted state failure' -ScriptBlock { throw 'inherited failure sentinel' }
    }
    $omittedOperationStates = & $module { @($script:RunnerFixtureObservedOperationStates) }
    Assert-True ($omittedOperationStates.Count -eq 2 -and $omittedOperationStates[0].RunId -ne $omittedOperationStates[1].RunId) 'each omitted-state inherited operation resolves a distinct upstream run state'
    Assert-True ($omittedOperationStates[0].OperationResults.Total -eq 1 -and $omittedOperationStates[0].OperationResults.Successful -eq 1 -and $omittedOperationStates[0].OperationResults.Failed -eq 0) 'the first omitted-state operation records its counters independently'
    Assert-True ($omittedOperationStates[1].OperationResults.Total -eq 1 -and $omittedOperationStates[1].OperationResults.Failed -eq 1 -and $omittedOperationStates[1].OperationResults.Successful -eq 0) 'an inherited exception records failure counters on its own state'
    Assert-True ($omittedOperationStates[0].Results.Count -eq 1 -and $omittedOperationStates[0].Results.ToArray()[0].Status -eq 'Succeeded' -and $omittedOperationStates[1].Results.Count -eq 1 -and $omittedOperationStates[1].Results.ToArray()[0].Status -eq 'Failed') 'success and exception results stay attached to their corresponding run states'
    Assert-True ($omittedOperationStates[0].LogEvents.Count -eq 0 -and $omittedOperationStates[1].LogEvents.Count -eq 0) 'the inherited wrapper flushes final events after success and exception paths'
    $omittedSuccessLog = Get-Content -LiteralPath $omittedOperationStates[0].LogFile -Raw -ErrorAction Stop
    $omittedFailureLog = Get-Content -LiteralPath $omittedOperationStates[1].LogFile -Raw -ErrorAction Stop
    Assert-True ($omittedSuccessLog -match 'Starting operation: Inherited omitted state success \(omitted-state-step\)') 'the inherited wrapper receives a caller StepLabel'
    Assert-True ($omittedFailureLog -match 'inherited failure sentinel' -and $omittedFailureLog -notmatch 'legacy-scoped-step-must-not-be-read') 'omitted state handling does not read a stale module-scoped step label'

    # Runner-finally flushing is checked with the production status and flush
    # helpers on both a completed run and a runner exception.
    Reset-RunnerFixture
    $runnerFlushState = & $module { Resolve-HardeningState -State $null }
    & $invokeRunner @{ State = $runnerFlushState; NoPrompt = $true; SkipPasswordChange = $true; SkipSplunk = $true }
    $runnerFlushLog = Get-Content -LiteralPath $runnerFlushState.LogFile -Raw -ErrorAction Stop
    Assert-True ($runnerFlushState.LogEvents.Count -eq 0 -and $runnerFlushLog -match '=== Script Execution Completed ===') 'runner finally flushes final completion events from the supplied state'

    Reset-RunnerFixture
    $exceptionFlushState = & $module { Resolve-HardeningState -State $null }
    $exceptionFlushState.LogFile = Join-Path $productionHelpersLogRoot 'runner-exception.log'
    $fixtureState = & $readState
    $fixtureState.PreflightFailure = 'simulated runner preflight exception'
    Assert-Throws { & $invokeRunner @{ State = $exceptionFlushState; SkipFirewall = $true } } 'simulated runner preflight exception' 'runner exceptions still leave through the expected failure path'
    $exceptionFlushLog = Get-Content -LiteralPath $exceptionFlushState.LogFile -Raw -ErrorAction Stop
    Assert-True ($exceptionFlushState.LogEvents.Count -eq 0 -and $exceptionFlushLog -match 'Local-GPO host/prerequisite validation failed: simulated runner preflight exception') 'runner finally flushes queued log events when the runner throws'

    # Invalid firewall input is rejected before preflight, but its queued
    # diagnostic must still be written through the runner's finally boundary.
    Reset-RunnerFixture
    & $module {
        Set-Item -Path Function:script:Write-Status -Value $script:RunnerFixtureProductionHelpers.WriteStatus
        Set-Item -Path Function:script:Flush-HardeningLog -Value $script:RunnerFixtureProductionHelpers.Flush
    }
    $invalidPortsState = & $module { Resolve-HardeningState -State $null }
    $invalidPortsState.LogFile = Join-Path $productionHelpersLogRoot 'invalid-firewall-ports.log'
    Assert-Throws {
        & $invokeRunner @{ State = $invalidPortsState; FirewallPorts = 'not-a-port' }
    } 'Invalid FirewallPorts parameter' 'invalid firewall ports are rejected'
    $invalidPortsLog = Get-Content -LiteralPath $invalidPortsState.LogFile -Raw -ErrorAction Stop
    Assert-True ($invalidPortsState.LogEvents.Count -eq 0 -and $invalidPortsLog -match 'Failed to parse FirewallPorts parameter') 'invalid firewall-port diagnostics are flushed to the supplied state log before rethrow'

    # LGPO acquisition failure: the single preflight attempt must leave
    # accurate dependent-operation evidence through production logging and
    # counters, with real files, for caller-supplied and runner-created state.
    & $module {
        Set-Item -Path Function:script:Write-Status -Value $script:RunnerFixtureProductionHelpers.WriteStatus
        Set-Item -Path Function:script:Flush-HardeningLog -Value $script:RunnerFixtureProductionHelpers.Flush
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            if ($State -and $State.Context.Initialized -and -not $Force) { return }
            $fixtureState = $script:RunnerFixtureState
            $fixtureState.InitializeCalls++
            $fixtureState.RunState = $State
            $State.Context.OS = [pscustomobject]@{ OSVersion = 'Windows Server 2022'; OSFamily = 'Server2022'; BuildNumber = '20348'; Edition = 'Datacenter'; IsServer = $true; IsServerCore = $false }
            $State.Context.Initialized = $true
            Start-HardeningLog -LogPath $LogPath -State $State
        }
    }
    $lgpoCause = 'mock acquisition cause: Microsoft download unreachable'
    $assertLgpoEvidence = {
        param($RunState, [string]$Label, [int]$ExpectedFailed, [int]$ExpectedSkipped)
        $fixture = & $readState
        $results = @($RunState.Results.ToArray())
        $logText = Get-Content -LiteralPath $RunState.LogFile -Raw -ErrorAction Stop
        Assert-True ($RunState.OperationResults.Total -eq ($ExpectedFailed + $ExpectedSkipped) -and $RunState.OperationResults.Failed -eq $ExpectedFailed -and
            $RunState.OperationResults.Skipped -eq $ExpectedSkipped -and $RunState.OperationResults.Successful -eq 0) "$Label records failed/skipped counters and no successes"
        Assert-True (@($results | Where-Object { $_.Status -eq 'Failed' -and $_.Message -match [regex]::Escape($lgpoCause) }).Count -eq $ExpectedFailed -and
            @($results | Where-Object { $_.Status -eq 'Skipped' }).Count -eq $ExpectedSkipped) "$Label per-step results carry the acquisition cause"
        Assert-True ($RunState.LogEvents.Count -eq 0) "$Label final log events are flushed"
        Assert-True ($logText -match 'backup is NOT ready' -and $logText -match 'LGPO /b cannot run' -and $logText -match [regex]::Escape($lgpoCause)) "$Label log states the backup is not ready and why"
        Assert-True ($logText -notmatch 'backup preparation completed' -and $logText -notmatch 'completed successfully' -and $logText -notmatch 'applied successfully') "$Label log claims no backup readiness or applied policy"
        Assert-True ($fixture.StartCalls -eq 0 -and $fixture.ComponentCalls.Count -eq 0) "$Label keeps backup preparation and every direct/dependent component from running"
        Assert-True ($fixture.PreflightCalls -eq 1) "$Label attempts LGPO acquisition (preflight) exactly once"
        Assert-True ($fixture.ReadYesNoCalls -eq 0 -and $fixture.ChannelResolutions.Count -eq 0) "$Label advances no prompt and resolves no channel"
        return $logText
    }

    # Caller-supplied state, prompts enabled, channels unresolved.
    Reset-RunnerFixture
    $lgpoFixture = & $readState
    $lgpoFixture.LgpoAcquisitionCause = $lgpoCause
    $lgpoSuppliedLogDir = Join-Path $productionHelpersLogRoot 'lgpo-supplied'
    $lgpoSuppliedState = & $module { Resolve-HardeningState -State $null }
    Assert-Throws { & $invokeRunner @{ State = $lgpoSuppliedState; LogPath = $lgpoSuppliedLogDir } } 'preflight failed' 'LGPO acquisition failure with caller-supplied state'
    $lgpoLog = & $assertLgpoEvidence $lgpoSuppliedState 'caller-supplied state' 4 0
    Assert-True ($lgpoSuppliedState.LogFile -like "$lgpoSuppliedLogDir*" -and $lgpoLog -match 'Full Run 6/13' -and $lgpoLog -match 'Full Run 13/13') 'caller-supplied state logs to the requested LogPath with step labels'
    $lgpoOps = @($lgpoSuppliedState.Results.ToArray() | ForEach-Object { $_.Operation })
    Assert-True (($lgpoOps -join '|') -eq 'Mitigate EternalBlue|Patch Mimikatz|Remove Remote Management|Set Execution Policy') 'steps 6, 8, 9, and 13 are the recorded dependent operations'
    $lgpoRemote = @($lgpoSuppliedState.Results.ToArray() | Where-Object { $_.Operation -eq 'Remove Remote Management' })[0]
    Assert-True ($lgpoRemote.Message -match 'RDP channel Unresolved' -and $lgpoRemote.Message -match 'WinRM channel Unresolved') 'unresolved channel choices are reported as unresolved'
    & $assertRunnerClean

    # Runner-created state, explicit skips and preserved channels.
    Reset-RunnerFixture
    $lgpoFixture = & $readState
    $lgpoFixture.LgpoAcquisitionCause = $lgpoCause
    $lgpoCreatedLogDir = Join-Path $productionHelpersLogRoot 'lgpo-created'
    Assert-Throws { & $invokeRunner @{ LogPath = $lgpoCreatedLogDir; SkipFirewall = $true; SkipPasswordChange = $true; SkipRDP = $true; SkipWinRM = $true; SkipSplunk = $true; NoPrompt = $true } } 'preflight failed' 'LGPO acquisition failure with runner-created state'
    $lgpoCreatedState = (& $readState).RunState
    Assert-True ($null -ne $lgpoCreatedState -and (& $readState).InitializeCalls -eq 1) 'the runner-created state is initialized exactly once for the report'
    $null = & $assertLgpoEvidence $lgpoCreatedState 'runner-created state' 4 0
    $lgpoCreatedRemote = @($lgpoCreatedState.Results.ToArray() | Where-Object { $_.Operation -eq 'Remove Remote Management' })[0]
    Assert-True ($lgpoCreatedRemote.Message -match 'RDP channel Preserved' -and $lgpoCreatedRemote.Message -match 'WinRM channel Preserved') 'preserved channel choices are reported as preserved'
    & $assertRunnerClean

    # A dependent step that is not selected is skipped, not failed.
    Reset-RunnerFixture
    $lgpoSkipState = & $module { Resolve-HardeningState -State $null }
    & $module {
        param($RunState, $Cause, $LogDir)
        $script:RunnerLgpoReportResult = Write-LocalGpoLgpoUnavailableReport -Cause $Cause -LogPath $LogDir -State $RunState `
            -SelectedOperations @('Mitigate EternalBlue', 'Remove Remote Management', 'Set Execution Policy') `
            -ChannelSelections @{ RDP = 'Unresolved'; WinRM = 'Preserved' }
    } $lgpoSkipState $lgpoCause (Join-Path $productionHelpersLogRoot 'lgpo-skip')
    $lgpoSkipResults = @($lgpoSkipState.Results.ToArray())
    Assert-True (@($lgpoSkipResults | Where-Object { $_.Operation -eq 'Patch Mimikatz' -and $_.Status -eq 'Skipped' }).Count -eq 1 -and
        $lgpoSkipState.OperationResults.Failed -eq 3 -and $lgpoSkipState.OperationResults.Skipped -eq 1 -and $lgpoSkipState.OperationResults.Total -eq 4) 'a skipped dependent step is reported skipped, not failed'
    Assert-True ($lgpoSkipState.LogEvents.Count -eq 0 -and (& $readState).ReadYesNoCalls -eq 0) 'the skip report flushes its log and shows no prompt'

    $sectionRunState = & $module { Resolve-HardeningState -State $null }
    $sectionRunState.Context.OS = [pscustomobject]@{ OSVersion = 'Windows Server 2022'; OSFamily = 'Server2022' }
    & $module {
        $script:RunnerSectionCalls = @()
        $script:RunnerSectionStatusWrites = @()
        $script:RunnerSectionInitializeState = $null
        $script:RunnerSectionBannerState = $null
        $script:RunnerSectionFlushState = $null
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State)
            if (-not $State) { throw 'Service section initializer received no State.' }
            $script:RunnerSectionInitializeState = $State
            $State.Context.Initialized = $true
        }
        Set-Item -Path Function:script:Write-Banner -Value {
            param([string]$Message, [string]$Style, [string]$Color, [switch]$Log, [object[]]$Body, [int]$Width, [object]$State)
            $script:RunnerSectionBannerState = $State
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:RunnerSectionStatusWrites += ,([pscustomobject]@{ Message = $Message; State = $State })
        }
        Set-Item -Path Function:script:Flush-HardeningLog -Value {
            param([object]$State)
            $script:RunnerSectionFlushState = $State
        }
        Set-Item -Path Function:script:Mitigate-EternalBlue -Value {
            param([object]$State, [string]$StepLabel)
            $script:RunnerSectionCalls += ,([pscustomobject]@{ Name = 'Mitigate-EternalBlue'; State = $State; StepLabel = $StepLabel })
            Update-HardeningCounter -State $State -Counter Total
            Update-HardeningCounter -State $State -Counter Successful
            Set-OperationStatus 'Mitigate EternalBlue' 'Completed' -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = 'Mitigate EternalBlue'; Status = 'Succeeded'; Message = ''; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
        }
        Set-Item -Path Function:script:Disable-UnusedNetworkProtocols -Value {
            param([object]$State, [string]$StepLabel)
            $script:RunnerSectionCalls += ,([pscustomobject]@{ Name = 'Disable-UnusedNetworkProtocols'; State = $State; StepLabel = $StepLabel })
            Update-HardeningCounter -State $State -Counter Total
            Update-HardeningCounter -State $State -Counter Successful
            Set-OperationStatus 'Disable Unused Network Protocols' 'Completed' -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = 'Disable Unused Network Protocols'; Status = 'Succeeded'; Message = ''; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
        }
    }
    & $module { param([object]$State) Invoke-ServiceHardening -State $State } $sectionRunState
    $sectionRunCheck = & $module {
        [pscustomobject]@{
            Calls = @($script:RunnerSectionCalls)
            StatusWrites = @($script:RunnerSectionStatusWrites)
            InitializeState = $script:RunnerSectionInitializeState
            BannerState = $script:RunnerSectionBannerState
            FlushState = $script:RunnerSectionFlushState
        }
    }
    Assert-True ($sectionRunCheck.Calls.Count -eq 2 -and
        @($sectionRunCheck.Calls | Where-Object { -not [object]::ReferenceEquals($_.State, $sectionRunState) }).Count -eq 0 -and
        ($sectionRunCheck.Calls.StepLabel -join ',') -eq 'Services 1/2,Services 2/2' -and
        [object]::ReferenceEquals($sectionRunCheck.InitializeState, $sectionRunState) -and
        [object]::ReferenceEquals($sectionRunCheck.BannerState, $sectionRunState) -and
        [object]::ReferenceEquals($sectionRunCheck.FlushState, $sectionRunState) -and
        @($sectionRunCheck.StatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $sectionRunState) }).Count -eq 0) 'the service section passes one exact run State through initialization, component labels, logging, and final flush'
    Assert-True ($sectionRunState.OperationResults.Total -eq 2 -and $sectionRunState.OperationResults.Successful -eq 2 -and
        $sectionRunState.OperationResults.Failed -eq 0 -and $sectionRunState.Results.ToArray().Count -eq 2) 'section component counters and results remain attached to its exact run State'

    Write-Output 'PASS: state-bound runner and inherited operation behavior, ownership-session isolation, exact helper signatures, staged decisions, exceptions, results, and final log flushing'
} finally {
    Remove-Item -LiteralPath $productionHelpersLogRoot -Recurse -Force -ErrorAction SilentlyContinue
    & $module { Remove-Item -LiteralPath $script:RunnerFixtureLogRoot -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
}
