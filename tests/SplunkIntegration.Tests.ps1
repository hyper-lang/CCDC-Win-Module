#Requires -Version 5.1
# Dot-sourced by BackupPreparation.Tests.ps1 to reuse its real backup and journal fixture.

$splunkPublicCommand = Get-Command Install-Splunk -CommandType Function -ErrorAction Stop
Assert-True ($splunkPublicCommand.ModuleName -eq 'LocalGpoHardening' -and
    $splunkPublicCommand.Parameters.ContainsKey('IP') -and $splunkPublicCommand.Parameters.ContainsKey('Version')) 'direct callers resolve the exported package-owned Install-Splunk with its public IP and Version parameters'

$previousSplunkTemp = $env:TEMP
$splunkTemp = Join-Path $temporaryRoot 'Splunk temp'
New-Item -ItemType Directory -Path $splunkTemp -Force | Out-Null
$env:TEMP = $splunkTemp
$splunkChildResultPath = Join-Path $splunkTemp 'child-result.json'
$splunkChildScript = @'
param([string]$ip, [string]$WindowsVersion)
$workaround = (Get-Variable -Name '10_0_2_x64' -Scope 1 -ErrorAction SilentlyContinue).Value
[pscustomobject]@{ IP = $ip; WindowsVersion = $WindowsVersion; Workaround = $workaround } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath $env:LOCAL_GPO_SPLUNK_TEST_RESULT -Encoding UTF8
switch ($env:LOCAL_GPO_SPLUNK_TEST_MODE) {
    'Throw' { throw 'simulated child script failure' }
    'Exit' { $global:LASTEXITCODE = 9 }
    default { $global:LASTEXITCODE = 0 }
}
'@
$previousSplunkResultPath = $env:LOCAL_GPO_SPLUNK_TEST_RESULT
$previousSplunkTestMode = $env:LOCAL_GPO_SPLUNK_TEST_MODE
$env:LOCAL_GPO_SPLUNK_TEST_RESULT = $splunkChildResultPath

& $module {
    $script:SplunkTestState = @{
        ChildScript = $null
        ChildMode = 'Success'
        DownloadFailure = $false
        DownloadCalls = @()
        JournalFailEvent = $null
        StatusWrites = @()
        OperationStatuses = @()
    }
    $script:SplunkOriginalJournalWriter = (Get-Command Write-LocalGpoOwnershipJournalRecord -CommandType Function).ScriptBlock
    $script:SplunkOriginalStatusWriter = (Get-Command Write-Status -CommandType Function).ScriptBlock
    $script:SplunkOriginalInitializeSystem = (Get-Command Initialize-System -CommandType Function).ScriptBlock
    $script:SplunkOriginalTestAdministrator = (Get-Command Test-IsAdministrator -CommandType Function).ScriptBlock
    $script:SplunkOriginalAvailableCommands = (Get-Command Get-LocalGpoAvailableCommandNames -CommandType Function).ScriptBlock
    $script:SplunkOriginalAvailableModules = (Get-Command Get-LocalGpoAvailableModuleNames -CommandType Function).ScriptBlock
    $script:SplunkOriginalOperationStatus = (Get-Command Set-OperationStatus -CommandType Function).ScriptBlock
    Set-Item -Path Function:script:Initialize-System -Value { }
    Set-Item -Path Function:script:Test-IsAdministrator -Value { $true }
    Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
    Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value { param([string[]]$Name) @($Name) }
    Set-Item -Path Function:script:Write-Status -Value {
        param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
        $script:SplunkTestState.StatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; LogOnly = [bool]$LogOnly })
    }
    Set-Item -Path Function:script:Set-OperationStatus -Value {
        param([string]$Name, [string]$Status, [object]$State)
        $script:SplunkTestState.OperationStatuses += ,([pscustomobject]@{ Name = $Name; Status = $Status })
    }
    Set-Item -Path Function:script:Invoke-WebRequest -Value {
        [CmdletBinding()]
        param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
        $state = $script:SplunkTestState
        $state.DownloadCalls += ,([pscustomobject]@{ Uri = $Uri; OutFile = $OutFile; UseBasicParsing = [bool]$UseBasicParsing })
        if ($state.DownloadFailure) { throw 'simulated Splunk download failure' }
        Set-Content -LiteralPath $OutFile -Value $state.ChildScript -Encoding UTF8
    }
    Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value {
        param($Manifest, $Record)
        if ([string]$Record.Event -eq [string]$script:SplunkTestState.JournalFailEvent) {
            throw "simulated $($Record.Event) Splunk journal failure"
        }
        & $script:SplunkOriginalJournalWriter $Manifest $Record
    }
}

function Invoke-SplunkTestRun {
    param(
        [string]$Name,
        [AllowEmptyString()][string]$IP = '10.20.30.40:9997',
        [AllowNull()][string]$Version,
        [string]$ChildMode = 'Success',
        [switch]$VersionWasBound,
        [switch]$DownloadFailure,
        [string]$FailJournalEvent
    )
    & $module {
        param($ScriptText, $Mode, $FailDownload, $FailEvent)
        $state = $script:SplunkTestState
        $state.ChildScript = $ScriptText
        $state.ChildMode = $Mode
        $state.DownloadFailure = [bool]$FailDownload
        $state.DownloadCalls = @()
        $state.JournalFailEvent = $FailEvent
        if ($Mode -ne 'Success') { $env:LOCAL_GPO_SPLUNK_TEST_MODE = $Mode } else { $env:LOCAL_GPO_SPLUNK_TEST_MODE = $null }
    } $splunkChildScript $ChildMode $DownloadFailure $FailJournalEvent

    $backupPath = Join-Path $temporaryRoot $Name
    $runState = & $module { Resolve-HardeningState -State $null }
    $runState.Context.OS = [pscustomobject]@{ IsDomainController = $false; OSFamily = 'Server2022'; OSVersion = 'Windows Server 2022' }
    $runState.NextStepLabel = 'Step 11/13'
    $rootToken = & $module {
        param($Path, [object]$State)
        Start-LocalGpoOwnershipSession -SelectedOperations @('Configure Splunk') -BackupPath $Path -State $State `
            -Preflight ([pscustomobject]@{ LGPOPath = 'C:\Tools\LGPO.exe' })
    } $backupPath $runState
    try {
        $run = & $module {
            param($Target, $WindowsVersion, $HasVersion, [object]$State)
            $State.OperationResults.Total = 0
            $State.OperationResults.Successful = 0
            $State.OperationResults.Failed = 0
            $State.OperationResults.Skipped = 0
            $State.OperationResults.Warnings.Clear()
            $State.Results = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
            if ($HasVersion) { Install-Splunk -IP $Target -Version $WindowsVersion -StepLabel $State.NextStepLabel -State $State }
            else { Install-Splunk -IP $Target -StepLabel $State.NextStepLabel -State $State }
            $State.OperationResults
        } $IP $Version ([bool]$VersionWasBound) $runState
    } finally {
        & $module { param($Token) Exit-LocalGpoOwnershipSession -SessionToken $Token } $rootToken
    }
    $manifest = Get-Content -LiteralPath $rootToken.Session.ManifestPath -Raw | ConvertFrom-Json
    $journal = & $module {
        param($Value)
        $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $Value)
        Assert-LocalGpoOwnershipJournalState -Manifest $Value | Out-Null
        $records
    } $manifest
    $state = & $module { $script:SplunkTestState }
    [pscustomobject]@{ Run = $run; State = $runState; Manifest = $manifest; Journal = @($journal); DownloadCalls = @($state.DownloadCalls) }
}

try {
    $splunkSuccess = Invoke-SplunkTestRun -Name 'splunk successful install' -IP ' 10.20.30.40:9997 ' -Version '2012R2' -VersionWasBound
    $splunkIntent = @($splunkSuccess.Journal | Where-Object Event -eq 'MutationIntent')
    $splunkCompleted = @($splunkSuccess.Journal | Where-Object Event -eq 'MutationCompleted')
    $splunkPrior = @($splunkIntent[0].PriorStateReferences)
    $splunkChildResult = Get-Content -LiteralPath $splunkChildResultPath -Raw | ConvertFrom-Json
    Assert-True ($splunkSuccess.Run.Successful -eq 1 -and $splunkIntent.Count -eq 1 -and $splunkCompleted.Count -eq 1 -and
        $splunkIntent[0].Entry.EntryId -eq 'Splunk.Forwarder' -and $splunkIntent[0].IntendedState.IndexerHost -eq '10.20.30.40' -and
        $splunkIntent[0].IntendedState.WindowsVersion -eq 'Windows Server 2012 R2' -and
        $splunkPrior.Count -eq 1 -and $splunkPrior[0].SelectorType -eq 'NonRestorableAction' -and
        $splunkPrior[0].ArtifactStatus -eq 'NonRestorable' -and $splunkPrior[0].RecoveryMode -eq 'NotRestorable' -and
                $splunkPrior[0].RecoveryLimitation -like 'Splunk installation can change files*automatic rollback is unsupported.' -and
        $splunkCompleted[0].ObservedState.Phase -eq 'Installed' -and $splunkCompleted[0].ObservedState.ExitCode -eq 0) 'Splunk installation is journaled with a validated nonrestorable intent and verified child success'
    Assert-True ($splunkSuccess.DownloadCalls.Count -eq 1 -and $splunkSuccess.DownloadCalls[0].UseBasicParsing -and
        $splunkSuccess.DownloadCalls[0].Uri -eq 'https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/splunk/splunk.ps1' -and
        $splunkChildResult.IP -eq '10.20.30.40' -and $splunkChildResult.WindowsVersion -eq 'Windows Server 2012 R2' -and
        $splunkChildResult.Workaround -eq 'https://download.splunk.com/products/universalforwarder/releases/10.0.2/windows/splunkforwarder-10.0.2-e2d18b4767e9-windows-x64.msi' -and
        (([Net.ServicePointManager]::SecurityProtocol -band [Net.SecurityProtocolType]::Tls12) -ne 0)) 'Splunk preserves address/version normalization, TLS 1.2, child invocation, and visible Server 2016 workaround'
    $splunkJournalText = Get-Content -LiteralPath (Join-Path $splunkSuccess.Manifest.BackupPath 'ownership-journal.jsonl') -Raw
    Assert-True ($splunkJournalText -notmatch '(?i)password|credential|secret|token' -and
        @($splunkIntent[0].OperationOptions.PSObject.Properties | Where-Object Name -in @('IP', 'Version')).Count -eq 0) 'Splunk runtime arguments and child password prompts do not persist credential material in the operation selection journal'

    $splunkAliases = & $module {
        @(
            (ConvertTo-LocalGpoSplunkWindowsVersion '7'),
            (ConvertTo-LocalGpoSplunkWindowsVersion '8'),
            (ConvertTo-LocalGpoSplunkWindowsVersion '10'),
            (ConvertTo-LocalGpoSplunkWindowsVersion '11'),
            (ConvertTo-LocalGpoSplunkWindowsVersion '2019'),
            (ConvertTo-LocalGpoSplunkWindowsVersion '2012 R2'),
            (ConvertTo-LocalGpoSplunkWindowsVersion 'Windows Server 2016')
        )
    }
    Assert-True (($splunkAliases -join '|') -eq 'Windows 7|Windows 8|Windows 10|Windows 11|Windows Server 2019|Windows Server 2012 R2|Windows Server 2016') 'Splunk retains all short and full Windows version aliases'
            Assert-Throws {
                & $module {
                    param($Manifest)
                    $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Splunk')[0]
                    Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $definition -OperationName 'Remove Admin Users'
                } $splunkSuccess.Manifest
            } 'Nonrestorable prior-state contracts are not valid' 'the installation-only nonrestorable selector is rejected for other operations'

    $invalidSplunkAddress = Invoke-SplunkTestRun -Name 'splunk invalid address' -IP 'https://indexer.example'
    Assert-True ($invalidSplunkAddress.Run.Failed -eq 1 -and @($invalidSplunkAddress.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and $invalidSplunkAddress.DownloadCalls.Count -eq 0) 'invalid Splunk addresses fail before download or a nonrestorable installation attempt'
    $invalidSplunkVersion = Invoke-SplunkTestRun -Name 'splunk invalid version' -Version '15' -VersionWasBound
    Assert-True ($invalidSplunkVersion.Run.Failed -eq 1 -and @($invalidSplunkVersion.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and $invalidSplunkVersion.DownloadCalls.Count -eq 0) 'invalid Splunk versions fail before download or a nonrestorable installation attempt'

    $splunkDownloadFailure = Invoke-SplunkTestRun -Name 'splunk download failure' -DownloadFailure
    $downloadPartial = @($splunkDownloadFailure.Journal | Where-Object Event -eq 'MutationPartial')
    Assert-True ($splunkDownloadFailure.Run.Failed -eq 1 -and @($splunkDownloadFailure.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 1 -and
        $downloadPartial.Count -eq 1 -and $downloadPartial[0].ObservedState.Phase -eq 'DownloadFailed' -and
        -not $downloadPartial[0].ObservedState.ChildInvoked) 'download failures retain a durable install attempt and confirmed pre-child outcome'

    $splunkChildFailure = Invoke-SplunkTestRun -Name 'splunk child failure' -ChildMode Exit
    $childPartial = @($splunkChildFailure.Journal | Where-Object Event -eq 'MutationPartial')
    Assert-True ($splunkChildFailure.Run.Failed -eq 1 -and $childPartial.Count -eq 1 -and
        $childPartial[0].ObservedState.Phase -eq 'InstallerFailed' -and $childPartial[0].ObservedState.ExitCode -eq 9) 'nonzero child exit codes are checked and durably recorded as partial installation outcomes'

    $splunkIntentWriteFailure = Invoke-SplunkTestRun -Name 'splunk intent write failure' -FailJournalEvent 'MutationIntent'
    Assert-True ($splunkIntentWriteFailure.Run.Failed -eq 1 -and $splunkIntentWriteFailure.DownloadCalls.Count -eq 0 -and
        @($splunkIntentWriteFailure.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 0 -and
        $splunkIntentWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable Splunk intent write prevents download and installation'

    $splunkOutcomeWriteFailure = Invoke-SplunkTestRun -Name 'splunk outcome write failure' -FailJournalEvent 'MutationCompleted'
    Assert-True ($splunkOutcomeWriteFailure.Run.Failed -eq 1 -and $splunkOutcomeWriteFailure.DownloadCalls.Count -eq 1 -and
        @($splunkOutcomeWriteFailure.Journal | Where-Object Event -eq 'MutationIntent').Count -eq 1 -and
        @($splunkOutcomeWriteFailure.Journal | Where-Object Event -eq 'MutationCompleted').Count -eq 0 -and
        @($splunkOutcomeWriteFailure.Journal | Where-Object Event -eq 'MutationUncertain').Count -eq 1 -and
        $splunkOutcomeWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') 'a failed durable Splunk outcome write closes with an explicit uncertain installation record'
} finally {
    & $module {
        Set-Item -Path Function:script:Write-LocalGpoOwnershipJournalRecord -Value $script:SplunkOriginalJournalWriter
        Set-Item -Path Function:script:Write-Status -Value $script:SplunkOriginalStatusWriter
        Set-Item -Path Function:script:Initialize-System -Value $script:SplunkOriginalInitializeSystem
        Set-Item -Path Function:script:Test-IsAdministrator -Value $script:SplunkOriginalTestAdministrator
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value $script:SplunkOriginalAvailableCommands
        Set-Item -Path Function:script:Get-LocalGpoAvailableModuleNames -Value $script:SplunkOriginalAvailableModules
        Set-Item -Path Function:script:Set-OperationStatus -Value $script:SplunkOriginalOperationStatus
        Remove-Item -Path Function:script:Invoke-WebRequest -ErrorAction SilentlyContinue
        $script:SplunkTestState = $null
        $script:SplunkOriginalJournalWriter = $null
    }
    $env:TEMP = $previousSplunkTemp
    $env:LOCAL_GPO_SPLUNK_TEST_RESULT = $previousSplunkResultPath
    $env:LOCAL_GPO_SPLUNK_TEST_MODE = $previousSplunkTestMode
}

