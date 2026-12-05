#Requires -Version 5.1

function Invoke-OwnershipHistoryRegressionTests {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Module,
        [Parameter(Mandatory = $true)][string]$TemporaryRoot
    )

    $historyOriginalStatusWriter = & $Module { (Get-Command Write-Status -CommandType Function).ScriptBlock }
    & $Module {
        Set-Item -Path Function:script:Write-Status -Value {
            param($Message, $Level, $Tag, [switch]$LogOnly, [switch]$NoLog, $LogMessage, [object]$State)
            $script:BackupPreparationTestState.NetworkStatusWrites += ,([pscustomobject]@{ Message = [string]$Message; Level = [string]$Level; State = $State })
        }
    }

    $historyRoot = Join-Path $TemporaryRoot 'ownership-history-repeated'
    $networkIdentity = 'EEEEEEEE-0000-0000-0000-000000000001'
    $adapter = New-NetworkAdapterFixture -Identity $networkIdentity -Name 'History adapter' -Status Up -Index 91
    $configuration = New-NetbiosConfigurationFixture -Identity $networkIdentity -Description 'History adapter' -Options 1 -Index 91
    Set-NetworkProtocolScenario -Adapters @($adapter) -Bindings @{ $networkIdentity = $true } -Configurations @($configuration)
    $firstRun = Invoke-DirectNetworkProtocolScenario -Name 'history-run-one' -RecoveryRoot $historyRoot
    Assert-True ($firstRun.HistoryStatus -eq 'NoHistory' -and $firstRun.Manifest.OwnershipHistory.Status -eq 'NoHistory') `
        'the first ownership session records an explicit empty predecessor history'

    $firstManifestRaw = [IO.File]::ReadAllText($firstRun.ManifestPath)
    $firstJournalPath = Join-Path $firstRun.Manifest.BackupPath 'ownership-journal.jsonl'
    $firstJournalRaw = [IO.File]::ReadAllText($firstJournalPath)
    $firstMutation = @($firstRun.Journal | Where-Object Event -eq 'MutationIntent' | Select-Object -First 1)[0]

    Set-NetworkProtocolScenario -Adapters @($adapter) -Bindings @{ $networkIdentity = $true } -Configurations @($configuration)
    $secondRun = Invoke-DirectNetworkProtocolScenario -Name 'history-run-two' -RecoveryRoot $historyRoot
    $secondHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $secondRun.ManifestPath
    $firstRunEffects = @($secondHistory.Effects | Where-Object SourceRunId -eq $firstRun.Manifest.RunId)
    Assert-True ($secondRun.HistoryStatus -eq 'Complete' -and $secondHistory.Status -eq 'Complete' -and
        $firstRunEffects.Count -gt 0 -and @($firstRunEffects | Where-Object LifecycleStatus -ne 'Completed').Count -eq 0 -and
        [string]::Equals($firstRunEffects[0].IntentSHA256, [string](& $Module { param($Record) Get-LocalGpoOwnershipHistoryRecordHash -Record $Record } $firstMutation), [StringComparison]::OrdinalIgnoreCase)) `
        'a repeated session links validated completed effects by source run, session, journal sequence, resource, and record hash'
    Assert-True ([string]::Equals($firstManifestRaw, [IO.File]::ReadAllText($firstRun.ManifestPath), [StringComparison]::Ordinal) -and
        [string]::Equals($firstJournalRaw, [IO.File]::ReadAllText($firstJournalPath), [StringComparison]::Ordinal)) `
        'linking a later run preserves the original manifest and journal bytes'

    $orderedManifest = Get-Content -LiteralPath $firstRun.ManifestPath -Raw | ConvertFrom-Json
    $orderedOwnership = & $Module { param($Manifest) Assert-LocalGpoOwnershipJournalState -Manifest $Manifest -AllowPending } $orderedManifest
    $laterOwnerAssessment = & $Module {
        param($Path, $Manifest, $OwnershipState)
        Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $Path -Manifest $Manifest -OwnershipState $OwnershipState
    } $firstRun.ManifestPath $orderedManifest $orderedOwnership
    Assert-True ($laterOwnerAssessment.Status -eq 'Blocked' -and
        @($laterOwnerAssessment.Blockers.Values | ForEach-Object { $_.ToArray() } | Where-Object { $_.LaterRunId -eq $secondRun.Manifest.RunId -and $_.LaterLifecycleStatus -eq 'Completed' }).Count -gt 0) `
        'recovery-time discovery finds a completed later owner that the older manifest could not have linked'

    $chronologyMutationId = [string](@($orderedOwnership.Mutations.Keys)[0])
    $chronologyPolicyTime = [DateTime]::SpecifyKind([DateTime]::Parse('2026-01-02T00:00:00.0000000Z'), [DateTimeKind]::Utc).ToString('o')
    $chronologyAggregateEffectTime = [DateTime]::SpecifyKind([DateTime]::Parse('2025-01-02T00:00:00.0000000Z'), [DateTimeKind]::Utc).ToString('o')
    $chronologyDocumentTime = [DateTime]::SpecifyKind([DateTime]::Parse('2027-01-02T00:00:00.0000000Z'), [DateTimeKind]::Utc).ToString('o')
    $chronologyPaths = @(
        'registry-policy-recovery.jsonl', 'owned-state-recovery.json'
    ) | ForEach-Object { Join-Path $firstRun.Manifest.BackupPath $_ }
    foreach ($path in $chronologyPaths) { [IO.File]::WriteAllText($path, 'chronology fixture') }
    $chronologyOriginals = & $Module {
        [pscustomobject]@{
            Registry = (Get-Command Get-LocalGpoRegistryPolicyRecoveryJournalState -CommandType Function).ScriptBlock
            Effects = (Get-Command Get-LocalGpoAggregateRecoveryEffects -CommandType Function).ScriptBlock
            Dependencies = (Get-Command Get-LocalGpoAggregateRecoveryDependencies -CommandType Function).ScriptBlock
            Progress = (Get-Command Read-LocalGpoAggregateRecoveryProgress -CommandType Function).ScriptBlock
        }
    }
    & $Module {
        param($MutationId, $PolicyTime, $EffectTime, $DocumentTime)
        $script:OwnershipHistoryChronology = [pscustomobject]@{
            MutationId = $MutationId; PolicyTime = $PolicyTime; EffectTime = $EffectTime; DocumentTime = $DocumentTime
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value {
            $chronology = $script:OwnershipHistoryChronology
            $entries = @{}
            $entries[$chronology.MutationId] = [pscustomobject]@{
                Intent = [pscustomobject]@{ Sequence = 3; AtUtc = '2026-01-01T00:00:00.0000000Z' }
                Terminal = [pscustomobject]@{ Event = 'RecoveryPartial'; Sequence = 4; AtUtc = $chronology.PolicyTime }
            }
            return [pscustomobject]@{ Entries = $entries; Records = @(); NextSequence = 5 }
        }
        Set-Item -Path Function:script:Get-LocalGpoAggregateRecoveryEffects -Value { return @() }
        Set-Item -Path Function:script:Get-LocalGpoAggregateRecoveryDependencies -Value {
            return [pscustomobject]@{ Chains = @() }
        }
        Set-Item -Path Function:script:Read-LocalGpoAggregateRecoveryProgress -Value {
            $chronology = $script:OwnershipHistoryChronology
            return [pscustomobject]@{
                Sequence = 20; UpdatedAtUtc = $chronology.DocumentTime
                Effects = @(
                    [pscustomobject]@{ Kind = 'Mutation'; MutationId = $chronology.MutationId; Status = 'Restored'; UpdatedAtUtc = $chronology.EffectTime },
                    [pscustomobject]@{ Kind = 'Mutation'; MutationId = 'unrelated-later-effect'; Status = 'Restored'; UpdatedAtUtc = $chronology.DocumentTime }
                )
                FirewallInstanceMappings = @()
            }
        }
    } $chronologyMutationId $chronologyPolicyTime $chronologyAggregateEffectTime $chronologyDocumentTime
    try {
        $mixedChronology = & $Module {
            param($Manifest, $OwnershipState)
            Get-LocalGpoOwnershipHistoryRecoveryStates -Manifest $Manifest -OwnershipState $OwnershipState
        } $firstRun.Manifest $orderedOwnership
        Assert-True ($mixedChronology.States[$chronologyMutationId].Event -eq 'RecoveryPartial' -and
            $mixedChronology.States[$chronologyMutationId].Source -eq 'registry-policy-recovery.jsonl') `
            'a later unrelated aggregate progress timestamp cannot make an older per-effect aggregate completion override newer policy-only partial recovery evidence'
    } finally {
        & $Module {
            param($Originals)
            Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value $Originals.Registry
            Set-Item -Path Function:script:Get-LocalGpoAggregateRecoveryEffects -Value $Originals.Effects
            Set-Item -Path Function:script:Get-LocalGpoAggregateRecoveryDependencies -Value $Originals.Dependencies
            Set-Item -Path Function:script:Read-LocalGpoAggregateRecoveryProgress -Value $Originals.Progress
            Remove-Variable -Name OwnershipHistoryChronology -Scope Script -ErrorAction SilentlyContinue
        } $chronologyOriginals
        foreach ($path in $chronologyPaths) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }

    $legacyManifestRaw = [IO.File]::ReadAllText($firstRun.ManifestPath)
    try {
        $legacyCurrentManifest = $legacyManifestRaw | ConvertFrom-Json
        $legacyCurrentManifest.PSObject.Properties.Remove('OwnershipHistory')
        [IO.File]::WriteAllText($firstRun.ManifestPath, (ConvertTo-Json -InputObject $legacyCurrentManifest -Depth 30) + [Environment]::NewLine)
        $legacyAssessment = & $Module {
            param($Path)
            $current = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $owned = Assert-LocalGpoOwnershipJournalState -Manifest $current -AllowPending
            Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $Path -Manifest $current -OwnershipState $owned
        } $firstRun.ManifestPath
        Assert-True ($legacyAssessment.Status -eq 'Blocked') 'recovery-time discovery remains effective when the selected older manifest has no history link document'
    } finally { [IO.File]::WriteAllText($firstRun.ManifestPath, $legacyManifestRaw) }

    $laterManifestRaw = [IO.File]::ReadAllText($secondRun.ManifestPath)
    try {
        $tamperedLaterManifest = $laterManifestRaw | ConvertFrom-Json
        $tamperedLaterManifest.RunId = 'tampered-run-id'
        [IO.File]::WriteAllText($secondRun.ManifestPath, (ConvertTo-Json -InputObject $tamperedLaterManifest -Depth 30) + [Environment]::NewLine)
        $tamperedAssessment = & $Module {
            param($Path)
            $currentPath = Split-Path -Parent $Path
            $current = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $owned = Assert-LocalGpoOwnershipJournalState -Manifest $current -AllowPending
            Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $Path -Manifest $current -OwnershipState $owned
        } $firstRun.ManifestPath
        Assert-True ($tamperedAssessment.Status -eq 'Unresolved' -and @($tamperedAssessment.UnresolvedReasons).Count -gt 0) `
            'a later manifest that fails run identity validation makes recovery ordering unresolved'
    } finally { [IO.File]::WriteAllText($secondRun.ManifestPath, $laterManifestRaw) }

    try {
        $failedStatusManifest = $laterManifestRaw | ConvertFrom-Json
        $failedStatusManifest.Status = 'Failed'
        [IO.File]::WriteAllText($secondRun.ManifestPath, (ConvertTo-Json -InputObject $failedStatusManifest -Depth 30) + [Environment]::NewLine)
        $failedStatusAssessment = & $Module {
            param($Path, $Manifest, $OwnershipState)
            Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $Path -Manifest $Manifest -OwnershipState $OwnershipState
        } $firstRun.ManifestPath $orderedManifest $orderedOwnership
        Assert-True ($failedStatusAssessment.Status -eq 'Unresolved' -and
            @($failedStatusAssessment.UnresolvedReasons | Where-Object { $_ -match 'ownership metadata but is marked failed' }).Count -gt 0) `
            'a later run with ownership metadata cannot evade ordering checks by tampering its manifest status to Failed'
    } finally { [IO.File]::WriteAllText($secondRun.ManifestPath, $laterManifestRaw) }

    $recoveryOrderingOriginalCandidate = & $Module { (Get-Command Get-LocalGpoOwnershipHistoryCandidate -CommandType Function).ScriptBlock }
    & $Module {
        param($OriginalCandidate, [string]$RecoveredRunId)
        $script:RecoveryOrderingOriginalCandidate = $OriginalCandidate
        $script:RecoveryOrderingRecoveredRunId = $RecoveredRunId
        Set-Item -Path Function:script:Get-LocalGpoOwnershipHistoryCandidate -Value {
            param([string]$ManifestPath, [string]$RecoveryScopePath, $ExpectedMachineIdentity)
            $candidate = & $script:RecoveryOrderingOriginalCandidate -ManifestPath $ManifestPath `
                -RecoveryScopePath $RecoveryScopePath -ExpectedMachineIdentity $ExpectedMachineIdentity
            if ($candidate.Status -eq 'Validated' -and [string]$candidate.Run.SourceRunId -ceq [string]$script:RecoveryOrderingRecoveredRunId) {
                foreach ($effect in @($candidate.Effects)) {
                    $effect.LifecycleStatus = 'Recovered'
                    $effect.RecoveryStatus = 'RecoveryCompleted'
                }
            }
            return $candidate
        }
    } $recoveryOrderingOriginalCandidate ([string]$secondRun.Manifest.RunId)
    try {
        $recoveredOwnerAssessment = & $Module {
            param($Path, $Manifest, $OwnershipState)
            Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $Path -Manifest $Manifest -OwnershipState $OwnershipState
        } $firstRun.ManifestPath $orderedManifest $orderedOwnership
        Assert-True ($recoveredOwnerAssessment.Status -eq 'Clear') 'a validated later effect with completed recovery no longer blocks its predecessor'
    } finally {
        & $Module {
            param($OriginalCandidate)
            Set-Item -Path Function:script:Get-LocalGpoOwnershipHistoryCandidate -Value $OriginalCandidate
            Remove-Variable -Name RecoveryOrderingOriginalCandidate -Scope Script -ErrorAction SilentlyContinue
            Remove-Variable -Name RecoveryOrderingRecoveredRunId -Scope Script -ErrorAction SilentlyContinue
        } $recoveryOrderingOriginalCandidate
    }

    $recoveryEvidencePath = Join-Path $firstRun.Manifest.BackupPath 'registry-policy-recovery.jsonl'
    $originalRecoveryStateReader = & $Module { (Get-Command Get-LocalGpoRegistryPolicyRecoveryJournalState -CommandType Function).ScriptBlock }
    [IO.File]::WriteAllText($recoveryEvidencePath, 'fixture recovery evidence')
    & $Module {
        param([string]$MutationId)
        $script:OwnershipHistoryRecoveryMutationId = $MutationId
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value {
            param($Manifest, $OwnershipState)
            $entries = @{}
            $entries[[string]$script:OwnershipHistoryRecoveryMutationId] = [pscustomobject]@{
                Intent = [pscustomobject]@{ Sequence = 1 }
                Terminal = [pscustomobject]@{ Event = 'RecoveryCompleted'; Sequence = 2 }
            }
            [pscustomobject]@{ Entries = $entries; Records = @(); NextSequence = 3 }
        }
    } ([string]$firstMutation.MutationId)
    try {
        $recoveredHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $secondRun.ManifestPath
        $recoveredEffect = @($recoveredHistory.Effects | Where-Object { [string]$_.MutationId -ceq [string]$firstMutation.MutationId })
        Assert-True ($recoveredEffect.Count -eq 1 -and $recoveredEffect[0].LifecycleStatus -eq 'Recovered' -and
            $recoveredEffect[0].RecoveryStatus -eq 'RecoveryCompleted') 'validated recovery evidence changes the resolved predecessor effect to Recovered without editing its forward journal'
    } finally {
        & $Module {
            param($Original)
            Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value $Original
            Remove-Variable -Name OwnershipHistoryRecoveryMutationId -Scope Script -ErrorAction SilentlyContinue
        } $originalRecoveryStateReader
        Remove-Item -LiteralPath $recoveryEvidencePath -Force -ErrorAction SilentlyContinue
    }

    $partialIdentity = 'EEEEEEEE-0000-0000-0000-000000000002'
    $partialAdapter = New-NetworkAdapterFixture -Identity $partialIdentity -Name 'Partial history adapter' -Status Up -Index 92
    $partialConfiguration = New-NetbiosConfigurationFixture -Identity $partialIdentity -Description 'Partial history adapter' -Options 1 -Index 92
    Set-NetworkProtocolScenario -Adapters @($partialAdapter) -Bindings @{ $partialIdentity = $true } `
        -Configurations @($partialConfiguration) -DisableFailures @($partialIdentity)
    $partialRun = Invoke-DirectNetworkProtocolScenario -Name 'history-run-partial' -RecoveryRoot $historyRoot
    Assert-True (@($partialRun.Journal | Where-Object Event -eq 'MutationPartial').Count -gt 0) 'the partial history fixture records a real partial mutation outcome'

    Set-NetworkProtocolScenario
    $partialObserverRun = Invoke-DirectNetworkProtocolScenario -Name 'history-run-partial-observer' -RecoveryRoot $historyRoot
    $partialHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $partialObserverRun.ManifestPath
    $partialEffects = @($partialHistory.Effects | Where-Object SourceRunId -eq $partialRun.Manifest.RunId)
    Assert-True ($partialHistory.Status -eq 'Complete' -and @($partialEffects | Where-Object LifecycleStatus -eq 'Partial').Count -gt 0) `
        'a later session distinguishes partial predecessor effects from completed effects'

    $otherScope = Join-Path $TemporaryRoot 'ownership-history-other-scope'
    Set-NetworkProtocolScenario
    $otherScopeRun = Invoke-DirectNetworkProtocolScenario -Name 'history-run-other-scope' -RecoveryRoot $otherScope
    $otherScopeHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $otherScopeRun.ManifestPath
    Assert-True ($otherScopeHistory.Status -eq 'NoHistory' -and @($otherScopeHistory.Runs).Count -eq 0 -and @($otherScopeHistory.Effects).Count -eq 0) `
        'a changed recovery directory starts a separate history scope and does not link earlier runs'

    $preparationScope = Join-Path $TemporaryRoot 'ownership-history-interrupted-preparation'
    $preparingRunPath = Join-Path $preparationScope 'orphan-preparing-run'
    New-Item -ItemType Directory -Path $preparingRunPath -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $preparingRunPath 'run-manifest.json'), '{"Status":"Preparing"}')
    Set-NetworkProtocolScenario
    $afterInterruptedPreparation = Invoke-DirectNetworkProtocolScenario -Name 'history-after-interrupted-preparation' -RecoveryRoot $preparationScope
    $preparationHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $afterInterruptedPreparation.ManifestPath
    Assert-True ($preparationHistory.Status -eq 'Incomplete' -and
        @($preparationHistory.Diagnostics | Where-Object { $_.Code -eq 'InterruptedPreparation' }).Count -eq 1 -and
        @($preparationHistory.Effects).Count -eq 0) 'an interrupted preparation is explicitly reported as incomplete and contributes no ownership effects'

    $interruptedScope = Join-Path $TemporaryRoot 'ownership-history-interrupted-operation'
    $interruptedRunPath = Join-Path $interruptedScope 'interrupted-source-run'
    New-Item -ItemType Directory -Path $interruptedScope -Force | Out-Null
    Copy-Item -LiteralPath $firstRun.Manifest.BackupPath -Destination $interruptedRunPath -Recurse -ErrorAction Stop
    $interruptedManifestPath = Join-Path $interruptedRunPath 'run-manifest.json'
    $interruptedManifest = Get-Content -LiteralPath $interruptedManifestPath -Raw | ConvertFrom-Json
    $interruptedManifest.BackupPath = [IO.Path]::GetFullPath($interruptedRunPath)
    $interruptedManifest.RunId = Split-Path -Leaf $interruptedRunPath
    $interruptedManifest.RecoveryScope = & $Module { param([string]$Path) Get-LocalGpoRecoveryScopeIdentity -BackupPath $Path } $interruptedRunPath
    $interruptedManifest.Ownership.SessionId = [guid]::NewGuid().ToString('N')
    $interruptedManifest.Ownership.Status = 'Active'
    $interruptedManifest.Ownership.ClosedAtUtc = $null
    $sourceRecords = @(& $Module { param($Manifest) Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest } $firstRun.Manifest)
    $firstOpenMutation = @($sourceRecords | Where-Object Event -eq 'MutationIntent' | Select-Object -First 1)[0]
    $interruptedRecords = @($sourceRecords | Where-Object { [int]$_.Sequence -le [int]$firstOpenMutation.Sequence })
    for ($index = 0; $index -lt $interruptedRecords.Count; $index++) {
        $interruptedRecords[$index].Sequence = $index + 1
        $interruptedRecords[$index].RunId = [string]$interruptedManifest.RunId
        $interruptedRecords[$index].SessionId = [string]$interruptedManifest.Ownership.SessionId
    }
    $journalText = ((@($interruptedRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 24 -Compress }) -join [Environment]::NewLine) + [Environment]::NewLine)
    [IO.File]::WriteAllText((Join-Path $interruptedRunPath 'ownership-journal.jsonl'), $journalText)
    $interruptedManifestJson = ConvertTo-Json -InputObject $interruptedManifest -Depth 30
    [IO.File]::WriteAllText($interruptedManifestPath, $interruptedManifestJson + [Environment]::NewLine)
    Set-NetworkProtocolScenario
    $afterInterruptedMutation = Invoke-DirectNetworkProtocolScenario -Name 'history-after-interrupted-mutation' -RecoveryRoot $interruptedScope
    $interruptedHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $afterInterruptedMutation.ManifestPath
    $interruptedEffects = @($interruptedHistory.Effects | Where-Object SourceRunId -eq $interruptedManifest.RunId)
    Assert-True ($interruptedHistory.Status -eq 'Ambiguous' -and
        @($interruptedHistory.Diagnostics | Where-Object Code -eq 'InterruptedSession').Count -eq 1 -and
        @($interruptedEffects | Where-Object LifecycleStatus -eq 'Interrupted').Count -eq 1 -and
        @($afterInterruptedMutation.StatusWrites | Where-Object { $_.Level -eq 'Warning' -and $_.Message -match 'history is Ambiguous' }).Count -gt 0) `
        'an open mutation from an interrupted session remains linked with an explicit interrupted lifecycle status and diagnostic'

    $tamperedOriginal = [IO.File]::ReadAllText($secondRun.ManifestPath)
    try {
        $tamperedManifest = $tamperedOriginal | ConvertFrom-Json
        $tamperedManifest.OwnershipHistory.Runs[0].SourceManifestRelativePath = 'tampered/run-manifest.json'
        $tamperedManifest.OwnershipHistory.SHA256 = & $Module {
            param($History)
            Get-LocalGpoOwnershipHistoryDocumentHash -History $History
        } $tamperedManifest.OwnershipHistory
        [IO.File]::WriteAllText($secondRun.ManifestPath, (ConvertTo-Json -InputObject $tamperedManifest -Depth 30) + [Environment]::NewLine)
        Assert-Throws {
            & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $secondRun.ManifestPath
        } 'malformed predecessor run identity' 'a tampered predecessor link is rejected even when its document checksum is recomputed'
    } finally {
        [IO.File]::WriteAllText($secondRun.ManifestPath, $tamperedOriginal)
    }

    $legacyOriginal = [IO.File]::ReadAllText($partialObserverRun.ManifestPath)
    try {
        $legacyManifest = $legacyOriginal | ConvertFrom-Json
        $legacyManifest.PSObject.Properties.Remove('OwnershipHistory')
        [IO.File]::WriteAllText($partialObserverRun.ManifestPath, (ConvertTo-Json -InputObject $legacyManifest -Depth 30) + [Environment]::NewLine)
        $missingHistory = & $Module { param([string]$Path) Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path } $partialObserverRun.ManifestPath
        Assert-True ($missingHistory.Status -eq 'Missing' -and $missingHistory.Diagnostics[0].Code -eq 'LegacyManifest') `
            'a pre-history manifest remains readable and explicitly reports that predecessor links are unavailable'
    } finally {
        [IO.File]::WriteAllText($partialObserverRun.ManifestPath, $legacyOriginal)
    }

    $nameOnlyResource = & $Module {
        $intent = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'FirewallRule'; Identity = 'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8443'; Store = 'localhost'; ResourceName = 'LocalGpoHardening-Allow-TCP-8443'; ResourceInstanceId = '' }
            IntendedState = [pscustomobject]@{}
        }
        Get-LocalGpoOwnershipHistoryResourceIdentity -MutationIntent $intent
    }
    $instanceBoundResource = & $Module {
        $intent = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'FirewallRule'; Identity = 'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8443'; Store = 'localhost'; ResourceName = 'LocalGpoHardening-Allow-TCP-8443'; ResourceInstanceId = 'firewall-instance-8443' }
            IntendedState = [pscustomobject]@{}
        }
        Get-LocalGpoOwnershipHistoryResourceIdentity -MutationIntent $intent
    }
    Assert-True ([string]::IsNullOrWhiteSpace([string]$nameOnlyResource) -and $instanceBoundResource -match 'InstanceID:firewall-instance-8443') `
        'firewall ownership history requires a concrete instance identity and never trusts a generated rule name alone'

    $canonicalResources = & $Module {
        $registryPolicy = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'MachineRegistryPolValue'; Identity = 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1' }
            IntendedState = [pscustomobject]@{}
        }
        $registryDirect = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'MachineRegistryValue'; Identity = 'RegistryValue:HKLM:\system\currentcontrolset\services\lanmanserver\parameters:SMB1' }
            IntendedState = [pscustomobject]@{}
        }
        $serviceDirect = [pscustomobject]@{ Entry = [pscustomobject]@{ Type = 'DirectServiceConfiguration'; Identity = 'Service:WinRM' }; IntendedState = [pscustomobject]@{} }
        $servicePolicy = [pscustomobject]@{ Entry = [pscustomobject]@{ Type = 'SystemServicePolicy'; Identity = 'SystemServicePolicy:winrm' }; IntendedState = [pscustomobject]@{} }
        $membership = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'LocalGroupMembership'; Identity = 'LocalGroupMembership:s-1-5-32:s-1-5-21-100-200-300-1001' }
            IntendedState = [pscustomobject]@{ GroupSid = 's-1-5-32'; PrincipalSid = 's-1-5-21-100-200-300-1001' }
        }
        $adapterBinding = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'NetworkAdapterBinding'; Identity = 'NetworkAdapterBinding:eeeeeeee-0000-0000-0000-000000000001:ms_tcpip6' }
            IntendedState = [pscustomobject]@{ AdapterIdentity = 'eeeeeeee-0000-0000-0000-000000000001' }
        }
        $netbios = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'Configuration'; Identity = 'NetworkAdapter:EEEEEEEE-0000-0000-0000-000000000001:NetBIOS:TcpipNetbiosOptions' }
            IntendedState = [pscustomobject]@{ AdapterIdentity = 'eeeeeeee-0000-0000-0000-000000000001'; Setting = 'NetBIOS' }
        }
        $firewallRule = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'FirewallRule'; Identity = 'FirewallRule:localhost:Allow-8443'; Store = 'localhost'; ResourceName = 'Allow-8443'; ResourceInstanceId = 'original-instance' }
            IntendedState = [pscustomobject]@{}
        }
        $firewallCollection = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'FirewallRule'; Identity = 'FirewallRule:localhost:Allow-8443'; Store = 'localhost'; ResourceName = 'Allow-8443'; ResourceInstanceId = '' }
            IntendedState = [pscustomobject]@{}
        }
        $rpc = [pscustomobject]@{
            Entry = [pscustomobject]@{ Type = 'FirewallRpcTransformation'; Identity = 'FirewallRpcTransformation:localhost:RpcSource:source-instance'; Store = 'localhost'; ResourceName = 'RpcSource'; ResourceInstanceId = 'source-instance' }
            IntendedState = [pscustomobject]@{ RpcRuleName = 'Rpc-Allow'; ResidualRuleName = 'Rpc-Residual' }
        }
        $mapping = [pscustomobject]@{
            PolicyStore = 'localhost'; Name = 'Allow-8443'; OriginalInstanceID = 'original-instance'; RecreatedInstanceID = 'recreated-instance'
        }
        return [pscustomobject]@{
            RegistryPolicy = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $registryPolicy)
            RegistryDirect = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $registryDirect)
            ServiceDirect = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $serviceDirect)
            ServicePolicy = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $servicePolicy)
            Membership = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $membership)
            AdapterBinding = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $adapterBinding)
            Netbios = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $netbios)
            FirewallRule = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $firewallRule)
            FirewallCollection = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $firewallCollection)
            Rpc = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $rpc)
            Recreated = @(Add-LocalGpoOwnershipHistoryFirewallMappingResources -ResourceIdentities @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $firewallRule) -Mapping $mapping)
        }
    }
    Assert-True ($canonicalResources.RegistryPolicy.Count -eq 1 -and $canonicalResources.RegistryPolicy[0] -eq $canonicalResources.RegistryDirect[0] -and
        $canonicalResources.ServiceDirect[0] -eq $canonicalResources.ServicePolicy[0] -and
        $canonicalResources.Membership[0] -eq 'LocalGroupMembership:S-1-5-32:S-1-5-21-100-200-300-1001' -and
        $canonicalResources.AdapterBinding[0] -eq 'NetworkAdapterBinding:EEEEEEEE-0000-0000-0000-000000000001:MS_TCPIP6' -and
        $canonicalResources.Netbios[0] -match 'NetworkAdapterNetBIOS:' -and
        @($canonicalResources.FirewallRule | Where-Object { $_ -like 'FirewallRuleCollection:localhost:Allow-8443' }).Count -eq 1 -and
        $canonicalResources.FirewallCollection[0] -eq 'FirewallRuleCollection:localhost:Allow-8443' -and
        @($canonicalResources.Rpc | Where-Object { $_ -eq 'FirewallRuleCollection:localhost:Rpc-Allow' }).Count -eq 1 -and
        @($canonicalResources.Rpc | Where-Object { $_ -eq 'FirewallRuleCollection:localhost:Rpc-Residual' }).Count -eq 1 -and
        @($canonicalResources.Recreated | Where-Object { $_ -eq 'FirewallRule:localhost:Allow-8443:recreated-instance' }).Count -eq 1) `
        'canonical ordering resources merge registry-policy aliases, runtime and stored service effects, firewall collections, RPC outputs, and validated recreated rule instances'

    # Regression: a stored history document hashes to its recorded value (hash normalization is stable).
    $fixturePath = Join-Path $PSScriptRoot 'fixtures/ownership-history-1.1.0.json'
    $fixtureHistory = Get-Content -LiteralPath $fixturePath -Raw | ConvertFrom-Json
    $fixtureHash = & $Module { param($History) Get-LocalGpoOwnershipHistoryDocumentHash -History $History } $fixtureHistory
    Assert-True ($fixtureHash -ceq '0DAAF67D981D6B4153B6147914BAD2908B3224D9494CA891069C2BFCEAB212A8' -and
        $fixtureHash -ceq [string]$fixtureHistory.SHA256) 'a stored ownership-history fixture hashes to its recorded SHA-256 unchanged'

    # Regression: sibling validation work grows linearly with the number of sibling runs.
    $countingOriginals = & $Module {
        $script:HistoryValidationCounts = @{ Manifest = 0; Journal = 0 }
        $script:LocalGpoValidatedCandidateCache = @{}
        $originals = @{
            Manifest = (Get-Command Assert-LocalGpoBackupManifestReady -CommandType Function).ScriptBlock
            Journal = (Get-Command Assert-LocalGpoOwnershipJournalState -CommandType Function).ScriptBlock
        }
        $script:HistoryCountingOriginals = $originals
        Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value {
            $script:HistoryValidationCounts.Manifest++
            & $script:HistoryCountingOriginals.Manifest @args
        }
        Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value {
            $script:HistoryValidationCounts.Journal++
            & $script:HistoryCountingOriginals.Journal @args
        }
        $originals
    }
    try {
        $measured = @{}
        foreach ($runTotal in @(3, 6)) {
            & $Module { $script:HistoryValidationCounts.Manifest = 0; $script:HistoryValidationCounts.Journal = 0; $script:LocalGpoValidatedCandidateCache = @{} }
            $linearRoot = Join-Path $TemporaryRoot ('ownership-history-linear-' + $runTotal)
            for ($runIndex = 1; $runIndex -le $runTotal; $runIndex++) {
                Set-NetworkProtocolScenario -Adapters @($adapter) -Bindings @{ $networkIdentity = $true } -Configurations @($configuration)
                $null = Invoke-DirectNetworkProtocolScenario -Name ('linear-run-' + $runIndex) -RecoveryRoot $linearRoot
            }
            $measured[$runTotal] = & $Module { [pscustomobject]@{ Manifest = [int]$script:HistoryValidationCounts.Manifest; Journal = [int]$script:HistoryValidationCounts.Journal } }
        }
        # Quadratic revalidation would make 6 runs cost ~4x (15 vs 3 sibling validations); linear is ~2x.
        Assert-True ($measured[3].Manifest -gt 0 -and $measured[6].Manifest -le (2 * $measured[3].Manifest + 2)) `
            "manifest readiness validation grows linearly with sibling runs (3 runs: $($measured[3].Manifest), 6 runs: $($measured[6].Manifest))"
        Assert-True ($measured[3].Journal -gt 0 -and $measured[6].Journal -le (2 * $measured[3].Journal + 2)) `
            "journal-state validation grows linearly with sibling runs (3 runs: $($measured[3].Journal), 6 runs: $($measured[6].Journal))"
    } finally {
        & $Module {
            param($Originals)
            Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value $Originals.Manifest
            Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value $Originals.Journal
            Remove-Variable -Name HistoryValidationCounts, HistoryCountingOriginals -Scope Script -ErrorAction SilentlyContinue
            $script:LocalGpoValidatedCandidateCache = @{}
        } $countingOriginals
    }

    # Regression: a cache hit still re-hashes manifest-listed artifacts, so an artifact-only edit is detected.
    $lookupOutcome = {
        & $Module {
            param([string]$Path)
            try {
                $result = Get-LocalGpoValidatedOwnershipHistory -ManifestPath $Path
                'OK|' + [string]$result.Status + '|' + ((@($result.Diagnostics | ForEach-Object { [string]$_.Code + ':' + [string]$_.Message }) + @($result.UnresolvedReasons | ForEach-Object { [string]$_ })) -join ';')
            } catch { 'THROW|' + $_.Exception.Message }
        } $secondRun.ManifestPath
    }
    $cacheArtifact = @($firstRun.Manifest.Artifacts | Where-Object { $_.Required -and $_.Status -eq 'Captured' } | Select-Object -First 1)[0]
    $cacheArtifactPath = Join-Path $firstRun.Manifest.BackupPath $cacheArtifact.RelativePath
    $cacheArtifactBytes = [IO.File]::ReadAllBytes($cacheArtifactPath)
    $cacheHitOriginals = $null
    try {
        & $Module { $script:LocalGpoValidatedCandidateCache = @{} }
        $cleanOutcome = & $lookupOutcome
        $cacheHitOriginals = & $Module {
            $script:CacheHitManifestCalls = 0
            $original = (Get-Command Assert-LocalGpoBackupManifestReady -CommandType Function).ScriptBlock
            $script:CacheHitOriginalManifest = $original
            Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value {
                $script:CacheHitManifestCalls++
                & $script:CacheHitOriginalManifest @args
            }
            $original
        }
        $untouchedOutcome = & $lookupOutcome
        $untouchedCalls = & $Module { [int]$script:CacheHitManifestCalls }
        Assert-True ($cleanOutcome -ceq $untouchedOutcome -and $untouchedCalls -eq 0) 'an untouched second sibling lookup is still a cache hit with no full manifest assertion'
        & $Module { Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value $script:CacheHitOriginalManifest }

        $flipped = [byte[]]$cacheArtifactBytes.Clone()
        $flipped[0] = [byte]($flipped[0] -bxor 0x01)
        [IO.File]::WriteAllBytes($cacheArtifactPath, $flipped)
        $cachedTamperOutcome = & $lookupOutcome
        & $Module { $script:LocalGpoValidatedCandidateCache = @{} }
        $uncachedTamperOutcome = & $lookupOutcome
        Assert-True ($uncachedTamperOutcome -ne $cleanOutcome -and $uncachedTamperOutcome -match 'SHA-256 validation') 'an uncached lookup reports the artifact tamper'
        Assert-True ($cachedTamperOutcome -ceq $uncachedTamperOutcome) 'an artifact-only edit after a cached validation is detected with the uncached diagnostic'
    } finally {
        [IO.File]::WriteAllBytes($cacheArtifactPath, $cacheArtifactBytes)
        & $Module {
            if ($null -ne $script:CacheHitOriginalManifest) { Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value $script:CacheHitOriginalManifest }
            Remove-Variable -Name CacheHitManifestCalls, CacheHitOriginalManifest -Scope Script -ErrorAction SilentlyContinue
            $script:LocalGpoValidatedCandidateCache = @{}
        }
    }

    & $Module {
        param($OriginalWriter)
        Set-Item -Path Function:script:Write-Status -Value $OriginalWriter
    } $historyOriginalStatusWriter
    Write-Output 'PASS: linked ownership history across repeated sessions, scope isolation, interrupted preparation and mutations, tamper rejection, lifecycle state resolution, legacy manifests, and immutable earlier evidence'
}
