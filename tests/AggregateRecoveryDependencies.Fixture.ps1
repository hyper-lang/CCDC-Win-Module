#Requires -Version 5.1

function New-AggregateMembershipEffect {
    param(
        [Parameter(Mandatory = $true)][string]$MutationId,
        [Parameter(Mandatory = $true)][int]$Sequence,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$PrincipalSid,
        [Parameter(Mandatory = $true)][bool]$BeforePresent,
        [Parameter(Mandatory = $true)][bool]$AfterPresent
    )

    $before = [pscustomobject]@{ GroupSid = $GroupSid; PrincipalSid = $PrincipalSid; Present = $BeforePresent }
    $desired = [pscustomobject]@{ GroupSid = $GroupSid; PrincipalSid = $PrincipalSid; Present = $AfterPresent }
    $intended = [ordered]@{
        GroupSid = $GroupSid; PrincipalSid = $PrincipalSid
        ImmediatePriorMembership = $before
    }
    if ($AfterPresent) { $intended.IntendedAddition = $desired }
    else { $intended.IntendedRemoval = $desired }
    return [pscustomobject]@{
        EffectId = 'Mutation:' + $MutationId; Kind = 'Mutation'; MutationId = $MutationId
        OperationId = 'dependency-operation-' + $MutationId; OperationName = 'Aggregate dependency fixture'
        EntryId = 'Membership.' + $MutationId; Type = 'LocalGroupMembership'; Sequence = $Sequence
        OwnershipStatus = 'Recorded'
        Intent = [pscustomobject]@{
            MutationId = $MutationId; Sequence = $Sequence; OperationId = 'dependency-operation-' + $MutationId
            OperationName = 'Aggregate dependency fixture'
            Entry = [pscustomobject]@{
                EntryId = 'Membership.' + $MutationId; Type = 'LocalGroupMembership'; Store = 'LocalSAM'
                Identity = "LocalGroup:${GroupSid}:Members"
            }
            IntendedState = [pscustomobject]$intended
        }
        Terminal = [pscustomobject]@{
            Event = 'MutationCompleted'
            ObservedState = [pscustomobject]@{
                GroupSid = $GroupSid; PrincipalSid = $PrincipalSid; MembershipPresent = $AfterPresent
            }
        }
    }
}

function New-AggregateMembershipRecoveryHandler {
    param($State)

    $plan = {
        param($Context, $Effect)
        $id = [string]$Effect.MutationId
        $State.Events.Add("$id|Plan")
        if ($State.PlanOutcomes.ContainsKey($id)) { return $State.PlanOutcomes[$id] }
        $resource = $Effect.DependencyEvidence
        $present = [bool]$State.Membership[$resource.ResourceKey]
        if ($present -eq [bool]$resource.AfterState.Present) {
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'The current membership matches this effect terminal state.' }
        }
        if ($present -eq [bool]$resource.BeforeState.Present) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The current membership matches this effect immediate prior state.' }
        }
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'The current membership diverges from this effect state.' }
    }.GetNewClosure()
    $resourceState = {
        param($Context, $Effect)
        $resource = $Effect.DependencyEvidence
        $groupSid = [string]$resource.BeforeState.GroupSid
        $principalSid = [string]$resource.BeforeState.PrincipalSid
        if ([string]$State.ExternalEditResourceKey -ceq [string]$resource.ResourceKey) {
            $principalSid = 'S-1-5-21-999-888-777-6666'
        }
        return [pscustomobject]@{
            ResourceType = 'LocalGroupMembership'; GroupSid = $groupSid
            PrincipalSid = $principalSid; Present = [bool]$State.Membership[$resource.ResourceKey]
        }
    }.GetNewClosure()
    $dispatch = {
        param($phaseName, $Context, $Effect)
        $id = [string]$Effect.MutationId
        $State.Events.Add("$id|$phaseName")
        if ($phaseName -eq 'RestoreLiveState') {
            $resource = $Effect.DependencyEvidence
            $State.Membership[[string]$resource.ResourceKey] = [bool]$resource.BeforeState.Present
            if ($State.ExternalEditAfterMutationId -ceq $id) {
                $State.ExternalEditResourceKey = [string]$resource.ResourceKey
            }
            if ($State.FailLiveMutationIds.Contains($id)) {
                return [pscustomobject]@{ Status = 'Partial'; Reason = 'Simulated membership restore failure after applying its immediate prior state.' }
            }
        }
        if ($phaseName -eq 'Verify') {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'The composed membership target was verified.' }
        }
        return [pscustomobject]@{ Status = 'Completed'; Reason = "$phaseName completed for $id." }
    }.GetNewClosure()
    $definitions = { param($Context, $Effect) & $dispatch 'RestoreStoredDefinitions' $Context $Effect }.GetNewClosure()
    $refresh = { param($Context, $Effect) & $dispatch 'RefreshPolicy' $Context $Effect }.GetNewClosure()
    $live = { param($Context, $Effect) & $dispatch 'RestoreLiveState' $Context $Effect }.GetNewClosure()
    $verify = { param($Context, $Effect) & $dispatch 'Verify' $Context $Effect }.GetNewClosure()
    return [pscustomobject]@{
        Type = 'LocalGroupMembership'; Plan = $plan; GetResourceState = $resourceState
        RestoreStoredDefinitions = $definitions; RefreshPolicy = $refresh; RestoreLiveState = $live; Verify = $verify
    }
}

function Invoke-AggregateMembershipFixture {
    param($State, [switch]$WhatIf)

    $State.OwnershipState = [pscustomobject]@{
        Mutations = @{}; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @()
    }
    foreach ($effect in @($State.InputEffects)) {
        $State.OwnershipState.Mutations[[string]$effect.MutationId] = [pscustomobject]@{
            Intent = $effect.Intent; Terminal = $effect.Terminal
        }
    }
    if ($null -eq $State.Manifest) {
        $State.Manifest = [pscustomobject]@{
            BackupPath = $temporaryRoot; RunId = 'dependency fixture run'
            Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
        }
    }
    $membershipHandler = New-AggregateMembershipRecoveryHandler -State $State
    return & $module {
        param($TestState, $RunWhatIf, $MembershipHandler)
        $originalHostCheck = (Get-Command Test-LocalGpoRegistryRecoveryWindowsHost -CommandType Function).ScriptBlock
        $originalManifestCheck = (Get-Command Assert-LocalGpoRegistryPolicyRecoveryManifest -CommandType Function).ScriptBlock
        $originalMembershipHandler = $script:LocalGpoRecoveryHandlers['LocalGroupMembership']
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        $manifestCheck = { param($ManifestPath, $LGPOPath) return [pscustomobject]@{ Manifest = $TestState.Manifest; JournalState = $TestState.OwnershipState } }
        Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $manifestCheck
        Register-LocalGpoRecoveryHandler -Type LocalGroupMembership `
            -Plan $MembershipHandler.Plan -RestoreStoredDefinitions $MembershipHandler.RestoreStoredDefinitions `
            -RefreshPolicy $MembershipHandler.RefreshPolicy -RestoreLiveState $MembershipHandler.RestoreLiveState `
            -Verify $MembershipHandler.Verify -GetResourceState $MembershipHandler.GetResourceState
        try {
            $arguments = @{ ManifestPath = 'synthetic-run-manifest.json'; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value $originalHostCheck
            Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $originalManifestCheck
            if ($null -eq $originalMembershipHandler) { $null = $script:LocalGpoRecoveryHandlers.Remove('LocalGroupMembership') }
            else { $script:LocalGpoRecoveryHandlers['LocalGroupMembership'] = $originalMembershipHandler }
        }
    } $State ([bool]$WhatIf) $membershipHandler
}

function New-AggregateMembershipState {
    param([object[]]$Effects)
    return @{
        InputEffects = @($Effects); Membership = @{}; ExternalEditResourceKey = $null
        ExternalEditAfterMutationId = $null; FailLiveMutationIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        PlanOutcomes = @{}; Events = (New-Object 'System.Collections.Generic.List[string]'); Manifest = $null
    }
}

function Set-AggregateMembershipCurrent {
    param($State, [string]$GroupSid, [string]$PrincipalSid, [bool]$Present)
    $resourceKey = "LocalGroupMembership:${GroupSid}:$($PrincipalSid.ToUpperInvariant())"
    $State.Membership[$resourceKey] = $Present
}

function Add-ProductionMembershipArtifact {
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value,
        [Parameter(Mandatory = $true)][string]$RelativePath
    )

    $path = Join-Path $Manifest.BackupPath $RelativePath
    $parent = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $Value -Depth 20), (New-Object System.Text.UTF8Encoding($false)))
    $metadata = Get-Item -LiteralPath $path -ErrorAction Stop
    $artifact = [pscustomobject]@{
        Name = $Name; Kind = 'Inventory'; Required = $true; Status = 'Captured'
        RelativePath = $RelativePath.Replace('\', '/'); Length = [long]$metadata.Length
        SHA256 = [string](Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        LastWriteUtc = [IO.File]::GetLastWriteTimeUtc($path).ToString('o')
    }
    $Manifest.Artifacts = @($Manifest.Artifacts) + @($artifact)
    return $artifact
}

function New-ProductionMembershipRecoveryFixture {
    param([object[]]$PreparedAdministratorsMembers = @(), [object[]]$PreparedRdpMembers = @())

    $backupRoot = Join-Path $temporaryRoot ('production-membership-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    $manifest = [pscustomobject]@{
        SchemaVersion = '1.6.0'; BackupPath = $backupRoot; RunId = [guid]::NewGuid().ToString('D')
        Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
        Artifacts = @(); Selection = [pscustomobject]@{
            SelectedOperations = @('Remove Admin Users', 'Remove RDP Users', 'Add Competition Users')
            ChannelSelections = [pscustomobject]@{ RDP = 'TeardownSelected'; WinRM = 'Preserved' }
            FirewallChangesSelected = $false
        }
    }
    $groups = @(
        [pscustomobject]@{
            Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null; Status = 'Captured'
            MemberCount = $PreparedAdministratorsMembers.Count; Members = @($PreparedAdministratorsMembers); Reason = $null
        },
        [pscustomobject]@{
            Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP'; Status = 'Captured'
            MemberCount = $PreparedRdpMembers.Count; Members = @($PreparedRdpMembers); Reason = $null
        }
    )
    $membershipInventory = [pscustomobject]@{
        SchemaVersion = '1.0.0'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Groups = $groups
    }
    $null = Add-ProductionMembershipArtifact -Manifest $manifest -Name 'MembershipInventory' `
        -Value $membershipInventory -RelativePath 'Inventories/group-memberships.json'

    return [pscustomobject]@{
        Manifest = $manifest
        State = @{
            Membership = @{}; GroupNames = @{
                'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-555' = 'Remote Desktop Users'
            }
            MissingGroupSids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            MissingPrincipalSids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            AccountPresent = $true; AccountSid = 'S-1-5-21-100-200-300-1101'
            Events = (New-Object 'System.Collections.Generic.List[string]')
            FailAfterWrite = $false; ExternalFlipAfterWrite = $false; InterruptAfterWrite = $false
        }
        Mutations = @{}; Effects = (New-Object 'System.Collections.Generic.List[object]'); NextSequence = 1
    }
}

function New-ProductionMembershipMemberRecord {
    param([string]$Sid, [string]$Name)
    return [pscustomobject]@{ Name = $Name; SID = $Sid; ObjectClass = 'User'; PrincipalSource = 'Local' }
}

function Add-ProductionCCDCAccountReadinessMutations {
    param(
        [Parameter(Mandatory = $true)]$Fixture,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][int]$StartingSequence
    )

    $accountSid = [string]$Fixture.State.AccountSid
    $ensureId = 'production-ccdc-ensure-' + [guid]::NewGuid().ToString('N')
    $passwordId = 'production-ccdc-password-' + [guid]::NewGuid().ToString('N')
    $ensure = [pscustomobject]@{
        MutationId = $ensureId; Sequence = $StartingSequence; OperationId = $OperationId; OperationName = 'Add Competition Users'
        Entry = [pscustomobject]@{ EntryId = 'CCDC.ccdcuser1.Ensure'; Type = 'LocalAccountCreation'; Identity = 'LocalAccount:ccdcuser1:EnsurePresent'; Store = 'LocalSAM' }
        IntendedState = [pscustomobject]@{ AccountName = 'ccdcuser1'; AccountPresentBefore = $true; AccountSidBefore = $accountSid }
    }
    $password = [pscustomobject]@{
        MutationId = $passwordId; Sequence = ($StartingSequence + 1); OperationId = $OperationId; OperationName = 'Add Competition Users'
        Entry = [pscustomobject]@{ EntryId = 'CCDC.ccdcuser1.Password'; Type = 'AccountPassword'; Identity = 'LocalAccount:ccdcuser1:Password'; Store = 'SAM' }
        IntendedState = [pscustomobject]@{ AccountName = 'ccdcuser1'; AccountSid = $accountSid }
    }
    foreach ($record in @(
        [pscustomobject]@{ Intent = $ensure; Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = [pscustomobject]@{ AccountPresent = $true; AccountSid = $accountSid; Outcome = 'AlreadyPresent' } } },
        [pscustomobject]@{ Intent = $password; Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = [pscustomobject]@{ AccountSid = $accountSid; Outcome = 'Changed' } } }
    )) {
        $Fixture.Mutations[[string]$record.Intent.MutationId] = $record
        $Fixture.Effects.Add([pscustomobject]@{
            EffectId = 'Mutation:' + [string]$record.Intent.MutationId; Kind = 'Mutation'
            MutationId = [string]$record.Intent.MutationId; OperationId = $OperationId
            OperationName = [string]$record.Intent.OperationName; EntryId = [string]$record.Intent.Entry.EntryId
            Type = [string]$record.Intent.Entry.Type; Sequence = [int]$record.Intent.Sequence
            OwnershipStatus = 'Recorded'; OwnershipEvent = 'MutationCompleted'; Intent = $record.Intent; Terminal = $record.Terminal
        })
    }
    $Fixture.NextSequence += 2
}

function Add-ProductionMembershipRecoveryEffect {
    param(
        [Parameter(Mandatory = $true)]$Fixture,
        [Parameter(Mandatory = $true)][ValidateSet('Remove Admin Users', 'Remove RDP Users', 'Add Competition Users')][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$PrincipalSid,
        [Parameter(Mandatory = $true)][bool]$BeforePresent,
        [Parameter(Mandatory = $true)][bool]$AfterPresent,
        [Parameter(Mandatory = $true)][string]$MemberName,
        [string]$Outcome,
        [string]$TerminalEvent = 'MutationCompleted'
    )

    $groupSid = if ($OperationName -eq 'Remove RDP Users') { 'S-1-5-32-555' } else { 'S-1-5-32-544' }
    $entryId = switch ($OperationName) {
        'Remove Admin Users' { 'Administrators.Membership' }
        'Remove RDP Users' { 'RemoteDesktopUsers.Membership' }
        'Add Competition Users' { 'CCDC.ccdcuser1.Administrators' }
    }
    $operationId = [guid]::NewGuid().ToString('N')
    if ($OperationName -eq 'Add Competition Users') {
        Add-ProductionCCDCAccountReadinessMutations -Fixture $Fixture -OperationId $operationId -StartingSequence $Fixture.NextSequence
    }
    $stageArtifactName = ''
    if ($OperationName -in @('Remove Admin Users', 'Remove RDP Users')) {
        $memberRecord = New-ProductionMembershipMemberRecord -Sid $PrincipalSid -Name $MemberName
        $stageInventory = [pscustomobject]@{
            SchemaVersion = '1.0.0'; Status = 'Captured'; OperationId = $operationId
            OperationName = $OperationName; CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Group = [pscustomobject]@{
                Name = [string]$Fixture.State.GroupNames[$groupSid]; SID = $groupSid; Status = 'Captured'
                MemberCount = 1; Members = @($memberRecord); Reason = $null
            }
        }
        $stageArtifactName = 'MembershipStageInventory:' + $operationId
        $relative = 'Inventories/membership-stages/' + $operationId + '.json'
        $null = Add-ProductionMembershipArtifact -Manifest $Fixture.Manifest -Name $stageArtifactName `
            -Value $stageInventory -RelativePath $relative
    }

    $definition = @(& $module {
        param($Operation, $Manifest, $Entry)
        @(Get-LocalGpoOperationMutationDefinitions -OperationName $Operation -Manifest $Manifest | Where-Object EntryId -ceq $Entry)
    } $OperationName $Fixture.Manifest $entryId)
    if ($definition.Count -ne 1) {
        $availableDefinitions = @(& $module {
            param($Operation, $Manifest)
            @(Get-LocalGpoOperationMutationDefinitions -OperationName $Operation -Manifest $Manifest | ForEach-Object { [string]$_.EntryId })
        } $OperationName $Fixture.Manifest)
        throw "Test fixture could not find one exact '$entryId' mutation definition for '$OperationName' (sequence=$($Fixture.NextSequence); available=$($availableDefinitions -join ','))."
    }
    $referenceArguments = @{ Manifest = $Fixture.Manifest; Definition = $definition[0] }
    if ($OperationName -ne 'Add Competition Users') {
        $referenceArguments.MembershipStageArtifactName = $stageArtifactName
        $referenceArguments.OperationId = $operationId
        $referenceArguments.OperationName = $OperationName
        $referenceArguments.GroupSid = $groupSid
    }
    $references = @(& $module {
        param($Arguments)
        @(Get-LocalGpoMutationPriorStateReferences @Arguments)
    } $referenceArguments)

    $mutationId = [guid]::NewGuid().ToString('N')
    $priorName = $MemberName
    $immediate = [pscustomobject]@{
        GroupSid = $groupSid; PrincipalSid = $PrincipalSid; Present = $BeforePresent
        Name = $priorName; ObjectClass = 'User'; PrincipalSource = 'Local'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $intended = [ordered]@{
        GroupSid = $groupSid; PrincipalSid = $PrincipalSid; ImmediatePriorMembership = $immediate
    }
    if ($OperationName -eq 'Add Competition Users') {
        $intended.Action = 'Add'; $intended.AccountName = 'ccdcuser1'
        $intended.IntendedAddition = [pscustomobject]@{ GroupSid = $groupSid; PrincipalSid = $PrincipalSid; Present = $true }
        if ([string]::IsNullOrWhiteSpace($Outcome)) { $Outcome = if ($BeforePresent) { 'AlreadyPresent' } else { 'Added' } }
    } else {
        $intended.StageInventoryArtifactName = $stageArtifactName
        $intended.IntendedRemoval = [pscustomobject]@{ GroupSid = $groupSid; PrincipalSid = $PrincipalSid; Present = $false }
        if ([string]::IsNullOrWhiteSpace($Outcome)) { $Outcome = 'Removed' }
    }
    $entry = [pscustomobject]@{
        SchemaVersion = [string]$definition[0].SchemaVersion; EntryId = $entryId; Identity = [string]$definition[0].Identity
        Type = [string]$definition[0].Type; Store = [string]$definition[0].Store
        ResourceName = [string]$definition[0].ResourceName; ResourceInstanceId = [string]$definition[0].ResourceInstanceId
    }
    $intent = [pscustomobject]@{
        MutationId = $mutationId; MutationSchemaVersion = '1.0.0'; Sequence = [int]$Fixture.NextSequence
        OperationId = $operationId; OperationName = $OperationName; Entry = $entry
        IntendedState = [pscustomobject]$intended; ImmediatePriorState = $null
        PriorStateReferences = $references
    }
    $observed = [pscustomobject]@{
        GroupSid = $groupSid; PrincipalSid = $PrincipalSid
        MembershipPresent = $AfterPresent; Outcome = $Outcome; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = $observed }
    $effect = [pscustomobject]@{
        EffectId = 'Mutation:' + $mutationId; Kind = 'Mutation'; MutationId = $mutationId
        OperationId = $operationId; OperationName = $OperationName; EntryId = $entryId
        Type = 'LocalGroupMembership'; Sequence = [int]$Fixture.NextSequence; OwnershipStatus = if ($TerminalEvent -eq 'MutationCompleted') { 'Recorded' } else { 'ReviewRequired' }
        OwnershipEvent = $TerminalEvent; Intent = $intent; Terminal = $terminal
    }
    $Fixture.Mutations[$mutationId] = [pscustomobject]@{ Intent = $intent; Terminal = $terminal }
    $Fixture.Effects.Add($effect)
    $Fixture.NextSequence++
    return $effect
}

function Invoke-ProductionMembershipRecoveryFixture {
    param([Parameter(Mandatory = $true)]$Fixture, [switch]$WhatIf)

    $ownershipState = [pscustomobject]@{
        Mutations = $Fixture.Mutations; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @()
    }
    return & $module {
        param($TestFixture, $JournalState, $RunWhatIf)
        $functionNames = @(
            'Test-LocalGpoRegistryRecoveryWindowsHost', 'Assert-LocalGpoRegistryPolicyRecoveryManifest',
            'Get-LocalGpoMembershipRecoveryResourceState', 'Add-LocalGroupMember', 'Remove-LocalGroupMember',
            'Get-LocalGpoCCDCAccountByName', 'Write-LocalGpoAggregateRecoveryProgress'
        )
        $originals = @{}
        foreach ($name in $functionNames) {
            $command = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
            $originals[$name] = if ($null -eq $command) { $null } else { $command.ScriptBlock }
        }
        $membershipManifestForMock = $TestFixture.Manifest
        $membershipStateForMock = $TestFixture.State
        $membershipJournalForMock = $JournalState
        $originalProgressForMock = $originals['Write-LocalGpoAggregateRecoveryProgress']
        Set-Item Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value {
            param($ManifestPath, $LGPOPath)
            return [pscustomobject]@{ Manifest = $membershipManifestForMock; JournalState = $membershipJournalForMock }
        }.GetNewClosure()
        Set-Item Function:script:Get-LocalGpoMembershipRecoveryResourceState -Value {
            param([string]$GroupSid, [string]$PrincipalSid)
            $state = $membershipStateForMock
            if ($state.MissingGroupSids.Contains($GroupSid)) { throw "simulated missing group $GroupSid" }
            if ($state.MissingPrincipalSids.Contains($PrincipalSid)) { throw "simulated missing principal $PrincipalSid" }
            $key = "LocalGroupMembership:${GroupSid}:$($PrincipalSid.ToUpperInvariant())"
            return [pscustomobject]@{
                ResourceType = 'LocalGroupMembership'; GroupSid = $GroupSid; PrincipalSid = $PrincipalSid.ToUpperInvariant()
                Present = [bool]$state.Membership[$key]; GroupName = [string]$state.GroupNames[$GroupSid]
            }
        }.GetNewClosure()
        Set-Item Function:script:Get-LocalGpoCCDCAccountByName -Value {
            param([string]$AccountName)
            $state = $membershipStateForMock
            if (-not $state.AccountPresent -or -not [string]::Equals($AccountName, 'ccdcuser1', [StringComparison]::OrdinalIgnoreCase)) { return $null }
            return [pscustomobject]@{ Name = 'MACHINE\ccdcuser1'; SID = $state.AccountSid }
        }.GetNewClosure()
        Set-Item Function:script:Add-LocalGroupMember -Value {
            [CmdletBinding()]
            param([string]$Group, [object]$Member)
            $state = $membershipStateForMock
            $sid = if ($null -ne $Member.PSObject.Properties['Value']) { [string]$Member.Value } else { [string]$Member }
            $groupSid = @($state.GroupNames.Keys | Where-Object { [string]$state.GroupNames[$_] -ceq $Group })[0]
            $key = "LocalGroupMembership:${groupSid}:$($sid.ToUpperInvariant())"
            $state.Membership[$key] = $true
            $state.Events.Add("Add:$key")
            if ($state.ExternalFlipAfterWrite) { $state.Membership[$key] = $false; $state.ExternalFlipAfterWrite = $false }
            if ($state.FailAfterWrite) { $state.FailAfterWrite = $false; throw 'simulated partial membership write' }
        }.GetNewClosure()
        Set-Item Function:script:Remove-LocalGroupMember -Value {
            [CmdletBinding()]
            param([string]$Group, [object]$Member, [switch]$Confirm)
            $state = $membershipStateForMock
            $sid = if ($null -ne $Member.PSObject.Properties['Value']) { [string]$Member.Value } else { [string]$Member }
            $groupSid = @($state.GroupNames.Keys | Where-Object { [string]$state.GroupNames[$_] -ceq $Group })[0]
            $key = "LocalGroupMembership:${groupSid}:$($sid.ToUpperInvariant())"
            $state.Membership[$key] = $false
            $state.Events.Add("Remove:$key")
            if ($state.ExternalFlipAfterWrite) { $state.Membership[$key] = $true; $state.ExternalFlipAfterWrite = $false }
            if ($state.FailAfterWrite) { $state.FailAfterWrite = $false; throw 'simulated partial membership write' }
        }.GetNewClosure()
        Set-Item Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $state = $membershipStateForMock
            if ($state.InterruptAfterWrite -and $state.Events.Count -gt 0) {
                $state.InterruptAfterWrite = $false
                throw 'simulated interruption after membership changed and before phase completion was persisted'
            }
            & $originalProgressForMock -Manifest $Manifest -Payload $Payload
        }.GetNewClosure()
        try {
            $arguments = @{
                ManifestPath = (Join-Path $TestFixture.Manifest.BackupPath 'manifest.json')
                LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false
            }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            foreach ($name in $functionNames) {
                if ($null -eq $originals[$name]) { Remove-Item -Path ('Function:script:' + $name) -ErrorAction SilentlyContinue }
                else { Set-Item -Path ('Function:script:' + $name) -Value $originals[$name] }
            }
        }
    } $Fixture $ownershipState ([bool]$WhatIf)
}

function New-ProductionNetworkProtocolRecoveryFixture {
    param([bool]$PreparedIPv6Enabled = $true, [int]$PreparedNetbiosOptions = 0)

    $backupRoot = Join-Path $temporaryRoot ('production-network-protocol-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    $adapterIdentity = ([guid]::NewGuid().ToString('D')).ToUpperInvariant()
    $unrelatedIdentity = ([guid]::NewGuid().ToString('D')).ToUpperInvariant()
    $manifest = [pscustomobject]@{
        SchemaVersion = '1.6.0'; BackupPath = $backupRoot; RunId = [guid]::NewGuid().ToString('D')
        Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
        Artifacts = @(); Selection = [pscustomobject]@{
            SelectedOperations = @('Disable Unused Network Protocols')
            ChannelSelections = [pscustomobject]@{ RDP = 'Preserved'; WinRM = 'Preserved' }
            FirewallChangesSelected = $false
        }
    }
    $adapters = @(
        [pscustomobject]@{
            AdapterIdentity = $adapterIdentity; Name = 'Ethernet'; InterfaceDescription = 'Fixture Ethernet Adapter'
            InterfaceIndex = 7; Status = 'Up'
            IPv6Binding = [pscustomobject]@{ Status = 'Captured'; ComponentID = 'ms_tcpip6'; Enabled = $PreparedIPv6Enabled; Reason = $null }
        },
        [pscustomobject]@{
            AdapterIdentity = $unrelatedIdentity; Name = 'Unrelated Ethernet'; InterfaceDescription = 'Unrelated Fixture Adapter'
            InterfaceIndex = 8; Status = 'Up'
            IPv6Binding = [pscustomobject]@{ Status = 'Captured'; ComponentID = 'ms_tcpip6'; Enabled = $true; Reason = $null }
        }
    )
    $configurations = @(
        [pscustomobject]@{
            AdapterIdentity = $adapterIdentity; SettingID = $adapterIdentity; Index = 7; Description = 'Fixture Ethernet Adapter'
            IPEnabled = $true; Status = 'Captured'; TcpipNetbiosOptions = $PreparedNetbiosOptions; Reason = $null
        },
        [pscustomobject]@{
            AdapterIdentity = $unrelatedIdentity; SettingID = $unrelatedIdentity; Index = 8; Description = 'Unrelated Fixture Adapter'
            IPEnabled = $true; Status = 'Captured'; TcpipNetbiosOptions = 1; Reason = $null
        }
    )
    $baseline = [pscustomobject]@{
        SchemaVersion = '1.0.0'; Status = 'Captured'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        OperationId = $null; OperationName = $null; Adapters = $adapters
        NetbiosDiscoveryStatus = 'Captured'; NetbiosDiscoveryError = $null; NetbiosConfigurations = $configurations
    }
    $null = Add-ProductionMembershipArtifact -Manifest $manifest -Name 'NetworkProtocolInventory' `
        -Value $baseline -RelativePath 'Inventories/network-protocols.json'

    return [pscustomobject]@{
        Manifest = $manifest; Mutations = @{}; Effects = (New-Object 'System.Collections.Generic.List[object]'); NextSequence = 1
        AdapterIdentity = $adapterIdentity; UnrelatedIdentity = $unrelatedIdentity
        State = @{
            AdapterIdentity = $adapterIdentity; AdapterName = 'Ethernet'; AdapterDescription = 'Fixture Ethernet Adapter'
            AdapterStatus = 'Up'; IPv6Enabled = $PreparedIPv6Enabled
            UnrelatedAdapterIdentity = $unrelatedIdentity; UnrelatedIPv6Enabled = $true
            UnrelatedNetbiosOptions = 1; NetbiosOptions = $PreparedNetbiosOptions
            DuplicateAdapter = $false; DuplicateConfiguration = $false; ReplaceAdapter = $false; ReplaceDescription = $false
            RestoreNetbiosReturnValue = 0
            FailAfterBindingWrite = $false; FailAfterNetbiosWrite = $false; ExternalNetbiosAfterWrite = $null
            InterruptAfterWrite = $false; Events = (New-Object 'System.Collections.Generic.List[string]')
        }
    }
}

function Add-ProductionNetworkProtocolRecoveryEffect {
    param(
        [Parameter(Mandatory = $true)]$Fixture,
        [Parameter(Mandatory = $true)][ValidateSet('IPv6Binding', 'NetBIOS')][string]$Setting,
        [Parameter(Mandatory = $true)]$BeforeValue,
        [Parameter(Mandatory = $true)]$AfterValue,
        [int]$WmiReturnValue = 0,
        [string]$TerminalEvent = 'MutationCompleted'
    )

    $operationId = [guid]::NewGuid().ToString('N')
    $stageAdapters = @(
        [pscustomobject]@{
            AdapterIdentity = $Fixture.AdapterIdentity; Name = $Fixture.State.AdapterName
            InterfaceDescription = $Fixture.State.AdapterDescription; InterfaceIndex = 7; Status = 'Up'
            IPv6Binding = [pscustomobject]@{
                Status = 'Captured'; ComponentID = 'ms_tcpip6'
                Enabled = if ($Setting -eq 'IPv6Binding') { [bool]$BeforeValue } else { [bool]$Fixture.State.IPv6Enabled }
                Reason = $null
            }
        },
        [pscustomobject]@{
            AdapterIdentity = $Fixture.UnrelatedIdentity; Name = 'Unrelated Ethernet'; InterfaceDescription = 'Unrelated Fixture Adapter'
            InterfaceIndex = 8; Status = 'Up'
            IPv6Binding = [pscustomobject]@{ Status = 'Captured'; ComponentID = 'ms_tcpip6'; Enabled = $Fixture.State.UnrelatedIPv6Enabled; Reason = $null }
        }
    )
    $stageConfigurations = @(
        [pscustomobject]@{
            AdapterIdentity = $Fixture.AdapterIdentity; SettingID = $Fixture.AdapterIdentity; Index = 7
            Description = $Fixture.State.AdapterDescription; IPEnabled = $true; Status = 'Captured'
            TcpipNetbiosOptions = if ($Setting -eq 'NetBIOS') { [int]$BeforeValue } else { [int]$Fixture.State.NetbiosOptions }; Reason = $null
        },
        [pscustomobject]@{
            AdapterIdentity = $Fixture.UnrelatedIdentity; SettingID = $Fixture.UnrelatedIdentity; Index = 8
            Description = 'Unrelated Fixture Adapter'; IPEnabled = $true; Status = 'Captured'
            TcpipNetbiosOptions = [int]$Fixture.State.UnrelatedNetbiosOptions; Reason = $null
        }
    )
    $stage = [pscustomobject]@{
        SchemaVersion = '1.0.0'; Status = 'Captured'; CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        OperationId = $operationId; OperationName = 'Disable Unused Network Protocols'
        Adapters = $stageAdapters; NetbiosDiscoveryStatus = 'Captured'; NetbiosDiscoveryError = $null
        NetbiosConfigurations = $stageConfigurations
    }
    $stageName = 'NetworkProtocolStageInventory:' + $operationId
    $stageRelative = 'Inventories/network-protocol-stages/' + $operationId + '.json'
    $null = Add-ProductionMembershipArtifact -Manifest $Fixture.Manifest -Name $stageName -Value $stage -RelativePath $stageRelative
    $entryId = if ($Setting -eq 'IPv6Binding') { 'NetworkAdapter.IPv6.' + $Fixture.AdapterIdentity } else { 'NetworkAdapter.NetBIOS.' + $Fixture.AdapterIdentity }
    $definition = @(& $module {
        param($Manifest, $Stage, $EntryId)
        @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Disable Unused Network Protocols' `
            -Manifest $Manifest -NetworkProtocolStageInventory $Stage | Where-Object { [string]$_.EntryId -ceq $EntryId })
    } $Fixture.Manifest $stage $entryId)
    if ($definition.Count -ne 1) { throw "Test fixture could not build one exact '$Setting' network-protocol mutation definition." }
    $references = @(& $module {
        param($Manifest, $Definition, $OperationId)
        @(Get-LocalGpoMutationPriorStateReferences -Manifest $Manifest -Definition $Definition -NetworkProtocolOperationId $OperationId)
    } $Fixture.Manifest $definition[0] $operationId)
    $mutationId = [guid]::NewGuid().ToString('N')
    $entry = [pscustomobject]@{
        SchemaVersion = [string]$definition[0].SchemaVersion; EntryId = $entryId; Identity = [string]$definition[0].Identity
        Type = [string]$definition[0].Type; Store = [string]$definition[0].Store
        ResourceName = [string]$definition[0].ResourceName; ResourceInstanceId = [string]$definition[0].ResourceInstanceId
    }
    $intended = [pscustomobject]@{
        AdapterIdentity = $Fixture.AdapterIdentity; Setting = $Setting
        Value = if ($Setting -eq 'IPv6Binding') { [bool]$AfterValue } else { [int]$AfterValue }
    }
    $immediate = if ($Setting -eq 'IPv6Binding') {
        [pscustomobject]@{ Status = 'Captured'; AdapterIdentity = $Fixture.AdapterIdentity; Setting = 'IPv6Binding'; AdapterStatus = 'Up'; Value = [bool]$BeforeValue; Reason = $null }
    } else {
        [pscustomobject]@{ Status = 'Captured'; AdapterIdentity = $Fixture.AdapterIdentity; Setting = 'NetBIOS'; IPEnabled = $true; Value = [int]$BeforeValue; Reason = $null }
    }
    $observed = if ($Setting -eq 'IPv6Binding') {
        [pscustomobject]@{ Status = 'Captured'; AdapterIdentity = $Fixture.AdapterIdentity; Setting = 'IPv6Binding'; AdapterStatus = 'Up'; Value = [bool]$AfterValue; Reason = $null }
    } else {
        [pscustomobject]@{
            Status = 'Captured'; AdapterIdentity = $Fixture.AdapterIdentity; Setting = 'NetBIOS'; IPEnabled = $true
            Value = [int]$AfterValue; ReturnValue = $WmiReturnValue; RestartRequired = ($WmiReturnValue -eq 1); Reason = $null
        }
    }
    $intent = [pscustomobject]@{
        MutationId = $mutationId; MutationSchemaVersion = '1.0.0'; Sequence = [int]$Fixture.NextSequence
        OperationId = $operationId; OperationName = 'Disable Unused Network Protocols'; Entry = $entry
        PriorStateReferences = $references; IntendedState = $intended; ImmediatePriorState = $immediate
    }
    $terminal = [pscustomobject]@{ Event = $TerminalEvent; ObservedState = $observed }
    $effect = [pscustomobject]@{
        EffectId = 'Mutation:' + $mutationId; Kind = 'Mutation'; MutationId = $mutationId
        OperationId = $operationId; OperationName = 'Disable Unused Network Protocols'; EntryId = $entryId
        Type = [string]$definition[0].Type; Sequence = [int]$Fixture.NextSequence
        OwnershipStatus = if ($TerminalEvent -eq 'MutationCompleted') { 'Recorded' } else { 'ReviewRequired' }
        OwnershipEvent = $TerminalEvent; Intent = $intent; Terminal = $terminal
    }
    $Fixture.Mutations[$mutationId] = [pscustomobject]@{ Intent = $intent; Terminal = $terminal }
    $Fixture.Effects.Add($effect)
    $Fixture.NextSequence++
    return $effect
}

function Invoke-ProductionNetworkProtocolRecoveryFixture {
    param([Parameter(Mandatory = $true)]$Fixture, [switch]$WhatIf)

    $ownershipState = [pscustomobject]@{
        Mutations = $Fixture.Mutations; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @()
    }
    return & $module {
        param($TestFixture, $JournalState, $RunWhatIf)
        $functionNames = @(
            'Test-LocalGpoRegistryRecoveryWindowsHost', 'Assert-LocalGpoRegistryPolicyRecoveryManifest',
            'Get-NetAdapter', 'Get-NetAdapterBinding', 'Enable-NetAdapterBinding', 'Disable-NetAdapterBinding',
            'Get-WmiObject', 'Write-LocalGpoAggregateRecoveryProgress'
        )
        $originals = @{}
        foreach ($name in $functionNames) {
            $command = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
            $originals[$name] = if ($null -eq $command) { $null } else { $command.ScriptBlock }
        }
        $networkFixtureForMock = $TestFixture
        $networkJournalForMock = $JournalState
        $originalProgressForMock = $originals['Write-LocalGpoAggregateRecoveryProgress']
        Set-Item Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value {
            param($ManifestPath, $LGPOPath)
            return [pscustomobject]@{ Manifest = $networkFixtureForMock.Manifest; JournalState = $networkJournalForMock }
        }.GetNewClosure()
        Set-Item Function:script:Get-NetAdapter -Value {
            $fixture = $networkFixtureForMock
            $adapterIdentity = if ($fixture.State.ReplaceAdapter) { ([guid]::NewGuid().ToString('D')).ToUpperInvariant() } else { $fixture.AdapterIdentity }
            $items = @([pscustomobject]@{
                InterfaceGuid = $adapterIdentity; Name = [string]$fixture.State.AdapterName
                InterfaceDescription = if ($fixture.State.ReplaceDescription) { 'Replacement Adapter' } else { [string]$fixture.State.AdapterDescription }
                Status = [string]$fixture.State.AdapterStatus; ifIndex = 7
            })
            $items += [pscustomobject]@{ InterfaceGuid = $fixture.UnrelatedIdentity; Name = 'Unrelated Ethernet'; InterfaceDescription = 'Unrelated Fixture Adapter'; Status = 'Up'; ifIndex = 8 }
            if ($fixture.State.DuplicateAdapter) { $items += $items[0] }
            return $items
        }.GetNewClosure()
        Set-Item Function:script:Get-NetAdapterBinding -Value {
            param([string]$Name, [string]$ComponentID)
            $fixture = $networkFixtureForMock
            if ($Name -eq [string]$fixture.State.AdapterName -and $ComponentID -eq 'ms_tcpip6' -and -not $fixture.State.ReplaceAdapter) {
                return [pscustomobject]@{ Enabled = [bool]$fixture.State.IPv6Enabled }
            }
            if ($Name -eq 'Unrelated Ethernet' -and $ComponentID -eq 'ms_tcpip6') { return [pscustomobject]@{ Enabled = [bool]$fixture.State.UnrelatedIPv6Enabled } }
            return @()
        }.GetNewClosure()
        Set-Item Function:script:Enable-NetAdapterBinding -Value {
            param([string]$Name, [string]$ComponentID, [switch]$Confirm, [string]$ErrorAction)
            $fixture = $networkFixtureForMock
            if ($Name -ne [string]$fixture.State.AdapterName -or $ComponentID -ne 'ms_tcpip6') { throw 'unexpected adapter binding target' }
            $fixture.State.IPv6Enabled = $true
            $fixture.State.Events.Add('EnableIPv6:' + $Name)
            if ($fixture.State.FailAfterBindingWrite) { $fixture.State.FailAfterBindingWrite = $false; throw 'simulated partial IPv6 restore' }
        }.GetNewClosure()
        Set-Item Function:script:Disable-NetAdapterBinding -Value {
            param([string]$Name, [string]$ComponentID, [switch]$Confirm, [string]$ErrorAction)
            $fixture = $networkFixtureForMock
            if ($Name -ne [string]$fixture.State.AdapterName -or $ComponentID -ne 'ms_tcpip6') { throw 'unexpected adapter binding target' }
            $fixture.State.IPv6Enabled = $false
            $fixture.State.Events.Add('DisableIPv6:' + $Name)
        }.GetNewClosure()
        Set-Item Function:script:Get-WmiObject -Value {
            param([string]$Class, [string]$Filter, [string]$ErrorAction)
            $fixture = $networkFixtureForMock
            if ($Class -ne 'Win32_NetworkAdapterConfiguration' -or $Filter -ne 'IPEnabled=True') { throw 'unexpected WMI query' }
            $identity = if ($fixture.State.ReplaceAdapter) { ([guid]::NewGuid().ToString('D')).ToUpperInvariant() } else { $fixture.AdapterIdentity }
            $stateForMethod = $fixture.State
            $methodIdentity = $identity
            $configuration = [pscustomobject]@{
                SettingID = $identity; Index = 7; Description = if ($fixture.State.ReplaceDescription) { 'Replacement Adapter' } else { [string]$fixture.State.AdapterDescription }
                IPEnabled = $true; TcpipNetbiosOptions = [int]$fixture.State.NetbiosOptions
            }
            $setter = {
                param([int]$Value)
                if ($methodIdentity -ne $fixture.AdapterIdentity) { throw 'replacement SettingID cannot be changed' }
                $stateForMethod.NetbiosOptions = $Value
                $stateForMethod.Events.Add('SetNetBIOS:' + $Value)
                if ($stateForMethod.ExternalNetbiosAfterWrite -ne $null) {
                    $stateForMethod.NetbiosOptions = [int]$stateForMethod.ExternalNetbiosAfterWrite
                    $stateForMethod.ExternalNetbiosAfterWrite = $null
                }
                if ($stateForMethod.FailAfterNetbiosWrite) { $stateForMethod.FailAfterNetbiosWrite = $false; throw 'simulated partial NetBIOS restore' }
                return [pscustomobject]@{ ReturnValue = [int]$stateForMethod.RestoreNetbiosReturnValue }
            }.GetNewClosure()
            Add-Member -InputObject $configuration -MemberType ScriptMethod -Name SetTcpipNetbios -Value $setter -Force
            $unrelated = [pscustomobject]@{
                SettingID = $fixture.UnrelatedIdentity; Index = 8; Description = 'Unrelated Fixture Adapter'
                IPEnabled = $true; TcpipNetbiosOptions = [int]$fixture.State.UnrelatedNetbiosOptions
            }
            Add-Member -InputObject $unrelated -MemberType ScriptMethod -Name SetTcpipNetbios -Value { throw 'unrelated configuration must not be changed' } -Force
            if ($fixture.State.DuplicateConfiguration) { return @($configuration, $unrelated, $configuration) }
            return @($configuration, $unrelated)
        }.GetNewClosure()
        Set-Item Function:script:Write-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Payload)
            $fixture = $networkFixtureForMock
            if ($fixture.State.InterruptAfterWrite -and $fixture.State.Events.Count -gt 0) {
                $fixture.State.InterruptAfterWrite = $false
                throw 'simulated interruption after network setting changed and before phase completion persisted'
            }
            & $originalProgressForMock -Manifest $Manifest -Payload $Payload
        }.GetNewClosure()
        try {
            $arguments = @{
                ManifestPath = (Join-Path $TestFixture.Manifest.BackupPath 'manifest.json')
                LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false
            }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            foreach ($name in $functionNames) {
                if ($null -eq $originals[$name]) { Remove-Item -Path ('Function:script:' + $name) -ErrorAction SilentlyContinue }
                else { Set-Item -Path ('Function:script:' + $name) -Value $originals[$name] }
            }
        }
    } $Fixture $ownershipState ([bool]$WhatIf)
}

function New-AggregateFirewallRuleObservation {
    param(
        [string]$PolicyStore = 'localhost',
        [string]$Name = 'Dependency-Rule',
        [string]$InstanceID = 'dependency-rule-instance',
        [ValidateSet('Captured', 'Absent')][string]$Status = 'Captured',
        [string]$Revision = 'baseline'
    )

    $owner = [pscustomobject]@{ PolicyStoreSource = $PolicyStore; PolicyStoreSourceType = 'Local' }
    if ($Status -eq 'Absent') {
        return [pscustomobject]@{
            ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID
            Status = 'Absent'; ObservedAtUtc = '2026-12-02T00:00:00.0000000Z'; Ownership = $owner; Observed = $null
        }
    }

    $rule = [pscustomobject]@{
        Name = $Name; InstanceID = $InstanceID; DisplayName = $Revision; Description = 'Aggregate dependency fixture'
        Group = 'Aggregate dependency fixture'; Enabled = $true; Profile = @('Domain', 'Private'); Platform = @('Any')
        Direction = 'Inbound'; Action = 'Allow'; EdgeTraversalPolicy = 'Block'; LooseSourceMapping = $false
        LocalOnlyMapping = $false; Owner = 'S-1-5-18'
    }
    $identity = "FirewallRule:${PolicyStore}:${Name}:${InstanceID}"
    return [pscustomobject]@{
        ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID
        Status = 'Captured'; ObservedAtUtc = '2026-12-02T00:00:00.0000000Z'; Ownership = $owner
        Observed = [pscustomobject]@{
            Identity = $identity; Rule = $rule
            PortFilter = @([pscustomobject]@{ Protocol = 'TCP'; LocalPort = @('445'); RemotePort = @('Any'); IcmpType = 'Any'; DynamicTarget = 'Any' })
            AddressFilter = @([pscustomobject]@{ LocalAddress = @('Any'); RemoteAddress = @('Any'); RemoteDynamicKeywordAddresses = @() })
            ApplicationFilter = @([pscustomobject]@{ Program = 'Any'; Package = 'Any'; PolicyAppId = 'Any' })
            ServiceFilter = @([pscustomobject]@{ Service = 'Any' })
            InterfaceTypeFilter = @([pscustomobject]@{ InterfaceType = @('Any') })
            InterfaceFilter = @([pscustomobject]@{ InterfaceAlias = @('Any') })
            SecurityFilter = @([pscustomobject]@{
                Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false
                LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any'
            })
        }
    }
}

function New-AggregateFirewallRuleEffect {
    param(
        [Parameter(Mandatory = $true)][string]$MutationId,
        [Parameter(Mandatory = $true)][int]$Sequence,
        [string]$PolicyStore = 'localhost',
        [string]$Name = 'Dependency-Rule',
        [string]$InstanceID = 'dependency-rule-instance',
        [Parameter(Mandatory = $true)]$BeforeState,
        [Parameter(Mandatory = $true)]$AfterState
    )

    return [pscustomobject]@{
        EffectId = 'Mutation:' + $MutationId; Kind = 'Mutation'; MutationId = $MutationId
        OperationId = 'dependency-operation-' + $MutationId; OperationName = 'Aggregate dependency fixture'
        EntryId = 'FirewallRule.' + $MutationId; Type = 'FirewallRule'; Sequence = $Sequence; OwnershipStatus = 'Recorded'
        Intent = [pscustomobject]@{
            MutationId = $MutationId; Sequence = $Sequence; OperationId = 'dependency-operation-' + $MutationId
            OperationName = 'Aggregate dependency fixture'
            Entry = [pscustomobject]@{
                EntryId = 'FirewallRule.' + $MutationId; Type = 'FirewallRule'; Store = $PolicyStore
                ResourceName = $Name; ResourceInstanceId = $InstanceID
                Identity = "FirewallRule:${PolicyStore}:${Name}:${InstanceID}"
            }
            ImmediatePriorState = $BeforeState
            PriorStateReferences = @((New-AggregateFirewallPriorReference -PolicyStore $PolicyStore -Name $Name -InstanceID $InstanceID -State $BeforeState))
            IntendedState = [pscustomobject]@{ Action = 'Replace'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID }
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = $AfterState }
    }
}

function New-AggregateFirewallPriorReference {
    param([string]$PolicyStore, [string]$Name, [string]$InstanceID, $State)

    $storedRule = if ([string]$State.Status -eq 'Absent') {
        [pscustomobject]@{
            Identity = ('FirewallRule:' + $PolicyStore + ':' + $Name + ':' + $InstanceID); Status = 'Absent'; Rule = $null
            SourceIdentity = $null; PortFilter = @(); AddressFilter = @(); ApplicationFilter = @(); ServiceFilter = @()
            InterfaceTypeFilter = @(); InterfaceFilter = @(); SecurityFilter = @()
        }
    } else {
        [pscustomobject]@{
            Identity = ('FirewallRule:' + $PolicyStore + ':' + $Name + ':' + $InstanceID); Status = 'Captured'
            SourceIdentity = [pscustomobject]@{ PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID; PolicyStoreSource = $PolicyStore; PolicyStoreSourceType = 'Local' }
            Rule = $State.Observed.Rule; PortFilter = @($State.Observed.PortFilter); AddressFilter = @($State.Observed.AddressFilter)
            ApplicationFilter = @($State.Observed.ApplicationFilter); ServiceFilter = @($State.Observed.ServiceFilter)
            InterfaceTypeFilter = @($State.Observed.InterfaceTypeFilter); InterfaceFilter = @($State.Observed.InterfaceFilter)
            SecurityFilter = @($State.Observed.SecurityFilter)
        }
    }
    return [pscustomobject]@{
        SchemaVersion = '1.0.0'; ArtifactName = 'FirewallRulesInventory'; RelativePath = 'synthetic-firewall-inventory.json'
        SHA256 = ('A' * 64); ArtifactStatus = 'Captured'; SelectorType = 'FirewallStore'; Collection = 'Rules'
        Match = [pscustomobject]@{ Name = $Name; InstanceID = $InstanceID; AllowAbsent = $true }
        PolicyStore = $PolicyStore; StateStatus = [string]$State.Status; StoredRule = $storedRule
    }
}

function Test-AggregateFirewallRuleObservationEqual {
    param($Left, $Right)

    if ($null -eq $Left -or $null -eq $Right -or
        [string]$Left.ResourceType -cne 'FirewallRule' -or [string]$Right.ResourceType -cne 'FirewallRule' -or
        [string]$Left.PolicyStore -cne [string]$Right.PolicyStore -or
        [string]$Left.Name -cne [string]$Right.Name -or
        [string]$Left.InstanceID -cne [string]$Right.InstanceID -or
        [string]$Left.Status -cne [string]$Right.Status) { return $false }
    if ([string]$Left.Status -eq 'Absent') { return $true }
    return [string]$Left.Observed.Rule.DisplayName -ceq [string]$Right.Observed.Rule.DisplayName
}

function New-AggregateFirewallRuleRecoveryHandler {
    param($State)

    $plan = {
        param($Context, $Effect)
        $id = [string]$Effect.MutationId
        $State.Events.Add("$id|Plan")
        if ($State.PlanOutcomes.ContainsKey($id)) { return $State.PlanOutcomes[$id] }
        $resource = $Effect.DependencyEvidence
        $current = $State.RuleStates[[string]$resource.ResourceKey]
        if (Test-AggregateFirewallRuleObservationEqual -Left $current -Right $resource.AfterState) {
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'The current firewall rule matches this effect terminal state.' }
        }
        if (Test-AggregateFirewallRuleObservationEqual -Left $current -Right $resource.BeforeState) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'The current firewall rule matches this effect immediate prior state.' }
        }
        return [pscustomobject]@{ Status = 'Conflict'; Reason = 'The current firewall rule diverges from this effect state.' }
    }.GetNewClosure()
    $resourceState = {
        param($Context, $Effect)
        $resource = $Effect.DependencyEvidence
        $key = [string]$resource.ResourceKey
        return $State.RuleStates[$key]
    }.GetNewClosure()
    $dispatch = {
        param($phaseName, $Context, $Effect)
        $id = [string]$Effect.MutationId
        $State.Events.Add("$id|$phaseName")
        if ($phaseName -eq 'RestoreLiveState') {
            $resource = $Effect.DependencyEvidence
            $State.RuleStates[[string]$resource.ResourceKey] = $resource.BeforeState
            if ([string]$State.ExternalEditAfterMutationId -ceq $id) {
                $State.RuleStates[[string]$resource.ResourceKey] = $State.ExternalEditObservation
            }
            if ($State.FailLiveMutationIds.Contains($id)) {
                return [pscustomobject]@{ Status = 'Partial'; Reason = 'Simulated firewall rule restore failure after applying its immediate prior state.' }
            }
        }
        if ($phaseName -eq 'Verify') {
            return [pscustomobject]@{ Status = 'Restored'; Reason = 'The composed firewall rule target was verified.' }
        }
        return [pscustomobject]@{ Status = 'Completed'; Reason = "$phaseName completed for $id." }
    }.GetNewClosure()
    $definitions = { param($Context, $Effect) & $dispatch 'RestoreStoredDefinitions' $Context $Effect }.GetNewClosure()
    $refresh = { param($Context, $Effect) & $dispatch 'RefreshPolicy' $Context $Effect }.GetNewClosure()
    $live = { param($Context, $Effect) & $dispatch 'RestoreLiveState' $Context $Effect }.GetNewClosure()
    $verify = { param($Context, $Effect) & $dispatch 'Verify' $Context $Effect }.GetNewClosure()
    return [pscustomobject]@{
        Type = 'FirewallRule'; Plan = $plan; GetResourceState = $resourceState
        RestoreStoredDefinitions = $definitions; RefreshPolicy = $refresh; RestoreLiveState = $live; Verify = $verify
    }
}

function Invoke-AggregateFirewallRuleFixture {
    param($State, [switch]$WhatIf)

    $State.OwnershipState = [pscustomobject]@{
        Mutations = @{}; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @()
    }
    foreach ($effect in @($State.InputEffects)) {
        $State.OwnershipState.Mutations[[string]$effect.MutationId] = [pscustomobject]@{
            Intent = $effect.Intent; Terminal = $effect.Terminal
        }
    }
    if ($null -eq $State.Manifest) {
        $State.Manifest = [pscustomobject]@{
            BackupPath = $temporaryRoot; RunId = 'firewall dependency fixture run'
            Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') }
        }
    }
    $firewallHandler = New-AggregateFirewallRuleRecoveryHandler -State $State
    return & $module {
        param($TestState, $RunWhatIf, $FirewallHandler)
        $originalHostCheck = (Get-Command Test-LocalGpoRegistryRecoveryWindowsHost -CommandType Function).ScriptBlock
        $originalManifestCheck = (Get-Command Assert-LocalGpoRegistryPolicyRecoveryManifest -CommandType Function).ScriptBlock
        $originalFirewallHandler = $script:LocalGpoRecoveryHandlers['FirewallRule']
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        $manifestCheck = { param($ManifestPath, $LGPOPath) return [pscustomobject]@{ Manifest = $TestState.Manifest; JournalState = $TestState.OwnershipState } }
        Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $manifestCheck
        Register-LocalGpoRecoveryHandler -Type FirewallRule `
            -Plan $FirewallHandler.Plan -RestoreStoredDefinitions $FirewallHandler.RestoreStoredDefinitions `
            -RefreshPolicy $FirewallHandler.RefreshPolicy -RestoreLiveState $FirewallHandler.RestoreLiveState `
            -Verify $FirewallHandler.Verify -GetResourceState $FirewallHandler.GetResourceState
        try {
            $arguments = @{ ManifestPath = 'synthetic-firewall-run-manifest.json'; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value $originalHostCheck
            Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $originalManifestCheck
            if ($null -eq $originalFirewallHandler) { $null = $script:LocalGpoRecoveryHandlers.Remove('FirewallRule') }
            else { $script:LocalGpoRecoveryHandlers['FirewallRule'] = $originalFirewallHandler }
        }
    } $State ([bool]$WhatIf) $firewallHandler
}

function New-AggregateFirewallRuleState {
    param([object[]]$Effects)
    return @{
        InputEffects = @($Effects); RuleStates = @{}; ExternalEditAfterMutationId = $null; ExternalEditObservation = $null
        FailLiveMutationIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        PlanOutcomes = @{}; Events = (New-Object 'System.Collections.Generic.List[string]'); Manifest = $null
    }
}

function Set-AggregateFirewallRuleCurrent {
    param($State, [string]$PolicyStore = 'localhost', [string]$Name, [string]$InstanceID, $Observation)
    $resourceKey = "FirewallRule:${PolicyStore}:${Name}:${InstanceID}"
    $State.RuleStates[$resourceKey] = $Observation
}


# COMPOUND FIREWALL DEPENDENCY FIXTURES


function New-AggregateFirewallDuplicateCollectionEffect {
    param(
        [Parameter(Mandatory = $true)][string]$MutationId,
        [Parameter(Mandatory = $true)][int]$Sequence,
        [string]$PolicyStore = 'localhost',
        [string]$Name = 'Duplicate-Rule',
        [Parameter(Mandatory = $true)][string[]]$InstanceIDs,
        [Parameter(Mandatory = $true)][hashtable]$BeforeState,
        [Parameter(Mandatory = $true)][hashtable]$AfterState,
        [string]$InvalidPriorHash
    )

    $beforeItems = New-Object 'System.Collections.Generic.List[object]'
    $afterItems = New-Object 'System.Collections.Generic.List[object]'
    $references = New-Object 'System.Collections.Generic.List[object]'
    foreach ($instanceId in $InstanceIDs) {
        if (-not $BeforeState.ContainsKey($instanceId) -or -not $AfterState.ContainsKey($instanceId)) { throw "Duplicate collection effect '$MutationId' has incomplete state for instance '$instanceId'." }
        $before = $BeforeState[$instanceId]
        $after = $AfterState[$instanceId]
        if ([string]$before.Name -cne $Name -or [string]$before.PolicyStore -cne $PolicyStore -or [string]$before.InstanceID -cne $instanceId -or [string]$after.Name -cne $Name -or [string]$after.PolicyStore -cne $PolicyStore -or [string]$after.InstanceID -cne $instanceId) {
            throw "Duplicate collection effect '$MutationId' has mismatched resource identity evidence."
        }
        $beforeItems.Add($before)
        $afterItems.Add($after)
        $reference = New-AggregateFirewallPriorReference -PolicyStore $PolicyStore -Name $Name -InstanceID $instanceId -State $before
        if (-not [string]::IsNullOrWhiteSpace($InvalidPriorHash)) { $reference.SHA256 = $InvalidPriorHash }
        $references.Add($reference)
    }
    $beforeCollection = [pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = ''; Status = 'Captured'; ObservedAtUtc = '2026-12-02T00:00:00.0000000Z'; Observed = [pscustomobject]@{ Instances = $beforeItems.ToArray() } }
    $afterCollection = [pscustomobject]@{ ResourceType = 'FirewallRule'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = ''; Status = 'Captured'; ObservedAtUtc = '2026-12-02T00:00:01.0000000Z'; Observed = [pscustomobject]@{ Instances = $afterItems.ToArray() } }
    return [pscustomobject]@{
        EffectId = 'Mutation:' + $MutationId; Kind = 'Mutation'; MutationId = $MutationId
        OperationId = 'dependency-operation-' + $MutationId; OperationName = 'Aggregate dependency fixture'
        EntryId = 'FirewallRule.' + $MutationId; Type = 'FirewallRule'; Sequence = $Sequence; OwnershipStatus = 'Recorded'
        Intent = [pscustomobject]@{
            MutationId = $MutationId; Sequence = $Sequence; OperationId = 'dependency-operation-' + $MutationId
            OperationName = 'Aggregate dependency fixture'
            Entry = [pscustomobject]@{ EntryId = 'FirewallRule.' + $MutationId; Type = 'FirewallRule'; Store = $PolicyStore; ResourceName = $Name; ResourceInstanceId = ''; Identity = ('FirewallRule:' + $PolicyStore + ':' + $Name) }
            IntendedState = [pscustomobject]@{ Action = 'ReplaceCollection'; PolicyStore = $PolicyStore; Name = $Name }
            ImmediatePriorState = $beforeCollection; PriorStateReferences = $references.ToArray()
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = $afterCollection }
    }
}

function New-AggregateFirewallRpcTransformationEffect {
    param(
        [Parameter(Mandatory = $true)][string]$MutationId, [Parameter(Mandatory = $true)][int]$Sequence,
        [string]$PolicyStore = 'localhost', [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID, [Parameter(Mandatory = $true)][string]$RpcRuleName,
        [Parameter(Mandatory = $true)][string]$ResidualRuleName, [Parameter(Mandatory = $true)]$BeforeOriginal,
        [Parameter(Mandatory = $true)]$AfterOriginal, [Parameter(Mandatory = $true)]$BeforeRpcRule,
        [Parameter(Mandatory = $true)]$AfterRpcRule, [Parameter(Mandatory = $true)]$BeforeResidualRule,
        [Parameter(Mandatory = $true)]$AfterResidualRule
    )
    $before = [pscustomobject]@{ ResourceType = 'FirewallRpcTransformation'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID; Status = 'Captured'; ObservedAtUtc = '2026-12-02T00:00:00.0000000Z'; Observed = [pscustomobject]@{ Original = $BeforeOriginal; RpcRule = $BeforeRpcRule; ResidualRule = $BeforeResidualRule } }
    $after = [pscustomobject]@{ ResourceType = 'FirewallRpcTransformation'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID; Status = 'Captured'; ObservedAtUtc = '2026-12-02T00:00:01.0000000Z'; Observed = [pscustomobject]@{ Original = $AfterOriginal; RpcRule = $AfterRpcRule; ResidualRule = $AfterResidualRule } }
    $priorReferences = @(
        (New-AggregateFirewallPriorReference -PolicyStore $PolicyStore -Name $Name -InstanceID $InstanceID -State $BeforeOriginal),
        (New-AggregateFirewallPriorReference -PolicyStore 'localhost' -Name $RpcRuleName -InstanceID ([string]$BeforeRpcRule.InstanceID) -State $BeforeRpcRule),
        (New-AggregateFirewallPriorReference -PolicyStore 'localhost' -Name $ResidualRuleName -InstanceID ([string]$BeforeResidualRule.InstanceID) -State $BeforeResidualRule)
    )
    return [pscustomobject]@{
        EffectId = 'Mutation:' + $MutationId; Kind = 'Mutation'; MutationId = $MutationId
        OperationId = 'dependency-operation-' + $MutationId; OperationName = 'Aggregate dependency fixture'
        EntryId = 'FirewallRpc.' + $MutationId; Type = 'FirewallRpcTransformation'; Sequence = $Sequence; OwnershipStatus = 'Recorded'
        Intent = [pscustomobject]@{
            MutationId = $MutationId; Sequence = $Sequence; OperationId = 'dependency-operation-' + $MutationId
            OperationName = 'Aggregate dependency fixture'
            Entry = [pscustomobject]@{ EntryId = 'FirewallRpc.' + $MutationId; Type = 'FirewallRpcTransformation'; Store = $PolicyStore; ResourceName = $Name; ResourceInstanceId = $InstanceID; Identity = ('FirewallRpcTransformation:' + $PolicyStore + ':' + $Name + ':' + $InstanceID) }
            IntendedState = [pscustomobject]@{ Action = 'TransformRpc'; PolicyStore = $PolicyStore; Name = $Name; InstanceID = $InstanceID; RpcRuleName = $RpcRuleName; ResidualRuleName = $ResidualRuleName }
            ImmediatePriorState = $before; PriorStateReferences = $priorReferences
        }
        Terminal = [pscustomobject]@{ Event = 'MutationCompleted'; ObservedState = $after }
    }
}

function New-AggregateFirewallGraphRecoveryHandler {
    param($State, [string]$Type = 'FirewallRule')
    $plan = {
        param($Context, $Effect)
        $State.Events.Add(([string]$Effect.MutationId + '|Plan'))
        if ($State.PlanOutcomes.ContainsKey([string]$Effect.MutationId)) { return $State.PlanOutcomes[[string]$Effect.MutationId] }
        $resources = @($Effect.DependencyResources)
        if ($resources.Count -eq 0 -and $null -ne $Effect.DependencyEvidence.ResourceKey) { $resources = @($Effect.DependencyEvidence) }
        $allAfter = $true; $allBefore = $true
        foreach ($resource in $resources) {
            $current = $State.RuleStates[[string]$resource.ResourceKey]
            $isAfter = Test-AggregateFirewallRuleObservationEqual -Left $current -Right $resource.AfterState
            $isBefore = Test-AggregateFirewallRuleObservationEqual -Left $current -Right $resource.BeforeState
            if (-not $isAfter) { $allAfter = $false }; if (-not $isBefore) { $allBefore = $false }
            if (-not $isAfter -and -not $isBefore) { return [pscustomobject]@{ Status = 'Conflict'; Reason = 'A resource diverged from its owned states.' } }
        }
        if ($allAfter) { return [pscustomobject]@{ Status = 'Ready'; Reason = 'Every effect resource matches its terminal state.' } }
        if ($allBefore) { return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Every effect resource matches its immediate prior state.' } }
        return [pscustomobject]@{ Status = 'Ready'; Reason = 'Owned resources are in a resumable mixed state.' }
    }.GetNewClosure()
    $resourceState = {
        param($Context, $Effect, $Evidence)
        $resourceIdentity = [string]$Evidence.ResourceIdentity
        if ([string]::IsNullOrWhiteSpace($resourceIdentity)) { $resourceIdentity = [string]$Evidence.ResourceKey }
        return $State.RuleStates[$resourceIdentity]
    }.GetNewClosure()
    $dispatch = {
        param($phaseName, $Context, $Effect)
        $State.Events.Add(([string]$Effect.MutationId + '|' + $phaseName))
        if ($phaseName -eq 'RestoreLiveState') {
            foreach ($resource in @($Effect.DependencyResources)) { $State.RuleStates[[string]$resource.ResourceKey] = $resource.BeforeState }
            if ($State.FailLiveMutationIds.Contains([string]$Effect.MutationId)) { return [pscustomobject]@{ Status = 'Partial'; Reason = 'Simulated firewall graph restore failure after writing its prior resource set.' } }
        }
        if ($phaseName -eq 'Verify') { return [pscustomobject]@{ Status = 'Restored'; Reason = 'Composed firewall graph target verified.' } }
        return [pscustomobject]@{ Status = 'Completed'; Reason = "$phaseName completed for $($Effect.MutationId)." }
    }.GetNewClosure()
    $definitions = { param($Context, $Effect) & $dispatch 'RestoreStoredDefinitions' $Context $Effect }.GetNewClosure()
    $refresh = { param($Context, $Effect) & $dispatch 'RefreshPolicy' $Context $Effect }.GetNewClosure()
    $live = { param($Context, $Effect) & $dispatch 'RestoreLiveState' $Context $Effect }.GetNewClosure()
    $verify = { param($Context, $Effect) & $dispatch 'Verify' $Context $Effect }.GetNewClosure()
    return [pscustomobject]@{ Type = $Type; Plan = $plan; GetResourceState = $resourceState; RestoreStoredDefinitions = $definitions; RefreshPolicy = $refresh; RestoreLiveState = $live; Verify = $verify }
}

function New-AggregateFirewallDuplicateCollectionRecoveryHandler {
    param($State)
    return New-AggregateFirewallGraphRecoveryHandler -State $State -Type 'FirewallRule'
}

function Invoke-AggregateFirewallGraphFixture {
    param($State, [switch]$WhatIf)
    $State.OwnershipState = [pscustomobject]@{ Mutations = @{}; Operations = @{}; SnapshotActions = @(); Pending = @(); PendingMutations = @() }
    foreach ($effect in @($State.InputEffects)) { $State.OwnershipState.Mutations[[string]$effect.MutationId] = [pscustomobject]@{ Intent = $effect.Intent; Terminal = $effect.Terminal } }
    if ($null -eq $State.Manifest) { $State.Manifest = [pscustomobject]@{ BackupPath = $temporaryRoot; RunId = 'firewall graph fixture run'; Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D') } } }
    $handlers = @{}
    foreach ($type in @('FirewallRule', 'FirewallRpcTransformation')) { $handlers[$type] = New-AggregateFirewallGraphRecoveryHandler -State $State -Type $type }
    return & $module {
        param($TestState, $RunWhatIf, $Handlers)
        $originalHostCheck = (Get-Command Test-LocalGpoRegistryRecoveryWindowsHost -CommandType Function).ScriptBlock
        $originalManifestCheck = (Get-Command Assert-LocalGpoRegistryPolicyRecoveryManifest -CommandType Function).ScriptBlock
        $originalHandlers = @{}
        foreach ($type in @('FirewallRule', 'FirewallRpcTransformation')) { $originalHandlers[$type] = $script:LocalGpoRecoveryHandlers[$type] }
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        $manifestCheck = { param($ManifestPath, $LGPOPath) return [pscustomobject]@{ Manifest = $TestState.Manifest; JournalState = $TestState.OwnershipState } }.GetNewClosure()
        Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $manifestCheck
        foreach ($type in @('FirewallRule', 'FirewallRpcTransformation')) {
            $handler = $Handlers[$type]
            Register-LocalGpoRecoveryHandler -Type $type -Plan $handler.Plan -RestoreStoredDefinitions $handler.RestoreStoredDefinitions -RefreshPolicy $handler.RefreshPolicy -RestoreLiveState $handler.RestoreLiveState -Verify $handler.Verify -GetResourceState $handler.GetResourceState
        }
        try {
            $arguments = @{ ManifestPath = 'synthetic-firewall-graph-manifest.json'; LGPOPath = 'C:\Tools\LGPO.exe'; Confirm = $false }
            if ($RunWhatIf) { $arguments.WhatIf = $true }
            return Restore-LocalGpoHardening @arguments
        } finally {
            Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value $originalHostCheck
            Set-Item -Path Function:script:Assert-LocalGpoRegistryPolicyRecoveryManifest -Value $originalManifestCheck
            foreach ($type in @('FirewallRule', 'FirewallRpcTransformation')) {
                if ($null -eq $originalHandlers[$type]) { $null = $script:LocalGpoRecoveryHandlers.Remove($type) }
                else { $script:LocalGpoRecoveryHandlers[$type] = $originalHandlers[$type] }
            }
        }
    } $State ([bool]$WhatIf) $handlers
}

function New-AggregateMixedEffectState {
    param([object[]]$FirewallEffects, [object[]]$MembershipEffects)
    return @{
        InputEffects = @($FirewallEffects + $MembershipEffects);
        Membership = @{}; RuleStates = @{}
        ExternalEditResourceKey = $null; ExternalEditAfterMutationId = $null
        FailLiveMutationIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        PlanOutcomes = @{}; Events = (New-Object 'System.Collections.Generic.List[string]'); Manifest = $null
    }
}

function Test-AggregateFirewallDuplicateCollectionObservationEqual {
    param($Left, $Right)

    if ($null -eq $Left -or $null -eq $Right -or
        [string]$Left.ResourceType -cne 'FirewallRule' -or [string]$Right.ResourceType -cne 'FirewallRule' -or
        [string]$Left.PolicyStore -cne [string]$Right.PolicyStore -or
        [string]$Left.Name -cne [string]$Right.Name -or
        [string]$Left.InstanceID -cne [string]$Right.InstanceID -or
        [string]$Left.Status -cne [string]$Right.Status) { return $false }
    if ([string]$Left.Status -eq 'Absent') { return $true }
    return [string]$Left.Observed.Rule.DisplayName -ceq [string]$Right.Observed.Rule.DisplayName
}

# End of compound fixture functions
