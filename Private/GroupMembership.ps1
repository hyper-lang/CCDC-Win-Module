#Requires -Version 5.1

function Test-LocalGpoProtectedGroupMember {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Member,
        [Parameter(Mandatory = $true)][ValidateSet('S-1-5-32-544', 'S-1-5-32-555')][string]$GroupSid
    )

    $principalSid = Get-LocalGpoPrincipalSid -Principal $Member
    $memberName = [string]$Member.Name
    $accountName = if ($memberName.Contains('\')) { $memberName.Substring($memberName.LastIndexOf('\') + 1) } else { $memberName }

    if ($GroupSid -eq 'S-1-5-32-544') {
        return ($accountName -in @('Administrator', 'ccdcuser1') -or $principalSid -match '-500$')
    }
    return ($accountName -in @('ccdcuser1', 'ccdcuser2'))
}

function Get-LocalGpoMembershipObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$PrincipalSid
    )

    $members = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop)
    $matches = @($members | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $PrincipalSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -gt 1) {
        throw "Group '$GroupSid' returned duplicate membership rows for principal '$PrincipalSid'."
    }
    $present = $matches.Count -eq 1
    return [pscustomobject]@{
        GroupSid = $GroupSid
        PrincipalSid = $PrincipalSid
        MembershipPresent = $present
        Outcome = if ($present) { 'StillPresent' } else { 'Removed' }
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function ConvertTo-LocalGpoMembershipPrincipalIdentifier {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PrincipalSid)

    if ($PrincipalSid -notmatch '^S-\d(?:-\d+)+$') {
        throw "Membership principal '$PrincipalSid' is not a valid SID."
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        return New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $PrincipalSid
    }
    return $PrincipalSid
}

function Test-LocalGpoMembershipPrincipalSidResolvable {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$PrincipalSid)

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $PrincipalSid -notmatch '^S-\d(?:-\d+)+$') {
        return $false
    }
    try {
        $sid = New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $PrincipalSid
        $null = $sid.Translate([System.Security.Principal.NTAccount])
        return $true
    } catch {
        return $false
    }
}

function Get-LocalGpoMembershipRecoveryResourceState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('S-1-5-32-544', 'S-1-5-32-555')][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$PrincipalSid
    )

    if ($PrincipalSid -notmatch '^S-\d(?:-\d+)+$') {
        throw "Membership recovery principal '$PrincipalSid' is not a valid SID."
    }
    $groups = @(Get-LocalGroup -ErrorAction Stop | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $GroupSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($groups.Count -ne 1) {
        throw "Membership recovery group '$GroupSid' is missing or ambiguous; recovery will not recreate it."
    }

    $members = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop)
    $matches = @($members | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $PrincipalSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -gt 1) {
        throw "Membership recovery group '$GroupSid' returned duplicate rows for '$PrincipalSid'."
    }
    $present = $matches.Count -eq 1
    if (-not $present -and -not (Test-LocalGpoMembershipPrincipalSidResolvable -PrincipalSid $PrincipalSid)) {
        throw "Membership recovery principal '$PrincipalSid' is unavailable; recovery will not recreate the account."
    }

    return [pscustomobject]@{
        ResourceType = 'LocalGroupMembership'
        GroupSid = $GroupSid
        PrincipalSid = $PrincipalSid.ToUpperInvariant()
        Present = $present
        GroupName = [string]$groups[0].Name
        PrincipalName = if ($present) { [string]$matches[0].Name } else { $null }
    }
}

function Get-LocalGpoMembershipCleanupStageSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$ExpectedName
    )

    $liveGroups = @(Get-LocalGroup -ErrorAction Stop)
    $matches = @($liveGroups | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $GroupSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -gt 1) {
        throw "Current local-group discovery returned duplicate rows for '$GroupSid'."
    }
    if ($matches.Count -eq 0) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Status = 'Captured'
            Group = [pscustomobject]@{
                Name = $ExpectedName; SID = $GroupSid; Status = 'Absent'; MemberCount = 0
                Members = @(); Reason = 'The local group was absent when its cleanup stage began.'
            }
        }
    }

    $liveGroup = $matches[0]
    $members = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            Name = [string]$_.Name
            SID = Get-LocalGpoPrincipalSid -Principal $_
            ObjectClass = [string]$_.ObjectClass
            PrincipalSource = [string]$_.PrincipalSource
        }
    })
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Status = 'Captured'
        Group = [pscustomobject]@{
            Name = [string]$liveGroup.Name
            SID = $GroupSid
            Status = 'Captured'
            MemberCount = $members.Count
            Members = $members
            Reason = $null
        }
    }
}

function Invoke-LocalGpoSubtractiveGroupCleanup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('S-1-5-32-544', 'S-1-5-32-555')][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$GroupName,
        [Parameter(Mandatory = $true)][ValidateSet('Administrators.Membership', 'RemoteDesktopUsers.Membership')][string]$EntryId
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($GroupSid -eq 'S-1-5-32-555' -and [string]$manifest.Selection.ChannelSelections.RDP -eq 'Preserved') {
        Write-Status -Level Skip 'Remote Desktop Users membership is preserved by the selected RDP option.' -State $State
        return
    }

    $membershipInventory = Get-LocalGpoManifestInventory -Manifest $manifest -Name 'MembershipInventory'
    $groupRecords = @($membershipInventory.Groups | Where-Object {
        [string]::Equals([string]$_.SID, $GroupSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($groupRecords.Count -ne 1) {
        throw "The prepared membership inventory has no unique record for '$GroupName' ($GroupSid)."
    }
    $preparedGroup = $groupRecords[0]
    if ([string]$preparedGroup.Status -notin @('Captured', 'Absent')) {
        throw "Cannot clean '$GroupName' because prepared membership discovery is $($preparedGroup.Status)."
    }

    $stageInventory = Get-LocalGpoMembershipCleanupStageSnapshot -GroupSid $GroupSid -ExpectedName $GroupName
    $stageArtifactName = Write-LocalGpoMembershipStageInventory `
        -OperationId ([string]$OperationContext.OperationId) `
        -OperationName ([string]$OperationContext.OperationName) `
        -GroupSid $GroupSid `
        -Inventory $stageInventory
    if ([string]$stageInventory.Group.Status -eq 'Absent') {
        Write-Status -Level Skip "$GroupName is absent at its cleanup stage; no membership changes were made." -State $State
        return
    }
    $liveGroupName = [string]$stageInventory.Group.Name
    if ([string]::IsNullOrWhiteSpace($liveGroupName)) { $liveGroupName = $GroupName }

    $removedCount = 0
    foreach ($preparedMember in @($stageInventory.Group.Members)) {
        $principalSid = [string]$preparedMember.SID
        if ([string]::IsNullOrWhiteSpace([string]$principalSid)) {
            Write-Status -Level Warning "Skipping a member of '$GroupName' because its SID was unavailable at cleanup entry." -State $State
            continue
        }

        # Membership can change during a long full-run. Re-enumerate by the
        # stable principal SID immediately before journaling and removal.
        $currentMembers = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop)
        $currentMatches = @($currentMembers | Where-Object {
            [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $principalSid, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($currentMatches.Count -eq 0) {
            Write-Status -Level Skip "Skipping $($preparedMember.Name); it is no longer a member of '$GroupName'." -State $State
            continue
        }
        if ($currentMatches.Count -ne 1) {
            throw "Current membership discovery returned duplicate rows for '$principalSid' in '$GroupName'."
        }
        $currentMember = $currentMatches[0]
        if (Test-LocalGpoProtectedGroupMember -Member $currentMember -GroupSid $GroupSid) {
            $accountName = [string]$currentMember.Name
            Write-Status -Level Skip "Skipping $accountName (protected account)" -LogMessage "Skipped removal of $accountName from $GroupName" -State $State
            continue
        }

        $immediatePriorMembership = [pscustomobject]@{
            GroupSid = $GroupSid
            PrincipalSid = $principalSid
            Present = $true
            Name = [string]$currentMember.Name
            ObjectClass = [string]$currentMember.ObjectClass
            PrincipalSource = [string]$currentMember.PrincipalSource
            ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
        }
        $mutationGroupName = $liveGroupName
        $mutationMember = $currentMember
        $mutation = {
            Remove-LocalGroupMember -Group $mutationGroupName -Member $mutationMember -Confirm:$false -ErrorAction Stop
        }
        $observeGroupSid = $GroupSid
        $observePrincipalSid = $principalSid
        $observe = {
            Get-LocalGpoMembershipObservation -GroupSid $observeGroupSid -PrincipalSid $observePrincipalSid
        }

        try {
            $result = Invoke-LocalGpoOwnedMembershipRemoval `
                -OperationName $OperationContext.OperationName `
                -EntryId $EntryId `
                -GroupSid $GroupSid `
                -PrincipalSid $principalSid `
                -OperationId ([string]$OperationContext.OperationId) `
                -StageInventoryArtifactName $stageArtifactName `
                -ImmediatePriorMembership $immediatePriorMembership `
                -Mutation $mutation `
                -Observe $observe
            if ([bool]$result.ObservedState.MembershipPresent -or [string]$result.ObservedState.Outcome -ne 'Removed') {
                throw "Removal of '$principalSid' from '$GroupName' was not verified."
            }
            $removedCount++
            Write-Status -Level Success "Removed $($currentMember.Name) from $GroupName." -State $State
        } catch {
            $isRecordedMemberFailure = $_.Exception.Message -match "Mutation '$([regex]::Escape($EntryId))' partially executed; callback failure type:"
            $observationWasUnavailable = $_.Exception.Message.Contains('observation failed (')
            if ($script:LocalGpoOwnershipSession.Faulted -or $observationWasUnavailable -or -not $isRecordedMemberFailure) { throw }
            Write-Status -Level Warning "Could not remove $($currentMember.Name) from ${GroupName}: $($_.Exception.Message)" -State $State
        }
    }

    Write-Status "Removed $removedCount unauthorized member(s) from $GroupName." -State $State
}

function Remove-AdminUsers {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Remove Admin Users' `
        -ProgressMessage 'Removing unauthorized local Administrators memberships while preserving protected accounts' `
        -ScriptBlock {} `
        -StepLabel $StepLabel `
        -State $State
}

function Remove-RDPUsers {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Remove RDP Users' `
        -ProgressMessage 'Removing unauthorized Remote Desktop Users memberships while preserving protected accounts' `
        -ScriptBlock {} `
        -StepLabel $StepLabel `
        -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Remove Admin Users' -Implementation {
    param($OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    Write-Status 'Cleaning local Administrators group.' -State $State
    Invoke-LocalGpoSubtractiveGroupCleanup -OperationContext $OperationContext `
        -GroupSid 'S-1-5-32-544' -GroupName 'Administrators' -EntryId 'Administrators.Membership'
    Write-Status -Level Success 'Administrator group hardening complete.' -LogMessage 'Administrators group reset completed.' -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Remove RDP Users' -Implementation {
    param($OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    Write-Status 'Removing unprotected members from Remote Desktop Users group.' -State $State
    Invoke-LocalGpoSubtractiveGroupCleanup -OperationContext $OperationContext `
        -GroupSid 'S-1-5-32-555' -GroupName 'Remote Desktop Users' -EntryId 'RemoteDesktopUsers.Membership'
    Write-Status -Level Success 'RDP users removed successfully - protected membership remains in Remote Desktop Users.' -State $State -LogMessage 'RDP user membership cleanup completed.'
}
