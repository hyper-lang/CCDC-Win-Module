#Requires -Version 5.1

function Get-LocalGpoCCDCAccountByName {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$AccountName)

    $accountMatches = @(Get-LocalUser -ErrorAction Stop | Where-Object {
        [string]::Equals([string]$_.Name, $AccountName, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($accountMatches.Count -gt 1) {
        throw "Local account discovery returned duplicate rows for '$AccountName'."
    }
    if ($accountMatches.Count -eq 0) { return $null }

    $accountSid = Get-LocalGpoPrincipalSid -Principal $accountMatches[0]
    if ([string]$accountSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
        throw "Local account '$AccountName' did not resolve to a stable SID."
    }
    return $accountMatches[0]
}

function Get-LocalGpoCCDCAccountExistenceObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][bool]$AccountPresentBefore,
        [AllowNull()][string]$AccountSidBefore,
        [Parameter(Mandatory = $true)][bool]$CreatedByAction
    )

    $account = Get-LocalGpoCCDCAccountByName -AccountName $AccountName
    $present = $null -ne $account
    $sid = if ($present) { Get-LocalGpoPrincipalSid -Principal $account } else { $null }
    $outcome = if (-not $present) { 'Absent' }
        elseif ($AccountPresentBefore) { 'AlreadyPresent' }
        elseif ($CreatedByAction) { 'Created' }
        else { 'PresentAfterFailure' }
    return [pscustomobject]@{
        AccountName = $AccountName.ToLowerInvariant()
        AccountPresent = $present
        AccountSid = $sid
        Outcome = $outcome
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function Get-LocalGpoCCDCAdminMembershipObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][bool]$WasPresentBefore,
        [Parameter(Mandatory = $true)][bool]$AdditionInvoked
    )

    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    $matches = @($members | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $AccountSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -gt 1) {
        throw "Administrators membership discovery returned duplicate rows for '$AccountSid'."
    }
    $present = $matches.Count -eq 1
    return [pscustomobject]@{
        GroupSid = 'S-1-5-32-544'
        PrincipalSid = $AccountSid.ToUpperInvariant()
        MembershipPresent = $present
        Outcome = if (-not $present) { 'StillAbsent' }
            elseif ($WasPresentBefore -or -not $AdditionInvoked) { 'AlreadyPresent' }
            else { 'Added' }
        ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function ConvertTo-LocalGpoCCDCMemberSid {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$AccountSid)

    return ConvertTo-LocalGpoMembershipPrincipalIdentifier -PrincipalSid $AccountSid
}

function Invoke-LocalGpoCCDCAccounts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [hashtable]$ComponentArguments = @{}
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ([bool](Get-OperatingSystemInfo).IsDomainController) {
        throw 'The Local-GPO package creates local ccdcuser1 and ccdcuser2 accounts only; domain-controller account setup uses the domain workflow.'
    }

    $saltPhrase = if ($ComponentArguments.ContainsKey('SaltPhrase')) { [string]$ComponentArguments.SaltPhrase } else { '' }
    $wordlistData = @()
    if ($saltPhrase) {
        if ($saltPhrase.Length -lt 8) { throw 'Salt phrase must be at least 8 characters long.' }
        $wordlistData = @(Get-CompetitionWordlistData)
    }

    $failures = New-Object 'System.Collections.Generic.List[string]'
    foreach ($accountName in @('ccdcuser1', 'ccdcuser2')) {
        try {
            $preActionAccount = Get-LocalGpoCCDCAccountByName -AccountName $accountName
            $ccdcPriorPresent = $null -ne $preActionAccount
            $ccdcPriorSid = if ($ccdcPriorPresent) { [string](Get-LocalGpoPrincipalSid -Principal $preActionAccount) } else { $null }
            $ccdcMutationAccountName = $accountName
            $ccdcAccountActionState = @{ Created = $false }

            $ensureMutation = {
                if (-not $ccdcPriorPresent) {
                    New-LocalUser -Name $ccdcMutationAccountName -NoPassword -ErrorAction Stop | Out-Null
                    $ccdcAccountActionState.Created = $true
                }
            }
            $ensureObservation = {
                Get-LocalGpoCCDCAccountExistenceObservation -AccountName $ccdcMutationAccountName `
                    -AccountPresentBefore $ccdcPriorPresent -AccountSidBefore $ccdcPriorSid -CreatedByAction ([bool]$ccdcAccountActionState.Created)
            }
            $ensureResult = Invoke-LocalGpoOwnedAccountCreation -OperationName $OperationContext.OperationName `
                -EntryId ('CCDC.' + $accountName + '.Ensure') -AccountName $accountName `
                -AccountPresentBefore:$ccdcPriorPresent -AccountSidBefore $ccdcPriorSid `
                -Mutation $ensureMutation -Observe $ensureObservation

            $ccdcPasswordSid = [string]$ensureResult.ObservedState.AccountSid
            $ccdcPasswordName = $accountName
            $ccdcPasswordSalt = $saltPhrase
            $ccdcPasswordWordlist = $wordlistData
            $passwordMutation = {
                Set-LocalGpoAccountPasswordBySid -AccountSid $ccdcPasswordSid -Username $ccdcPasswordName `
                    -PasswordPrompt "Enter password for ${ccdcPasswordName}: " `
                    -SaltPhrase $ccdcPasswordSalt -WordlistData $ccdcPasswordWordlist
            }
            $passwordObservation = {
                Get-LocalGpoPasswordAccountObservation -AccountSid $ccdcPasswordSid -IsDomainController $false
            }
            $null = Invoke-LocalGpoAccountPasswordMutation -OperationName $OperationContext.OperationName `
                -EntryId ('CCDC.' + $accountName + '.Password') -AccountSid $ccdcPasswordSid `
                -AccountName $accountName -Mutation $passwordMutation -Observe $passwordObservation

            if ($accountName -eq 'ccdcuser1') {
                $membershipGroupSid = 'S-1-5-32-544'
                $membershipMembers = @(Get-LocalGroupMember -SID $membershipGroupSid -ErrorAction Stop)
                $membershipMatches = @($membershipMembers | Where-Object {
                    [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $ccdcPasswordSid, [StringComparison]::OrdinalIgnoreCase)
                })
                if ($membershipMatches.Count -gt 1) {
                    throw "Administrators membership discovery returned duplicate rows for '$ccdcPasswordSid'."
                }
                $membershipWasPresent = $membershipMatches.Count -eq 1
                $membershipMemberName = if ($membershipWasPresent) { [string]$membershipMatches[0].Name } else { $accountName }
                $membershipPrior = [pscustomobject]@{
                    GroupSid = $membershipGroupSid
                    PrincipalSid = $ccdcPasswordSid.ToUpperInvariant()
                    Present = $membershipWasPresent
                    Name = $membershipMemberName
                    ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
                }
                $ccdcMembershipName = $accountName
                $ccdcMembershipSid = $ccdcPasswordSid
                $ccdcMembershipWasPresent = $membershipWasPresent
                $ccdcMembershipActionState = @{ AdditionInvoked = $false }
                $membershipMutation = {
                    $currentMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
                    $currentMatches = @($currentMembers | Where-Object {
                        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $ccdcMembershipSid, [StringComparison]::OrdinalIgnoreCase)
                    })
                    if ($currentMatches.Count -gt 1) {
                        throw "Administrators membership discovery returned duplicate rows for '$ccdcMembershipSid'."
                    }
                    if ($currentMatches.Count -eq 0) {
                        $memberSid = ConvertTo-LocalGpoCCDCMemberSid -AccountSid $ccdcMembershipSid
                        $ccdcMembershipActionState.AdditionInvoked = $true
                        Add-LocalGroupMember -Group 'Administrators' -Member $memberSid -ErrorAction Stop
                    }
                }
                $membershipObservation = {
                    Get-LocalGpoCCDCAdminMembershipObservation -AccountName $ccdcMembershipName `
                        -AccountSid $ccdcMembershipSid -WasPresentBefore $ccdcMembershipWasPresent `
                        -AdditionInvoked ([bool]$ccdcMembershipActionState.AdditionInvoked)
                }
                $null = Invoke-LocalGpoOwnedMembershipAddition -OperationName $OperationContext.OperationName `
                    -EntryId 'CCDC.ccdcuser1.Administrators' -AccountName $accountName `
                    -GroupSid $membershipGroupSid -PrincipalSid $ccdcPasswordSid `
                    -ImmediatePriorMembership $membershipPrior -Mutation $membershipMutation -Observe $membershipObservation
            }

            Write-Status -Level Success "$accountName ready" -State $State
        } catch {
            if ($null -ne $script:LocalGpoOwnershipSession -and $script:LocalGpoOwnershipSession.Faulted) { throw }
            $failureMessage = "${accountName}: $($_.Exception.Message)"
            $failures.Add($failureMessage)
            Write-Status -Level Warning "Local user '$accountName' not set up: $($_.Exception.Message)" `
                -LogMessage "Local user '$accountName' setup failed: $($_.Exception.Message)" -State $State
        }
    }

    if ($failures.Count -gt 0) {
        throw "Failed to create or configure $($failures.Count) competition account(s): $($failures -join '; ')"
    }
    Write-Status -Level Success 'Local competition users configured.' -LogMessage 'Local competition users configured.' -State $State
}

function Create-CCDCUsers {
    [CmdletBinding()]
    param(
        [string]$SaltPhrase,
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Add Competition Users' `
        -ProgressMessage 'Creating or updating local competition accounts ccdcuser1 and ccdcuser2' `
        -ScriptBlock {} -ComponentArguments @{ SaltPhrase = $SaltPhrase } -StepLabel $StepLabel -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Add Competition Users' -Implementation {
    param($OperationContext, [hashtable]$ComponentArguments)
    Invoke-LocalGpoCCDCAccounts -OperationContext $OperationContext -ComponentArguments $ComponentArguments
}
