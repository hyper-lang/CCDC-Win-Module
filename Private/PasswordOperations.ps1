#Requires -Version 5.1

function Get-LocalGpoPasswordAccountByName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][bool]$IsDomainController
    )

    if ($IsDomainController) {
        $escapedName = $AccountName.Replace("'", "''")
        $accounts = @(Get-ADUser -Filter "SamAccountName -eq '$escapedName'" -Properties Enabled, PasswordLastSet -ErrorAction Stop |
            Where-Object { [string]::Equals([string]$_.SamAccountName, $AccountName, [StringComparison]::OrdinalIgnoreCase) })
        if ($accounts.Count -ne 1) {
            throw "User '$AccountName' does not exist or does not resolve to exactly one account."
        }
        $account = $accounts[0]
        $accountSid = if ($null -ne $account.SID -and $null -ne $account.SID.PSObject.Properties['Value']) { [string]$account.SID.Value } else { [string]$account.SID }
        $resolvedName = [string]$account.SamAccountName
    } else {
        $account = Get-LocalUser -Name $AccountName -ErrorAction Stop
        if ($null -eq $account) { throw "User '$AccountName' does not exist." }
        $accountSid = if ($null -ne $account.SID -and $null -ne $account.SID.PSObject.Properties['Value']) { [string]$account.SID.Value } else { [string]$account.SID }
        $resolvedName = [string]$account.Name
    }

    if ($accountSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
        throw "User '$AccountName' did not resolve to a valid stable account SID."
    }
    return [pscustomobject]@{ AccountSid = $accountSid.ToUpperInvariant(); AccountName = $resolvedName }
}

function Get-LocalGpoPasswordAccountObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][bool]$IsDomainController
    )

    if ($IsDomainController) {
        $account = Get-ADUser -Identity $AccountSid -Properties Enabled, PasswordLastSet -ErrorAction Stop
        $observedSid = if ($null -ne $account.SID -and $null -ne $account.SID.PSObject.Properties['Value']) { [string]$account.SID.Value } else { [string]$account.SID }
        $accountName = [string]$account.SamAccountName
        $enabled = if ($null -ne $account.PSObject.Properties['Enabled']) { [bool]$account.Enabled } else { $null }
        $lastSet = if ($null -ne $account.PSObject.Properties['PasswordLastSet']) { $account.PasswordLastSet } else { $null }
    } else {
        $sidObject = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $AccountSid
        } else { $AccountSid }
        $account = Get-LocalUser -SID $sidObject -ErrorAction Stop
        if ($null -eq $account) { throw "Account SID '$AccountSid' no longer resolves to a local account." }
        $observedSid = if ($null -ne $account.SID -and $null -ne $account.SID.PSObject.Properties['Value']) { [string]$account.SID.Value } else { [string]$account.SID }
        $accountName = [string]$account.Name
        $enabled = if ($null -ne $account.PSObject.Properties['Enabled']) { [bool]$account.Enabled } else { $null }
        $lastSet = if ($null -ne $account.PSObject.Properties['PasswordLastSet']) { $account.PasswordLastSet } else { $null }
    }

    if (-not [string]::Equals($observedSid, $AccountSid, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Account observation for '$AccountSid' resolved a different SID."
    }
    $lastSetUtc = $null
    if ($lastSet -is [DateTime]) {
        $lastSetUtc = $lastSet.ToUniversalTime().ToString('o')
    } elseif ($null -ne $lastSet) {
        $lastSetUtc = [string]$lastSet
    }
    return [pscustomobject]@{
        AccountSid = $observedSid.ToUpperInvariant()
        AccountName = $accountName
        AccountPresent = $true
        Enabled = $enabled
        LastSetUtc = $lastSetUtc
    }
}

function Set-LocalGpoAccountPasswordBySid {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][string]$Username,
        [string]$PasswordPrompt,
        [string]$Password,
        [string[]]$WordlistData,
        [string]$SaltPhrase,
        [object]$State = $null
    )

    $isDomainController = [bool](Get-OperatingSystemInfo).IsDomainController
    $null = Get-LocalGpoPasswordAccountObservation -AccountSid $AccountSid -IsDomainController $isDomainController

    if (-not $Password -and $SaltPhrase -and $WordlistData) {
        $Password = New-Password -Username $Username -SeedPhrase $SaltPhrase -WordlistData $WordlistData
    }
    $prompted = -not $Password

    while ($true) {
        if ($prompted) {
            $Password = Read-SecretInput $PasswordPrompt
            if (-not $Password) { throw "No password entered for '$Username'" }
            if ($Password -ne (Read-SecretInput 'Confirm password: ')) {
                Write-Status -Level Warning 'Passwords do not match. Try again (Enter to give up).' -State $State
                continue
            }
        }

        $securePassword = ConvertTo-SecureString -AsPlainText $Password -Force
        try {
            if ($isDomainController) {
                Set-ADAccountPassword -Identity $AccountSid -Reset -NewPassword $securePassword -ErrorAction Stop
            } else {
                $sidObject = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                    New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $AccountSid
                } else { $AccountSid }
                Set-LocalUser -SID $sidObject -Password $securePassword -ErrorAction Stop
            }
            break
        } catch {
            if (-not $prompted) {
                throw "Could not set password for '$Username': $($_.Exception.Message)"
            }
            Write-Status -Level Error "Could not set password for ${Username}: $($_.Exception.Message)" -State $State
            Write-Status -Level Warning 'Try a different password (likely complexity requirements), or press Enter to give up.' -State $State
        }
    }
}

function Test-LocalGpoPathUnderUpstreamSources {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([string]::IsNullOrWhiteSpace([string]$script:UpstreamModuleRoot)) { return $false }
    $fullPath = [IO.Path]::GetFullPath($Path)
    $upstreamRoot = [IO.Path]::GetFullPath([string]$script:UpstreamModuleRoot).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    if ([string]::Equals($fullPath, $upstreamRoot, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = $upstreamRoot + [IO.Path]::DirectorySeparatorChar
    return $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-LocalGpoAdministratorPassword {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [hashtable]$ComponentArguments = @{},
        [object]$State = $null
    )

    if (-not $State -and $OperationContext) {
        $State = $OperationContext.State
    }
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $saltPhrase = if ($ComponentArguments.ContainsKey('SaltPhrase')) { [string]$ComponentArguments.SaltPhrase } else { '' }
    $wordlistData = @()
    if ($saltPhrase) {
        if ($saltPhrase.Length -lt 8) { throw 'Salt phrase must be at least 8 characters long.' }
        $wordlistData = @(Get-CompetitionWordlistData)
    }

    $isDomainController = [bool](Get-OperatingSystemInfo).IsDomainController
    $account = Get-LocalGpoPasswordAccountByName -AccountName 'Administrator' -IsDomainController $isDomainController
    $accountSid = [string]$account.AccountSid
    $accountName = [string]$account.AccountName
    $capturedSalt = $saltPhrase
    $capturedWordlist = $wordlistData
    $capturedIsDomainController = $isDomainController
    $mutation = {
        Set-LocalGpoAccountPasswordBySid -AccountSid $accountSid -Username 'Administrator' `
            -PasswordPrompt 'Enter new password for Administrator: ' -SaltPhrase $capturedSalt -WordlistData $capturedWordlist -State $State
    }
    $observe = {
        Get-LocalGpoPasswordAccountObservation -AccountSid $accountSid -IsDomainController $capturedIsDomainController
    }
    Invoke-LocalGpoAccountPasswordMutation -OperationName 'Change Administrator Password' `
        -EntryId 'Administrator.Password' -AccountSid $accountSid -AccountName $accountName `
        -Mutation $mutation -Observe $observe | Out-Null
}

function Invoke-LocalGpoZuluPasswordOperation {
    [CmdletBinding()]
    param(
        [hashtable]$Arguments = @{},
        $OperationContext,
        [object]$State = $null
    )

    if (-not $State -and $OperationContext) {
        $State = $OperationContext.State
    }
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $generateOnly = [bool]$Arguments.GenerateOnly
    $isWindowsPlatform = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $writeLinuxGenerateCsv = $generateOnly -and -not $isWindowsPlatform
    $outputDirectory = [string]$Arguments.OutputDirectory
    $outputDirectorySpecified = -not [string]::IsNullOrWhiteSpace($outputDirectory)
    if (-not $outputDirectory) {
        if ($writeLinuxGenerateCsv) {
            $outputDirectory = (Get-Location).Path
        } elseif ($State -and $State.Context -and $State.Context.LogPath) {
            $outputDirectory = [string]$State.Context.LogPath
        } else {
            $outputDirectory = [string]$script:DefaultLogPath
        }
    }
    if (Test-LocalGpoPathUnderUpstreamSources -Path $outputDirectory) {
        if ($outputDirectorySpecified) {
            throw 'Generated Zulu output cannot be written inside the upstream WindowsHardening source tree.'
        }
        $outputDirectory = Join-Path ([IO.Path]::GetTempPath()) 'LocalGpoHardening'
    }
    if ((-not $generateOnly -or $writeLinuxGenerateCsv) -and -not (Test-Path $outputDirectory)) {
        New-Item -Path $outputDirectory -ItemType Directory -Force | Out-Null
    }

    $exportUsersFile = [IO.Path]::Combine($outputDirectory, 'users_zulu.csv')
    $logFile = [IO.Path]::Combine($outputDirectory, 'zulu.log')
    $wordlistFile = [IO.Path]::Combine($script:DataPath, 'wordlist.txt')
    $excludedUsers = @('Administrator', 'ccdcuser1', 'ccdcuser2', 'ccdcuser3')

    Write-Status 'Starting Zulu password generator' -State $State
    Write-ZuluLog -Message "Script started at $(Get-Date)" -LogFile $logFile -GenerateOnly:$generateOnly
    Write-Status "Users excluded from rotation: $($excludedUsers -join ', ')" -State $State
    if (-not $generateOnly) { Test-Prerequisites }

    $isDomainController = [bool](Get-OperatingSystemInfo).IsDomainController
    if ($isDomainController) { Write-Status 'Domain Controller detected - AD password operations will be used' -State $State }

    $saltPhrase = [string]$Arguments.SaltPhrase
    if ($saltPhrase) {
        if ($saltPhrase.Length -lt 8) { throw 'Salt phrase must be at least 8 characters long.' }
        $seedPhrase = $saltPhrase
    } else {
        while ($true) {
            $seedPhrase = Read-SecretInput 'Enter seed phrase: '
            $confirmSeedPhrase = Read-SecretInput 'Confirm seed phrase: '
            if ($seedPhrase -ne $confirmSeedPhrase) {
                Write-Status -Level Warning 'Seed phrases do not match. Please retry.' -NoLog -State $State
                continue
            }
            if ($seedPhrase.Length -lt 8) {
                Write-Status -Level Warning 'Seed phrase must be at least 8 characters long. Please retry.' -NoLog -State $State
                continue
            }
            break
        }
    }

    if (-not (Test-Path $wordlistFile)) {
        $wordlistUrl = [string]$Arguments.WordlistUrl
        Write-Status "Downloading wordlist from $wordlistUrl" -State $State
        if (-not (Get-FileFromUrl -Url $wordlistUrl -OutputPath $wordlistFile)) {
            throw "Failed to download wordlist from $wordlistUrl"
        }
    }
    $wordlistData = @(Get-Content $wordlistFile)

    $user = [string]$Arguments.User
    $usersFile = [string]$Arguments.UsersFile
    $rawUsers = if ($user) {
        @($user)
    } elseif ($usersFile) {
        if (-not (Test-Path $usersFile)) { throw "Users file not found: $usersFile" }
        Get-Content $usersFile
    } elseif ($isDomainController) {
        Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.Enabled } | Select-Object -ExpandProperty SamAccountName
    } else {
        Get-LocalUser | Where-Object { $_.Enabled } | Select-Object -ExpandProperty Name
    }

    $users = @($rawUsers | Where-Object { $_ -notin $excludedUsers })
    Write-Status "Generating passwords for $($users.Count) user(s)" -State $State

    $failedUsers = 0
    $generatedRows = @()
    if (-not $generateOnly -or $writeLinuxGenerateCsv) {
        Remove-Item $exportUsersFile -ErrorAction Ignore
        if (-not $writeLinuxGenerateCsv) {
            New-Item -ItemType File -Path $exportUsersFile -Force | Out-Null
        }
    }

    foreach ($usernameValue in $users) {
        $username = [string]$usernameValue
        $password = New-Password -Username $username -SeedPhrase $seedPhrase -WordlistData $wordlistData
        if ($writeLinuxGenerateCsv) {
            $generatedRows += [pscustomobject]@{ Username = $username; Password = $password }
        }

        if (-not $generateOnly) {
            try {
                $account = Get-LocalGpoPasswordAccountByName -AccountName $username -IsDomainController $isDomainController
                $accountSid = [string]$account.AccountSid
                $accountName = [string]$account.AccountName
                $capturedUser = $accountName
                $capturedSid = $accountSid
                $capturedPassword = $password
                $capturedIsDomainController = $isDomainController
                $mutation = {
                    Set-LocalGpoAccountPasswordBySid -AccountSid $capturedSid -Username $capturedUser -Password $capturedPassword
                }
                $observe = {
                    Get-LocalGpoPasswordAccountObservation -AccountSid $capturedSid -IsDomainController $capturedIsDomainController
                }
                Invoke-LocalGpoAccountPasswordMutation -OperationName 'Zulu Passwords' -EntryId 'EligibleAccounts.Passwords' `
                    -AccountSid $accountSid -AccountName $accountName -Mutation $mutation -Observe $observe | Out-Null

                if ($isDomainController) {
                    Write-Status -Level Success "Changed AD password for ${username}" -State $State
                    Write-ZuluLog -Message "Successfully changed AD password for ${username}." -LogFile $logFile -GenerateOnly:$generateOnly
                } else {
                    Write-Status -Level Success "Changed password for ${username}" -State $State
                    Write-ZuluLog -Message "Successfully changed password for ${username}." -LogFile $logFile -GenerateOnly:$generateOnly
                }
                Add-Content -Path $exportUsersFile -Value $username
            } catch {
                $failedUsers++
                Write-Status -Level Error "Failed to change password for ${username}: $($_.Exception.Message)" -State $State
                Write-ZuluLog -Message "Failed to change password for ${username}.: $($_.Exception.Message)" -LogFile $logFile -GenerateOnly:$generateOnly
            }
        } else {
            Write-Host "Generated password for user '${username}': ${password}"
        }
    }

    if ($writeLinuxGenerateCsv) {
        $csvHeader = 'Username,Password'
        if ($generatedRows.Count -gt 0) {
            Set-Content -LiteralPath $exportUsersFile -Value $csvHeader -Encoding UTF8 -Force
            foreach ($row in $generatedRows) {
                Add-Content -LiteralPath $exportUsersFile -Value "$($row.Username),$($row.Password)" -Encoding UTF8
            }
        } else {
            $csvHeader | Set-Content -LiteralPath $exportUsersFile -Encoding UTF8 -Force
        }
        Write-Status "Generated password CSV: $exportUsersFile" -LogMessage "Generated password CSV at $exportUsersFile" -State $State
    }

    if ($generateOnly) {
        Set-OperationStatus 'Change Passwords' 'Generated only (no changes)'
    } elseif ($failedUsers -gt 0) {
        Set-OperationStatus 'Change Passwords' "Failed for $failedUsers of $($users.Count) user(s)"
    } else {
        Set-OperationStatus 'Change Passwords' 'Executed successfully'
    }

    Write-Host "`nDone!" -ForegroundColor Green
    $problems = @()
    if ($failedUsers -gt 0) { $problems += "password change failed for $failedUsers of $($users.Count) user(s)" }
    if ($problems) { throw ($problems -join '; ') }
}

function Set-AdministratorPassword {
    [CmdletBinding()]
    param(
        [string]$SaltPhrase,
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Change Administrator Password' -ScriptBlock {} `
        -ComponentArguments @{ SaltPhrase = $SaltPhrase } `
        -StepLabel $StepLabel `
        -State $State
}

function Set-ZuluPassword {
    [CmdletBinding()]
    param(
        [Alias('h')][switch]$Help,
        [string]$User,
        [Alias('U')][string]$UsersFile,
        [Alias('g')][switch]$GenerateOnly,
        [Alias('s', 'Seed')][string]$SaltPhrase,
        [Parameter(HelpMessage = 'If we need to download the wordlist, this is the URL to get it from')]
        [Alias('url')][string]$WordlistUrl = "$script:CcdcRepoUrl/wordlist.txt",
        [string]$OutputDirectory,
        [string]$StepLabel,
        [object]$State = $null
    )

    if ($Help) {
        Write-Host 'Usage: Set-ZuluPassword [options]' -ForegroundColor Green
        Write-Host 'Default behavior asks for a seed phrase and changes passwords for all auto-detected users minus excluded users.' -ForegroundColor Green
        Write-Host "`nOptions:" -ForegroundColor Yellow
        @(
            '  -Help, -h          Show this help message',
            '  -User              Change password for a single user',
            '  -UsersFile, -U     Change passwords for newline-separated users in a file (-u also means this)',
            '  -GenerateOnly, -g  Generate/print passwords only, do not change them',
            '  -SaltPhrase, -s    Salt phrase (non-interactive; skips prompt). Alias: -Seed',
            '  -url <url>         The url to the wordlist (used only if Data\wordlist.txt is missing)',
            '  -OutputDirectory   Where zulu.log / users_zulu.csv go (default: log directory)'
        ) | ForEach-Object { Write-Host $_ -ForegroundColor Cyan }
        return
    }

    $componentArguments = @{
        User = $User
        UsersFile = $UsersFile
        GenerateOnly = [bool]$GenerateOnly
        SaltPhrase = $SaltPhrase
        WordlistUrl = $WordlistUrl
        OutputDirectory = $OutputDirectory
    }
    if ($GenerateOnly) {
        Invoke-LocalGpoZuluPasswordOperation -Arguments $componentArguments -State $State
        return
    }
    Invoke-HardeningOperation -OperationName 'Zulu Passwords' -ScriptBlock {} -ComponentArguments $componentArguments -StepLabel $StepLabel -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Change Administrator Password' -Implementation {
    param($OperationContext, [hashtable]$ComponentArguments)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    Invoke-LocalGpoAdministratorPassword -OperationContext $OperationContext -ComponentArguments $ComponentArguments -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Zulu Passwords' -Implementation {
    param($OperationContext, [hashtable]$ComponentArguments)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    Invoke-LocalGpoZuluPasswordOperation -Arguments $ComponentArguments -OperationContext $OperationContext -State $State
}
