#Requires -Version 5.1

<#
.SYNOPSIS
    Configures Windows Firewall: default inbound Block plus Allow rules for chosen ports.

.DESCRIPTION
    This function consolidates all firewall configuration logic. It enables every profile,
    disables all pre-existing rules, and sets DefaultInboundAction to Block. There is no
    "Deny All" rule and no rule priority: Windows Firewall has no priorities. Inbound traffic
    is allowed only when an enabled Allow rule matches it, and an enabled Block rule that
    matches always wins over an Allow rule. It then handles three scenarios:

    - -FirewallPorts given: allows exactly those ports (no prompts).
    - -NonInteractive without ports: default Block only for Local; common AD/DC ports for AD.
    - Neither: prompts for ports and confirmation.

    -AdditionalPorts are added on top of whichever set was chosen.

    -Prompt picks the base set the same way -NonInteractive does (-FirewallPorts, else the
    AD ports on a DC), then asks for any additional ports to allow on top of it.

    Existing "Allow <Protocol> <Port>" rules from earlier runs are re-enabled instead of
    duplicated, and enabled Block rules that would override an Allow rule are reported.
    To open a port later without resetting the firewall, use Add-FirewallPort.

    Domain-vs-Local branching is driven by $State.Context.OS.IsDomainController.

.PARAMETER FirewallPorts
    Ports to allow. When given, no prompts are shown and no ports are added automatically.

.PARAMETER AdditionalPorts
    Extra ports to allow on top of -FirewallPorts, the DC defaults, or the ports chosen at
    the prompt - e.g. a database or web port the box is known to need.

.PARAMETER NonInteractive
    Never prompt (used by Invoke-LocalHardening), unless -Prompt is also given.

.PARAMETER Prompt
    Keep the default ports (or -FirewallPorts), then ask for any additional ports to allow.
    Enter port numbers directly, separated by commas; Enter adds none.

.PARAMETER PreserveManagementPort
    When set, creates Allow rules for TCP 5986 (WinRM-HTTPS) and TCP 5985
    (WinRM-HTTP) after all existing rules are disabled, so a remote session
    applying this over WinRM does not lock itself out. The later port-rule loop
    skips both to avoid duplicates.

.PARAMETER BackupPath
    Path of an already-exported firewall policy (.wfw), such as the mandatory one-shot export
    from New-LocalHardeningBackup. When given, this function does not write its own fwback
    file; the file must exist and be non-empty or the step fails before changing anything.

.PARAMETER PreserveSsh
    Local-path option. Before enabling profiles, disabling rules, or setting DefaultInboundAction
    Block, establishes and verifies an inbound TCP 22 allow rule (plus -ManagementPorts) and
    excludes those rules from the disable-all phase, so access never lapses. Fails before any
    restriction if SSH cannot be assured: a domain policy that forbids merging local rules
    (AllowLocalFirewallRules False), or an enabled Block rule for TCP 22 that cannot be removed
    (any non-local one). Re-verified after the restrictions are applied.

.PARAMETER ManagementPorts
    With -PreserveSsh only: remote-access ports kept open in addition to TCP 22. Defaults to
    RDP 3389 and WinRM 5985/5986. Pass an empty array to keep only SSH.
#>
function Set-FirewallConfiguration {
    [CmdletBinding()]
    param(
        [int[]]$FirewallPorts,

        [int[]]$AdditionalPorts,

        [switch]$NonInteractive,

        [switch]$Prompt,

        [switch]$PreserveManagementPort
    ,
        [string]$BackupPath
    ,
        [switch]$PreserveSsh
    ,
        [int[]]$ManagementPorts = @(3389, 5985, 5986)
    ,
        [object]$State = $null
    ,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }


    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName "Configure Firewall" -ScriptBlock {
        try {
            $portsToAllow = @()
            $isDC = $State.Context.OS.IsDomainController

            if ($isDC) {
                $commonADorDC = @(53, 139, 88, 67, 68, 135, 389, 445, 636, 3268, 3269, 464)
            }

            # Explicit ports: use exactly these
            if ($null -ne $FirewallPorts -and $FirewallPorts.Count -gt 0) {
                $portsToAllow = $FirewallPorts
                Write-Status "Using firewall ports from parameter: $($portsToAllow -join ', ')" -State $State
            }
            # Non-interactive without ports: AD ports on a DC; on a local machine only the Deny All Inbound rule (SSH 22 and management-port allows are still added when -PreserveSsh is set)
            elseif ($NonInteractive -or $Prompt) {
                if ($isDC) {
                    $portsToAllow = $commonADorDC
                    Write-Status "Using common AD ports: $($portsToAllow -join ', ')" -State $State
                } else {
                    Write-Status "No ports specified - applying Deny All Inbound rule only" -State $State
                }
            }
            # Interactive: one multi-select prompt over the suggested ports; unlisted ports
            # can be typed too. On a DC, Enter keeps the AD ports; elsewhere Enter = none.
            else {
                $portOptions = @(Get-FirewallPortOptions -IsDC:$isDC)
                $defaultKeys = @($portOptions | Where-Object { $_.Default } | ForEach-Object { $_.Key })
                Write-Host "Suggested ports are common scored services and/or ports AD needs." -ForegroundColor DarkGray
                if (-not $isDC) {
                    Write-Host "AD ports are listed in case this box is joined to a domain later." -ForegroundColor DarkGray
                }

                $ready = $false
                while ($true) {
                    $desigPorts = Read-Choice -Title "Firewall Ports" -Prompt "Ports to allow" -Options $portOptions -State $State `
                        -Multiple -AllowCustom -AllowEmpty -AllowQuit -Default $defaultKeys `
                        -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
                    if ($null -eq $desigPorts) { break }

                    Write-Banner "Designated Ports" -Style Inline -State $State
                    if ($desigPorts.Count -gt 0) {
                        Write-Host (($desigPorts | Sort-Object) -join ', ')
                    } else {
                        Write-Host "(none - Deny All Inbound only)"
                    }
                    if ((Read-YesNo -Message "Are these ports correct (y/n)? " -State $State) -eq 'y') {
                        $portsToAllow = $desigPorts
                        $ready = $true
                        break
                    }
                }

                if (-not $ready) {
                    # Invoke-HardeningOperation counts OperationCanceledException as a skip.
                    throw [System.OperationCanceledException]::new("Firewall configuration cancelled by user")
                }
            }

            # -Prompt: keep the base set, then ask for extra ports on top of it.
            $promptedPorts = @()
            if ($Prompt) {
                $alreadyAllowed = @(@($portsToAllow) + @($AdditionalPorts) | Where-Object { "$_" -ne '' } | ForEach-Object { [int]"$_" } | Sort-Object -Unique)
                if ($alreadyAllowed.Count -gt 0) {
                    Write-Status "Already allowed: $($alreadyAllowed -join ', ')" -State $State
                }
                try {
                    $promptedPorts = Read-Choice -Title "Additional Ports" -Prompt "Any additional ports to open" -Options @() -State $State `
                        -Multiple -AllowCustom -AllowEmpty `
                        -Hint "enter port numbers separated by commas" `
                        -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
                } catch {
                    # No console (e.g. over WinRM): still apply the firewall, just without extras.
                    $promptedPorts = @()
                    Write-Status -Level Warning "Cannot ask for extra ports in this session; using the ports above only (pass -NoPrompt to skip the question)" `
                        -LogMessage "Extra-port prompt unavailable: $($_.Exception.Message)" -State $State
                }
            }

            # Add-on ports; also validates, de-duplicates, and drops blank prompt entries
            $extraPorts = @(@($AdditionalPorts) + @($promptedPorts) | Where-Object { $null -ne $_ })
            $portsToAllow = @((ConvertTo-PortList -Ports (@($portsToAllow) + $extraPorts | ForEach-Object { "$_" })) | Sort-Object -Unique)
            if ($extraPorts.Count -gt 0) {
                Write-Status "Additional ports: $($extraPorts -join ', ')" -LogMessage "Additional firewall ports: $($extraPorts -join ', ')" -State $State
            }

            if ($BackupPath) {
                # Local path: the mandatory one-shot export already exists; reuse it, never write another.
                if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf) -or (Get-Item -LiteralPath $BackupPath).Length -eq 0) {
                    throw "Firewall backup '$BackupPath' is missing or empty; refusing to change the firewall without it."
                }
                Write-Status "Reusing one-shot firewall backup $BackupPath" -State $State
            } else {
            # Back up the current policy. One file per run, so re-running never overwrites the
            # original pre-hardening backup. netsh reports failure only through its exit code.
            $FirewallBackupPath = Join-Path $State.Context.LogPath "fwback_$(Get-Date -Format 'yyyyMMdd_HHmmss').wfw"
            Write-Status "Backing up current Windows Firewall policy to $FirewallBackupPath" -State $State
            $netshOutput = netsh advfirewall export "$FirewallBackupPath" 2>&1
            if ($LASTEXITCODE -eq 0 -and (Test-Path $FirewallBackupPath)) {
                Write-Status -Level Success "Backup saved. To restore: netsh advfirewall import `"$FirewallBackupPath`"" -State $State
            } else {
                Write-Status -Level Warning "Firewall backup failed (continuing): $(($netshOutput | Out-String).Trim())" -State $State
            }
            }

            # Local path: establish and verify SSH (and the default management ports) BEFORE any
            # restriction, and keep those rules out of the disable-all phase below.
            $keepRuleNames = @()
            $preservedPorts = @()
            if ($PreserveSsh) {
                $preservedPorts = @(@(22) + @($ManagementPorts) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ } | Sort-Object -Unique)
                Assert-FirewallLocalRulesMergeable
                foreach ($p in $preservedPorts) { $null = Set-FirewallAllowRule -Port $p -Protocol TCP }
                Confirm-FirewallSshAllowRule -State $State
                $keepRuleNames = @($preservedPorts | ForEach-Object { "Allow TCP $_" })
                Write-Status -Level Success "SSH (TCP 22) allow rule established and verified before restricting the firewall; preserved TCP ports: $($preservedPorts -join ', ')" -State $State
            }

            # Enable the firewall profiles and disable all pre-existing inbound and outbound rules
            Set-NetFirewallProfile -All -Enabled True

            # Disable ALL rules (including any pre-existing ones). This must run BEFORE the
            # management-port Allow rules are created below, otherwise it would disable them
            # and a remote WinRM session applying this would lock itself out. With -PreserveSsh
            # the rules established above are excluded, so access never lapses.
            if ($PreserveSsh) {
                Get-NetFirewallRule | Where-Object { $keepRuleNames -notcontains $_.DisplayName } | Disable-NetFirewallRule
            } else {
                Get-NetFirewallRule | Disable-NetFirewallRule
            }

            # Default inbound action Block (anything without an enabled Allow rule is dropped); outbound stays Allow
            Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow

            # Keep WinRM (5985 HTTP, 5986 HTTPS) reachable when hardening over a remote session.
            if ($PreserveManagementPort) {
                $null = Set-FirewallAllowRule -Port 5986 -Protocol TCP
                Write-Status -Level Success "Added TCP inbound rules for port 5986 (WinRM-HTTPS, preserved management port)" -LogOnly -State $State
                $null = Set-FirewallAllowRule -Port 5985 -Protocol TCP
                Write-Status -Level Success "Added TCP inbound rules for port 5985 (WinRM-HTTP, preserved management port)" -LogOnly -State $State
            }

            # If ports are specified, create Allow rules for them (an enabled Allow rule admits matching traffic despite DefaultInboundAction Block)
            if ($portsToAllow.Count -gt 0) {
                Write-Status "Creating Allow rules for specified ports..." -State $State
                foreach ($port in $portsToAllow) {
                    # Skip the preserved management ports - their Allow rules were already created above.
                    if ($PreserveManagementPort -and ($port -eq 5986 -or $port -eq 5985)) {
                        continue
                    }
                    # -PreserveSsh already created and verified these before restricting.
                    if ($preservedPorts -contains $port) {
                        continue
                    }

                    $description = Get-FirewallPortDescription -Port $port -State $State

                    if ($isDC) {
                        # AD: create both TCP and UDP Allow rules
                        $null = Set-FirewallAllowRule -Port $port -Protocol TCP
                        $null = Set-FirewallAllowRule -Port $port -Protocol UDP
                        Write-Status -Level Success "Added inbound rules for port $port ($description)" -LogOnly -State $State
                    } else {
                        # Local: create TCP-only Allow rule
                        $null = Set-FirewallAllowRule -Port $port -Protocol TCP
                        Write-Status -Level Success "Added TCP inbound rules for port $port ($description)" -LogOnly -State $State
                    }
                }
                Write-Status -Level Success "Allow rules created for ports: $($portsToAllow -join ', ')" -LogMessage "Firewall configured with ports: $($portsToAllow -join ', ')" -State $State
            } else {
                if ($isDC) {
                    Write-Status "No ports specified - only AD rules applied" -LogMessage "Firewall configured with AD rules only (no other ports allowed)" -State $State
                } else {
                    Write-Status "No ports specified - only Deny All Inbound rule applied" -LogMessage "Firewall configured with Deny All Inbound rule only (no ports allowed)" -State $State
                }
            }

            # DC only: re-enable the built-in AD DS and DFS Replication inbound rules, limited to
            # the local subnet. These cover what the port list cannot: AD's dynamic RPC ports
            # (replication, Netlogon, SAM/LSA) and SYSVOL replication. Selected by rule group, not
            # by name wildcards: "*RPC*" also matched the Remote Service / Scheduled Task / Event
            # Log / WMI management rules, and "*445*" re-scoped this function's own Allow rules.
            if ($isDC) {
                $adRules = @(Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayGroup -in 'Active Directory Domain Services', 'DFS Replication' })
                if ($adRules.Count -gt 0) {
                    $adRules | Set-NetFirewallRule -RemoteAddress LocalSubnet -Enabled True
                    Write-Status -Level Success "Re-enabled $($adRules.Count) AD DS / DFS Replication rule(s) for the local subnet" -State $State
                } else {
                    Write-Status -Level Warning "No 'Active Directory Domain Services' firewall rules found; AD RPC traffic (replication, domain joins) may be blocked" -State $State
                }
            }

            if ($PreserveSsh) {
                # Final proof after profiles, rule disabling and DefaultInboundAction Block took effect.
                Confirm-FirewallSshAllowRule -State $State -VerifyOnly
            }

            Write-Status -Level Success "Firewall configured successfully" -LogMessage "Firewall configuration completed" -State $State
        } catch {
            if ($_.Exception -isnot [System.OperationCanceledException]) {
                Write-Status -Level Error "Firewall configuration failed: $($_.Exception.Message)" -State $State
            }
            throw
        }
    }
}

# Local-path helpers for -PreserveSsh (not exported; see Set-FirewallConfiguration).

# Throws when a domain policy forbids merging local firewall rules, because local Allow rules
# (including SSH) would then be ignored. Checked on every profile (fail closed).
function Assert-FirewallLocalRulesMergeable {
    [CmdletBinding()]
    param()
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    $noMerge = @($profiles | Where-Object { "$($_.AllowLocalFirewallRules)" -eq 'False' } | ForEach-Object { "$($_.Name)" })
    if ($noMerge.Count -gt 0) {
        throw "Domain policy sets AllowLocalFirewallRules to False on profile(s) $($noMerge -join ', '); a local TCP 22 allow rule would be ignored, so SSH access cannot be assured. Firewall left unrestricted."
    }
}

# Enabled inbound Block rules in the effective policy that match the protocol/port.
function Get-FirewallBlockingRules {
    [CmdletBinding()]
    param([int]$Port, [string]$Protocol = 'TCP')
    @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Block -Enabled True -ErrorAction Ignore |
        Where-Object {
            $filter = $_ | Get-NetFirewallPortFilter
            $protocolMatches = "$($filter.Protocol)" -eq 'Any' -or "$($filter.Protocol)" -eq $Protocol
            $portMatches = foreach ($localPort in @($filter.LocalPort)) {
                if ("$localPort" -eq 'Any') { $true }
                elseif ("$localPort" -match '^(\d+)-(\d+)$') { $Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2] }
                else { "$localPort" -eq "$Port" }
            }
            $protocolMatches -and ($portMatches -contains $true)
        })
}

# Verifies (and, unless -VerifyOnly, normalizes) the inbound TCP 22 allow rule and removes local
# Block rules that would override it. Throws when SSH cannot be assured.
function Confirm-FirewallSshAllowRule {
    [CmdletBinding()]
    param([switch]$VerifyOnly, [object]$State = $null)
    $port = 22
    $name = "Allow TCP $port"
    $rules = @(Get-NetFirewallRule -DisplayName $name -ErrorAction Ignore)
    if ($rules.Count -eq 0) { throw "SSH cannot be assured: no '$name' rule exists." }
    if (-not $VerifyOnly) {
        foreach ($r in $rules) {
            $r | Set-NetFirewallRule -Enabled True -Profile Any -ErrorAction Stop
            $r | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -RemoteAddress Any -ErrorAction Stop
        }
        $blockers = @(Get-FirewallBlockingRules -Port $port)
        $local = @($blockers | Where-Object { "$($_.PolicyStoreSourceType)" -in @('', 'Local') })
        foreach ($b in $local) {
            Write-Status -Level Warning "Disabling local Block rule '$($b.DisplayName)' that overrides TCP $port" -State $State
            Disable-NetFirewallRule -Name $b.Name -ErrorAction Stop
        }
    }
    $blockers = @(Get-FirewallBlockingRules -Port $port)
    if ($blockers.Count -gt 0) {
        throw "SSH cannot be assured: enabled inbound Block rule(s) override TCP $port ($(($blockers | ForEach-Object { "'$($_.DisplayName)' [$($_.PolicyStoreSourceType)]" }) -join ', ')). Firewall left unrestricted."
    }
    $good = @($rules | Where-Object {
        $fresh = @(Get-NetFirewallRule -Name $_.Name -ErrorAction Ignore)[0]
        $f = $fresh | Get-NetFirewallPortFilter
        $a = $fresh | Get-NetFirewallAddressFilter
        $fresh -and "$($fresh.Enabled)" -eq 'True' -and "$($fresh.Action)" -eq 'Allow' -and "$($fresh.Direction)" -eq 'Inbound' -and
            "$($f.Protocol)" -eq 'TCP' -and (@($f.LocalPort) | Where-Object { "$_" -eq "$port" }) -and
            "$($a.RemoteAddress)" -eq 'Any'
    })
    if ($good.Count -eq 0) { throw "SSH cannot be assured: '$name' is not an enabled inbound Allow rule for TCP $port from any address." }
}
