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

.PARAMETER GuardSsh
    (Alias -PreserveSsh.) Local-path option. Before enabling profiles, disabling rules, or setting DefaultInboundAction
    Block, establishes and verifies the inbound allow rules for the chosen -ManagementPorts
    (SSH 22 only when it is chosen) and excludes them from the disable-all phase, so chosen
    access never lapses. Fails before any restriction if a chosen port cannot be assured: a domain policy that forbids merging local rules
    (AllowLocalFirewallRules False), or an enabled Block rule for TCP 22 that cannot be removed
    (any non-local one). Re-verified after the restrictions are applied.

.PARAMETER FirewallMode
    Policy (default) or Direct. Only used with -GuardSsh (the local path).
    Policy writes the CCDC rules and per-profile settings to the LOCAL GROUP POLICY store
    (-PolicyStore localhost), mirroring the domain baseline: every profile enabled, inbound and
    outbound Block, local firewall and IPsec rules ignored (AllowLocalFirewallRules and
    AllowLocalIPsecRules False), dropped-packet logging. SSH is written first (rule
    CCDC-Allow-SSH-Mgmt) and proven in the ACTIVE store before anything is restricted; local
    rules are ignored last; SSH is re-proven and the local policy rolled back if it cannot be.
    RDP/WinRM get their own CCDC-Allow-RDP-Mgmt and CCDC-Allow-WinRM-Mgmt rules. Because outbound
    is Block, explicit CCDC-Allow-Out-* rules are written: DNS, DHCP, NTP, HTTP, HTTPS and ICMPv4
    echo always; Kerberos, kpasswd, LDAP, LDAPS, SMB, Global Catalog and RPC (135 and 49152-65535,
    scoped to the discovered domain controllers, open to any address if they cannot be found) on
    a domain-joined machine. No outbound WinRM. IPv6 is contained with six CCDC-IPv6-* rules (block
    protocol 41 and Teredo UDP 3544 outbound; block routable IPv6 in and out, scoped to exclude ::, ::1,
    fe80::/10 and ff02::/16 because Block beats Allow; allow ICMPv6 types 1-4 and 133-137 on link-local;
    no loopback rule: Windows Firewall does not filter loopback). DHCPv6 stays blocked by the Block default. Section restore removes them.
    Direct is the previous behavior: rules are created and disabled in the live firewall.
    A domain GPO that sets AllowLocalFirewallRules False stops Policy mode (edit the domain GPO).

.PARAMETER OutboundPorts
    Policy mode only: extra outbound TCP ports to allow (for example 9997 for a Splunk forwarder),
    each as its own CCDC-Allow-Out-TCP-<port> rule.

.PARAMETER SplunkAddress
    Policy mode only: Splunk server address. Adds CCDC-Allow-Out-Splunk-9997 and -8000, scoped to it
    when it is an IPv4 address (open to any address otherwise).

.PARAMETER FirewallProfiles
    Service profiles to allow inbound (names from Data/FirewallProfiles.psd1: Web, Mail, DNS, FTP, SMB, MSSQL,
    MySQL, PostgreSQL, SNMP, Ping). Each port gets its own CCDC-Allow-<Profile>-<Proto>-<port> rule; the
    profile's outbound entries (mail 25, FTP active 20) get CCDC-Allow-Out-<Profile>-... rules. The baseline
    (DNS, DHCP, NTP, web, ICMP echo, AD set when domain joined, Splunk with an address) is always allowed and
    never asked. With -Prompt and no -FirewallProfiles/-FirewallPorts the profiles are asked interactively
    (Enter = none). Policy mode writes them to the local policy; Direct mode opens their single TCP ports.

.PARAMETER IncludeOptionalPorts
    Also allow the profiles' optional entries (SQL Browser UDP 1434, MySQL X 33060, SNMP traps out 162).
    Asked as one question at the prompt; off by default.

.PARAMETER ManagementPorts
    With -GuardSsh only: the remote-access ports to keep open. SSH (22), RDP (3389) and WinRM
    (5985/5986) are each a separate choice and each gets its own rule; none is forced open.
    Defaults to none (nothing remote stays open: a session over a closed channel is cut off).
    Pass 22,3389,5985,5986 to keep all of them. Every chosen rule is proved before restricting.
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
        [Alias('PreserveSsh')]
        [switch]$GuardSsh
    ,
        [ValidateSet('Policy', 'Direct')]
        [string]$FirewallMode = 'Policy'
    ,
        [int[]]$OutboundPorts
    ,
        [string]$SplunkAddress
    ,
        [int[]]$ManagementPorts = @()
    ,
        [string[]]$FirewallProfiles
    ,
        [switch]$IncludeOptionalPorts
    ,
        [object]$State = $null
    ,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # 'Failed' when the step threw (anything but an operator cancel); the local run checks it before any bulk import.
    $script:FirewallStepOutcome = 'Started'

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
            # No explicit ports. Neither -NonInteractive nor -Prompt means an interactive standalone call: it gets the
            # same profile and extra-port questions as -Prompt (the old single "Firewall Ports" list is retired).
            # AD ports on a DC; elsewhere nothing beyond the baseline, the chosen remote access, profiles and extra ports.
            else {
                if (-not $NonInteractive -and -not $Prompt) { $Prompt = [switch]$true }
                if ($isDC) {
                    $portsToAllow = $commonADorDC
                    Write-Status "Using common AD ports: $($portsToAllow -join ', ')" -State $State
                } else {
                    Write-Status "No ports specified - baseline, chosen remote access, profiles and extra ports only" -State $State
                }
            }

            # Profiles (task 049): validated against the catalog; asked at the prompt when none were given.
            $profilesChosen = @(Resolve-FirewallProfileName -Name $FirewallProfiles)
            $includeOptional = [bool]$IncludeOptionalPorts
            $profileGiven = $PSBoundParameters.ContainsKey('FirewallProfiles')
            if ($Prompt -and -not $profileGiven -and -not ($null -ne $FirewallPorts -and $FirewallPorts.Count -gt 0)) {
                $joinedNow = [bool]($State.Context.OS -and $State.Context.OS.PSObject.Properties['IsDomainJoined'] -and $State.Context.OS.IsDomainJoined)
                $baseScopes = @('All'); if ($joinedNow) { $baseScopes += 'DomainJoined' }; if ($SplunkAddress) { $baseScopes += 'Splunk' }
                $baseText = @(Get-FirewallBaselinePorts -Scope $baseScopes | Group-Object Direction | ForEach-Object { "$($_.Name.ToLower()): " + ((@($_.Group | ForEach-Object { $_.Name } | Select-Object -Unique)) -join ', ') }) -join ' | '
                Write-Status "Always allowed (baseline, not asked): $baseText" -State $State
                try {
                    $profilesChosen = @()
                    while ($true) {
                        $picked = Read-Choice -Title 'Firewall Profiles' -Prompt 'Service profiles to allow (Enter = none)' -Options @(Get-FirewallProfileOptions) -State $State -Multiple -AllowEmpty -AllowQuit
                        if ($null -eq $picked) { throw [System.OperationCanceledException]::new('Firewall configuration cancelled by user') }
                        $picked = @(Resolve-FirewallProfileName -Name @($picked))
                        Write-Banner 'Selected Profiles' -Style Inline -State $State
                        if ($picked.Count -gt 0) { Write-Host ($picked -join ', ') } else { Write-Host '(none - baseline and chosen remote access only)' }
                        if ((Read-YesNo -Message 'Are these profiles correct (y/n)? ' -State $State) -eq 'y') { $profilesChosen = $picked; break }
                    }
                    $optInfo = @(Get-FirewallProfilePorts -Name $profilesChosen -IncludeOptional | Where-Object { $_.Optional })
                    if ($profilesChosen.Count -gt 0 -and $optInfo.Count -gt 0 -and -not $includeOptional) {
                        $optText = ($optInfo | ForEach-Object { "$($_.Name) $($_.Protocol) $($_.Ports -join ',') ($($_.Direction.ToLower()))" }) -join '; '
                        if ((Read-YesNo -Message "Also allow the optional extras: $optText (y/n)? " -State $State) -eq 'y') { $includeOptional = $true }
                    }
                } catch {
                    if ($_.Exception -is [System.OperationCanceledException]) { throw }
                    $profilesChosen = @()
                    Write-Status -Level Warning "Cannot ask for service profiles in this session; no profile is allowed (pass -FirewallProfiles to choose them, or -NoPrompt to skip the question)" `
                        -LogMessage "Profile prompt unavailable: $($_.Exception.Message)" -State $State
                }
            }
            if ($profilesChosen.Count -gt 0) {
                Write-Status "Firewall profiles: $($profilesChosen -join ', ')$(if ($includeOptional) { ' (with optional extras)' })" -LogMessage "Firewall profiles: $($profilesChosen -join ', '); optional=$includeOptional" -State $State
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

            # Policy mode (default on the local path): rules and profile settings go to the Local
            # GPO store, so they behave like the domain firewall GPO. Direct mode follows below.
            if ($GuardSsh -and $FirewallMode -eq 'Policy') {
                $guardPorts = @(@($ManagementPorts) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ } | Sort-Object -Unique)
                $os = $State.Context.OS
                $joined = [bool]($os -and $os.PSObject.Properties['IsDomainJoined'] -and $os.IsDomainJoined)
                $domainName = if ($joined -and $os.PSObject.Properties['Domain']) { [string]$os.Domain } else { '' }
                if ($guardPorts.Count -eq 0) { Write-Status -Level Warning 'No remote-access port (SSH 22, RDP 3389, WinRM 5985/5986) was chosen: none stays open, so anyone connected remotely loses access when the firewall is restricted' -State $State }
                $policy = Invoke-FirewallPolicyConfiguration -GuardPorts $guardPorts -OtherPorts @($portsToAllow | Where-Object { $null -ne $_ }) -OutboundPorts @($OutboundPorts | Where-Object { $null -ne $_ }) -SplunkAddress $SplunkAddress `
                    -DomainJoined $joined -Domain $domainName -Profiles $profilesChosen -IncludeOptional:$includeOptional -State $State
                Write-Status -Level Success "Firewall policy written to the local policy store: $($policy.Rules.Count) rule(s); inbound ports kept: $((@($guardPorts) + @($portsToAllow) | Sort-Object -Unique) -join ', ')$(if ($profilesChosen.Count -gt 0) { '; profiles: ' + ($profilesChosen -join ', ') }); outbound Block with explicit allows; local rules ignored" -State $State
                Write-Status -Level Success "Firewall configured successfully" -LogMessage "Firewall configuration completed (policy mode)" -State $State
                $script:FirewallStepOutcome = 'Succeeded'
                return
            }

            # Direct mode has no per-profile rules: open the profiles' single TCP inbound ports as plain Allow rules.
            if ($profilesChosen.Count -gt 0) {
                $profilePorts = @(Get-FirewallProfileRuleRows -Profiles $profilesChosen -Direction Inbound -IncludeOptional:$includeOptional | Where-Object { $_.Protocol -eq 'TCP' -and $_.Port -match '^\d+$' } | ForEach-Object { [int]$_.Port })
                $skippedProfile = @(Get-FirewallProfileRuleRows -Profiles $profilesChosen -Direction Inbound -IncludeOptional:$includeOptional | Where-Object { -not ($_.Protocol -eq 'TCP' -and $_.Port -match '^\d+$') })
                if ($skippedProfile.Count -gt 0) { Write-Status -Level Warning "Direct mode opens only single TCP ports; skipped: $((($skippedProfile | ForEach-Object { "$($_.Profile) $($_.Protocol) $($_.Port)" }) -join ', ')). Use -FirewallMode Policy for these." -State $State }
                $portsToAllow = @((@($portsToAllow) + $profilePorts) | Sort-Object -Unique)
            }

            # Local path: establish and verify SSH (and the default management ports) BEFORE any
            # restriction, and keep those rules out of the disable-all phase below.
            $keepRuleNames = @()
            $preservedPorts = @()
            if ($GuardSsh) {
                $preservedPorts = @(@($ManagementPorts) | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ } | Sort-Object -Unique)
                if ($preservedPorts.Count -eq 0) { Write-Status -Level Warning 'No remote-access port (SSH 22, RDP 3389, WinRM 5985/5986) was chosen: none stays open, so anyone connected remotely loses access when the firewall is restricted' -State $State }
                else {
                    Assert-FirewallLocalRulesMergeable
                    foreach ($p in $preservedPorts) { $null = Set-FirewallAllowRule -Port $p -Protocol TCP }
                    if ($preservedPorts -contains 22) { Confirm-FirewallSshAllowRule -State $State }
                    $keepRuleNames = @($preservedPorts | ForEach-Object { "Allow TCP $_" })
                    Write-Status -Level Success "Remote-access allow rule(s) established$(if ($preservedPorts -contains 22) { ' (SSH 22 verified)' }) before restricting the firewall; preserved TCP ports: $($preservedPorts -join ', ')" -State $State
                }
            }

            # Enable the firewall profiles and disable all pre-existing inbound and outbound rules
            Set-NetFirewallProfile -All -Enabled True

            # Disable ALL rules (including any pre-existing ones). This must run BEFORE the
            # management-port Allow rules are created below, otherwise it would disable them
            # and a remote WinRM session applying this would lock itself out. With -PreserveSsh
            # the rules established above are excluded, so access never lapses.
            if ($GuardSsh) {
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

            if ($GuardSsh -and $preservedPorts -contains 22) {
                # Final proof after profiles, rule disabling and DefaultInboundAction Block took effect.
                Confirm-FirewallSshAllowRule -State $State -VerifyOnly
            }

            Write-Status -Level Success "Firewall configured successfully" -LogMessage "Firewall configuration completed" -State $State
            $script:FirewallStepOutcome = 'Succeeded'
        } catch {
            if ($_.Exception -isnot [System.OperationCanceledException]) {
                $script:FirewallStepOutcome = 'Failed'
                Write-Status -Level Error "Firewall configuration failed: $($_.Exception.Message)" -State $State
            } else { $script:FirewallStepOutcome = 'Cancelled' }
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

# ---------------------------------------------------------------------------------------------
# Policy mode (-FirewallMode Policy): the CCDC rules and profile settings are written to the LOCAL
# GROUP POLICY store (-PolicyStore localhost), the same HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall
# shape a domain GPO uses. Local (persistent-store) rules are then ignored (AllowLocalFirewallRules
# False) instead of being disabled one by one. Not exported; see Set-FirewallConfiguration.
# ---------------------------------------------------------------------------------------------

$script:FirewallPolicyStore = 'localhost'
$script:FirewallPolicyProfiles = @('Domain', 'Private', 'Public')

# Creates or updates one CCDC allow rule in the Local GPO store. Idempotent by -Name: an existing
# rule is updated in place (never removed and re-created, so SSH never lapses). Returns Created/Updated.
function Set-FirewallPolicyRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$DisplayName,
        [ValidateSet('Inbound', 'Outbound')][string]$Direction = 'Inbound',
        [Parameter(Mandatory = $true)][string]$Protocol,
        [string[]]$LocalPort,
        [string[]]$RemotePort,
        [string[]]$RemoteAddress = @('Any'),
        [string[]]$IcmpType,
        [ValidateSet('Allow', 'Block')][string]$Action = 'Allow'
    )
    if (-not $DisplayName) { $DisplayName = $Name }
    $params = @{ PolicyStore = $script:FirewallPolicyStore; Direction = $Direction; Action = $Action; Enabled = 'True'; Profile = 'Any'; Protocol = $Protocol; RemoteAddress = @($RemoteAddress); Description = 'CCDC local hardening (local policy)' }
    if ($LocalPort -and $LocalPort.Count -gt 0) { $params.LocalPort = @($LocalPort) }
    if ($RemotePort -and $RemotePort.Count -gt 0) { $params.RemotePort = @($RemotePort) }
    if ($IcmpType) { $params.IcmpType = @($IcmpType) }
    $existing = @(Get-NetFirewallRule -PolicyStore $script:FirewallPolicyStore -Name $Name -ErrorAction Ignore)
    if ($existing.Count -gt 0) {
        Set-NetFirewallRule -Name $Name @params -ErrorAction Stop
        return 'Updated'
    }
    New-NetFirewallRule -Name $Name -DisplayName $DisplayName @params -ErrorAction Stop | Out-Null
    return 'Created'
}

# Captures the Local GPO firewall state this feature can change: the CCDC-owned rule names and
# the per-profile values. Used for rollback and written beside the one-shot backup for restore.
function Get-FirewallPolicySnapshot {
    [CmdletBinding()]
    param()
    $rules = @(Get-NetFirewallRule -PolicyStore $script:FirewallPolicyStore -ErrorAction Ignore | ForEach-Object { [string]$_.Name })
    $profiles = @(Get-NetFirewallProfile -PolicyStore $script:FirewallPolicyStore -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            Name = [string]$_.Name; Enabled = [string]$_.Enabled
            DefaultInboundAction = [string]$_.DefaultInboundAction; DefaultOutboundAction = [string]$_.DefaultOutboundAction
            AllowLocalFirewallRules = [string]$_.AllowLocalFirewallRules; AllowLocalIPsecRules = [string]$_.AllowLocalIPsecRules
            LogBlocked = [string]$_.LogBlocked; LogMaxSizeKilobytes = [string]$_.LogMaxSizeKilobytes; LogFileName = [string]$_.LogFileName
        } })
    [pscustomobject]@{ Version = 1; Mode = 'Policy'; Rules = @($rules); Profiles = @($profiles) }
}

# Puts the Local GPO store back to a snapshot: removes CCDC-* rules (CCDC-Allow-*, CCDC-IPv6-*) that were not in it and
# resets the profile values this feature changes. Used by rollback and by section restore.
function Restore-FirewallPolicySnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Snapshot)
    $had = @($Snapshot.Rules | ForEach-Object { [string]$_ })
    $now = @(Get-NetFirewallRule -PolicyStore $script:FirewallPolicyStore -ErrorAction Ignore | Where-Object { ([string]$_.Name) -like 'CCDC-*' })
    foreach ($r in $now) {
        if ($had -notcontains [string]$r.Name) { Remove-NetFirewallRule -PolicyStore $script:FirewallPolicyStore -Name ([string]$r.Name) -ErrorAction Stop }
    }
    foreach ($p in @($Snapshot.Profiles)) {
        $set = @{ PolicyStore = $script:FirewallPolicyStore; Name = [string]$p.Name; ErrorAction = 'Stop' }
        foreach ($k in 'Enabled', 'DefaultInboundAction', 'DefaultOutboundAction', 'AllowLocalFirewallRules', 'AllowLocalIPsecRules', 'LogBlocked') {
            $v = [string]$p.$k
            if ($v) { $set[$k] = $v }
        }
        $size = [string]$p.LogMaxSizeKilobytes
        if ($size -and $size -ne '0' -and $size -ne 'NotConfigured') { $set.LogMaxSizeKilobytes = [int]$size }
        $file = [string]$p.LogFileName
        if ($file -and $file -ne 'NotConfigured') { $set.LogFileName = $file }
        Set-NetFirewallProfile @set
    }
}

# The Local GPO store reaches the ActiveStore only after the policy engine refreshes (observed 18 s to over
# 40 s in the lab), so every "is it effective" proof polls instead of reading once.
$script:FirewallVerifyTimeoutSeconds = 120
$script:FirewallVerifyIntervalSeconds = 3

# Best-effort computer policy refresh; a failure here only means the poll waits for the normal refresh.
function Invoke-FirewallPolicyRefresh {
    [CmdletBinding()]
    param()
    try { $null = & gpupdate /target:computer /force 2>&1 } catch { }
}

# Generic verify-with-timeout used by every firewall proof (and reusable by later tasks). -Test returns $null
# when the condition holds or a failure message when it does not. On a miss one refresh is forced, then the
# test repeats every interval until the timeout; the LAST failure message is thrown (fail-closed).
function Wait-FirewallPolicyCondition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Test,
        [int]$TimeoutSeconds = $script:FirewallVerifyTimeoutSeconds,
        [int]$IntervalSeconds = $script:FirewallVerifyIntervalSeconds,
        [switch]$NoRefresh
    )
    if ($IntervalSeconds -lt 1) { $IntervalSeconds = 1 }
    $attempts = [Math]::Max(1, [int][Math]::Ceiling($TimeoutSeconds / [double]$IntervalSeconds))
    $refreshed = [bool]$NoRefresh
    $last = $null
    # Bounded by attempts AND by the wall clock: each probe (Get-NetFirewallProfile on the ActiveStore, gpupdate) takes
    # seconds itself, so counting only sleeps let a 120 s limit run to 220 s in the lab.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $attempts; $i++) {
        $last = & $Test
        if (-not $last) { return }
        if (-not $refreshed) { $refreshed = $true; Invoke-FirewallPolicyRefresh }
        if ($clock.Elapsed.TotalSeconds + $IntervalSeconds -ge $TimeoutSeconds) { break }
        if ($i -lt ($attempts - 1)) { Start-Sleep -Seconds $IntervalSeconds }
    }
    throw [string]$last
}

# A domain GPO that forbids local rules is seen as ActiveStore False while the Local GPO itself is not
# False. Policy mode cannot open SSH then; the rules must be added through the domain GPO.
function Assert-FirewallPolicyMergeable {
    [CmdletBinding()]
    param()
    # The merged ActiveStore can still show False from the previous run's own baseline (local policy rolled back
    # or rewritten, engine not yet refreshed). Only a False that survives a forced refresh while the Local GPO
    # itself is not False is a domain-sourced setting.
    Wait-FirewallPolicyCondition -Test {
        $active = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $local = @(Get-NetFirewallProfile -PolicyStore $script:FirewallPolicyStore -ErrorAction Stop)
        $blocked = @($active | Where-Object {
            $n = [string]$_.Name
            "$($_.AllowLocalFirewallRules)" -eq 'False' -and @($local | Where-Object { [string]$_.Name -eq $n -and "$($_.AllowLocalFirewallRules)" -eq 'False' }).Count -eq 0
        } | ForEach-Object { [string]$_.Name })
        if ($blocked.Count -gt 0) {
            return "A domain GPO sets AllowLocalFirewallRules to False on profile(s) $($blocked -join ', ') (still in effect after a policy refresh), so rules written to the local policy would be ignored and SSH cannot be assured. Add the rules in the domain GPO instead (Add-DomainFirewallPortRule). Firewall left unchanged."
        }
        return $null
    }
}

# Proves the CCDC SSH rule is effective in the ACTIVE store and no non-local Block rule overrides it.
function Confirm-FirewallPolicySsh {
    [CmdletBinding()]
    param()
    Confirm-FirewallPolicyRule -Name 'CCDC-Allow-SSH-Mgmt' -Ports @(22) -Label 'SSH'
}

# Proves a CCDC inbound allow rule (SSH, RDP or WinRM) is effective in the ACTIVE store for all of its ports.
function Confirm-FirewallPolicyRule {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][int[]]$Ports, [string]$Label = 'Remote access', [int]$TimeoutSeconds = $script:FirewallVerifyTimeoutSeconds)
    $nm = $Name; $lbl = $Label; $pts = @($Ports)
    # The active policy lags the Local GPO store, so the proof polls (with one forced refresh) until the timeout.
    Wait-FirewallPolicyCondition -TimeoutSeconds $TimeoutSeconds -Test {
        $name = $nm; $Label = $lbl; $Ports = $pts
        $rule = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Ignore)
        if ($rule.Count -eq 0) { return "$Label cannot be assured: '$name' is not present in the active firewall policy (waited up to $TimeoutSeconds s). Firewall left unrestricted." }
        $r = $rule[0]
        $f = $r | Get-NetFirewallPortFilter
        $a = $r | Get-NetFirewallAddressFilter
        $havePorts = @($f.LocalPort | ForEach-Object { "$_" })
        $missingPorts = @($Ports | Where-Object { $havePorts -notcontains "$_" })
        if (-not ("$($r.Enabled)" -eq 'True' -and "$($r.Action)" -eq 'Allow' -and "$($r.Direction)" -eq 'Inbound' -and "$($f.Protocol)" -eq 'TCP' -and $missingPorts.Count -eq 0 -and "$($a.RemoteAddress)" -eq 'Any')) {
            return "$Label cannot be assured: '$name' is not an enabled inbound Allow rule for TCP $($Ports -join '/') from any address in the active policy."
        }
        foreach ($port in $Ports) {
            $blockers = @(Get-FirewallBlockingRules -Port $port | Where-Object { "$($_.PolicyStoreSourceType)" -notin @('', 'Local') })
            if ($blockers.Count -gt 0) {
                return "$Label cannot be assured: enabled inbound Block rule(s) override TCP $port ($(($blockers | ForEach-Object { "'$($_.DisplayName)' [$($_.PolicyStoreSourceType)]" }) -join ', ')). Firewall left unrestricted."
            }
        }
        return $null
    }
}

# Domain controller IPv4 addresses for scoping the RPC rules: DNS SRV first, the logon server as
# fallback. Returns an empty array when nothing can be resolved (the caller then fails open).
function Get-FirewallDomainControllerAddress {
    [CmdletBinding()]
    param([string]$Domain)
    $addresses = New-Object 'System.Collections.Generic.List[string]'
    $hosts = @()
    try {
        if ($Domain) {
            $hosts = @(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$Domain" -Type SRV -ErrorAction Stop | Where-Object { $_.NameTarget } | ForEach-Object { [string]$_.NameTarget })
        }
    } catch { $hosts = @() }
    if ($hosts.Count -eq 0 -and $env:LOGONSERVER) { $hosts = @(([string]$env:LOGONSERVER).TrimStart('\')) }
    foreach ($h in ($hosts | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            foreach ($rec in @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop)) {
                $ip = [string]$rec.IPAddress
                if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not $addresses.Contains($ip)) { $addresses.Add($ip) }
            }
        } catch { }
    }
    return $addresses.ToArray()
}

# Rule-name fragment for a catalog entry name ("Web browsing" -> "Webbrowsing").
function ConvertTo-FirewallRuleSlug {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Text)
    return ($Text -replace '[^A-Za-z0-9]', '')
}

# Resolves profile names against the catalog (case-insensitive) to their canonical names; unknown name throws.
function Resolve-FirewallProfileName {
    [CmdletBinding()]
    param([string[]]$Name)
    $valid = @(Get-FirewallProfileNames)
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($n in @($Name | Where-Object { $_ -and "$_".Trim() })) {
        $hit = @($valid | Where-Object { $_ -ieq "$n".Trim() })
        if ($hit.Count -eq 0) { throw "Unknown firewall profile '$n'. Valid profiles: $($valid -join ', ')" }
        if (-not $out.Contains($hit[0])) { $out.Add($hit[0]) }
    }
    return $out.ToArray()
}

# Read-Choice options for the profile prompt, straight from the catalog: Key = number, Value = profile name.
function Get-FirewallProfileOptions {
    [CmdletBinding()]
    param()
    $i = 0
    foreach ($info in @(Get-FirewallProfileInfo)) {
        $i++
        $rows = @(Get-FirewallProfilePorts -Name $info.Name -Direction Inbound)
        $ports = @($rows | ForEach-Object { "$($_.Protocol) $(($_.Ports -join ','))".Trim() }) -join '; '
        $tag = if ($info.Scored) { ' [scored]' } else { '' }
        @{ Key = "$i"; Label = ("{0,-12} {1} ({2}){3}" -f $info.Name, $info.Label, $ports, $tag); Value = $info.Name; Default = $false }
    }
}

# One flat row per port (or range) for the chosen profiles, so each gets its own CCDC-Allow-<Profile>-<Proto>-<port> rule.
function Get-FirewallProfileRuleRows {
    [CmdletBinding()]
    param([string[]]$Profiles = @(), [ValidateSet('Inbound', 'Outbound')][string]$Direction = 'Inbound', [switch]$IncludeOptional)
    if (@($Profiles).Count -eq 0) { return @() }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @(Get-FirewallProfilePorts -Name $Profiles -Direction $Direction -IncludeOptional:$IncludeOptional)) {
        if ($r.Protocol -like 'ICMP*') {
            $rows.Add([pscustomobject]@{ Profile = $r.Source; Protocol = $r.Protocol; Port = $null; IcmpType = "$($r.IcmpType)"; Label = $r.Name })
        } else {
            foreach ($port in @($r.Ports)) { $rows.Add([pscustomobject]@{ Profile = $r.Source; Protocol = $r.Protocol; Port = "$port"; IcmpType = $null; Label = $r.Name }) }
        }
    }
    return $rows.ToArray()
}

# Outbound allow set (default outbound is Block), read from the catalog baseline: the All scope always, the
# DomainJoined scope on a domain-joined machine, the Splunk scope when an address is given; plus the outbound
# entries of the chosen profiles. Each entry is its own named rule. No outbound WinRM; IPv6 rules come from Get-FirewallIpv6Rules.
function Get-FirewallPolicyOutboundRules {
    [CmdletBinding()]
    param([bool]$DomainJoined, [string[]]$RpcAddress = @(), [int[]]$ExtraPorts = @(), [string]$SplunkAddress, [string[]]$Profiles = @(), [switch]$IncludeOptional)
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $any = @('Any')
    $scopes = @('All'); if ($DomainJoined) { $scopes += 'DomainJoined' }; if ($SplunkAddress) { $scopes += 'Splunk' }
    foreach ($e in @(Get-FirewallBaselinePorts -Scope $scopes -Direction Outbound)) {
        $addr = $any
        if ($e.Scope -eq 'DomainJoined' -and $e.Name -like 'RPC*' -and $RpcAddress.Count -gt 0) { $addr = @($RpcAddress) }
        if ($e.Scope -eq 'Splunk' -and $SplunkAddress -match '^\d{1,3}(\.\d{1,3}){3}$') { $addr = @($SplunkAddress) }
        $slug = ConvertTo-FirewallRuleSlug -Text $e.Name
        if ($e.Protocol -like 'ICMP*') {
            $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-$slug-$($e.Protocol)"; Protocol = $e.Protocol; RemotePort = @(); LocalPort = @(); RemoteAddress = $addr; IcmpType = "$($e.IcmpType)" })
        } else {
            $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-$slug-$($e.Protocol)-$(@($e.Ports) -join '_')"; Protocol = $e.Protocol; RemotePort = @($e.Ports); LocalPort = @(); RemoteAddress = $addr; IcmpType = $null })
        }
    }
    foreach ($r in @(Get-FirewallProfileRuleRows -Profiles $Profiles -Direction Outbound -IncludeOptional:$IncludeOptional)) {
        $nm = if ($r.Protocol -like 'ICMP*') { "CCDC-Allow-Out-$($r.Profile)-$($r.Protocol)" } else { "CCDC-Allow-Out-$($r.Profile)-$($r.Protocol)-$($r.Port)" }
        $rules.Add([pscustomobject]@{ Name = $nm; Protocol = $r.Protocol; RemotePort = @(if ($r.Port) { $r.Port }); LocalPort = @(); RemoteAddress = $any; IcmpType = $r.IcmpType })
    }
    foreach ($p in @($ExtraPorts | Where-Object { $_ -gt 0 } | Sort-Object -Unique)) {
        $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-TCP-$p"; Protocol = 'TCP'; RemotePort = @("$p"); LocalPort = @(); RemoteAddress = $any; IcmpType = $null })
    }
    return $rules.ToArray()
}

# Inbound rule specs. SSH, RDP and WinRM each get their own CCDC-Allow-*-Mgmt rule (the names the
# domain baseline uses); the catalog's inbound baseline gets CCDC-Allow-In-<Name>-<Proto>-<port>; each chosen
# profile port gets CCDC-Allow-<Profile>-<Proto>-<port> ("Allow TCP 80 (Web)"); any other typed port gets
# CCDC-Allow-TCP-<port> displayed as "Allow TCP <port>". Each spec: Name, DisplayName, Protocol, Ports, IcmpType.
function Get-FirewallPolicyInboundRules {
    [CmdletBinding()]
    param([int[]]$GuardPorts, [int[]]$OtherPorts = @(), [string[]]$Profiles = @(), [switch]$IncludeOptional, [bool]$DomainJoined = $false, [bool]$IsDC = $false, [switch]$IncludeBaseline)
    $specs = New-Object 'System.Collections.Generic.List[object]'
    $mk = { param($n, $d, $proto, $ports, $icmp) [pscustomobject]@{ Name = $n; DisplayName = $d; Protocol = $proto; Ports = @($ports); IcmpType = $icmp } }
    $all = @($GuardPorts | Where-Object { $null -ne $_ } | Sort-Object -Unique)
    $winrm = @($all | Where-Object { $_ -in 5985, 5986 })
    if ($all -contains 22) { $specs.Add((& $mk 'CCDC-Allow-SSH-Mgmt' 'CCDC-Allow-SSH-Mgmt' 'TCP' @('22') $null)) }
    if ($all -contains 3389) { $specs.Add((& $mk 'CCDC-Allow-RDP-Mgmt' 'CCDC-Allow-RDP-Mgmt' 'TCP' @('3389') $null)) }
    if ($winrm.Count -gt 0) { $specs.Add((& $mk 'CCDC-Allow-WinRM-Mgmt' 'CCDC-Allow-WinRM-Mgmt' 'TCP' @($winrm | ForEach-Object { "$_" }) $null)) }
    if ($IncludeBaseline) {
        $scopes = @('All'); if ($IsDC) { $scopes += 'DC' }
        foreach ($e in @(Get-FirewallBaselinePorts -Scope $scopes -Direction Inbound)) {
            $slug = ConvertTo-FirewallRuleSlug -Text $e.Name
            $specs.Add((& $mk "CCDC-Allow-In-$slug-$($e.Protocol)-$(@($e.Ports) -join '_')" "Allow $($e.Protocol) $(@($e.Ports) -join ',') ($($e.Name))" $e.Protocol @($e.Ports) $null))
        }
    }
    foreach ($r in @(Get-FirewallProfileRuleRows -Profiles $Profiles -Direction Inbound -IncludeOptional:$IncludeOptional)) {
        if ($r.Protocol -like 'ICMP*') {
            $specs.Add((& $mk "CCDC-Allow-$($r.Profile)-$($r.Protocol)" "Allow $($r.Protocol) echo ($($r.Profile))" $r.Protocol @() $r.IcmpType))
        } else {
            $specs.Add((& $mk "CCDC-Allow-$($r.Profile)-$($r.Protocol)-$($r.Port)" "Allow $($r.Protocol) $($r.Port) ($($r.Profile))" $r.Protocol @($r.Port) $null))
        }
    }
    $named = @(22, 3389, 5985, 5986)
    foreach ($p in @(@($all) + @($OtherPorts) | Where-Object { $null -ne $_ } | Sort-Object -Unique)) {
        if ($named -contains $p) { continue }
        $specs.Add((& $mk "CCDC-Allow-TCP-$p" "Allow TCP $p" 'TCP' @("$p") $null))
    }
    return $specs.ToArray()
}

# The policy-mode run: SSH first, restrictions last, auto-rollback if SSH is not provable afterwards.
# IPv6 is contained with firewall rules instead of turning the stack off (no reboot, nothing to restore but
# the rules). Windows evaluates Block before Allow, so the "any IPv6" block is scoped to every address
# EXCEPT :: , ::1, fe80::/10 (link-local) and ff02::/16 (link-local multicast); those stay reachable for the
# allow rules below (neighbor/router discovery). Loopback needs no rule: Windows Firewall does not filter it, and New-NetFirewallRule rejects ::1 as a RemoteAddress. DHCPv6 (UDP 546/547, to ff02::1:2) is not allowed by
# any rule, so the Block default keeps it blocked. Returns one spec per rule.
function Get-FirewallIpv6Rules {
    [CmdletBinding()]
    param()
    $blockRanges = @('::2-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'fec0::-ff01:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'ff03::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
    $linkLocal = @('::', 'fe80::/10', 'ff02::/16')
    $icmp = @('1', '2', '3', '4', '133', '134', '135', '136', '137')
    $mk = { param($n, $d, $dir, $act, $proto, $ra, $rp, $it) [pscustomobject]@{ Name = $n; DisplayName = $d; Direction = $dir; Action = $act; Protocol = $proto; RemoteAddress = @($ra); RemotePort = @($rp); IcmpType = $it } }
    @(
        (& $mk 'CCDC-IPv6-Block-Tunnel41-Out' 'Block IPv6 tunnelling (protocol 41) outbound' 'Outbound' 'Block' '41' @('Any') @() $null)
        (& $mk 'CCDC-IPv6-Block-Teredo-Out' 'Block Teredo (UDP 3544) outbound' 'Outbound' 'Block' 'UDP' @('Any') @('3544') $null)
        (& $mk 'CCDC-IPv6-Block-Any-In' 'Block routable IPv6 inbound' 'Inbound' 'Block' 'Any' $blockRanges @() $null)
        (& $mk 'CCDC-IPv6-Block-Any-Out' 'Block routable IPv6 outbound' 'Outbound' 'Block' 'Any' $blockRanges @() $null)
        (& $mk 'CCDC-IPv6-Allow-ICMPv6-In' 'Allow link-local ICMPv6 (ND, errors) inbound' 'Inbound' 'Allow' 'ICMPv6' $linkLocal @() $icmp)
        (& $mk 'CCDC-IPv6-Allow-ICMPv6-Out' 'Allow link-local ICMPv6 (ND, errors) outbound' 'Outbound' 'Allow' 'ICMPv6' $linkLocal @() $icmp)
    )
}

function Invoke-FirewallPolicyConfiguration {
    [CmdletBinding()]
    param(
        [int[]]$GuardPorts, [int[]]$OtherPorts = @(), [int[]]$OutboundPorts = @(), [string]$SplunkAddress,
        [bool]$DomainJoined = $false, [string]$Domain, [string[]]$Profiles = @(), [switch]$IncludeOptional, [object]$State = $null
    )
    $store = $script:FirewallPolicyStore
    $snapshot = Get-FirewallPolicySnapshot
    Assert-FirewallPolicyMergeable

    $written = New-Object 'System.Collections.Generic.List[string]'
    $profilesTouched = $false
    try {
        # 1. The chosen remote-access rules (SSH first when chosen), in the Local GPO store.
        $inbound = @(Get-FirewallPolicyInboundRules -GuardPorts $GuardPorts -OtherPorts $OtherPorts -Profiles $Profiles -IncludeOptional:$IncludeOptional -DomainJoined $DomainJoined -IncludeBaseline)
        $mgmt = @{ 'CCDC-Allow-SSH-Mgmt' = 'SSH'; 'CCDC-Allow-RDP-Mgmt' = 'RDP'; 'CCDC-Allow-WinRM-Mgmt' = 'WinRM' }
        $ordered = @(@($inbound | Where-Object { $_.Name -eq 'CCDC-Allow-SSH-Mgmt' }) + @($inbound | Where-Object { $_.Name -ne 'CCDC-Allow-SSH-Mgmt' }))
        foreach ($spec in $ordered) {
            $inArgs = @{ Name = $spec.Name; DisplayName = $spec.DisplayName; Direction = 'Inbound'; Protocol = $spec.Protocol }
            if (@($spec.Ports).Count -gt 0) { $inArgs.LocalPort = @($spec.Ports) }
            if ($spec.IcmpType) { $inArgs.IcmpType = $spec.IcmpType }
            $status = Set-FirewallPolicyRule @inArgs
            $written.Add($spec.Name)
            # 2. Prove each remote-access rule in the ACTIVE store before anything is restricted.
            if ($mgmt.ContainsKey($spec.Name)) {
                Confirm-FirewallPolicyRule -Name $spec.Name -Ports @($spec.Ports | ForEach-Object { [int]$_ }) -Label $mgmt[$spec.Name]
                Write-Status -Level Success "$($mgmt[$spec.Name]) (TCP $($spec.Ports -join '/')) rule '$($spec.Name)' $($status.ToLower()) in the local policy and verified in the active policy before restricting the firewall" -State $State
            }
        }
        # 4. Outbound allows (needed because outbound becomes Block).
        $rpcAddress = @()
        if ($DomainJoined) {
            $rpcAddress = @(Get-FirewallDomainControllerAddress -Domain $Domain)
            if ($rpcAddress.Count -eq 0) {
                Write-Status -Level Warning 'Could not discover domain controller addresses; the outbound RPC rules (135 and 49152-65535) are left open to any address' -State $State
            } else {
                Write-Status "Outbound RPC rules scoped to domain controller(s): $($rpcAddress -join ', ')" -State $State
            }
        }
        foreach ($o in @(Get-FirewallPolicyOutboundRules -DomainJoined $DomainJoined -RpcAddress $rpcAddress -ExtraPorts $OutboundPorts -SplunkAddress $SplunkAddress -Profiles $Profiles -IncludeOptional:$IncludeOptional)) {
            $ruleArgs = @{ Name = $o.Name; Direction = 'Outbound'; Protocol = $o.Protocol; RemoteAddress = $o.RemoteAddress }
            if ($o.LocalPort.Count -gt 0) { $ruleArgs.LocalPort = $o.LocalPort }
            if ($o.RemotePort.Count -gt 0) { $ruleArgs.RemotePort = $o.RemotePort }
            if ($o.IcmpType) { $ruleArgs.IcmpType = $o.IcmpType }
            $null = Set-FirewallPolicyRule @ruleArgs
            $written.Add($o.Name)
        }
        # 4b. IPv6 containment rules (replaces turning IPv6 off in the registry).
        foreach ($v6 in @(Get-FirewallIpv6Rules)) {
            $v6Args = @{ Name = $v6.Name; DisplayName = $v6.DisplayName; Direction = $v6.Direction; Action = $v6.Action; Protocol = $v6.Protocol; RemoteAddress = $v6.RemoteAddress }
            if ($v6.RemotePort.Count -gt 0) { $v6Args.RemotePort = $v6.RemotePort }
            if ($v6.IcmpType) { $v6Args.IcmpType = $v6.IcmpType }
            $null = Set-FirewallPolicyRule @v6Args
            $written.Add($v6.Name)
        }
        Write-Status 'IPv6 contained with firewall rules (tunnels and Teredo blocked, routable IPv6 blocked, link-local ICMPv6 allowed)' -State $State
        # 5. Profile values, mirroring the domain baseline (logging file names fixed per profile).
        $profilesTouched = $true
        foreach ($pn in $script:FirewallPolicyProfiles) {
            Set-NetFirewallProfile -PolicyStore $store -Name $pn -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block `
                -LogBlocked True -LogMaxSizeKilobytes 4096 -LogFileName ('%systemroot%\system32\LogFiles\Firewall\pfirewall_' + $pn.ToLower() + '.log') -ErrorAction Stop
        }
        # 6. Last: ignore local (persistent-store) rules and IPsec rules, as the domain baseline does.
        Set-NetFirewallProfile -PolicyStore $store -Name $script:FirewallPolicyProfiles -AllowLocalFirewallRules False -AllowLocalIPsecRules False -ErrorAction Stop
        # 7. Re-prove the chosen remote-access rules in the active store, then read the local policy back.
        foreach ($spec in @($inbound | Where-Object { $mgmt.ContainsKey($_.Name) })) {
            Confirm-FirewallPolicyRule -Name $spec.Name -Ports @($spec.Ports | ForEach-Object { [int]$_ }) -Label $mgmt[$spec.Name]
        }
        $back = @(Get-NetFirewallProfile -PolicyStore $store -ErrorAction Stop)
        $badProfile = @($script:FirewallPolicyProfiles | Where-Object {
            $n = $_; $b = @($back | Where-Object { [string]$_.Name -eq $n })
            $b.Count -ne 1 -or "$($b[0].Enabled)" -ne 'True' -or "$($b[0].DefaultInboundAction)" -ne 'Block' -or "$($b[0].DefaultOutboundAction)" -ne 'Block' -or "$($b[0].AllowLocalFirewallRules)" -ne 'False'
        })
        $haveNames = @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop | ForEach-Object { [string]$_.Name })
        $missing = @($written | Where-Object { $haveNames -notcontains $_ })
        if ($badProfile.Count -gt 0 -or $missing.Count -gt 0) {
            throw "Local firewall policy read-back does not match what was written (profiles: $($badProfile -join ', '); missing rules: $($missing -join ', '))."
        }
        # 8. Last: fail closed on a re-run. CCDC-owned rules from an earlier run that this run did not write (for example
        # CCDC-Allow-SSH-Mgmt when no remote access is chosen now) are removed, so the stored policy equals the choice.
        # This only removes; it never opens anything.
        $stale = @($haveNames | Where-Object { $_ -like 'CCDC-*' -and $written -notcontains $_ })
        foreach ($n in $stale) { Remove-NetFirewallRule -PolicyStore $store -Name $n -ErrorAction Stop }
        if ($stale.Count -gt 0) { Write-Status -Level Warning "Removed $($stale.Count) CCDC rule(s) from an earlier run that this run did not choose: $($stale -join ', ')" -State $State }
    } catch {
        $err = $_.Exception.Message
        Write-Status -Level Error "Firewall policy failed ($err); rolling the local policy back" -State $State
        try { Restore-FirewallPolicySnapshot -Snapshot $snapshot } catch { Write-Status -Level Error "Rollback of the local firewall policy failed: $($_.Exception.Message)" -State $State }
        throw
    }
    return [pscustomobject]@{ Rules = @($written); DomainControllers = @($rpcAddress); Snapshot = $snapshot }
}

# Read-only check that the local firewall policy is still in place (for example after the bulk policy
# import and gpupdate). Returns a list of problems; empty means it persisted and SSH is still provable.
function Test-FirewallPolicyPersisted {
    [CmdletBinding()]
    param([int[]]$ManagementPorts = @())
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $profiles = @(Get-NetFirewallProfile -PolicyStore $script:FirewallPolicyStore -ErrorAction Stop)
    foreach ($n in $script:FirewallPolicyProfiles) {
        $p = @($profiles | Where-Object { [string]$_.Name -eq $n })
        if ($p.Count -ne 1) { $problems.Add("profile $n missing from the local policy"); continue }
        if ("$($p[0].DefaultInboundAction)" -ne 'Block' -or "$($p[0].DefaultOutboundAction)" -ne 'Block' -or "$($p[0].AllowLocalFirewallRules)" -ne 'False') { $problems.Add("profile $n no longer has inbound/outbound Block and local rules ignored") }
    }
    $names = @(Get-NetFirewallRule -PolicyStore $script:FirewallPolicyStore -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    $chosen = @($ManagementPorts | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
    $want = @(Get-FirewallPolicyInboundRules -GuardPorts $chosen | Where-Object { $_.Name -in 'CCDC-Allow-SSH-Mgmt', 'CCDC-Allow-RDP-Mgmt', 'CCDC-Allow-WinRM-Mgmt' })
    foreach ($spec in $want) {
        if ($names -notcontains $spec.Name) { $problems.Add("rule $($spec.Name) missing from the local policy"); continue }
        try { Confirm-FirewallPolicyRule -Name $spec.Name -Ports @($spec.Ports | ForEach-Object { [int]$_ }) -Label ($spec.Name -replace '^CCDC-Allow-|-Mgmt$', '') } catch { $problems.Add($_.Exception.Message) }
    }
    return @($problems)
}

# Outcome of the last Set-FirewallConfiguration call: Started, Succeeded, Failed or Cancelled.
function Get-FirewallStepOutcome { [CmdletBinding()] param() return [string]$script:FirewallStepOutcome }
