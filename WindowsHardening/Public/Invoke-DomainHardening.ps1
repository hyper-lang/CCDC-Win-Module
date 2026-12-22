function Invoke-DomainHardening {
    <#
    .SYNOPSIS
        Hardens a domain controller and links the competition GPOs for the domain.
    .DESCRIPTION
        Imports the Group Policy and Active Directory modules, prepares the GPO backup
        archive, then runs the account and policy sequence. Domain firewall and baseline
        GPOs are linked to the selected domain scopes; role GPOs are security
        filtered to the selected computer accounts. The run ends by refreshing policy,
        configuring Splunk when requested, and creating CCDC accounts.

        Role policies are linked at the domain root and filtered to the exact selected
        computer accounts. The common MSSQL, web server, WinRM, SSH, RDP, FTP, SMB, and
        mail roles are prompted interactively, followed by an optional additional-GPO
        picker. Domain Splunk
        outbound applies to Domain Computers and Domain Controllers, scoped to the
        specified Splunk address. The domain firewall policy (default Block in and out, plus
        NTP) applies to every computer; the combined DC baseline adds AD and SYSVOL
        replication rules plus DC-only directory-service settings. The domain-wide links are enforced so
        OU-linked GPOs and Block Inheritance cannot override them.
        WinRM is left running by this sequence.

        Microsoft Defender Attack Surface Reduction (ASR) rules are applied by default:
        the GPO phase links the ASR GPO right after the Defender Baseline GPO. Use
        -SkipAsr to leave ASR out.
    .PARAMETER SkipPasswordChange
        Skip the Administrator password change, Zulu rotation, and CCDC account creation.
    .PARAMETER SkipAdminUserRemoval
        Skip administrator-group membership cleanup without skipping GPO processing.
    .PARAMETER SaltPhrase
        Salt phrase for generated passwords. If omitted, password functions prompt.
    .PARAMETER GpoZipPath
        Deprecated legacy archive parameter. Invoke-DomainHardening does not use the
        legacy GPO archive. Use -GpoDraftPath or -GpoDraftUri.
    .PARAMETER GpoCachePath
        Folder used for downloaded packages and extracted backups.
    .PARAMETER GpoDraftPath
        Local expanded gpo-v1 package folder, its Backups folder, or a ZIP package.
    .PARAMETER GpoDraftUri
        URI from which to download a full gpo-v1 draft ZIP. If omitted, the runner downloads
        the core split archive from public-ccdc-resources and downloads the additional archive
        only when an optional profile or named firewall-port exception is selected. No legacy
        archive fallback is used.
    .PARAMETER GpoBackupPath
        Parent folder for the timestamped backup of the domain's existing GPOs.
        Defaults to the hardening log folder.
    .PARAMETER RoleServers
        Hashtable mapping role names to computer names. Prompts cover MSSQL (Database),
        Web, WinRM, SSH, RDP, FTP, SMB, and Mail. Optional roles can be selected in the
        additional-GPO prompt or supplied explicitly. Web browsing is automatically
        linked to all Domain Computers and Domain Controllers.
        Each service role imports a draft GPO containing its static firewall, registry,
        service-startup, and security-template settings where supported. Web and Mail use
        their bundled GPOs. RDP, SSH, and WinRM add Domain Users to their native local
        access groups. The optional LinuxSSH entry links a GPO containing the Remote
        Interactive logon right for Domain Users and Domain Admins. SSSD can evaluate this
        right for SSH when AD GPO access control is enabled on the Linux computer.
        SQL logins, share ACLs, certificate-template enrollment rights, and application
        access remain product-specific. XAMPP opens TCP 80/443; MySQLMariaDB opens TCP
        3306 and 33060. These two roles are firewall-only and do not configure services.
        If omitted, the run offers computer selections for each common role, then asks
        whether to link additional GPO profiles, and asks again after each pass until no
        profiles remain or the answer is no. Use -NoPrompt to skip role assignments
        when running unattended.
    .PARAMETER NoPrompt
        Skip server role selection prompts. If Splunk is not skipped, pass -SplunkIP.
    .PARAMETER SplunkIP
        Splunk indexer address. Prompts if omitted and Splunk installation is enabled.
    .PARAMETER SkipSplunk
        Skip the final Splunk installation step.
    .PARAMETER SkipSplunkOutbound
        Skip linking the domain Splunk outbound firewall GPO without changing the final
        Splunk installation step. It does not remove an existing GPO link.
    .PARAMETER FirewallPortRulesToAdd
        Optional hashtables passed to Add-DomainFirewallPortRule. Each needs Name,
        ComputerName, and Port (ports and/or ranges such as '50000-50100'); Protocol,
        Direction, and RemoteAddress are optional.
    .PARAMETER FirewallPortRulesToRemove
        Names of previously added domain port rules to remove.
    .PARAMETER AuditGpoSourcePath
        Optional folder holding AuditGpoBackupIndex.json and manifest.xml for the advanced
        auditing GPOs. Default: Backups/DomainAudit in the active GPO package. A bad path fails the
        audit step before any change; it never falls back to the bundled backups.
    .PARAMETER AuditDeploymentParameter
        Optional hashtable of advanced-auditing deployment parameters (see AuditGpoSpec.psd1).
        Unsupplied values stay unconfigured and are reported; nothing prompts.
    .PARAMETER AuditTranscriptionOutputDirectory
        Optional PowerShell transcription output directory for the auditing GPOs.
    .PARAMETER AuditEventLogReaderSid
        Optional SID granted event log read access by the auditing GPOs.
    .PARAMETER AuditEventLogReaderSddl
        Optional SDDL alternative to -AuditEventLogReaderSid.
    .PARAMETER AuditDnsAnalyticalCapacityApproved
        Approves enabling the DNS analytical log capacity setting.
    .PARAMETER AuditSysmonPackagePath
        Optional UNC path to the approved Sysmon64.exe package. Supply with its SHA-256 and the config path/hash.
    .PARAMETER AuditSysmonPackageSha256
        SHA-256 hash of the approved Sysmon package.
    .PARAMETER AuditSysmonConfigPath
        Optional UNC path to the approved Sysmon configuration XML.
    .PARAMETER AuditSysmonConfigSha256
        SHA-256 hash of the approved Sysmon configuration.
    .PARAMETER AuditSysmonManageExisting
        Approves replacing configuration only on pre-existing Sysmon installations.
    .PARAMETER SkipAsr
        Skip linking the Attack Surface Reduction GPO. ASR is applied by default; this
        does not remove an existing ASR GPO link.
    .PARAMETER AsrBackupPath
        Folder holding the ASR GPO backups. Defaults to the bundled
        Backups/DomainAsr folder in the active GPO package.
    .PARAMETER AsrExclusionPath
        Narrow file or folder paths to exclude from ASR rules (default: none). Applied to the main ASR
        GPO only, via 'Exclude files and paths from Attack Surface Reduction Rules'. Every exclusion
        applies to ALL ASR rules and a folder also covers its subfolders. Broad paths (drive roots,
        wildcard segments, UNC share roots, %windir%, C:\Windows, C:\Program Files, C:\Users, etc.)
        are rejected and the ASR step fails without writing.
    .PARAMETER LogPath
        Path for log files. Default: C:\Windows\Logs\Hardening.
    .EXAMPLE
        Invoke-DomainHardening -SaltPhrase 'competition seed phrase' -SkipSplunk
        # Runs on a DC and interactively selects servers for role firewall policies.
    .EXAMPLE
        Invoke-DomainHardening -NoPrompt -RoleServers @{ Database = @('DB01'); Web = @('WEB01') } -SplunkIP '192.0.2.20'
        # Supplies server roles and Splunk address without prompts.
    .EXAMPLE
        Invoke-DomainHardening -SkipSplunkOutbound -SkipSplunk
        # Skips both the domain Splunk egress GPO link and Splunk installation.
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipPasswordChange,
        [string]$SaltPhrase,
        [string]$GpoZipPath,
        [string]$GpoCachePath,
        [string]$GpoDraftPath,
        [string]$GpoDraftUri,
        [string]$GpoBackupPath,
        [hashtable]$RoleServers = @{},
        [switch]$SkipAdminUserRemoval,
        [switch]$NoPrompt,
        [string]$SplunkIP,
        [switch]$SkipSplunk,
        [switch]$SkipSplunkOutbound,
        [switch]$SkipAsr,
        [string]$AsrBackupPath,
        [string[]]$AsrExclusionPath = @(),
        [hashtable[]]$FirewallPortRulesToAdd = @(),
        [string[]]$FirewallPortRulesToRemove = @(),
        [string]$LogPath,
        [string]$AuditGpoSourcePath,
        [hashtable]$AuditDeploymentParameter,
        [string]$AuditTranscriptionOutputDirectory,
        [string]$AuditEventLogReaderSid,
        [string]$AuditEventLogReaderSddl,
        [switch]$AuditDnsAnalyticalCapacityApproved,
        [string]$AuditSysmonPackagePath,
        [string]$AuditSysmonPackageSha256,
        [string]$AuditSysmonConfigPath,
        [string]$AuditSysmonConfigSha256,
        [switch]$AuditSysmonManageExisting,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    if (-not $State.Context.OS -or -not $State.Context.OS.IsDomainController) {
        throw 'Invoke-DomainHardening must be run on a domain controller.'
    }
    if ($NoPrompt -and -not $SkipSplunk -and -not $SplunkIP) {
        throw 'Pass -SplunkIP or -SkipSplunk when using -NoPrompt.'
    }
    if ($SplunkIP -and -not (Test-HostAddress ($SplunkIP -replace ':\d+$', ''))) {
        throw "Invalid -SplunkIP '$SplunkIP': not an IP address or host name"
    }

    Start-HardeningRun -State $State -Title 'Domain Hardening' -LogPath $LogPath -PrerequisiteFailurePrefix 'Domain hardening pre-flight failed'

    if ($GpoZipPath) {
        Write-Status -Level Warning 'GpoZipPath is ignored by draft-only domain hardening; use GpoDraftPath or GpoDraftUri.'
    }

    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'Administrator password change, Zulu rotation, and CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        $State.NextStepLabel = 'Domain 1/16'
        Set-AdministratorPassword -SaltPhrase $SaltPhrase -State $State
        $State.NextStepLabel = 'Domain 2/16'
        Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State
    }

    # Run password operations before downloading the draft GPO package or
    # explicitly importing the GroupPolicy/ActiveDirectory modules for GPO setup.
    $gpoReady = $false
    $script:CcdcGpoRunState = $State
    try {
        $backupRoot = Initialize-CcdcGpoDraftEnvironment -DraftUri $GpoDraftUri -DraftPath $GpoDraftPath -CachePath $GpoCachePath
        $script:CcdcGpoActiveBackupRoot = $backupRoot
        $domainGpoBackup = Backup-DomainGpos -Path $GpoBackupPath -State $State
        Write-Status "Pre-hardening domain GPO backup: $domainGpoBackup" -State $State
        $gpoReady = $true
    } catch {
        Write-Status -Level Warning "GPO preparation failed; skipping GPO linking. Non-GPO hardening will continue. $($_.Exception.Message)" -State $State
    }
    # Advanced auditing GPOs (all domain computers) replace the legacy 'CCDC v1 Domain Audit' GPO, which is deleted after the new GPOs link.
    $auditReady = $gpoReady
    if ($gpoReady) {
        $auditDraftPath = if ($AuditGpoSourcePath) { $AuditGpoSourcePath } else { Join-Path $backupRoot 'DomainAudit' }
    }

    $State.NextStepLabel = 'Domain 3/16'
    if ($SkipAdminUserRemoval) {
        Write-Status -Level Skip 'Administrator-group membership cleanup skipped (-SkipAdminUserRemoval)' -State $State
    } else {
        Remove-AdminUsers -State $State -StepLabel 'Domain 3/16'
    }

    Write-Banner 'Pre-linking VSS snapshot' -Style Inline -Log -State $State
    $null = New-HardeningVssSnapshot -State $State

    $roleDefinitions = @(
        @{ Role = 'Database'; Label = 'MSSQL database'; Step = 'Domain 11/16' }
        @{ Role = 'Web';      Label = 'Web server'; Step = 'Domain 11/16' }
        @{ Role = 'WinRM';    Label = 'WinRM management'; Step = 'Domain 11/16' }
        @{ Role = 'SSH';      Label = 'SSH'; Step = 'Domain 11/16' }
        @{ Role = 'RDP';      Label = 'RDP'; Step = 'Domain 11/16' }
        @{ Role = 'FTP';      Label = 'FTP (IIS FTP service)'; Step = 'Domain 11/16' }
        @{ Role = 'SMB';      Label = 'SMB file sharing'; Step = 'Domain 11/16' }
        @{ Role = 'Mail';     Label = 'Mail'; Step = 'Domain 11/16' }
    )
    $selectedCoreRoleServers = @{}
    if ($gpoReady) {
        foreach ($definition in $roleDefinitions) {
            $servers = @()
            $roleKey = $definition.Role
            if ($RoleServers.ContainsKey($roleKey)) {
                $servers = @($RoleServers[$roleKey] | Where-Object { $_ })
            } elseif (-not $NoPrompt) {
                $computers = @(Get-ADComputer -Filter * -Properties OperatingSystem, Enabled, PrimaryGroupID -ErrorAction Stop |
                    Where-Object {
                        if (-not $_.Enabled) { return $false }
                        return $_.OperatingSystem -match '^Windows (Server|10|11)\b'
                    } |
                    Sort-Object Name)
                if ($computers.Count -gt 0) {
                    $optionNumber = 0
                    $options = @($computers | ForEach-Object {
                        $optionNumber++
                        $dcMarker = if ($_.PrimaryGroupID -eq 516) { ' - domain controller' } else { '' }
                        @{ Key = "$optionNumber"; Label = "{0}{1}{2}" -f $_.Name, $(if ($_.OperatingSystem) { " - $($_.OperatingSystem)" } else { '' }), $dcMarker; Value = $_.Name }
                    })
                    $servers = Read-Choice -Title "$($definition.Label) servers" `
                        -Prompt "Select computers that need the $($definition.Label) policy" `
                        -Options $options -Multiple -AllowEmpty -Hint 'Enter one or more option numbers (for example 1,3)' -State $State
                    if ($null -eq $servers) { $servers = @() }
                }
            }
            $selectedCoreRoleServers[$roleKey] = @($servers)
        }
    }

    $additionalDefinitions = @(
        @{ Role = 'LinuxSSH'; Label = 'Linux SSH access (SSSD GPO)'; Step = 'Domain 11/16' }
        @{ Role = 'Ping'; Label = 'Ping'; Step = 'Domain 11/16' }
        @{ Role = 'SNMP'; Label = 'SNMP'; Step = 'Domain 11/16' }
        @{ Role = 'ADCS'; Label = 'AD CS Certificate Authority'; Step = 'Domain 11/16' }
        @{ Role = 'XAMPP'; Label = 'XAMPP web ports'; Step = 'Domain 11/16' }
        @{ Role = 'MySQLMariaDB'; Label = 'MySQL/MariaDB ports'; Step = 'Domain 11/16' }
        @{ Role = 'SQLBrowser'; Label = 'SQL Browser'; Step = 'Domain 11/16' }
    )
    $selectedAdditionalRoleServers = @{}
    foreach ($definition in $additionalDefinitions) {
        if ($RoleServers.ContainsKey($definition.Role)) {
            $selectedAdditionalRoleServers[$definition.Role] = @($RoleServers[$definition.Role] | Where-Object { $_ })
        }
    }

    # Prompts for one pass of additional GPOs: pick roles from $PromptDefinitions, then the computers for each.
    # Returns a hashtable of Role -> selected computer names (roles with no selection are omitted).
    $selectAdditionalRoles = {
        param([object[]]$PromptDefinitions)
        $picked = @{}
        $optionNumber = 0
        $additionalOptions = @($PromptDefinitions | ForEach-Object {
            $optionNumber++
            @{ Key = "$optionNumber"; Label = $_.Label; Value = $_.Role }
        })
        $additionalRoles = Read-Choice -Title 'Additional GPOs' `
            -Prompt 'Select additional GPOs to link' -Options $additionalOptions `
            -Multiple -AllowEmpty -Hint 'Enter one or more option numbers (for example 1,3)' -State $State

        foreach ($roleKey in @($additionalRoles)) {
            $definition = $PromptDefinitions | Where-Object Role -eq $roleKey | Select-Object -First 1
            if (-not $definition) { continue }
            $isLinuxRole = $roleKey -eq 'LinuxSSH'
            $computers = @(Get-ADComputer -Filter * -Properties OperatingSystem, Enabled, PrimaryGroupID -ErrorAction Stop |
                Where-Object {
                    if (-not $_.Enabled) { return $false }
                    $osName = [string]$_.OperatingSystem
                    if ($isLinuxRole) {
                        # Include unknown OS metadata so Linux computer objects without
                        # an OperatingSystem attribute remain selectable.
                        return ($osName -match 'Linux|Ubuntu|Red Hat|CentOS|Debian|SUSE|Rocky|AlmaLinux') -or
                            [string]::IsNullOrWhiteSpace($osName)
                    }
                    return $osName -match '^Windows (Server|10|11)\b'
                } |
                Sort-Object Name)

            if ($computers.Count -eq 0) {
                Write-Status -Level Skip "No enabled computers found for $($definition.Label)" -State $State
                continue
            }

            $optionNumber = 0
            $computerOptions = @($computers | ForEach-Object {
                $optionNumber++
                $osLabel = if ($_.OperatingSystem) { " - $($_.OperatingSystem)" } else { ' - OS not recorded' }
                $dcMarker = if ($_.PrimaryGroupID -eq 516) { ' - domain controller' } else { '' }
                @{ Key = "$optionNumber"; Label = "{0}{1}{2}" -f $_.Name, $osLabel, $dcMarker; Value = $_.Name }
            })
            $servers = Read-Choice -Title "$($definition.Label) servers" `
                -Prompt "Select computers that need the $($definition.Label) GPO" `
                -Options $computerOptions -Multiple -AllowEmpty `
                -Hint 'Enter one or more option numbers (for example 1,3)' -State $State
            if (-not $servers -or @($servers).Count -eq 0) { continue }
            $picked[$roleKey] = @($servers)
        }
        return $picked
    }

    # Links one set of additional roles (Role -> computers) with the same per-role handling for every pass.
    $linkAdditionalRoles = {
        param([hashtable]$Selection)
        foreach ($definition in $additionalDefinitions) {
            $roleKey = $definition.Role
            if (-not $Selection.ContainsKey($roleKey)) { continue }
            $servers = @($Selection[$roleKey] | Where-Object { $_ })
            if ($servers.Count -eq 0) {
                Write-Status -Level Skip "No $($definition.Label) servers selected; role GPO not linked" -State $State
                continue
            }
            $State.NextStepLabel = $definition.Step
            if ($roleKey -eq 'LinuxSSH') {
                Write-Status -Level Info 'This GPO supplies the SSH logon right for SSSD. The Linux host must use SSSD AD GPO access control in enforcing mode for it to control SSH access.' -State $State
            }
            Link-ServerServiceGpo -Role $roleKey -ComputerName $servers -State $State
        }
    }

    $additionalPromptAccepted = $false
    if ($gpoReady -and -not $NoPrompt -and (Read-YesNo -Message 'Link additional GPOs? (y/n): ') -eq 'y') {
        $additionalPromptAccepted = $true
        $promptDefinitions = @($additionalDefinitions | Where-Object { -not $RoleServers.ContainsKey($_.Role) })
        if ($promptDefinitions.Count -gt 0) {
            $firstPass = @(& $selectAdditionalRoles $promptDefinitions | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1)[0]
            if ($firstPass) { foreach ($roleKey in $firstPass.Keys) { $selectedAdditionalRoleServers[$roleKey] = $firstPass[$roleKey] } }
        }
    }

    $hasSelectedAdditionalRole = @($selectedAdditionalRoleServers.Values | Where-Object { @($_).Count -gt 0 }).Count -gt 0
    if ($gpoReady -and ($hasSelectedAdditionalRole -or $FirewallPortRulesToAdd.Count -gt 0)) {
        try {
            Initialize-CcdcAdditionalGpoDraftEnvironment -BackupRoot $backupRoot | Out-Null
        } catch {
            Write-Status -Level Warning "Additional draft GPO package unavailable; skipping all GPO linking. $($_.Exception.Message)" -State $State
            $gpoReady = $false
        }
    }

    if ($gpoReady) {
    Write-Banner 'Link domain policies' -Style Inline -Log -State $State
    $script:CcdcFirewallBaselineLinked = $false
    $State.NextStepLabel = 'Domain 4/16'
    Link-DcAllowAdGpo -BackupRoot $backupRoot -State $State

    $State.NextStepLabel = 'Domain 5/16'
    Link-DomainFirewallGpo -BackupRoot $backupRoot -State $State

    # Ordering is a safety control: audit GPO row 45 turns Windows Defender Firewall On for all profiles on every domain computer (servers, DCs and workstations).
    # The baseline firewall GPOs (AD allow + 'Domain Allow AD + Core + Default Block', which carries the RDP/SSH/WinRM management
    # allow rules) are therefore linked first, so no host can process the audit GPO without the management allow rules already
    # linked. If the firewall GPO step fails the audit GPOs are still linked; the warning below tells the operator what to check.
    if ($auditReady -and -not $script:CcdcFirewallBaselineLinked) {
        Write-Status -Level Warning "Advanced auditing turns Windows Defender Firewall On for all profiles on every domain computer (servers, DCs and workstations), but the baseline firewall GPO ('Domain Allow AD + Core + Default Block') did not link cleanly. Inbound RDP/WinRM/SSH/SMB can be cut on hosts that relied on a disabled firewall or profile-scoped allow rules. Before the next refresh, confirm the management allow rules exist or add an Any-profile allow rule, for example: New-NetFirewallRule -DisplayName 'Mgmt TCP 22' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow -Profile Any" -State $State
        Add-HardeningWarning -State $State -Warning '[AUDIT GPO] Firewall baseline GPO not linked before the audit GPO turns the firewall On; verify inbound management access (GPO-CATALOG.md, Firewall management-access hazard).'
    }
    $State.NextStepLabel = 'Domain 6/16'
    if ($auditReady) {
        $auditParams = @{
            BackupPath = $domainGpoBackup; DraftPath = $auditDraftPath
            DeploymentParameter = $AuditDeploymentParameter; TranscriptionOutputDirectory = $AuditTranscriptionOutputDirectory
            EventLogReaderSid = $AuditEventLogReaderSid; EventLogReaderSddl = $AuditEventLogReaderSddl
            DnsAnalyticalCapacityApproved = $AuditDnsAnalyticalCapacityApproved
            SysmonPackagePath = $AuditSysmonPackagePath; SysmonPackageSha256 = $AuditSysmonPackageSha256
            SysmonConfigPath = $AuditSysmonConfigPath; SysmonConfigSha256 = $AuditSysmonConfigSha256
            SysmonManageExisting = $AuditSysmonManageExisting; State = $State
        }
        $auditOutcome = Invoke-CcdcDomainAuditDeployment @auditParams
        if (-not $auditOutcome.Applied) {
            # Later GPO steps do not depend on audit GPO contents, so they continue (with this warning) instead of leaving
            # firewall/baseline hardening undone; the failure stays visible in the log and run summary.
            Write-Status -Level Warning "Advanced auditing was not applied ($($auditOutcome.Status)); continuing with later GPO steps." -State $State
        }
    } else {
        Write-Status -Level Skip 'Advanced auditing GPOs skipped: audit preparation did not complete' -State $State
    }

    $State.NextStepLabel = 'Domain 7/16'
    Link-WebBrowsingGpo -BackupRoot $backupRoot -AllDomainComputers -State $State

    $State.NextStepLabel = 'Domain 8/16'
    Link-DomainGpoUpdateInterval -BackupRoot $backupRoot -State $State

    $State.NextStepLabel = 'Domain 9/16'
    Link-DomainGoodGpo -BackupRoot $backupRoot -State $State
    Link-DomainUserRightsGpo -State $State -StepLabel 'Domain 9/16'

    # Best-effort local Defender enable on this DC, attempted only after the Defender Baseline GPO link step above.
    # Enable-Defender defaults to -Mode Audit and stands down when another AV is active; a skip or failure is
    # logged and never stops the run.
    try {
        $State.NextStepLabel = 'Domain 9/16'
        Enable-Defender -State $State
    } catch {
        Write-Status -Level Warning "Enable-Defender did not complete ($($_.Exception.Message)); continuing." -State $State
    }

    # ASR shares step 9 with the Good GPO (both Defender/endpoint policy) so the 'Domain N/16' labels are not
    # renumbered. Advanced auditing (above) replaced the legacy audit GPO step.
    if ($SkipAsr) {
        Write-Status -Level Skip 'ASR GPO skipped (-SkipAsr)' -State $State
    } else {
        $asrSource = if ($AsrBackupPath) { $AsrBackupPath } else { Join-Path $backupRoot 'DomainAsr' }
        Link-DomainAsrGpo -AsrBackupPath $asrSource -State $State -StepLabel 'Domain 9/16' -ExclusionPath $AsrExclusionPath
    }

    # IPv6 containment GPO (same eight CCDC-IPv6-* rules as the local firewall), every domain computer, no skip switch.
    Link-DomainIpv6BlockGpo -State $State -StepLabel 'Domain 9/16'

    foreach ($definition in $roleDefinitions) {
        $roleKey = $definition.Role
        $servers = @($selectedCoreRoleServers[$roleKey])

        if ($servers.Count -gt 0) {
            $State.NextStepLabel = $definition.Step
            if ($roleKey -in @('Web', 'Mail')) {
                Link-ServerRoleGpo -Role $roleKey -ComputerName $servers -BackupRoot $backupRoot -State $State
            } else {
                Link-ServerServiceGpo -Role $roleKey -ComputerName $servers -State $State
            }
        } else {
            Write-Status -Level Skip "No $($definition.Label) servers selected; role GPO not linked" -LogMessage "No $($definition.Role) role servers selected" -State $State
        }
    }

    & $linkAdditionalRoles $selectedAdditionalRoleServers

    # After the selected additional GPOs are linked, offer the roles that are still unlinked (and were not
    # supplied through -RoleServers) until the operator declines or none remain. Backups were taken before
    # any linking and are not repeated; each pass only selects computers and links the chosen roles.
    # Roles already selected are never offered again, so no GPO is linked twice.
    if ($additionalPromptAccepted) {
        while ($true) {
            $remainingDefinitions = @($additionalDefinitions | Where-Object {
                -not $RoleServers.ContainsKey($_.Role) -and -not $selectedAdditionalRoleServers.ContainsKey($_.Role)
            })
            if ($remainingDefinitions.Count -eq 0) { break }
            if ((Read-YesNo -Message 'Link more additional GPOs? (y/n): ') -ne 'y') { break }
            $nextPass = @(& $selectAdditionalRoles $remainingDefinitions | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1)[0]
            if (-not $nextPass -or $nextPass.Count -eq 0) { break }
            try {
                Initialize-CcdcAdditionalGpoDraftEnvironment -BackupRoot $backupRoot | Out-Null
            } catch {
                Write-Status -Level Warning "Additional draft GPO package unavailable; no more additional GPOs will be linked. $($_.Exception.Message)" -State $State
                break
            }
            foreach ($roleKey in $nextPass.Keys) { $selectedAdditionalRoleServers[$roleKey] = $nextPass[$roleKey] }
            & $linkAdditionalRoles $nextPass
        }
    }

    $State.NextStepLabel = 'Domain 12/16'
    foreach ($portRule in $FirewallPortRulesToAdd) {
        Add-DomainFirewallPortRule @portRule -State $State
    }
    foreach ($portRuleName in $FirewallPortRulesToRemove) {
        Remove-DomainFirewallPortRule -Name $portRuleName -State $State
    }
    if ($FirewallPortRulesToAdd.Count -eq 0 -and $FirewallPortRulesToRemove.Count -eq 0) {
        Write-Status -Level Skip 'No additional domain firewall port rules requested' -State $State
    }

    $State.NextStepLabel = 'Domain 13/16'
    if (-not $SkipSplunk -and -not $SplunkIP) {
        $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State
    }
    if ($SkipSplunkOutbound) {
        Write-Status -Level Skip 'Domain Splunk outbound firewall GPO skipped (-SkipSplunkOutbound)' -State $State
    } elseif ($SplunkIP) {
        Link-DomainSplunkOutboundGpo -BackupRoot $backupRoot -SplunkIP $SplunkIP -State $State
    } else {
        Write-Status -Level Skip 'No Splunk address supplied; Splunk outbound firewall GPO skipped' -State $State
    }

    Write-Banner 'Refresh Group Policy' -Style Inline -Log -State $State
    $State.NextStepLabel = 'Domain 14/16'
    Invoke-HardeningOperation -State $State -OperationName 'Refresh Group Policy' -ScriptBlock {
        try {
            Invoke-CcdcGpUpdate
            Write-Status -Level Success 'gpupdate /force completed successfully' -State $State
        } catch {
            Write-Status -Level Warning "gpupdate /force failed; continuing: $($_.Exception.Message)" -LogMessage "gpupdate /force failed: $($_.Exception.Message)" -State $State
            throw
        }
    }
    } else {
        Write-Status -Level Skip 'GPO linking and gpupdate skipped because the draft package was unavailable or invalid' -State $State
    }

    Write-Banner 'Final configuration' -Style Inline -Log -State $State
    if ($SkipSplunk) {
        Write-Status -Level Skip 'Splunk installation skipped (-SkipSplunk)' -State $State
    } else {
        if (-not $SplunkIP) { $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State }
        $State.NextStepLabel = 'Domain 15/16'
        Install-Splunk -IP $SplunkIP -State $State
    }

    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        $State.NextStepLabel = 'Domain 16/16'
        Create-CCDCUsers -SaltPhrase $SaltPhrase -State $State
    }

    Complete-HardeningRun -State $State -Title 'Domain Hardening Complete'
}
