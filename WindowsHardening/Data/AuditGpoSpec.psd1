# Domain advanced-auditing GPO specification (data only; ASCII only; PowerShell 5.1 compatible).
# Source of truth for tooling in Tools\AuditGpo\ (authoring + validation). Derived from
# docs\DOMAIN-AUDIT-COVERAGE.json. Row numbers refer to that file's 57 needed rows.
# The server policy contains every item with Scope 'All' and is linked at the domain root with WMI
# ProductType <> 1, covering member servers and domain controllers while excluding workstations. The DC
# policy repeats common settings and adds Scope 'DC' items; it is linked only to the Domain Controllers OU.
@{
    SchemaVersion = 1
    # Written into the GPO description and backup comment of every authored GPO. Cleanup only touches GPOs carrying it.
    AuthoringMarker = 'CCDC-AUDIT-GPO-AUTHORED'
    # Expanded Windows-exported backups, relative to the build checkout root.
    BackupRootRelative = 'gpo-v1\expanded-draft-package\Backups\DomainAudit'
    IndexFileName = 'AuditGpoBackupIndex.json'
    # Folder (relative to the build checkout root) holding the startup scripts bundled into the backups.
    ScriptSourceRelative = 'Tools\AuditGpo'

    Policies = @(
        @{ Key = 'Server'; DisplayName = 'CCDC Domain Advanced Auditing - Servers'; Scopes = @('All')
           LinkIntent = 'Linked at the domain root with WMI ProductType <> 1; applies to member servers and domain controllers, excluding workstations.' }
        @{ Key = 'DC'; DisplayName = 'CCDC Domain Advanced Auditing - Domain Controllers'; Scopes = @('All', 'DC')
           LinkIntent = 'Linked only to the Domain Controllers OU; repeats common settings from the server policy and adds DC-only settings.' }
    )

    # Advanced Audit Policy subcategories (audit.csv). Value: 1 Success, 2 Failure, 3 Success and Failure.
    AuditSubcategories = @(
        @{ Name = 'Logon'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Logoff'; Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Account Lockout'; Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Value = 2; Scope = 'All'; Rows = @(10) }
        @{ Name = 'Special Logon'; Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Value = 1; Scope = 'All'; Rows = @(8) }
        @{ Name = 'Other Logon/Logoff Events'; Guid = '{0CCE921C-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(9) }
        @{ Name = 'Credential Validation'; Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Other Account Logon Events'; Guid = '{0CCE9241-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Process Creation'; Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(3) }
        @{ Name = 'Security Group Management'; Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(5) }
        @{ Name = 'User Account Management'; Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Other Account Management Events'; Guid = '{0CCE923A-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(6) }
        @{ Name = 'Sensitive Privilege Use'; Guid = '{0CCE9228-69AE-11D9-BED3-505054503030}'; Value = 2; Scope = 'All'; Rows = @(11) }
        @{ Name = 'Other Object Access Events'; Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(12) }
        @{ Name = 'Kernel Object'; Guid = '{0CCE921F-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(13) }
        @{ Name = 'Detailed File Share'; Guid = '{0CCE9244-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(19) }
        @{ Name = 'File System'; Guid = '{0CCE921D-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(20, 57) }
        @{ Name = 'Registry'; Guid = '{0CCE921E-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(21, 56) }
        @{ Name = 'Security State Change'; Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Value = 1; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Security System Extension'; Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Value = 1; Scope = 'All'; Rows = @(14) }
        @{ Name = 'System Integrity'; Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Audit Policy Change'; Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(1) }
        @{ Name = 'Authorization Policy Change'; Guid = '{0CCE9231-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(15) }
        @{ Name = 'MPSSVC Rule-Level Policy Change'; Guid = '{0CCE9232-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'All'; Rows = @(16) }
        @{ Name = 'Computer Account Management'; Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(7) }
        @{ Name = 'Distribution Group Management'; Guid = '{0CCE9238-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(1) }
        @{ Name = 'Kerberos Authentication Service'; Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(17) }
        @{ Name = 'Kerberos Service Ticket Operations'; Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(18) }
        @{ Name = 'Directory Service Access'; Guid = '{0CCE923B-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(22) }
        @{ Name = 'Directory Service Changes'; Guid = '{0CCE923C-69AE-11D9-BED3-505054503030}'; Value = 3; Scope = 'DC'; Rows = @(22, 23) }
    )

    # Security Options written to GptTmpl.inf [Registry Values]. Type 4 = REG_DWORD.
    SecurityOptions = @(
        @{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy'; Type = 4; Value = '1'; Scope = 'All'; Rows = @(2) }
        @{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic'; Type = 4; Value = '2'; Scope = 'All'; Rows = @(41) }
        @{ Path = 'MACHINE\System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic'; Type = 4; Value = '1'; Scope = 'All'; Rows = @(41) }
        @{ Path = 'MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain'; Type = 4; Value = '7'; Scope = 'DC'; Rows = @(41) }
    )

    # Registry.pol (Administrative Template style) values, written with Set-GPRegistryValue. Key is under HKLM.
    RegistryPolicy = @(
        @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(4) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(26) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name = 'EnableModuleLogging'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(27) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'; Name = '*'; Type = 'String'; Value = '*'; Scope = 'All'; Rows = @(27) }
        # Row 29: PowerShell 7 (PowerShellCore) policy values. The engine reads them from the registry whether or not the PowerShell
        # Core ADMX is installed (the ADMX only drives the GPMC editor view), so they are inert on hosts without PowerShell 7.
        # The PowerShellCore Transcription values depend on the collector path and are a deployment parameter (see below).
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(29) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging'; Name = 'EnableModuleLogging'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(29) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging\ModuleNames'; Name = '*'; Type = 'String'; Value = '*'; Scope = 'All'; Rows = @(29) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'; Name = 'MaxSize'; Type = 'DWord'; Value = 1048576; Scope = 'All'; Rows = @(1) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'; Name = 'MaxSize'; Type = 'DWord'; Value = 262144; Scope = 'All'; Rows = @(1) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'; Name = 'MaxSize'; Type = 'DWord'; Value = 262144; Scope = 'All'; Rows = @(1) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; Name = 'LogDroppedPackets'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; Name = 'LogSuccessfulConnections'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; Name = 'LogFileSize'; Type = 'DWord'; Value = 32767; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; Name = 'LogFilePath'; Type = 'ExpandString'; Value = '%SystemRoot%\System32\LogFiles\Firewall\pfirewall_domain.log'; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; Name = 'LogDroppedPackets'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; Name = 'LogSuccessfulConnections'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; Name = 'LogFileSize'; Type = 'DWord'; Value = 32767; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging'; Name = 'LogFilePath'; Type = 'ExpandString'; Value = '%SystemRoot%\System32\LogFiles\Firewall\pfirewall_private.log'; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; Name = 'LogDroppedPackets'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; Name = 'LogSuccessfulConnections'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; Name = 'LogFileSize'; Type = 'DWord'; Value = 32767; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging'; Name = 'LogFilePath'; Type = 'ExpandString'; Value = '%SystemRoot%\System32\LogFiles\Firewall\pfirewall_public.log'; Scope = 'All'; Rows = @(46) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR'; Name = 'ExploitGuard_ASR_Rules'; Type = 'DWord'; Value = 1; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = '01443614-cd74-433a-b99e-2ecdc07bfc25'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = '3b576869-a4ec-4529-8536-b80a7769e899'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Type = 'String'; Value = '2'; Scope = 'All'; Rows = @(50) }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access'; Name = 'EnableControlledFolderAccess'; Type = 'DWord'; Value = 2; Scope = 'All'; Rows = @(51) }
    )

    # Group Policy Preferences Registry items (Machine\Preferences\Registry\Registry.xml, action Update).
    GppRegistry = @(
        @{ Hive = 'HKEY_LOCAL_MACHINE'; Key = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'AuditSmb1Access'; Type = 'REG_DWORD'; Value = 1; Scope = 'All'; Rows = @(42) }
        # Row 25: Windows Time follows the domain hierarchy (Configure Windows NTP Client, Type = NT5DS). Item-level targeting (WMI)
        # skips every PDC emulator (Win32_ComputerSystem.DomainRole 5): the forest-root PDC emulator keeps its external NTP source
        # (peers are an owner decision, see TimeSource below) and child-domain PDC emulators are not touched by this policy and keep
        # their default domain-hierarchy type. A plain Registry.pol value cannot be filtered per computer, hence GPP.
        @{ Hive = 'HKEY_LOCAL_MACHINE'; Key = 'SOFTWARE\Policies\Microsoft\W32time\Parameters'; Name = 'Type'; Type = 'REG_SZ'; Value = 'NT5DS'; Scope = 'All'; Rows = @(25)
           TargetWmi = @{ Namespace = 'root\CIMv2'; Query = 'SELECT * FROM Win32_ComputerSystem WHERE DomainRole <> 5' } }
        @{ Hive = 'HKEY_LOCAL_MACHINE'; Key = 'SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics'; Name = '16 LDAP Interface Events'; Type = 'REG_DWORD'; Value = 2; Scope = 'DC'; Rows = @(44) }
    )

    # Native Security Settings (GptTmpl.inf) that replace the former startup scripts Enable-AuditApplicationIdentity.ps1 (row 52
    # prerequisite) and the file part of Set-AuditTargetedSacl.ps1 (rows 20/57). Delivered by the Security CSE; no script, no baseline capture.
    # Known trade-offs: a security-template service start mode and object SACL stay on the computer after the GPO is unlinked
    # (no automatic pre-state restore), and a service set to Automatic starts at the next boot, not immediately.
    # [Service General Setting]: StartupMode 2 = Automatic, 3 = Manual, 4 = Disabled. Applied regardless of whether AppLocker rules exist.
    ServiceSettings = @(
        @{ Name = 'AppIDSvc'; StartupMode = 2; Scope = 'All'; Rows = @(52) }
    )
    # [File Security]: S:-only descriptors (no DACL part, so permissions are not touched).
    # Audit ACE: Success for Everyone (WD). Rights masks: file 0x50146 = WriteData/CreateFiles 0x2 + AppendData 0x4 +
    # DeleteSubdirectoriesAndFiles 0x40 + WriteAttributes 0x100 + Delete 0x10000 + ChangePermissions 0x40000;
    # Directories inherit to children (OICI); the hosts file audits the object only. Mode 0 = propagate to children.
    # Registry SACLs (rows 21/56) are NOT here: Import-GPO drops [Registry Security], see Set-AuditRegistrySacl.ps1 below.
    # %SystemDrive%\ProgramData is used instead of %ProgramData% because security templates expand only the standard system variables.
    FileSecurity = @(
        @{ Path = '%SystemDrive%\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'; Sddl = 'S:(AU;OICISA;0x50146;;;WD)'; Scope = 'All'; Rows = @(20, 57) }
        @{ Path = '%SystemDrive%\Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp'; Sddl = 'S:(AU;OICISA;0x50146;;;WD)'; Scope = 'All'; Rows = @(20, 57) }
        @{ Path = '%SystemRoot%\System32\Tasks'; Sddl = 'S:(AU;OICISA;0x50146;;;WD)'; Scope = 'All'; Rows = @(20, 57) }
        @{ Path = '%SystemRoot%\System32\drivers\etc\hosts'; Sddl = 'S:(AU;SA;0x50146;;;WD)'; Scope = 'All'; Rows = @(20, 57) }
    )

    # Startup PowerShell scripts (native psscripts.ini). File is copied from ScriptSourceRelative.
    StartupScripts = @(
        @{ File = 'Set-AuditEventChannels.ps1'; Scope = 'All'; Rows = @(31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 47, 48) }
        # Rows 21/56: registry SACLs on the persistence keys. [Registry Security] is dropped by GPMC Import-GPO, so a startup script applies them.
        @{ File = 'Set-AuditRegistrySacl.ps1'; Scope = 'All'; Rows = @(21, 56) }
        # Row 43: SMB signing/encryption compatibility audit flags, only on supported builds (see SmbCompatibilityAudit below).
        @{ File = 'Set-AuditSmbCompatibilityAudit.ps1'; Scope = 'All'; Rows = @(43) }
        # Row 55: IIS W3C logging, gated on an installed Web-Server role and existing sites.
        @{ File = 'Set-AuditIisW3cLogging.ps1'; Scope = 'All'; Rows = @(55) }
        # Rows 22/23: directory and SYSVOL policy container audit rules are DC-only.
        @{ File = 'Set-AuditDirectorySacl.ps1'; Scope = 'DC'; Rows = @(22, 23) }
    )

    # Files copied into Scripts\Startup next to the startup scripts but NOT run (not in psscripts.ini): the pre-state baseline
    # library, the deployment-value validator, the spec the baseline plan is derived from, and the AppLocker source XML the plan
    # reads. Source is relative to the build checkout root. Needed so a startup script can capture/restore the baseline on its own.
    StartupSupportFiles = @(
        @{ File = 'AuditBaseline.ps1'; Source = 'Tools\AuditGpo\AuditBaseline.ps1'; Scope = 'All' }
        @{ File = 'AuditDeploymentParameters.ps1'; Source = 'Tools\AuditGpo\AuditDeploymentParameters.ps1'; Scope = 'All' }
        @{ File = 'AuditGpoSpec.psd1'; Source = 'WindowsHardening\Data\AuditGpoSpec.psd1'; Scope = 'All' }
        @{ File = 'AppLockerAuditPolicy.xml'; Source = 'Tools\AuditGpo\AppLockerAuditPolicy.xml'; Scope = 'All' }
        @{ File = 'Set-AuditDirectorySacl.ps1'; Source = 'Tools\AuditGpo\Set-AuditDirectorySacl.ps1'; Scope = 'DC' }
    )

    # Row 52: AppLocker policy delivered through the AppLocker client-side extension (Registry.pol keys under SrpV2, written by
    # Set-AppLockerPolicy -Ldap during authoring so the extension registration is the one Windows itself produces). Source XML is
    # bundled in ScriptSourceRelative. Rules: Microsoft default ALLOW rules only; no deny rules (owner-approved scoped audit deny
    # rules are added to the XML only after application-owner approval) and never a blanket deny-all. EnforcementMode AuditOnly
    # (Registry value EnforcementMode = 0) for all five collections, so nothing is blocked. Empty or absent collections would give
    # no telemetry, so every collection carries the default rules. Prerequisite service: AppIDSvc (ServiceSettings above).
    AppLocker = @{
        PolicyFile = 'AppLockerAuditPolicy.xml'
        Scope = 'All'
        Rows = @(52)
        RegistryRoot = 'SOFTWARE\Policies\Microsoft\Windows\SrpV2'
        Collections = @('Appx', 'Dll', 'Exe', 'Msi', 'Script')
        AuditOnlyValue = 0
        PrerequisiteService = 'AppIDSvc'
        ApprovedAuditDenyRules = 'none approved; add scoped Deny rules to the XML only after application-owner approval and re-author'
    }

    # Row 43: SMB compatibility audit flags (startup script Set-AuditSmbCompatibilityAudit.ps1). Supported from build 26100 only
    # (Windows Server 2025 / Windows 11 24H2); Windows Server 2016/2019/2022 do not have the properties and are reported not
    # applicable without any change. Audit-only: these properties never enforce signing or encryption, and the script never
    # touches RequireSecuritySignature, RejectUnencryptedAccess, EncryptData, SMB1 or Reset-Smb*. Plain try/catch per property;
    # no baseline and no restore.
    SmbCompatibilityAudit = @{
        Rows = @(43)
        MinBuild = 26100
        Script = 'Set-AuditSmbCompatibilityAudit.ps1'
        Server = @('AuditClientDoesNotSupportSigning', 'AuditClientDoesNotSupportEncryption')
        Client = @('AuditServerDoesNotSupportSigning', 'AuditServerDoesNotSupportEncryption')
    }

    # Deployment parameters: values that must come from the deploying owner and therefore cannot ship in a backup (no fake paths,
    # no placeholder SIDs). Applied by Set-AuditGpoDeploymentParameters (Tools\AuditGpo\AuditDeploymentParameters.ps1) to the
    # imported GPO with Set-GPRegistryValue, ONLY when the parameter is supplied; an unsupplied parameter changes nothing and is
    # reported as pending. Re-applying is idempotent (same value overwrites). Writes use {Token} substitution of the parameter value.
    # Type of a parameter selects its validation: UncPath, UncFile (Extension), Sha256, Sid, Sddl or Flag.
    DeploymentParameters = @(
        @{ Name = 'TranscriptionOutputDirectory'; Type = 'UncPath'; Scope = 'All'; Rows = @(28, 29)
           Gate = 'The approved central transcript share (per-computer subfolder, e.g. \\collector\PowerShellTranscripts\%COMPUTERNAME%) exists with ACLs/quota/retention approved. Without it transcription stays off: no local fallback.'
           Apply = 'Set-AuditGpoDeploymentParameters -GpoName <policy> -TranscriptionOutputDirectory <UNC>'
           Writes = @(
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name = 'EnableTranscripting'; Type = 'DWord'; Value = 1; Rows = @(28) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name = 'EnableInvocationHeader'; Type = 'DWord'; Value = 1; Rows = @(28) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'; Name = 'OutputDirectory'; Type = 'String'; Value = '{TranscriptionOutputDirectory}'; Rows = @(28) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription'; Name = 'EnableTranscripting'; Type = 'DWord'; Value = 1; Rows = @(29) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription'; Name = 'EnableInvocationHeader'; Type = 'DWord'; Value = 1; Rows = @(29) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription'; Name = 'OutputDirectory'; Type = 'String'; Value = '{TranscriptionOutputDirectory}'; Rows = @(29) }
           ) }
        # Row 24, classic logs only: Application, Security, System and Setup have a 'Configure log access' policy (ChannelAccess).
        # EventLogReaderSid builds the ACL (SYSTEM and Administrators full control, the approved group read only);
        # EventLogReaderSddl supplies a complete reviewed ACL instead. Supply one of them. Non-classic channels have no such policy
        # and keep their provider default ACL.
        @{ Name = 'EventLogReaderSid'; Type = 'Sid'; Scope = 'All'; Rows = @(24); AlternativeTo = 'EventLogReaderSddl'
           SddlTemplate = 'O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;{EventLogReaderSid})'
           Gate = 'The channel owner has named the approved read-only reader group and its SID is known. Before approval provider default ACLs stay unchanged (collector RBAC is the interim control).'
           Apply = 'Set-AuditGpoDeploymentParameters -GpoName <policy> -EventLogReaderSid <SID>'
           Writes = @(
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'; Name = 'ChannelAccess'; Type = 'String'; Value = '{ChannelAccessSddl}'; Rows = @(24) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'; Name = 'ChannelAccess'; Type = 'String'; Value = '{ChannelAccessSddl}'; Rows = @(24) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'; Name = 'ChannelAccess'; Type = 'String'; Value = '{ChannelAccessSddl}'; Rows = @(24) }
               @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup'; Name = 'ChannelAccess'; Type = 'String'; Value = '{ChannelAccessSddl}'; Rows = @(24) }
           ) }
        @{ Name = 'EventLogReaderSddl'; Type = 'Sddl'; Scope = 'All'; Rows = @(24); AlternativeTo = 'EventLogReaderSid'
           Gate = 'A complete channel ACL (SDDL) reviewed and approved by the channel owner. Must grant SYSTEM and Administrators full control and no broad group (Everyone, Authenticated Users, Users, Interactive) any access.'
           Apply = 'Set-AuditGpoDeploymentParameters -GpoName <policy> -EventLogReaderSddl <SDDL>'
           Writes = @() }
    )

    # Row 25 decision record. The Windows Time type is delivered statically (GppRegistry item with WMI targeting above). The
    # external NTP peer list of the forest-root PDC emulator is an owner decision and is deliberately NOT in any GPO: no
    # placeholder peers. Runtime decision on that one computer (run once by the owner, outside Group Policy):
    #   w32tm /config /manualpeerlist:"<approved peers>" /syncfromflags:manual /reliable:yes /update
    TimeSource = @{
        Rows = @(25)
        StaticDelivery = 'GPP Registry W32time\Parameters\Type = NT5DS, item-level WMI targeting DomainRole <> 5'
        ExcludedByTargeting = 'every PDC emulator: forest-root (external NTP) and child-domain (default domain hierarchy, unmanaged by this policy)'
        ForestRootPdcRuntimeDecision = 'owner-approved peers via w32tm on the forest-root PDC emulator only'
    }

    # Extra rows delivered by the pieces above that are not tied to a single item (policy-wide statements).
    # Content-to-row crosswalk is computed from the Rows lists; the lists below close the 57-row inventory.
    # Needed rows NOT delivered by this authoring task's backups. Never silently dropped: each carries a reason and
    # the delivery that must be added later (or the external owner).
    PendingRows = @(
        @{ Row = 30; Reason = 'Owner decision: the Windows PowerShell 2.0 removal startup script was deleted; this policy no longer removes the feature.'
           Next = 'Not delivered by these GPOs. Add a separate approved mechanism only if the owner reverses the decision.' }
        @{ Row = 54; Reason = 'Owner decision: the Sysmon installer startup script and its deployment parameters were deleted; Sysmon is installed by the Splunk installer (splunk.ps1), not by this policy.'
           Next = 'Not delivered by these GPOs. Sysmon installation and configuration stay with the Splunk installer.' }
        @{ Row = 45; Reason = 'Windows Defender Firewall state (EnableFirewall) is owned by the domain firewall baseline GPO (Domain Allow AD + Core + Default Block); the auditing GPOs must not set it, so it is configured in one place only.'
           Next = 'Externally owned: delivered by the domain firewall baseline GPO (Link-DomainFirewallGpo). Do not add EnableFirewall to this spec. Firewall logging (row 46) stays here until it is decided whether the firewall baseline should own it too.' }
        @{ Row = 49; Reason = 'Tamper Protection is not configurable by on-premises GPO (Defender portal / Intune / security management only).'
           Next = 'Externally managed: enable it in the Microsoft Defender portal (Settings > Endpoints > Advanced features, or the Intune/Security Management endpoint security policy) for onboarded servers, verify device health there, and record the prior state in the same console for rollback; nothing in these GPOs sets it.' }
        @{ Row = 53; Reason = 'Central ETW/WEF collection is gated on an approved collector, subscription and provider/channel list; no collector endpoint is known, so no SubscriptionManager value is written and no ETW provider is enabled.'
           Next = 'External collector/subscription decision (collector owner, source-initiated or collector-initiated design, subscription query, transport/certificates, firewall, capacity/retention); only after approval add the approved SubscriptionManager endpoint as a deployment parameter. No placeholder endpoint.' }
    )
    # Needed rows whose audit-policy subcategory is delivered here but whose object SACL part is still pending.
    PartialRows = @(
    )

    # Pre-state capture/restore plan (consumed by Tools\AuditGpo\AuditBaseline.ps1). Registry-backed items (RegistryPolicy,
    # SecurityOptions, GppRegistry above) are mapped to Registry baseline items automatically, so a new payload value is
    # captured without editing this section. Everything else that persists after a policy is removed is listed here.
    # Any future payload that writes a SACL, channel, service, feature or role setting MUST add its target here.
    Baseline = @{
        SchemaVersion = 1
        FirewallProfiles = @('Domain', 'Private', 'Public')
        # Object SACL targets (audit section of the security descriptor only). Provider: FileSystem, Registry or AD.
        # Tokens: <DomainNC> and <AdminSDHolder> expand dynamically; %VAR% to environment.
        SaclTargets = @(
            @{ Provider = 'FileSystem'; Path = '<SysvolPolicies>'; Scope = 'DC' }
            @{ Provider = 'AD'; Path = '<DomainNC>'; Scope = 'DC' }
            @{ Provider = 'AD'; Path = 'CN=Policies,CN=System,<DomainNC>'; Scope = 'DC' }
            @{ Provider = 'AD'; Path = '<AdminSDHolder>'; Scope = 'DC' }
        )
        # Service start modes (none: AppIDSvc is delivered natively by ServiceSettings).
        Services = @()
        # Optional features (Enable-AdvancedAuditing installed NET-Framework-45-Features; Windows Server only).
        # Features are restored in BOTH directions: installed-at-capture and now absent = reinstalled (no automatic restart), absent-at-capture
        # and now installed = removed.
        Features = @('NET-Framework-45-Features')
    }

    # Client-side extension registrations expected in Backup.xml MachineExtensionGuids, by content kind.
    CseRegistrations = @{
        RegistryPol = @{ Cse = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'; Tool = '{D02B1F72-3407-48AE-BA88-E8213C6761F1}' }
        Security    = @{ Cse = '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}'; Tool = '{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}' }
        Audit       = @{ Cse = '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}'; Tool = '{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}' }
        Scripts     = @{ Cse = '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}'; Tool = '{40B6664F-4972-11D1-A7CA-0000F87571E3}' }
        GppRegistry = @{ Cse = '{B087BE9D-ED37-454F-AF9C-04291E351182}'; Tool = '{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}' }
        # AppLocker rides the Registry extension; its snap-in tool GUID is added to the same extension entry (lab-observed).
        AppLocker   = @{ Cse = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'; Tool = '{62C1845D-C4A6-4ACB-BBB0-C895FD090385}' }
    }
}
