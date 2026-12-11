@{
    # Single source of truth for the Domain ASR GPO. Consumed by backup authoring,
    # validator, linking, flip, and docs. Literal-only (Import-PowerShellDataFile safe).
    SchemaVersion = 1
    MicrosoftSource = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference'
    MicrosoftSourceChecked = '2026-12-10'

    Gpos = @{
        Main = @{
            Name = 'CCDC v1 ASR Rules'
            Link = 'Domain root, enforced (like CCDC v1 Defender Baseline); covers DCs, member servers and any clients'
        }
        ExchangeWebshell = @{
            Name = 'CCDC v1 ASR Exchange Webshell'
            Link = 'Domain root, security-filtered to detected Exchange computers only'
        }
    }

    Registry = @{
        AsrKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR'
        EnableValueName = 'ExploitGuard_ASR_Rules'
        EnableValueData = 1
        EnableValueType = 'DWord'
        RulesKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
        RulesValueType = 'String'
        ExclusionEnableValueName = 'ExploitGuard_ASR_ASROnlyExclusions'
        ExclusionEnableValueData = 1
        ExclusionsKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyExclusions'
        ExclusionValueData = '0'
        ExclusionValueType = 'String'
    }

    PolicyPaths = @{
        Rules = 'Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus > Microsoft Defender Exploit Guard > Attack Surface Reduction > Configure Attack Surface Reduction rules'
        Exclusions = 'Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus > Microsoft Defender Exploit Guard > Attack Surface Reduction > Exclude files and paths from Attack Surface Reduction Rules'
    }

    # Narrow paths only. GPO exclusions are global (all rules); folder exclusions cover subfolders.
    ExclusionPaths = @()

    Rules = @(
        @{
            Guid = '56a863a9-875e-4185-98a7-b882c64b5ce5'
            Name = 'Block abuse of exploited vulnerable signed drivers'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Server 2019+ and 2012 R2 supported; Server 2016 only from Windows Server 1803 (SAC) or later per Microsoft (LTSC 2016 not listed).'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Does not block loading of drivers already present.'
        }
        @{
            Guid = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'
            Name = 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 (unified agent) and 2019+.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'No Warn mode. Redundant if LSA protection/Credential Guard enabled; kept as defense in depth.'
        }
        @{
            Guid = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'
            Name = 'Block persistence through WMI event subscription'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Centralized ASR support is listed for Server 2019 or later; unsupported on Server 2016 and 2012 R2. GPO deployment is supported, but actual enforcement depends on Defender platform support. WMI persistence was unverified on Server 2019 LTSC 1809; Microsoft qualification specifies Server 2019 SAC 1903+.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Requires RPC. Rule value is delivered to 2016/2012 R2 hosts but gives no coverage there.'
        }
        @{
            Guid = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'
            Name = 'Block Adobe Reader from creating child processes'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Only relevant where Adobe Reader is installed.'
        }
        @{
            Guid = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
            Name = 'Block all Office applications from creating child processes'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Enforced only if Office is under Program Files.'
        }
        @{
            Guid = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'
            Name = 'Block executable content from email client and webmail'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Low relevance on servers without mail clients.'
        }
        @{
            Guid = 'd3e037e1-3eb8-44c8-a917-57927947596d'
            Name = 'Block JavaScript or VBScript from launching downloaded executable content'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Centralized ASR support is listed for Server 2019 or later; unsupported on Server 2016 and 2012 R2. GPO deployment is supported, but actual enforcement depends on Defender platform support.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Requires AMSI.'
        }
        @{
            Guid = '3b576869-a4ec-4529-8536-b80a7769e899'
            Name = 'Block Office applications from creating executable content'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Requires RPC.'
        }
        @{
            Guid = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'
            Name = 'Block Office applications from injecting code into other processes'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'No Warn mode. Incompatible with BeyondTrust Privilege Guard and Heimdal. Office must be under Program Files.'
        }
        @{
            Guid = '26190899-1602-49e8-8b27-eb1d0a1ce869'
            Name = 'Block Office communication application from creating child processes'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Office must be under Program Files.'
        }
        @{
            Guid = '33ddedf1-c6e0-47cb-833e-de6133960387'
            Name = 'Block rebooting machine in Safe Mode'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Preview/availability per Microsoft; verify Get-MpPreference shows the id on the lab hosts.'
        }
        @{
            Guid = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'
            Name = 'Block untrusted and unsigned processes that run from USB'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Affects unsigned tools run from removable media.'
        }
        @{
            Guid = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'
            Name = 'Block Win32 API calls from Office macros'
            Category = 'Block'
            GpoValue = '1'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'CLIENT-ONLY. Microsoft lists this rule as not applicable to every server version. The domain GPO delivers the value to servers but does not provide server coverage.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Requires AMSI. Delivered domain-wide (harmless on servers) so any client in the domain gets it.'
        }
        @{
            Guid = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'
            Name = 'Block execution of potentially obfuscated scripts'
            Category = 'AuditFirst'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $true
            RequiresCloud = $true
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Requires AMSI and cloud-delivered protection. Audit first; flip to Block only after audit review.'
        }
        @{
            Guid = 'd1e49aac-8f56-4280-b9ba-993a6d77406c'
            Name = 'Block process creations originating from PSExec and WMI commands'
            Category = 'AuditFirst'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $true
            RequiresCloud = $false
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Limited: Microsoft Defender Antivirus file/folder exclusions are not honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Incompatible with ConfigMgr client management; audit first because admin tooling uses PSExec/WMI.'
        }
        @{
            Guid = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'
            Name = 'Block use of copied or impersonated system tools'
            Category = 'AuditFirst'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $true
            RequiresCloud = $false
            OsSupport = 'Microsoft lists this rule for Server 2019+; Server 2016/2012 R2 centralized support can depend on the modern unified solution and deployment method. This project delivers by GPO; verify Defender platform and effective enforcement on each host.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored; Microsoft suggests exclusions for false positives.'
            Notes = 'Heuristics can block legitimate third-party executables; audit first.'
        }
        @{
            Guid = 'c1db55ab-c21a-4637-bb3f-a12568109d35'
            Name = 'Use advanced protection against ransomware'
            Category = 'AuditFirst'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $true
            RequiresCloud = $true
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+ per rule table, but Microsoft states it is not supported on 2016/2012 R2 when deployed via Intune with the modern unified solution (GPO path not addressed; verify effective enforcement).'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions are honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Requires cloud-delivered protection. Audit first.'
        }
        @{
            Guid = '01443614-cd74-433a-b99e-2ecdc07bfc25'
            Name = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'
            Category = 'AuditOnly'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Rules'
            FlipAllowed = $false
            RequiresCloud = $true
            OsSupport = 'Supported on Server 2012 R2, 2016 and 2019+. This is Microsoft OS/deployment-table coverage, not proof of enforcement; GPO delivery alone does not establish effective protection.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions are honored. Global ASR-only and per-rule exclusions are honored.'
            Notes = 'Highest breakage risk; overlaps AppControl. Audit only, never flipped by this module.'
        }
        @{
            Guid = 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'
            Name = 'Block Webshell creation for Servers'
            Category = 'ConditionalExchange'
            GpoValue = '2'
            TargetGpo = 'CCDC v1 ASR Exchange Webshell'
            FlipAllowed = $false
            RequiresCloud = $false
            OsSupport = 'CONDITIONAL EXCHANGE ONLY, Audit mode. Microsoft lists Exchange Server 2016 and 2019+; not 2012 R2. Microsoft notes the Intune/unified-agent 2016 limitation; this project uses GPO. GPO delivery/filter simulation is not proof of Exchange enforcement.'
            ExclusionSupport = 'Microsoft Defender Antivirus file/folder exclusions: honored. Global ASR-only and per-rule exclusions: honored.'
            Notes = 'Delivered only through the separate Exchange GPO, security-filtered to detected Exchange computers. Leave Not Configured if Defender for Endpoint manages it.'
        }
    )
}
