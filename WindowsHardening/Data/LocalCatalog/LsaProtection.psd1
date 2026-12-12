@{
    # Opt-in LSA protection (candidate C10, task 10). Own section because it needs a reboot and has a UEFI-lock caveat.
    # Decision: Data = 2 (no UEFI lock). Microsoft documents enforcement on Windows 11 22H2+;
    # enforcement on other listed OS families is not established by that source and remains unverified.
    Id                = 'LsaProtection'
    DisplayName       = 'CCDC v1 Local LSA Protection'
    Title             = 'LSA Protection'
    Description       = 'Opt-in LSASS protected-process mode (RunAsPPL=2, unlocked), documented as enforced on Windows 11 22H2 and later. Requires a reboot to take effect.'
    Purpose           = 'Where RunAsPPL=2 is enforced, it protects LSASS from unsigned plug-ins and credential-dumping access. Microsoft documents value 2 enforcement for Windows 11 22H2 and later, not server releases; other OS support remains unestablished.'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = 'New'
    Channels          = @('RegistryPolicy')
    Gate              = 'OptIn:LsaProtection'
    DefaultEnabled    = $false
    ApplySemantics    = 'Opt-in switch LsaProtection, default off: apply only on verified Windows 11 22H2 or later after the operator passes LsaProtection. Other listed OS families remain unestablished and are not applied. A reboot is required before protection can take effect; hardening never reboots. Precedence: on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus a registry read of Lsa RunAsPPL. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa')
    Entries           = @(
        @{
            Id              = 'LsaProtection.RunAsPplUnlocked'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'RunAsPPL'
            Type            = 'REG_DWORD'
            Data            = 2
            Effect          = 'Requests LSASS Protected Process Light without configuring a UEFI variable. Protection behavior is documented for Windows 11 22H2 and later only; setting the stored value on other OS families is not evidence of protection.'
            SafetyRationale = 'OptIn only, and value 2 (not 1) by decision: value 1 configures a UEFI variable. Apply value 2 only on verified Windows 11 22H2 or later; do not apply on server OS families until support is established. Microsoft states value 2 is enforced on Windows 11 22H2 and later and requires restart. Source: [Microsoft Learn Configure added LSA protection](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection). Stored policy or registry readback does not prove LSASS started protected. SSH, RDP and WinRM are unaffected.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Needs a reboot. After it, LSA plug-ins that are not Microsoft-signed (some AV, smart-card and SSO modules, custom password filters) fail to load, and the first boot can show LSA load failures in the event log.' }
            RequiresReboot  = @{ Value = $true; Note = 'Reboot required before LSASS runs protected. Hardening never reboots the machine; the operator must schedule the restart, outside scored uptime windows.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Unsupported'; Note = 'Microsoft documents value 2 enforcement only for Windows 11 22H2+; do not substitute value 1. Not applied pending OS-specific evidence.' }
                Win11      = @{ Status = 'Partial'; Note = 'Value 2 is honored on 22H2 and later only; on 21H2 the value is not honored (LSA stays unprotected), so confirm the build first.' }
                Server2016 = @{ Status = 'Partial'; Note = 'Microsoft documents the LSA protection feature for Server 2016, but does not establish RunAsPPL value 2 enforcement there. Not applied pending native evidence.' }
                Server2019 = @{ Status = 'Partial'; Note = 'Microsoft documents the LSA protection feature for Server 2019, but does not establish RunAsPPL value 2 enforcement there. Not applied pending native evidence.' }
                Server2022 = @{ Status = 'Partial'; Note = 'Microsoft documents the LSA protection feature for Server 2022, but does not establish RunAsPPL value 2 enforcement there. Not applied pending native evidence.' }
                Server2025 = @{ Status = 'Partial'; Note = 'Microsoft documents the LSA protection feature for Server 2025, but does not establish RunAsPPL value 2 enforcement there. Not applied pending native evidence.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Evidence        = @{ Status = 'Untested'; Reference = '' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '2' }
            Default         = 'OptIn'
        }
    )
}
