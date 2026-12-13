@{
    # Disposition of frozen step 9 (module Remove-RemoteManagement), RDP part. Only the two policy values below are
    # catalog entries. Everything else the module step does is a DIRECT, non-entry mechanism (task 11 consumes this list):
    #   1. Direct RDP registry writes (not policy keys): fDenyTSConnections=1 at
    #      HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server, and UserAuthentication=1 at
    #      HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp (read back; failure reported).
    #      The entries here write the policy-key equivalents under SOFTWARE\Policies\...\Terminal Services instead.
    #   2. Service startup/state change: TermService is stopped (30s wait); its StartupType is left as-is (Manual).
    #   3. Firewall rule cleanup: removes rules whose DisplayName matches 'Remote Desktop' unless -SkipFirewallRules.
    #      This is the Firewall channel (step 4 / FirewallBaseline), not bulk policy.
    #   4. Telnet client removal (Disable-WindowsOptionalFeature TelnetClient) and RemoteRegistry stop/disable run in the
    #      same function with NO Skip switch tied to RDP or WinRM; they are direct, not gated by this section.
    #   5. sshd disable (stop + Disabled + OpenSSH firewall rule removal) runs unless -SkipSSH. The local path must
    #      always call Remove-RemoteManagement with -SkipSSH so SSH22 operator access is never cut.
    #   When this section is not selected the local path passes -SkipRDP to the module step.
    Id                = 'RdpAccess'
    DisplayName       = 'CCDC v1 Local RDP Access'
    Title             = 'RDP Access'
    Description       = 'Channel-gated RDP close-down (frozen step 9, RDP part): denies Remote Desktop connections and requires Network Level Authentication through local policy.'
    Purpose           = 'Optional counterpart of CCDC v1 RDP Access, which keeps RDP open. Here the operator can choose to close RDP on a machine where it is not needed. Never applied by default. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps RDP open, while local deny/off is the standalone posture when this opt-in section is selected.'
    DomainCounterpart = @('CCDC v1 RDP Access')
    FrozenSteps       = @(9)
    Channels          = @('RegistryPolicy')
    Gate              = 'RDP'
    DefaultEnabled    = $false
    ApplySemantics    = 'Channel gate RDP, default off: applied only when the operator explicitly selects the RDP channel of Remove Remote Management (the module equivalent is running without -SkipRDP). SSH22 is never touched. Precedence: CCDC v1 RDP Access keeps the path open and on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus a registry read of Terminal Services fDenyTSConnections and UserAuthentication. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services')
    Entries           = @(
        @{
            Id              = 'RdpAccess.DenyTsConnections'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            ValueName       = 'fDenyTSConnections'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Denies incoming Remote Desktop connections through policy, so the Remote Desktop listener refuses new sessions.'
            SafetyRationale = 'Closes an operator access path, so it sits in the RDP channel-gated section and is OptIn: the operator must select the RDP gate explicitly and it is never applied by default. SSH22 is untouched, so operator SSH access remains.'
            BreakageRisk    = @{ Level = 'High'; Text = 'If the team or a scored service reaches the box by RDP, new RDP sessions are refused (existing sessions stay until they end). Scoring that logs in over RDP would fail.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Policy applies to new connections without a restart; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'fDenyTSConnections policy is honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'fDenyTSConnections policy is honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Supported on 2016; the policy value is honored the same way as on later releases.' }
                Server2019 = @{ Status = 'Supported'; Note = 'fDenyTSConnections policy is honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'fDenyTSConnections policy is honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'fDenyTSConnections policy is honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 RDP Access'); Interaction = 'CCDC v1 RDP Access sets this same value to keep RDP open. On domain members the domain GPO wins over local policy, so this entry only takes effect on standalone machines or where that GPO is not linked. Intentional per-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps RDP available, while local deny/off is the standalone posture when this opt-in section is selected.' }
            Evidence        = @{ Status = 'Untested'; Reference = '' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'RdpAccess.NlaRequired'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            ValueName       = 'UserAuthentication'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Requires Network Level Authentication before an RDP session is established.'
            SafetyRationale = 'Restricts an operator access path (RDP clients without NLA support cannot connect), so it sits in the RDP channel-gated section and is OptIn: the operator must select the gate and it is never applied by default. SSH22 is untouched.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Old or non-NLA RDP clients (and scoring checks that use them) can no longer connect over RDP. NLA as a default would be useful but is not allowed in a gated section; see task 8 candidates.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Applies to new RDP connections; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'NLA policy is honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'NLA policy is honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Supported on 2016; NLA is supported and the policy value is honored. Very old clients cannot negotiate it.' }
                Server2019 = @{ Status = 'Supported'; Note = 'NLA policy is honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'NLA policy is honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'NLA policy is honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 RDP Access'); Interaction = 'CCDC v1 RDP Access sets this same value. On domain members the domain GPO wins over local policy, so the local value only matters on standalone machines or where that GPO is not linked. Intentional per-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps RDP available, while local deny/off is the standalone posture when this opt-in section is selected.' }
            Evidence        = @{ Status = 'Untested'; Reference = '' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'OptIn'
        }
    )
}
