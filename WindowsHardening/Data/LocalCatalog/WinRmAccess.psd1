@{
    # Disposition of frozen step 9 (module Remove-RemoteManagement), WinRM part. Only AllowAutoConfig is a catalog entry.
    # Everything else the module step does is a DIRECT, non-entry mechanism (task 11 consumes this list):
    #   1. Listeners: Disable-PSRemoting, then all WSMan:\localhost\Listener items removed.
    #   2. Service startup change: WinRM stopped and set to Disabled.
    #   3. Firewall rule cleanup: rules matching 'WinRM|Windows Remote Management' (5985/5986) removed unless
    #      -SkipFirewallRules (which also skips Disable-PSRemoting). Firewall channel, not bulk policy.
    #   4. RemoteRegistry stop/disable and Telnet client removal run in the same function with NO Skip switch tied to
    #      WinRM; direct, not gated by this section.
    #   5. Direct RDP registry writes, TermService stop and the sshd disable belong to the RDP/SSH parts (see
    #      RdpAccess.psd1). The local path must always pass -SkipSSH so SSH22 operator access is never cut.
    #   When this section is not selected the local path passes -SkipWinRM to the module step.
    Id                = 'WinRmAccess'
    DisplayName       = 'CCDC v1 Local WinRM Access'
    Title             = 'WinRM Access'
    Description       = 'Channel-gated WinRM close-down (frozen step 9, WinRM part): turns off WinRM service auto-configuration through local policy.'
    Purpose           = 'Optional counterpart of CCDC v1 WinRM Access, which preserves WinRM. Here the operator can choose to stop WinRM from auto-configuring listeners on a machine where it is not needed. Never applied by default. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps WinRM available, while local deny/off is the standalone posture when this opt-in section is selected.'
    DomainCounterpart = @('CCDC v1 WinRM Access')
    FrozenSteps       = @(9)
    Channels          = @('RegistryPolicy')
    Gate              = 'WinRM'
    DefaultEnabled    = $false
    ApplySemantics    = 'Channel gate WinRM, default off: applied only when the operator explicitly selects the WinRM channel of Remove Remote Management (the module equivalent is running without -SkipWinRM). SSH22 is never touched. Precedence: CCDC v1 WinRM Access keeps WinRM available and on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus a registry read of WinRM\Service AllowAutoConfig. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @('HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service')
    Entries           = @(
        @{
            Id              = 'WinRmAccess.AllowAutoConfigOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
            ValueName       = 'AllowAutoConfig'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Stops the WinRM service from auto-configuring listeners, so WinRM does not listen for remote management unless a listener is configured another way.'
            SafetyRationale = 'Closes an operator access path, so it sits in the WinRM channel-gated section and is OptIn: the operator must select the WinRM gate and it is never applied by default. SSH22 is untouched, so operator SSH access remains.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Remote PowerShell, WinRM-based management and any scored service checked over WinRM (5985/5986) stop working on new connections; an operator working over a WinRM session can lose access.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Takes effect on the next WinRM service policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'AllowAutoConfig policy is honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'AllowAutoConfig policy is honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Supported on 2016 (WinRM 3.0 policy); same behavior as later releases.' }
                Server2019 = @{ Status = 'Supported'; Note = 'AllowAutoConfig policy is honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'AllowAutoConfig policy is honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'AllowAutoConfig policy is honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 WinRM Access'); Interaction = 'CCDC v1 WinRM Access sets AllowAutoConfig (with IPv4Filter, IPv6Filter and WinRM Start) to keep WinRM open. On domain members the domain GPO wins over local policy, so this entry only takes effect on standalone machines or where that GPO is not linked. Intentional per-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps WinRM available, while local deny/off is the standalone posture when this opt-in section is selected.' }
            Evidence        = @{ Status = 'Untested'; Reference = '' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'OptIn'
        }
    )
}
