@{
    Id                = 'FirewallBaseline'
    DisplayName       = 'CCDC v1 Local Firewall Baseline'
    Title             = 'Firewall Baseline'
    Description       = 'Tag-only placeholder for frozen step 4 (firewall and ports). It has no catalog entries: firewall stays a direct mechanism and the SSH22 allow rule is preserved.'
    Purpose           = 'Gives the one-shot firewall export a section tag so the firewall state can be restored per section. It carries no policy of its own.'
    DomainCounterpart = @('CCDC v1 Domain Firewall Baseline')
    FrozenSteps       = @(4)
    Channels          = @('Firewall')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Default: tags the one-shot firewall export on every local hardening run. Firewall changes stay a direct mechanism outside the bulk import, with the SSH22 allow rule preserved so hardening cannot cut operator access; the operator skips that step by its own switch. Precedence: on domain members the domain GPO wins over local firewall rules.'
    Verification      = 'Read-only: firewall-export readback. Confirms the tagged firewall export exists and, where available, compares profile state and the SSH22 allow rule against the live firewall. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @()
    Entries           = @()
}
