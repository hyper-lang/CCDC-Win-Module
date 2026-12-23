function Link-DomainFirewallGpo {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupRoot,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Firewall GPO' -ScriptBlock {
        # Applies to every computer, DCs included; the combined DC baseline adds DC rules.
        # The explicit filter also undoes the Domain Computers-only filter of older runs.
        # Web browsing is not in this GPO: it is opt-in through Link-WebBrowsingGpo.
        Invoke-CcdcGpoLinkOperation -Name 'Domain Allow AD + Core + Default Block' -BackupRoot $BackupRoot `
            -SecurityFilterGroup @('Authenticated Users') -Enforced -State $State
        # Read by Invoke-DomainHardening before the audit GPOs (which force the firewall On) are linked.
        $script:CcdcFirewallBaselineLinked = $true
    }
}
