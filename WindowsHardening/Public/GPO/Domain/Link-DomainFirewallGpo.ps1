function Link-DomainFirewallGpo {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupRoot,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Firewall GPO' -ScriptBlock {
        $gpoName = 'Domain Allow AD + Core + Default Block'
        # Applies to every computer, DCs included; the combined DC baseline adds DC rules.
        # The explicit filter also undoes the Domain Computers-only filter of older runs.
        Invoke-CcdcGpoLinkOperation -Name $gpoName -BackupRoot $BackupRoot `
            -Target (Get-CcdcDomainRootDn) -SecurityFilterGroup @('Authenticated Users') -Enforced -State $State

        # The bundled baseline previously allowed general web egress to every computer.
        # Keep browsing opt-in through Link-WebBrowsingGpo instead.
        Remove-CcdcBroadWebEgress
        # Read by Invoke-DomainHardening before the audit GPOs (which force the firewall On) are linked.
        $script:CcdcFirewallBaselineLinked = $true

    }
}
