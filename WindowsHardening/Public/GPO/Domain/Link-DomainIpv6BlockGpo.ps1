# The IPv6 containment rule set. Kept identical to Get-FirewallIpv6Rules (local policy-mode firewall, task 030):
# tests/DomainIpv6BlockGpo.Tests.ps1 compares the two when both exist. Windows evaluates Block before Allow, so
# the "any IPv6" block is scoped to every address EXCEPT ::, ::1, fe80::/10 and ff02::/16; those stay reachable for
# the allow rules (neighbor/router discovery). There is no loopback allow rule: New-NetFirewallRule rejects ::1 as a
# remote address (lab 2026-12-21), Windows Firewall does not filter loopback, and ::1 is outside the block ranges.
# DHCPv6 is allowed by no rule and stays blocked.
# NOTE: differs from Get-FirewallIpv6Rules in task 030 until its two Allow-Loopback rules are dropped there too.
function Get-DomainIpv6RuleSpec {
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

function Link-DomainIpv6BlockGpo {
    [CmdletBinding()]
    param([object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName 'Link Domain IPv6 Block GPO' -ScriptBlock {
        # Firewall rules live in the GPO's registry.pol. The GPO is created at run time (idempotent: an existing
        # GPO is reused) and its six CCDC-IPv6-* rules are removed and re-created each run, so a re-run never
        # duplicates a rule, the GPO or the link. Rules from several GPOs merge; the baseline's disabled local
        # rule merge only affects rules defined on the machine, so these allows are effective next to its default Block.
        $name = 'CCDC v1 IPv6 Block'
        foreach ($moduleName in @('ActiveDirectory', 'GroupPolicy', 'NetSecurity')) {
            if (-not (Get-Module -Name $moduleName)) { Import-Module $moduleName -ErrorAction Stop }
        }
        if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) {
            New-GPO -Name $name -Comment 'CCDC v1: IPv6 containment (tunnels/Teredo blocked, routable IPv6 blocked, link-local ICMPv6 and loopback allowed)' -ErrorAction Stop | Out-Null
        }
        $policyStore = "$((Get-ADDomain -ErrorAction Stop).DNSRoot)\$name"
        foreach ($spec in @(Get-DomainIpv6RuleSpec)) {
            if (Get-NetFirewallRule -PolicyStore $policyStore -Name $spec.Name -ErrorAction Ignore) {
                Remove-NetFirewallRule -PolicyStore $policyStore -Name $spec.Name -ErrorAction Stop
            }
            $p = @{
                PolicyStore = $policyStore; Name = $spec.Name; DisplayName = $spec.DisplayName
                Direction = $spec.Direction; Action = $spec.Action; Protocol = $spec.Protocol
                RemoteAddress = @($spec.RemoteAddress); Profile = 'Any'; Enabled = 'True'; ErrorAction = 'Stop'
            }
            if (@($spec.RemotePort).Count -gt 0) { $p.RemotePort = @($spec.RemotePort) }
            if ($spec.IcmpType) { $p.IcmpType = @($spec.IcmpType) }
            New-NetFirewallRule @p | Out-Null
        }
        # Domain root, enforced, every computer including DCs (no security filter change).
        Add-CcdcGpoLink -Name $name -Target (Get-CcdcDomainRootDn) -Enforced
        Write-Status -Level Success "Linked '$name' to the domain root: IPv6 contained by firewall rules" `
            -LogMessage "Created/updated GPO '$name' (CCDC-IPv6-* firewall rules) and linked to the domain root" -State $State
    }
}
