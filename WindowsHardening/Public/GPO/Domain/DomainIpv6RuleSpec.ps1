# The IPv6 containment rule set (task 062 r2: carried by the re-exported 'CCDC v1 Domain Common Baseline' backup, no separate GPO;
# Tools/GpoBaseline/Add-BaselineAdditions.ps1 writes these rules into the temporary GPO that QA exports). Kept identical to Get-FirewallIpv6Rules (local policy-mode firewall, task 030):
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
