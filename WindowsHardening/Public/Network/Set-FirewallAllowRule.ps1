#Requires -Version 5.1

# Set-FirewallAllowRule.ps1 - Shared firewall rule helpers (port description, allow rule)
# used by Set-FirewallConfiguration and Restore-LocalHardeningSection.

<#
.SYNOPSIS
    Returns a short description for a port: the catalog label (Data/FirewallProfiles.psd1), or a fallback name.
#>
function Get-FirewallPortDescription {
    param([int]$Port,
        [object]$State = $null
    )
    $label = Get-FirewallPortLabel -Port "$Port"
    if ($label) { return $label }
    switch ($Port) {
        22   { "SSH" }
        53   { "DNS" }
        80   { "HTTP" }
        443  { "HTTPS" }
        3389 { "RDP" }
        5985 { "WinRM-HTTP" }
        5986 { "WinRM-HTTPS" }
        default { "Port-$Port" }
    }
}

<#
.SYNOPSIS
    Creates or re-enables the inbound "Allow <Protocol> <Port>" rule without duplicating it.
.DESCRIPTION
    If rules named "Allow <Protocol> <Port>" already exist (e.g. from an earlier run), the
    first is re-enabled and reset to Allow, and any extra copies are removed. Otherwise a new
    rule is created. Afterwards, warns about any enabled inbound Block rule covering the same
    port: in Windows Firewall a Block rule wins over an Allow rule, so the port stays closed.
    Returns 'Created' or 'Updated'.
#>
function Set-FirewallAllowRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateRange(1, 65535)]
        [int]$Port,

        [Parameter(Mandatory = $true)]
        [ValidateSet('TCP', 'UDP')]
        [string]$Protocol,

        # 'localhost' writes the rule to the Local GPO store (policy-mode firewall); omit for the live firewall.
        [string]$PolicyStore
    )

    if ($PolicyStore -eq 'localhost') {
        return (Set-FirewallPolicyRule -Name "CCDC-Allow-$Protocol-$Port" -DisplayName "Allow $Protocol $Port" -Direction Inbound -Protocol $Protocol -LocalPort @("$Port"))
    }

    $displayName = "Allow $Protocol $Port"
    $existing = @(Get-NetFirewallRule -DisplayName $displayName -ErrorAction Ignore)

    if ($existing.Count -gt 0) {
        $existing[0] | Set-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop
        $existing[0] | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol $Protocol -LocalPort $Port -ErrorAction Stop
        if ($existing.Count -gt 1) {
            $existing[1..($existing.Count - 1)] | Remove-NetFirewallRule -ErrorAction Stop
            Write-Status "Removed $($existing.Count - 1) duplicate '$displayName' rule(s)" -LogOnly -State $State
        }
        $status = 'Updated'
    } else {
        New-NetFirewallRule -DisplayName $displayName -Direction Inbound -LocalPort $Port -Action Allow -Protocol $Protocol -Enabled True -ErrorAction Stop | Out-Null
        $status = 'Created'
    }

    $blocking = @(
        Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction Ignore |
            Where-Object {
                $filter = $_ | Get-NetFirewallPortFilter
                $protocolMatches = $filter.Protocol -eq 'Any' -or $filter.Protocol -eq $Protocol
                $portMatches = foreach ($localPort in @($filter.LocalPort)) {
                    if ($localPort -eq 'Any') { $true }
                    elseif ($localPort -match '^(\d+)-(\d+)$') { $Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2] }
                    else { $localPort -eq "$Port" }
                }
                $protocolMatches -and ($portMatches -contains $true)
            }
    )
    foreach ($rule in $blocking) {
        $message = "Enabled Block rule '$($rule.DisplayName)' also matches $Protocol $Port and overrides the Allow rule"
        Write-Status -Level Warning "$message" -LogMessage $message -State $State
    }

    return $status
}
