function Link-WebBrowsingGpo {
    <#
    .SYNOPSIS
        Allows outbound HTTP and HTTPS from selected or all domain computers.
    .DESCRIPTION
        Imports the draft outbound-web policy backup and links it to selected computers
        or to all domain computers. This is the only GPO that allows web outbound; the
        domain firewall baseline does not. DNS remains governed by the domain baseline.
    .PARAMETER ComputerName
        Domain computer accounts that need web browsing when -AllDomainComputers is not used.
    .PARAMETER AllDomainComputers
        Applies the GPO at the domain root to Domain Computers and Domain Controllers.
    .EXAMPLE
        Link-WebBrowsingGpo -BackupRoot C:\GPO-v1\expanded-draft-package\Backups -AllDomainComputers
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [string[]]$ComputerName = @(),
        [switch]$AllDomainComputers,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    if (-not $AllDomainComputers -and (-not $ComputerName -or $ComputerName.Count -eq 0)) {
        throw 'Supply -ComputerName or use -AllDomainComputers.'
    }

    $targetComputerNames = if ($AllDomainComputers) { @() } else { $ComputerName }
    Invoke-HardeningOperation -State $State -OperationName 'Link Web Browsing GPO' -TargetComputerName $targetComputerNames -ScriptBlock {
        $filter = if ($AllDomainComputers) { @{ SecurityFilterGroup = @('Domain Computers', 'Domain Controllers'); Enforced = $true } }
                  else { @{ SecurityFilter = $ComputerName } }
        Invoke-CcdcGpoLinkOperation -Name 'CCDC v1 Web Browsing Outbound' -BackupRoot $BackupRoot @filter -State $State
    }
}
