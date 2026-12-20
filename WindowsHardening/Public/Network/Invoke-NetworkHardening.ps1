function Invoke-NetworkHardening {
    <#
    .SYNOPSIS
        Orchestrates all network and remote-access hardening in a single call.

    .DESCRIPTION
        Runs the full network hardening sequence in the recommended order:

          1. Set-FirewallConfiguration  - enables all profiles, blocks inbound, allows only
                                         specified ports; optionally preserves TCP 5985/5986
                                         for WinRM management.
          2. Mitigate-ZeroLogon          - limits inbound TCP RPC allow rules to LocalSubnet.

        The steps are deliberately ordered: configure the firewall, then restrict RPC.
        Remote-management services (WinRM, RDP, SSH) are not touched here.

    .PARAMETER PreserveManagementPort
        Keep firewall allow-rules for WinRM (TCP 5985/5986). Pass this when running
        remotely over WinRM.

    .PARAMETER NonInteractive
        Passed to Set-FirewallConfiguration: never prompt. Without -FirewallPorts,
        a DC gets the common AD ports and any other machine gets Deny All only.

    .PARAMETER FirewallPorts
        Ports to allow, passed to Set-FirewallConfiguration.

    .PARAMETER Prompt
        Passed to Set-FirewallConfiguration: keep the default ports, then ask for extra
        ports to allow on top of them. Works with -NonInteractive.

    .PARAMETER AdditionalPorts
        Extra ports allowed on top of -FirewallPorts or the defaults, passed to
        Set-FirewallConfiguration.

    .EXAMPLE
        Invoke-NetworkHardening
        # Full sequence: firewall, then RPC mitigation.

    .EXAMPLE
        Invoke-NetworkHardening -PreserveManagementPort
        # Firewall closes with WinRM 5985/5986 allowed so a remote session survives.
    #>
    [CmdletBinding()]
    param(
        [switch]$PreserveManagementPort,

        [switch]$NonInteractive,

        [switch]$Prompt,

        [int[]]$FirewallPorts,

        [int[]]$AdditionalPorts
    ,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    Initialize-System -State $State

    Write-Banner "Network & Remote-Access Hardening" -State $State

    # Step 1: Firewall
    Set-FirewallConfiguration -NonInteractive:$NonInteractive -Prompt:$Prompt -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -State $State -StepLabel 'Network 1/2'

    # Step 2: Restrict RPC after firewall configuration has enabled its AD rules.
    Mitigate-ZeroLogon -State $State -StepLabel 'Network 2/2'

    Write-Host ""
    Write-Status -Tag Network "Done." -LogMessage "Invoke-NetworkHardening completed" -State $State
    Flush-HardeningLog -State $State
}
