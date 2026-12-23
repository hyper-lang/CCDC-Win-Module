function Link-DomainSplunkOutboundGpo {
    <#
    .SYNOPSIS
        Imports and links the Splunk outbound GPO (TCP 9997 and 8000, any remote address).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Splunk Outbound GPO' -ScriptBlock {
        Invoke-CcdcGpoLinkOperation -Name 'Domain Splomk' -BackupRoot $BackupRoot `
            -SecurityFilterGroup @('Domain Computers', 'Domain Controllers') -Enforced -State $State
    }
}
