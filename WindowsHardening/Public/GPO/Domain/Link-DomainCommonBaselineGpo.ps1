function Link-DomainCommonBaselineGpo {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupRoot,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Common Baseline GPO' -ScriptBlock {
        Invoke-CcdcGpoLinkOperation -Name 'CCDC v1 Domain Common Baseline' -BackupRoot $BackupRoot -Enforced -State $State
    }
}
