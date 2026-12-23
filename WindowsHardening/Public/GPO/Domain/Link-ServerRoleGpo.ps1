function Link-ServerRoleGpo {
    <#
    .SYNOPSIS
        Compatibility wrapper: links the Web or Mail role GPO through Link-ServerServiceGpo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('Web', 'Mail')][string]$Role,
        [Parameter(Mandatory=$true)][string[]]$ComputerName,
        [string]$BackupRoot,
        [object]$State = $null,
        [string]$StepLabel
    )
    Link-ServerServiceGpo -Role $Role -ComputerName $ComputerName -State $State -StepLabel $StepLabel
}
