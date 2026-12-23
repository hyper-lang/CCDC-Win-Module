function Link-DomainAsrGpo {
    <#
    .SYNOPSIS
        Imports and links the domain Attack Surface Reduction GPO.
    .DESCRIPTION
        Imports the Windows-exported 'CCDC v1 ASR Rules' backup and links it enforced at the
        domain root. Importing resets any later edits made to that GPO in the console. The
        caller must have Group Policy and AD rights.
    .PARAMETER AsrBackupPath
        Folder containing the Windows-exported ASR backup. Defaults to the bundled
        Backups/DomainAsr folder in the active GPO package.
    .PARAMETER State
        Hardening state (optional; resolved automatically).
    .PARAMETER StepLabel
        Optional progress label supplied by Invoke-DomainHardening.
    .EXAMPLE
        Link-DomainAsrGpo
    .EXAMPLE
        Link-DomainAsrGpo -AsrBackupPath 'D:\Approved\DomainAsr'
    #>
    [CmdletBinding()]
    param(
        [string]$AsrBackupPath,
        [object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $opArgs = @{ State = $State; OperationName = 'Link Domain ASR GPO' }
    if ($StepLabel) { $opArgs.StepLabel = $StepLabel }

    Invoke-HardeningOperation @opArgs -ScriptBlock {
        $mainName = 'CCDC v1 ASR Rules'
        $backupRoot = if ($AsrBackupPath) { $AsrBackupPath } else { Get-CcdcPackagedGpoBackupRoot -Folder DomainAsr }
        if (-not (Test-Path -LiteralPath $backupRoot -PathType Container)) {
            throw "ASR GPO backup folder not found: '$backupRoot'. Pass an existing ASR backup folder to -AsrBackupPath."
        }
        Assert-CcdcDraftBackups -BackupRoot $backupRoot -RequiredNames @($mainName) -PackageLabel "ASR GPO backup at '$backupRoot'"
        $target = Get-CcdcDomainRootDn

        Import-CcdcGpo -Name $mainName -BackupRoot $backupRoot | Out-Null
        Add-CcdcGpoLink -Name $mainName -Target $target -Enforced
        Write-Status -Level Success "Imported and linked '$mainName' at the domain root (enforced)" -State $State
    }
}
