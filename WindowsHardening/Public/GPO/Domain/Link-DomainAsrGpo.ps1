function Link-DomainAsrGpo {
    <#
    .SYNOPSIS
        Imports and links the domain Attack Surface Reduction GPOs.
    .DESCRIPTION
        Imports the Windows-exported ASR backups, checks local Defender prerequisites,
        applies validated ASR-only exclusions to the main GPO, then links it enforced at
        the domain root. The Webshell GPO is imported, filtered, and linked only when
        Exchange computers are detected. Importing resets prior GPO edits, including
        mode promotions and exclusions; supply exclusions again after each import.

        Exclusions use the GPO setting 'Exclude files and paths from Attack Surface
        Reduction Rules' (global ASR-only exclusions), not Microsoft Defender Antivirus
        exclusions for files and folders. They apply globally across ASR rules; folder
        paths recursively cover descendants, and a path may be a folder on a target even
        without a trailing separator. Spec limited-support labels concern Antivirus
        exclusions; per-rule honoring of ASR-only exclusions was not separately tested.
        See ASR-COVERAGE.md. The caller must have Group Policy and AD rights.
        Prerequisite gaps are reported as warnings and do not prevent linking.

        Exchange absence must be positively established before Webshell is skipped. An
        Exchange discovery or target-resolution failure stops before imports and links.
        After the main GPO is applied, Webshell import, filter verification, or linking
        can still fail; inspect both policies, Webshell Apply permissions, and links
        before retrying because the main policy may already be active.
    .PARAMETER AsrBackupPath
        Folder containing the Windows-exported ASR backups. Defaults to the bundled
        Backups/DomainAsr folder in the active GPO package.
    .PARAMETER State
        Hardening state (optional; resolved automatically).
    .PARAMETER StepLabel
        Optional progress label supplied by Invoke-DomainHardening.
    .PARAMETER ExclusionPath
        Narrow absolute file or folder paths for the global ASR-only exclusion list.
        Default is no exclusions. Every path applies to all ASR rules; folders also
        exclude all descendants. Paths are validated before import.
    .EXAMPLE
        Link-DomainAsrGpo -ExclusionPath 'C:\Program Files\Vendor\Agent\agent.exe'
        Imports the bundled backups and excludes this exact file from ASR rules.
    .EXAMPLE
        Link-DomainAsrGpo -AsrBackupPath 'D:\Approved\DomainAsr' -ExclusionPath 'C:\Program Files\Vendor\Agent'
        Imports backups from the specified folder and globally excludes the folder and all descendants.
    #>
    [CmdletBinding()]
    param(
        [string]$AsrBackupPath,
        [object]$State = $null,
        [string]$StepLabel,
        [string[]]$ExclusionPath = @()
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $opArgs = @{ State = $State; OperationName = 'Link Domain ASR GPO' }
    if ($StepLabel) { $opArgs.StepLabel = $StepLabel }

    Invoke-HardeningOperation @opArgs -ScriptBlock {
        $spec = Get-CcdcAsrSpec
        $mainName = [string]$spec.Gpos.Main.Name
        $webName = [string]$spec.Gpos.ExchangeWebshell.Name
        $backupRoot = Get-CcdcAsrGpoBackupRoot -AsrBackupPath $AsrBackupPath -Spec $spec
        $target = Get-CcdcDomainRootDn

        # Validate exclusions before anything is imported or written.
        foreach ($x in @($ExclusionPath)) {
            $chk = Test-CcdcAsrExclusionPath -Path $x
            if (-not $chk.Valid) { throw "ASR exclusion path rejected, nothing was written: '$($chk.Path)': $($chk.Reason)" }
        }

        Test-DomainAsrPrerequisite -State $State -Spec $spec | Out-Null

        # Establish applicability and resolve every target before any GPO import, ACL, or link mutation.
        $exchange = Find-CcdcExchangeServer -State $State
        $exchangeNames = @($exchange.Names)
        if ($exchangeNames.Count -gt 0) {
            foreach ($identity in $exchangeNames) {
                $computer = Get-ADComputer -Identity $identity -ErrorAction Stop
                if (-not $computer -or [string]::IsNullOrWhiteSpace([string]$computer.SamAccountName)) { throw "Could not resolve Exchange computer '$identity'." }
            }
        }
        # Query every direct link before import, even when absence is expected. Any
        # enumeration error aborts before policy mutation; enabled links are protected
        # while the GPO ACL is inspected or changed.
        $webLinks = @(Get-CcdcAsrDirectWebshellLinks -Name $webName -AsrBackupPath $backupRoot)
        foreach ($link in $webLinks) {
            if ($link.Enabled) {
                Set-GPLink -Name $webName -Target $link.Target -LinkEnabled No -Enforced $(if ($link.Enforced) { 'Yes' } else { 'No' }) -ErrorAction Stop | Out-Null
            }
        }

        Import-CcdcGpo -Name $mainName -BackupRoot $backupRoot | Out-Null
        # Pass the caller's raw paths (already validated above): Set-CcdcAsrExclusion re-validates and normalizes, and
        # needs the original trailing separator to issue the definite folder-recursion warning.
        Set-CcdcAsrExclusion -GpoName $mainName -Path @($ExclusionPath) -Spec $spec -State $State
        Add-CcdcGpoLink -Name $mainName -Target $target -Enforced
        Write-Status -Level Success "Imported and linked '$mainName' at the domain root (enforced)" -State $State

        $webApplied = $false
        if ($exchangeNames.Count -gt 0) {
            Import-CcdcGpo -Name $webName -BackupRoot $backupRoot | Out-Null
            $resolvedNames = @(Set-CcdcAsrWebshellFilter -Name $webName -ComputerName $exchangeNames)
            # Restore the exact enabled direct links only after the restrictive ACL is verified.
            foreach ($link in $webLinks) {
                if ($link.Enabled -and $link.Target -ne $target) {
                    Set-GPLink -Name $webName -Target $link.Target -LinkEnabled Yes -Enforced $(if ($link.Enforced) { 'Yes' } else { 'No' }) -ErrorAction Stop | Out-Null
                }
            }
            Add-CcdcGpoLink -Name $webName -Target $target
            $webApplied = $true
            Write-Status -Level Success "Imported '$webName', verified restrictive Apply permissions, and linked it at the domain root to: $($resolvedNames -join ', ')" -State $State
        } else {
            if ($exchange.Applicability -ne 'Absent') { throw 'Exchange applicability is unresolved; refusing to report Webshell as not applicable.' }
            Write-Status -Level Skip 'Webshell ASR rule not applicable: Exchange absence verified' -State $State
            $stale = @(Get-CcdcAsrDirectWebshellLinks -Name $webName -AsrBackupPath $backupRoot)
            if ($stale.Count -gt 0) {
                # Verified absence means no computer should retain Apply. Disable first, then
                # remove application rights; keep read permissions intact for administrators.
                foreach ($link in @($stale)) {
                    if ($link.Enabled) { Set-GPLink -Name $webName -Target $link.Target -LinkEnabled No -Enforced $(if ($link.Enforced) { 'Yes' } else { 'No' }) -ErrorAction Stop | Out-Null }
                }
                Set-CcdcAsrWebshellFilter -Name $webName -ComputerName @() -AllowEmptyTargetSet -ErrorAction Stop | Out-Null
                Write-Status -Level Warning -Tag ASR "'$webName' had stale direct links. Exchange absence was verified; the links were disabled and application rights were removed." -State $State
            }
        }

        $rules = @($spec.Rules)
        $nBlock = @($rules | Where-Object { $_.Category -eq 'Block' }).Count
        $nAuditFirst = @($rules | Where-Object { $_.Category -eq 'AuditFirst' }).Count
        $nAuditOnly = @($rules | Where-Object { $_.Category -eq 'AuditOnly' }).Count
        $webText = if ($webApplied) { 'applied (Exchange only)' } else { 'not applicable' }
        Write-Status -Level Info -Tag ASR "ASR summary: $nBlock Block, $nAuditFirst Audit-first (flip to Block after audit review), $nAuditOnly Audit-only, Webshell $webText" -State $State

        $gaps = @($rules | Where-Object { $_.OsSupport -match 'UNSUPPORTED|CLIENT-ONLY|EXCHANGE ONLY|not supported|only from' })
        if ($gaps.Count -gt 0) {
            $list = ($gaps | ForEach-Object { "$($_.Name) [$($_.OsSupport)]" }) -join ' | '
            Write-Status -Level Warning -Tag ASR "Server-version coverage gaps (rule value delivered but no coverage on those hosts): $list" -State $State
        }
    }
}
