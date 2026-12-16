function Invoke-DomainAuditGpoMigration {
    <#
    .SYNOPSIS
        Retires links to the legacy domain-wide audit GPO after its state is backed up.
    .DESCRIPTION
        Requires a complete Backup-DomainGpos inventory. The backup includes the legacy
        GPO settings, permissions and WMI filter reference, plus every root/OU link with
        order, enabled and enforced state. Only links whose GPO id is the legacy GPO's
        id are removed; the GPO object and its contents are retained.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$GpoName = 'CCDC v1 Domain Audit',
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }

    $manifestFile = Join-Path $BackupPath 'DomainGpoLinks.json'
    if (-not (Test-Path -LiteralPath $manifestFile -PathType Leaf)) { throw "Domain GPO backup manifest is missing: '$manifestFile'." }
    $hashFile = "$manifestFile.sha256"
    if (-not (Test-Path -LiteralPath $hashFile -PathType Leaf)) { throw "Domain GPO backup hash is missing: '$hashFile'." }
    $expectedHash = (Get-Content -LiteralPath $hashFile -Raw -ErrorAction Stop).Trim()
    $actualHash = (Get-FileHash -LiteralPath $manifestFile -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($expectedHash -notmatch '^[A-Fa-f0-9]{64}$' -or $expectedHash -ine $actualHash) { throw 'DomainGpoLinks.json hash mismatch; legacy migration refused.' }
    $backup = Get-Content -LiteralPath $manifestFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if (-not $backup.LinkInventoryComplete) { throw 'The domain GPO link inventory is incomplete; legacy migration refused.' }

    $gpo = Find-CcdcGpoByName -Name $GpoName
    if (-not $gpo) {
        return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $null; Action = 'Absent'; Links = @(); SettingsBackedUp = $false }
    }
    $gpoId = ([string]$gpo.Id).Trim('{', '}')
    $savedGpo = @($backup.Gpos | Where-Object { ([string]$_.GpoId).Trim('{', '}') -ieq $gpoId })
    if ($savedGpo.Count -ne 1) { throw "Legacy GPO '$GpoName' was not uniquely present in the GPO backup; migration refused." }
    $legacyInventory = $backup.LegacyAuditGpo
    if (-not $legacyInventory -or ([string]$legacyInventory.GpoId).Trim('{', '}') -ine $gpoId) {
        throw "The backup is missing the legacy GPO settings, ownership and filter inventory; migration refused. Run Backup-DomainGpos again."
    }
    $filterReference = [string]$legacyInventory.WmiFilterReference
    $filterStatus = [string]$legacyInventory.WmiFilterStatus
    if ($filterReference -and ($filterStatus -ne 'Inventoried' -or -not $legacyInventory.WmiFilter -or [int]$legacyInventory.WmiFilterMatchCount -ne 1)) {
        throw "The legacy GPO references a WMI filter that was not uniquely inventoried (status '$filterStatus', matches '$($legacyInventory.WmiFilterMatchCount)'); migration refused. Repair the filter reference/definition and run Backup-DomainGpos again."
    }
    $savedLinks = @($backup.GpoLinks | Where-Object { ([string]$_.GpoId).Trim('{', '}') -ieq $gpoId })
    $inventory = Get-CcdcDomainGpoLinkInventory -DomainDn ([string]$backup.DomainDn)
    if (-not $inventory.Complete) { throw "Current domain GPO link inventory is incomplete; migration refused: $(@($inventory.Errors) -join '; ')" }
    $currentLinks = @($inventory.Links | Where-Object { $_.GpoId -ieq $gpoId })
    if ($currentLinks.Count -eq 0) {
        return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $gpoId; Action = 'AlreadyUnlinked'; Links = $savedLinks; SettingsBackedUp = $true; Inventory = $legacyInventory }
    }
    if ($PSCmdlet.ShouldProcess("$GpoName ($gpoId)", 'Remove all links to the legacy audit GPO')) {
        foreach ($link in $currentLinks) {
            Remove-GPLink -Name $GpoName -Target ([string]$link.Target) -ErrorAction Stop | Out-Null
        }
    }
    Write-Status -Level Success "Retired $($currentLinks.Count) link(s) to legacy audit GPO '$GpoName'; its GPO object and settings remain backed up and intact." -State $State
    return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $gpoId; Action = 'Unlinked'; Links = $savedLinks; RemovedLinks = $currentLinks; SettingsBackedUp = $true; Inventory = $legacyInventory }
}
