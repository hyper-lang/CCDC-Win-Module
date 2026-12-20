function Get-CcdcDomainGpoLinkInventory {
    # Reads every GPO link at the domain root and every OU. Returns @{ Complete; Links; Errors; Targets }. Any failure (target
    # enumeration or one target's inheritance read) makes the inventory incomplete; the remaining targets are still read.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DomainDn)
    $errors = New-Object System.Collections.ArrayList
    $links = New-Object System.Collections.ArrayList
    $targets = @($DomainDn)
    try {
        $targets += @(Get-ADOrganizationalUnit -Filter * -SearchBase $DomainDn -SearchScope Subtree -ErrorAction Stop |
            Select-Object -ExpandProperty DistinguishedName)
    } catch { [void]$errors.Add("OU enumeration failed: $($_.Exception.Message)") }
    foreach ($target in $targets) {
        try {
            $inheritance = Get-GPInheritance -Target $target -ErrorAction Stop
            foreach ($link in @($inheritance.GpoLinks)) {
                [void]$links.Add([PSCustomObject]@{
                    Target = $target; GpoId = ([string]$link.GpoId).Trim('{', '}'); DisplayName = $link.DisplayName
                    Enabled = $link.Enabled; Enforced = $link.Enforced; Order = $link.Order })
            }
        } catch { [void]$errors.Add("Link read failed for '$target': $($_.Exception.Message)") }
    }
    return @{ Complete = ($errors.Count -eq 0); Links = @($links); Errors = @($errors); Targets = @($targets) }
}

function Backup-DomainGpos {
    <#
    .SYNOPSIS
        Backs up all current domain GPOs and records where they are linked (read-only safety copy).
    .DESCRIPTION
        Creates a timestamped Group Policy backup (Backup-GPO -All) before Invoke-DomainHardening
        changes or links GPOs, plus DomainGpoLinks.json, a read-only record of GPO links, order,
        enabled state and enforcement for the domain root and every OU. It is a plain safety copy:
        nothing in this module restores from it. Use Restore-GPO or Import-GPO by hand if needed.
    .PARAMETER Path
        Parent directory for the timestamped backup folder. Defaults to the
        current hardening log directory.
    #>
    [CmdletBinding()]
    param(
        [string]$Path
    ,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }


    if (-not (Get-Module -Name GroupPolicy)) {
        Import-Module GroupPolicy -ErrorAction Stop
    }
    if (-not (Get-Module -Name ActiveDirectory)) {
        Import-Module ActiveDirectory -ErrorAction Stop
    }

    if (-not $Path) {
        $Path = $State.Context.LogPath
    }
    if (-not $Path) {
        throw 'No GPO backup path was provided and the hardening log path is unavailable.'
    }

    $backupPath = Join-Path $Path "DomainGPOBackup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    New-Item -Path $backupPath -ItemType Directory -Force -ErrorAction Stop | Out-Null

    Write-Status "Backing up all domain GPOs to $backupPath" -State $State
    $backedUpGpos = @(Backup-GPO -All -Path $backupPath `
        -Comment "Pre-hardening backup created by Invoke-DomainHardening on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')" `
        -ErrorAction Stop)
    if ($backedUpGpos.Count -eq 0) {
        Write-Status -Level Warning 'The domain contains no GPOs to back up' -LogMessage "No GPOs were returned by Backup-GPO; backup directory: $backupPath" -State $State
    } else {
        Write-Status -Level Success "Backed up $($backedUpGpos.Count) domain GPO(s) to $backupPath" -State $State
    }

    # Reference copy of where every GPO is linked (domain root and every OU). Read only; nothing consumes it automatically.
    # An incomplete inventory is reported as a warning and never stops the run.
    $domain = Get-ADDomain -ErrorAction Stop
    $inventory = Get-CcdcDomainGpoLinkInventory -DomainDn ([string]$domain.DistinguishedName)
    $gpoRecords = @($backedUpGpos | ForEach-Object {
        [PSCustomObject]@{ GpoId = ([string]$_.GpoId).Trim('{', '}'); DisplayName = [string]$_.DisplayName; BackupId = ([string]$_.Id).Trim('{', '}') }
    })
    $manifest = [PSCustomObject]@{
        SchemaVersion         = 1
        Created               = (Get-Date).ToString('o')
        Domain                = $domain.DNSRoot
        DomainDn              = [string]$domain.DistinguishedName
        BackupPath            = $backupPath
        GpoCount              = $backedUpGpos.Count
        Gpos                  = $gpoRecords
        LinkInventoryComplete = [bool]$inventory.Complete
        LinkInventoryErrors   = @($inventory.Errors)
        GpoLinks              = @($inventory.Links)
    }
    $linksFile = Join-Path $backupPath 'DomainGpoLinks.json'
    try {
        $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $linksFile -Encoding UTF8 -ErrorAction Stop
        if ($inventory.Complete) { Write-Status -Level Success "Saved domain GPO link inventory to $linksFile" -State $State }
        else { Write-Status -Level Warning "The GPO link inventory is incomplete (saved to $linksFile): $(@($inventory.Errors) -join '; ')" -State $State }
    } catch {
        Write-Status -Level Warning "Could not save the GPO link inventory to '$linksFile': $($_.Exception.Message)" -State $State
    }

    return $backupPath
}
