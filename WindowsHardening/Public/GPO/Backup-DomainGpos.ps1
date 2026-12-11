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
        Backs up all current domain GPOs and records where they are linked.
    .DESCRIPTION
        Creates a timestamped Group Policy backup before Invoke-DomainHardening
        changes or links GPOs. The GPO backup can be used with Restore-GPO. A JSON
        inventory records GPO links, order, enabled state, and enforcement for
        the domain root and every OU, plus the backup id of every GPO and a SHA-256
        sidecar (DomainGpoLinks.json.sha256). If the link inventory is incomplete
        the manifest is still written but the function throws: an incomplete
        inventory is a recoverability failure that callers must gate on before
        changing any GPO state. Restore-DomainAuditGpos consumes these files.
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

    # Backup-GPO saves policy settings, but GPO link placement and link options are domain/OU properties. Capture them
    # separately to support rollback. An incomplete inventory is a recoverability failure: the manifest is still written
    # (LinkInventoryComplete = false, with the errors) and the function THROWS, so Invoke-DomainHardening treats the backup as
    # unusable and does not mutate any audit/GPO state (its GPO block already catches this and skips GPO linking).
    $domain = Get-ADDomain -ErrorAction Stop
    $inventory = Get-CcdcDomainGpoLinkInventory -DomainDn ([string]$domain.DistinguishedName)
    $gpoRecords = @($backedUpGpos | ForEach-Object {
        [PSCustomObject]@{ GpoId = ([string]$_.GpoId).Trim('{', '}'); DisplayName = [string]$_.DisplayName; BackupId = ([string]$_.Id).Trim('{', '}') }
    })
    # Task-15 migration audit trail: Backup-GPO preserves policy settings; capture the legacy GPO's
    # security ownership, status and WMI-filter reference beside its link placement for an explicit inventory.
    $legacyAudit = $null
    $legacyBackup = @($gpoRecords | Where-Object { $_.DisplayName -eq 'CCDC v1 Domain Audit' })
    if ($legacyBackup.Count -eq 1) {
        $legacyGpo = Get-GPO -Name 'CCDC v1 Domain Audit' -ErrorAction Stop
        $legacyDn = "CN={$(([string]$legacyGpo.Id).Trim('{', '}'))},CN=Policies,CN=System,$($domain.DistinguishedName)"
        $legacyAdObject = Get-ADObject -Identity $legacyDn -Properties gPCWQLFilter -ErrorAction Stop
        $filterReference = [string]$legacyAdObject.gPCWQLFilter
        $filterObjects = @()
        $filterStatus = if ($filterReference) { 'InvalidReference' } else { 'NotConfigured' }
        if ($filterReference -match '\{(?<filterId>[0-9A-Fa-f-]{36})\}') {
            $filterId = $Matches['filterId']
            $somContainer = "CN=SOM,CN=WMIPolicy,CN=System,$($domain.DistinguishedName)"
            $filterObjects = @(Get-ADObject -SearchBase $somContainer -SearchScope OneLevel -LDAPFilter '(objectClass=msWMI-Som)' `
                -Properties 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2', 'msWMI-ID' -ErrorAction Stop |
                Where-Object { ([string]$_.'msWMI-ID' -replace '[{}]', '') -ieq $filterId })
            if ($filterObjects.Count -eq 1) { $filterStatus = 'Inventoried' }
            elseif ($filterObjects.Count -eq 0) { $filterStatus = 'Missing' }
            else { $filterStatus = 'Ambiguous' }
        }
        $legacyPermissions = @(Get-GPPermission -Name 'CCDC v1 Domain Audit' -All -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{ Name = [string]$_.Trustee.Name; SidType = [string]$_.Trustee.SidType; Permission = [string]$_.Permission }
        })
        $legacyAudit = [PSCustomObject]@{
            GpoId = ([string]$legacyGpo.Id).Trim('{', '}'); BackupId = $legacyBackup[0].BackupId
            DisplayName = [string]$legacyGpo.DisplayName; GpoStatus = [string]$legacyGpo.GpoStatus
            WmiFilterReference = $filterReference; WmiFilterStatus = $filterStatus; WmiFilterMatchCount = $filterObjects.Count; Permissions = $legacyPermissions
            WmiFilter = if ($filterObjects.Count -eq 1) { [PSCustomObject]@{
                Name = [string]$filterObjects[0].'msWMI-Name'; Id = [string]$filterObjects[0].'msWMI-ID'
                Parm1 = [string]$filterObjects[0].'msWMI-Parm1'; Parm2 = [string]$filterObjects[0].'msWMI-Parm2'
            } } else { $null }
        }
    } elseif ($legacyBackup.Count -gt 1) {
        throw 'The legacy audit GPO appears more than once in the backup inventory; refusing an ambiguous migration backup.'
    }
    $manifest = [PSCustomObject]@{
        SchemaVersion         = 1
        Created               = (Get-Date).ToString('o')
        Domain                = $domain.DNSRoot
        DomainDn              = [string]$domain.DistinguishedName
        BackupPath            = $backupPath
        GpoCount              = $backedUpGpos.Count
        Gpos                  = $gpoRecords
        LegacyAuditGpo        = $legacyAudit
        LinkInventoryComplete = [bool]$inventory.Complete
        LinkInventoryErrors   = @($inventory.Errors)
        GpoLinks              = @($inventory.Links)
    }
    $linksFile = Join-Path $backupPath 'DomainGpoLinks.json'
    try {
        $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $linksFile -Encoding UTF8 -ErrorAction Stop
        (Get-FileHash -LiteralPath $linksFile -Algorithm SHA256 -ErrorAction Stop).Hash | Set-Content -LiteralPath "$linksFile.sha256" -Encoding ASCII -ErrorAction Stop
    } catch {
        throw "Could not save the GPO link inventory to '$linksFile'; rollback would not be possible: $($_.Exception.Message)"
    }
    if (-not $inventory.Complete) {
        throw "The GPO link inventory is incomplete, so link placement could not be backed up and rollback would not be possible (GPO contents are backed up in $backupPath): $(@($inventory.Errors) -join '; ')"
    }
    Write-Status -Level Success "Saved domain GPO link inventory to $linksFile" -State $State

    return $backupPath
}
