# Scoped rollback of the two domain advanced-auditing GPOs (Link-DomainAdvancedAuditGpos). Windows PowerShell 5.1. ASCII only.
# This is a policy-side rollback done entirely with local Active Directory / Group Policy cmdlets: it never connects to another
# computer. It does not restore anything on servers or domain controllers; values an endpoint already applied from the audit GPOs
# (registry, Security Options, audit policy, event channels, SACLs, services, Sysmon) stay until changed by other means.
#
# Inputs (all in the folder returned by Backup-DomainGpos):
#   DomainGpoLinks.json(+.sha256)  GPO backup ids and every GPO link of the domain at backup time (placement, enabled, enforced, order)
#   AuditGpoRollback.json(+.sha256) pre-run existence of each audit GPO, its permissions/status/WMI filter reference and of the WMI
#                                  filter itself, written by Link-DomainAdvancedAuditGpos -RollbackPath BEFORE its first change
#   <GUID> folders + manifest.xml  the Backup-GPO -All backup
# Order of operations:
#   1. validate every manifest and read the current link inventory; nothing is changed when anything is wrong
#   2. policies: GPOs that existed are restored with Import-GPO from the backup (same name) and their links/permissions/WMI filter
#      reference/status are put back; GPOs this run created lose their links and are deleted
#   3. WMI filter: deleted only when this run created it (and no other GPO uses it); otherwise its query is restored
#   4. legacy audit GPO links are put back

$script:CcdcRestoreModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcRestoreModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcRestoreModuleRoot = Split-Path -Path $script:DataPath -Parent
}

function Test-CcdcFileHashSidecar {
    # $null when the file matches its .sha256 sidecar, otherwise a problem text.
    param([string]$File)
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { return "missing file: $File" }
    if (-not (Test-Path -LiteralPath "$File.sha256" -PathType Leaf)) { return "missing hash file: $File.sha256" }
    $want = ([string](Get-Content -LiteralPath "$File.sha256" -Raw -ErrorAction Stop)).Trim()
    $have = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($want -ine $have) { return "hash mismatch (file was modified or is corrupt): $File" }
    return $null
}

function Read-CcdcJsonFile {
    param([string]$File)
    return ([System.IO.File]::ReadAllText($File) | ConvertFrom-Json)
}

function Test-CcdcAuditRollbackManifests {
    # Read-only validation of the rollback manifest, the link inventory and the GPO backup. Returns @{ Valid; Errors; Rollback; Links }.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath, [Parameter(Mandatory = $true)][hashtable]$Spec)
    $errors = New-Object System.Collections.ArrayList
    $out = @{ Valid = $false; Errors = @(); Rollback = $null; Links = $null }
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) {
        $out.Errors = @("Backup folder not found: $BackupPath"); return $out
    }
    $rbFile = Join-Path $BackupPath 'AuditGpoRollback.json'
    $lnFile = Join-Path $BackupPath 'DomainGpoLinks.json'
    foreach ($f in $rbFile, $lnFile) { $p = Test-CcdcFileHashSidecar -File $f; if ($p) { [void]$errors.Add($p) } }
    if ($errors.Count -gt 0) { $out.Errors = @($errors); return $out }
    $rb = $null; $ln = $null
    try { $rb = Read-CcdcJsonFile -File $rbFile } catch { [void]$errors.Add("AuditGpoRollback.json is not valid JSON: $($_.Exception.Message)") }
    try { $ln = Read-CcdcJsonFile -File $lnFile } catch { [void]$errors.Add("DomainGpoLinks.json is not valid JSON: $($_.Exception.Message)") }
    if ($errors.Count -gt 0) { $out.Errors = @($errors); return $out }

    $domain = Get-ADDomain -ErrorAction Stop
    if ($rb.SchemaVersion -ne 1) { [void]$errors.Add("unsupported rollback manifest schema '$($rb.SchemaVersion)'") }
    if (@('Planned', 'Applied') -notcontains [string]$rb.Phase) { [void]$errors.Add("rollback manifest has an unknown Phase '$($rb.Phase)'") }
    if ([string]$rb.Domain -ne [string]$domain.DNSRoot) { [void]$errors.Add("rollback manifest is for domain '$($rb.Domain)', this domain is '$($domain.DNSRoot)'") }
    if ($ln.SchemaVersion -ne 1) { [void]$errors.Add("unsupported link inventory schema '$($ln.SchemaVersion)'") }
    if ($ln.LinkInventoryComplete -ne $true) { [void]$errors.Add('the link inventory in the backup is marked incomplete; link placement cannot be restored') }
    if ([string]$ln.Domain -ne [string]$domain.DNSRoot) { [void]$errors.Add("link inventory is for domain '$($ln.Domain)', this domain is '$($domain.DNSRoot)'") }

    $policies = @($rb.Policies)
    foreach ($key in 'DC', 'Server') {
        $want = @($Spec.Policies | Where-Object { $_.Key -eq $key })
        $have = @($policies | Where-Object { $_.Key -eq $key })
        if ($want.Count -ne 1 -or $have.Count -ne 1) { [void]$errors.Add("rollback manifest must contain exactly one '$key' policy"); continue }
        $p = $have[0]
        if ([string]$p.Name -ne [string]$want[0].DisplayName) { [void]$errors.Add("policy '$key' has name '$($p.Name)', expected '$($want[0].DisplayName)'") }
        if ($p.Existed -isnot [bool]) { [void]$errors.Add("policy '$key' has no boolean Existed flag"); continue }
        if (-not $p.Existed) { continue }
        if ([string]$p.Id -notmatch '^[0-9A-Fa-f-]{36}$') { [void]$errors.Add("policy '$key' existed but has no valid Id"); continue }
        $rec = @($ln.Gpos | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })
        if ($rec.Count -ne 1 -or ([string]$rec[0].BackupId) -notmatch '^[0-9A-Fa-f-]{36}$') {
            [void]$errors.Add("policy '$key' existed ($($p.Id)) but the GPO backup has no single backup id for it"); continue
        }
        $folder = Join-Path $BackupPath ('{' + ([string]$rec[0].BackupId) + '}')
        $folderAlt = @(Get-ChildItem -LiteralPath $BackupPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq ('{' + [string]$rec[0].BackupId + '}') })
        if ($folderAlt.Count -ne 1) { [void]$errors.Add("backup folder for '$($p.Name)' is missing: $folder"); continue }
        foreach ($need in 'Backup.xml', 'bkupInfo.xml') {
            if (-not (Test-Path -LiteralPath (Join-Path $folderAlt[0].FullName $need) -PathType Leaf)) { [void]$errors.Add("backup of '$($p.Name)' lacks $need") }
        }
    }
    if (@($policies | Where-Object { $_.Existed -eq $true }).Count -gt 0 -and -not (Test-Path -LiteralPath (Join-Path $BackupPath 'manifest.xml') -PathType Leaf)) {
        [void]$errors.Add('manifest.xml of the GPO backup is missing')
    }
    $f = $rb.WmiFilter
    if (-not $f -or [string]$f.Name -ne 'CCDC Audit - Servers and Domain Controllers' -or $f.Existed -isnot [bool]) {
        [void]$errors.Add('rollback manifest has no valid WmiFilter entry')
    } elseif ($f.Existed -and (-not $f.Id -or -not $f.Parm2)) {
        [void]$errors.Add('rollback manifest says the WMI filter existed but records no Id/query')
    }
    foreach ($l in @($ln.GpoLinks)) {
        if (-not $l.Target -or -not ([string]$l.Target).EndsWith([string]$domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) { [void]$errors.Add("link inventory entry with an invalid target '$($l.Target)'") }
    }
    $out.Errors = @($errors); $out.Valid = ($errors.Count -eq 0); $out.Rollback = $rb; $out.Links = $ln
    return $out
}

function ConvertTo-CcdcYesNo {
    param($Value)
    if ($Value -is [bool]) { if ($Value) { return 'Yes' } else { return 'No' } }
    if ([string]$Value -match '^(true|yes)$') { return 'Yes' }
    return 'No'
}

function Restore-CcdcAuditGpoPermissions {
    # Puts the recorded trustees/permission levels back; trustees added since are set to None. Failures are returned, not thrown.
    param([string]$Name, [object[]]$Recorded)
    $problems = New-Object System.Collections.ArrayList
    $current = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)
    foreach ($r in $Recorded) {
        $level = [string]$r.Permission
        if ($level -notin @('GpoRead', 'GpoApply', 'GpoEdit', 'GpoEditDeleteModifySecurity')) { [void]$problems.Add("trustee '$($r.Name)' has unsupported level '$level'"); continue }
        $same = @($current | Where-Object { [string]$_.Trustee.Name -eq [string]$r.Name -and [string]$_.Permission -eq $level })
        if ($same.Count -gt 0) { continue }
        $type = switch ([string]$r.SidType) { 'User' { 'User' } 'Computer' { 'Computer' } default { 'Group' } }
        try { Set-GPPermission -Name $Name -TargetName ([string]$r.Name) -TargetType $type -PermissionLevel $level -Confirm:$false -ErrorAction Stop | Out-Null }
        catch { [void]$problems.Add("could not restore permission of '$($r.Name)': $($_.Exception.Message)") }
    }
    $recordedNames = @($Recorded | ForEach-Object { [string]$_.Name })
    foreach ($c in $current) {
        if ($recordedNames -contains [string]$c.Trustee.Name) { continue }
        try { Set-GPPermission -Name $Name -TargetName ([string]$c.Trustee.Name) -TargetType Group -PermissionLevel None -Confirm:$false -ErrorAction Stop | Out-Null }
        catch { [void]$problems.Add("could not remove added permission of '$($c.Trustee.Name)': $($_.Exception.Message)") }
    }
    return @($problems)
}

function Restore-CcdcAuditGpoLinks {
    # Makes the links of one existing GPO equal to the backed-up inventory (placement, enabled, enforced, order); links to the GPO
    # at targets that were not in the inventory are removed. Links of other GPOs are not touched.
    param([string]$Name, [string]$GpoId, [object[]]$Wanted, [string]$DomainDn)
    $inv = Get-CcdcDomainGpoLinkInventory -DomainDn $DomainDn
    if (-not $inv.Complete) { throw "current link inventory is incomplete: $(@($inv.Errors) -join '; ')" }
    $mine = @($inv.Links | Where-Object { $_.GpoId -ieq $GpoId -or $_.DisplayName -eq $Name })
    $wantTargets = @($Wanted | ForEach-Object { [string]$_.Target })
    foreach ($l in $mine) {
        if ($wantTargets -notcontains [string]$l.Target) { Remove-GPLink -Name $Name -Target ([string]$l.Target) -ErrorAction Stop | Out-Null }
    }
    foreach ($w in @($Wanted | Sort-Object { [int]$_.Order })) {
        $enabled = ConvertTo-CcdcYesNo $w.Enabled; $enforced = ConvertTo-CcdcYesNo $w.Enforced
        $have = @($mine | Where-Object { [string]$_.Target -eq [string]$w.Target })
        $params = @{ Name = $Name; Target = [string]$w.Target; LinkEnabled = $enabled; Enforced = $enforced; ErrorAction = 'Stop' }
        if ($w.Order) { $params.Order = [int]$w.Order }
        if ($have.Count -gt 0) { Set-GPLink @params | Out-Null } else { New-GPLink @params | Out-Null }
    }
}

function Restore-DomainAuditGpos {
    <#
    .SYNOPSIS
        Rolls back the two advanced-auditing GPOs, their links and the WMI filter.
    .DESCRIPTION
        Uses the folder created by Backup-DomainGpos (GPO backup, DomainGpoLinks.json) and the AuditGpoRollback.json that
        Link-DomainAdvancedAuditGpos -RollbackPath saved before it changed anything. Audit GPOs that existed are restored from
        the backup with their links, order, enabled/enforced state, permissions, status and WMI filter reference; GPOs and the WMI
        filter that the run created are deleted. Unrelated GPOs are never touched. Repeatable.
        All work is local Active Directory / Group Policy work. Nothing is run on, or restored on, servers or domain controllers:
        values an endpoint already applied from the audit GPOs stay until changed by other means.
    .PARAMETER BackupPath
        Folder returned by Backup-DomainGpos.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }
    $specPath = Join-Path (Join-Path $script:CcdcRestoreModuleRoot 'Data') 'AuditGpoSpec.psd1'
    $spec = Import-PowerShellDataFile -LiteralPath $specPath
    $domain = Get-ADDomain -ErrorAction Stop

    # ---- 1. validate everything before any mutation --------------------------------------------------------------------
    $v = Test-CcdcAuditRollbackManifests -BackupPath $BackupPath -Spec $spec
    if (-not $v.Valid) { throw ('Rollback refused, no changes made: ' + ($v.Errors -join '; ')) }
    $rb = $v.Rollback; $ln = $v.Links
    $domainDn = [string]$domain.DistinguishedName
    $inv0 = Get-CcdcDomainGpoLinkInventory -DomainDn $domainDn
    if (-not $inv0.Complete) { throw ('Rollback refused, no changes made: the current link inventory is incomplete: ' + (@($inv0.Errors) -join '; ')) }

    $result = [pscustomobject]@{
        Success = $false; Validated = $true; Policies = @(); WmiFilter = $null; LegacyAuditGpo = $null; Errors = @(); Warnings = @() }
    $errors = New-Object System.Collections.ArrayList
    $warnings = New-Object System.Collections.ArrayList
    if (-not $PSCmdlet.ShouldProcess($BackupPath, 'Restore the advanced-auditing GPOs, links and WMI filter')) { return $result }

    # ---- 2. policies --------------------------------------------------------------------------------------------------
    $policyResults = New-Object System.Collections.ArrayList
    foreach ($key in 'Server', 'DC') {
        $p = @($rb.Policies | Where-Object { $_.Key -eq $key })[0]
        $name = [string]$p.Name
        $row = [ordered]@{ Key = $key; Name = $name; Action = $null; Error = $null }
        try {
            $gpo = Find-CcdcGpoByName -Name $name
            if (-not $p.Existed) {
                if (-not $gpo) { $row.Action = 'AlreadyAbsent' }
                else {
                    foreach ($l in @((Get-CcdcDomainGpoLinkInventory -DomainDn $domainDn).Links | Where-Object { $_.GpoId -ieq ([string]$gpo.Id).Trim('{', '}') -or $_.DisplayName -eq $name })) {
                        Remove-GPLink -Name $name -Target ([string]$l.Target) -ErrorAction Stop | Out-Null
                    }
                    Remove-GPO -Name $name -ErrorAction Stop | Out-Null
                    $row.Action = 'Deleted'
                }
            } else {
                $rec = @($ln.Gpos | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })[0]
                $backupId = '{' + ([string]$rec.BackupId).Trim('{', '}') + '}'
                Import-GPO -BackupId $backupId -Path $BackupPath -TargetName $name -CreateIfNeeded -ErrorAction Stop | Out-Null
                $gpo = Get-GPO -Name $name -ErrorAction Stop
                $problems = New-Object System.Collections.ArrayList
                $dn = "CN={$(([string]$gpo.Id).Trim('{', '}'))},CN=Policies,CN=System,$domainDn"
                try {
                    $now = [string](Get-ADObject -Identity $dn -Properties gPCWQLFilter -ErrorAction Stop).gPCWQLFilter
                    $was = [string]$p.WmiFilterReference
                    if ($now -ne $was) {
                        if ($was) { Set-ADObject -Identity $dn -Replace @{ gPCWQLFilter = $was } -ErrorAction Stop } else { Set-ADObject -Identity $dn -Clear gPCWQLFilter -ErrorAction Stop }
                    }
                } catch { [void]$problems.Add("WMI filter reference: $($_.Exception.Message)") }
                try { foreach ($x in @(Restore-CcdcAuditGpoPermissions -Name $name -Recorded @($p.Permissions))) { [void]$problems.Add($x) } }
                catch { [void]$problems.Add("permissions: $($_.Exception.Message)") }
                try { if ($p.GpoStatus -and [string]$gpo.GpoStatus -ne [string]$p.GpoStatus) { $gpo.GpoStatus = [string]$p.GpoStatus } }
                catch { [void]$problems.Add("GPO status: $($_.Exception.Message)") }
                try {
                    $wanted = @($ln.GpoLinks | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })
                    Restore-CcdcAuditGpoLinks -Name $name -GpoId ([string]$gpo.Id).Trim('{', '}') -Wanted $wanted -DomainDn $domainDn
                } catch { [void]$problems.Add("links: $($_.Exception.Message)") }
                if ($problems.Count -gt 0) { throw ($problems -join '; ') }
                $row.Action = 'Restored'
            }
        } catch { $row.Error = $_.Exception.Message; [void]$errors.Add("policy ${key}: $($_.Exception.Message)") }
        [void]$policyResults.Add([pscustomobject]$row)
        Write-Status -Level $(if ($row.Error) { 'Warning' } else { 'Success' }) "Rollback of '$name': $(if ($row.Error) { $row.Error } else { $row.Action })" -State $State
    }
    $result.Policies = @($policyResults)

    # ---- 3. WMI filter ------------------------------------------------------------------------------------------------
    $f = $rb.WmiFilter
    $fres = [ordered]@{ Name = [string]$f.Name; Action = $null; Error = $null }
    try {
        $objs = @(Get-CcdcAuditGpoWmiFilterObject -FilterName ([string]$f.Name))
        if (-not $f.Existed) {
            if ($objs.Count -eq 0) { $fres.Action = 'AlreadyAbsent' }
            else {
                $users = @()
                foreach ($o in $objs) {
                    $id = [string]$o.'msWMI-ID'
                    $users += @(Get-ADObject -SearchBase "CN=Policies,CN=System,$domainDn" -SearchScope OneLevel -LDAPFilter "(gPCWQLFilter=*$id*)" -ErrorAction Stop)
                }
                if ($users.Count -gt 0) {
                    $fres.Action = 'KeptInUse'
                    [void]$warnings.Add("WMI filter '$($f.Name)' was created by the run but is still used by $($users.Count) GPO(s); it was not deleted.")
                } else {
                    foreach ($o in $objs) { Remove-ADObject -Identity $o.DistinguishedName -Confirm:$false -ErrorAction Stop }
                    $fres.Action = 'Deleted'
                }
            }
        } else {
            if ($objs.Count -eq 0) { $fres.Action = 'Missing'; [void]$warnings.Add("WMI filter '$($f.Name)' existed before the run but is gone now; it was not recreated.") }
            else {
                if ([string]$objs[0].'msWMI-Parm2' -ne [string]$f.Parm2) { Set-ADObject -Identity $objs[0].DistinguishedName -Replace @{ 'msWMI-Parm2' = [string]$f.Parm2 } -ErrorAction Stop; $fres.Action = 'QueryRestored' }
                else { $fres.Action = 'Unchanged' }
            }
        }
    } catch { $fres.Error = $_.Exception.Message; [void]$errors.Add("WMI filter: $($_.Exception.Message)") }
    $result.WmiFilter = [pscustomobject]$fres

    # The migration removes links from the legacy GPO but intentionally retains its object and settings.
    # Reconstruct only that GPO's links from the task-6 inventory; unrelated GPO links remain untouched.
    $legacyRecord = @($ln.Gpos | Where-Object { [string]$_.DisplayName -eq 'CCDC v1 Domain Audit' }) | Select-Object -First 1
    if ($legacyRecord) {
        $legacyId = ([string]$legacyRecord.GpoId).Trim('{', '}')
        $legacyLinks = @($ln.GpoLinks | Where-Object { ([string]$_.GpoId).Trim('{', '}') -ieq $legacyId })
        $legacyResult = [ordered]@{ Name = [string]$legacyRecord.DisplayName; GpoId = $legacyId; Action = $null; Error = $null }
        try {
            $legacyGpo = Find-CcdcGpoByName -Name ([string]$legacyRecord.DisplayName)
            if (-not $legacyGpo -or ([string]$legacyGpo.Id).Trim('{', '}') -ine $legacyId) {
                throw 'The backed-up legacy GPO is missing or its id changed; it was not recreated because migration never deletes the object.'
            }
            Restore-CcdcAuditGpoLinks -Name ([string]$legacyRecord.DisplayName) -GpoId $legacyId -Wanted $legacyLinks -DomainDn $domainDn
            $legacyResult.Action = if ($legacyLinks.Count -gt 0) { 'LinksRestored' } else { 'NoLinksInBackup' }
        } catch { $legacyResult.Error = $_.Exception.Message; [void]$errors.Add("legacy audit GPO links: $($_.Exception.Message)") }
        $result.LegacyAuditGpo = [pscustomobject]$legacyResult
    }

    $result.Errors = @($errors); $result.Warnings = @($warnings)
    $result.Success = ($errors.Count -eq 0)
    return $result
}
