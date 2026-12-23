# Imports and links the two domain advanced-auditing GPOs (DC policy and server policy) from the bundled Windows-exported
# backups under Backups/DomainAudit in the active Core or full draft archive.
# An explicit -DraftPath can be the package folder, its Backups folder, or the DomainAudit backup folder itself.
# Backup folders are found through manifest.xml (display name + policy=<Key> comment); GUID folder names change on every
# re-export and are never hard-coded. No pre-flight content checks: Import-GPO fails loudly on a bad backup, so only the lookup
# that decides what to import, the deployment-parameter validation and the Authenticated Users Read guard remain.
#
# Scope: DC policy -> Domain Controllers OU only. Server policy -> domain root with no WMI filter, so it reaches every
# domain-joined computer (member servers, DCs and workstations). A DC also processes the DC policy, linked closer, which wins.
# Security filtering is NOT used: Authenticated Users keeps Read+Apply (verified after linking) so processing never breaks.
# Links are not enforced so the DC policy, linked closer to DCs, wins on a DC.

function Find-CcdcAuditGpoBackupRoot {
    # Finds the DomainAudit backup folder (the one holding manifest.xml) from the package folder, its Backups folder or itself.
    [CmdletBinding()]
    param([string]$DraftPath)
    if (-not $DraftPath) { $DraftPath = Get-CcdcPackagedGpoBackupRoot -Folder DomainAudit }
    $candidates = @($DraftPath, (Join-Path $DraftPath 'DomainAudit'), (Join-Path $DraftPath 'Backups'), (Join-Path $DraftPath 'Backups/DomainAudit'))
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $c 'manifest.xml') -PathType Leaf) { return $c }
    }
    throw "Advanced audit GPO backups (manifest.xml) were not found under '$DraftPath'. Pass the DomainAudit backup folder."
}

function Get-CcdcAuditGpoSpecPath {
    # The spec is build-only and not shipped under Data. Every audit backup carries an identical copy next to its startup scripts
    # (Scripts/Startup/AuditGpoSpec.psd1, hash-listed in AuditGpoBackupIndex.json); the first one found is the runtime spec.
    [CmdletBinding()]
    param([string]$DraftPath)
    $root = Find-CcdcAuditGpoBackupRoot -DraftPath $DraftPath
    foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop | Sort-Object Name)) {
        $candidate = Join-Path $dir.FullName 'DomainSysvol/GPO/Machine/Scripts/Startup/AuditGpoSpec.psd1'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw "Audit GPO spec copy (Scripts/Startup/AuditGpoSpec.psd1) was not found in the backups under '$root'."
}

function Get-CcdcAuditGpoSpec {
    [CmdletBinding()]
    param([string]$SpecPath, [string]$DraftPath)
    if (-not $SpecPath) { $SpecPath = Get-CcdcAuditGpoSpecPath -DraftPath $DraftPath }
    if (-not (Test-Path -LiteralPath $SpecPath -PathType Leaf)) { throw "Audit GPO spec not found: $SpecPath" }
    return (Import-PowerShellDataFile -LiteralPath $SpecPath)
}

function Resolve-CcdcAuditGpoBackup {
    # Resolves both policy backups through manifest.xml. Returns @{ Root; Policies = @{ Key = @{ Name; BackupId; Folder } } }.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Spec, [string]$DraftPath)
    $root = Find-CcdcAuditGpoBackupRoot -DraftPath $DraftPath
    try { [xml]$manifest = Get-Content -LiteralPath (Join-Path $root 'manifest.xml') -Raw -ErrorAction Stop }
    catch { throw "Advanced audit GPO manifest.xml is not valid XML: $($_.Exception.Message)" }
    $instances = @($manifest.SelectNodes("//*[local-name()='BackupInst']"))
    $known = @($Spec.Policies | ForEach-Object { [string]$_.DisplayName })
    foreach ($inst in $instances) {
        $n = [string]$inst.SelectSingleNode("*[local-name()='GPODisplayName']").InnerText
        if ($known -notcontains $n) { throw "manifest.xml contains an unexpected backup '$n'." }
    }
    $result = @{ Root = $root; Policies = @{} }
    foreach ($policy in $Spec.Policies) {
        $name = [string]$policy.DisplayName
        $matches2 = @($instances | Where-Object { $_.SelectSingleNode("*[local-name()='GPODisplayName']").InnerText -eq $name })
        if ($matches2.Count -eq 0) { throw "manifest.xml has no backup for '$name'." }
        if ($matches2.Count -gt 1) { throw "manifest.xml has more than one backup for '$name'." }
        $comment = [string]$matches2[0].SelectSingleNode("*[local-name()='Comment']").InnerText
        if ($comment -notlike "*$($Spec.AuthoringMarker)*policy=$($policy.Key)*") { throw "manifest.xml backup for '$name' is not an audit GPO authored backup for policy $($policy.Key)." }
        $id = ([string]$matches2[0].SelectSingleNode("*[local-name()='ID']").InnerText).Trim('{', '}')
        if ($id -notmatch '^[0-9A-Fa-f-]{36}$') { throw "manifest.xml backup ID for '$name' is not a GUID." }
        $folder = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop | Where-Object { $_.Name -ieq "{$id}" })
        if ($folder.Count -ne 1) { throw "Backup folder {$id} for '$name' was not found under '$root'." }
        $result.Policies[[string]$policy.Key] = @{ Name = $name; BackupId = "{$id}"; Folder = $folder[0].FullName}
    }
    return $result
}

function Get-CcdcAuditStartupFile {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Source, [Parameter(Mandatory=$true)][string]$Name)

    $startup = Join-Path $Source.Policies['DC'].Folder 'DomainSysvol/GPO/Machine/Scripts/Startup'
    $path = Join-Path $startup $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Audit GPO startup payload is missing '$path'." }
    return $path
}

function Clear-CcdcAuditGpoWmiFilter {
    # The audit GPOs apply to every computer, so no WMI filter may stay attached. Clears a reference left by an earlier version of this
    # module (idempotent: nothing to do when none is set). The old filter object is left in place; it is harmless when unused.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName)
    $domain = Get-ADDomain -ErrorAction Stop
    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $gpoDn = "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)"
    $current = Get-ADObject -Identity $gpoDn -Properties gPCWQLFilter -ErrorAction Stop
    if ([string]$current.gPCWQLFilter) { Set-ADObject -Identity $gpoDn -Clear gPCWQLFilter -ErrorAction Stop; return $true }
    return $false
}

function Assert-CcdcAuditGpoAuthenticatedUsersRead {
    # Security filtering is not used; Authenticated Users must keep at least Read so Group Policy processing works.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName)
    $perm = @(Get-GPPermission -Name $GpoName -All -ErrorAction Stop | Where-Object { $_.Trustee.Name -eq 'Authenticated Users' })
    if ($perm.Count -eq 0) {
        Set-GPPermissions -Name $GpoName -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

function Find-CcdcGpoByName {
    # Returns the GPO or $null when it does not exist. Any other failure (AD unreachable, access denied) is rethrown so that
    # "absent" is never concluded from an error.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Name)
    try { return (Get-GPO -Name $Name -ErrorAction Stop) }
    catch {
        $text = ($_.Exception.GetType().Name + ' ' + $_.Exception.Message)
        if ($text -match 'NotFound|cannot be found|could not be found|does not exist|not found') { return $null }
        throw
    }
}

function Test-CcdcAdvancedAuditGpoSource {
    # Read-only pre-flight shared by the linker and the orchestrator: finds the backups through manifest.xml and validates the
    # supplied deployment parameters (values that would otherwise be written into policy unchecked). Changes nothing.
    [CmdletBinding()]
    param([string]$DraftPath, [hashtable]$DeploymentParameter = @{})
    $specPath = Get-CcdcAuditGpoSpecPath -DraftPath $DraftPath
    $spec = Get-CcdcAuditGpoSpec -SpecPath $specPath
    $source = Resolve-CcdcAuditGpoBackup -Spec $spec -DraftPath $DraftPath
    $deploymentScript = Get-CcdcAuditStartupFile -Source $source -Name 'AuditDeploymentParameters.ps1'
    . $deploymentScript
    foreach ($key in 'DC', 'Server') {
        $null = Resolve-AuditDeploymentParameters -Spec $spec -Supplied $DeploymentParameter -PolicyKey $key
    }
    return @{ Spec = $spec; SpecPath = $specPath; Source = $source; DeploymentScript = $deploymentScript }
}

function Invoke-CcdcAdvancedAuditGpoLink {
    # Core logic; returns a result object. Validates the source and deployment parameters before changing anything.
    [CmdletBinding()]
    param([string]$DraftPath, [hashtable]$DeploymentParameter = @{})
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }
    $pre = Test-CcdcAdvancedAuditGpoSource -DraftPath $DraftPath -DeploymentParameter $DeploymentParameter
    $spec = $pre.Spec; $source = $pre.Source
    . $pre.DeploymentScript
    $specPath = $pre.SpecPath

    $domain = Get-ADDomain -ErrorAction Stop
    $targets = @{ DC = [string]$domain.DomainControllersContainer; Server = [string]$domain.DistinguishedName }
    if (-not $targets.DC) { throw 'Could not determine the Domain Controllers OU.' }
    # Flag parameters are switches on Set-AuditGpoDeploymentParameters; everything else passes through unchanged.
    $splat = @{}
    foreach ($k in $DeploymentParameter.Keys) {
        $def = @($spec.DeploymentParameters | Where-Object { $_.Name -eq $k })
        $splat[$k] = if ($def.Count -eq 1 -and $def[0].Type -eq 'Flag') { $true } else { $DeploymentParameter[$k] }
    }
    $result = [pscustomobject]@{ Policies = @(); WmiFilterCleared = $false; Pending = @() }
    $policies = New-Object System.Collections.ArrayList
    $pending = @{}
    foreach ($key in 'DC', 'Server') {
        $name = $source.Policies[$key].Name
        $gpo = Import-CcdcGpo -Name $name -BackupRoot $source.Root
        if ($key -eq 'Server') { $result.WmiFilterCleared = Clear-CcdcAuditGpoWmiFilter -GpoName $gpo.DisplayName }
        Add-CcdcGpoLink -Name $gpo.DisplayName -Target $targets[$key]
        Assert-CcdcAuditGpoAuthenticatedUsersRead -GpoName $gpo.DisplayName
        if ($DeploymentParameter.Count -gt 0) {
            $applied = Set-AuditGpoDeploymentParameters -GpoName $gpo.DisplayName -PolicyKey $key -SpecPath $specPath @splat
            foreach ($p in @($applied.Pending)) { $pending[[string]$p.Name] = $true }
        } else {
            $plan = Resolve-AuditDeploymentParameters -Spec $spec -Supplied @{} -PolicyKey $key
            foreach ($p in @($plan.Pending)) { $pending[[string]$p.Name] = $true }
        }
        [void]$policies.Add([pscustomobject]@{ Key = $key; Name = $gpo.DisplayName; Id = $gpo.Id; BackupId = $source.Policies[$key].BackupId; LinkedTo = $targets[$key] })
    }
    $result.Policies = @($policies)
    $result.Pending = @($pending.Keys | Sort-Object)
    return $result
}

function Link-DomainAdvancedAuditGpos {
    [CmdletBinding()]
    param(
        [string]$DraftPath,
        [string]$TranscriptionOutputDirectory,
        [string]$EventLogReaderSid,
        [string]$EventLogReaderSddl,
        [hashtable]$DeploymentParameter,
        # Pre-flight only: validate the backup source and deployment parameters (read only), change nothing, return a summary.
        [switch]$ValidateOnly,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # Deployment parameters: only what was supplied; unsupplied values change nothing (reported as pending).
    $supplied = @{}
    if ($DeploymentParameter) { foreach ($k in $DeploymentParameter.Keys) { $supplied[[string]$k] = $DeploymentParameter[$k] } }
    foreach ($n in 'TranscriptionOutputDirectory', 'EventLogReaderSid', 'EventLogReaderSddl') {
        if ($PSBoundParameters.ContainsKey($n)) { $supplied[$n] = $PSBoundParameters[$n] }
    }

    if ($ValidateOnly) {
        $pre = Test-CcdcAdvancedAuditGpoSource -DraftPath $DraftPath -DeploymentParameter $supplied
        return [pscustomobject]@{ Validated = $true; Policies = @('DC', 'Server' | ForEach-Object { [pscustomobject]@{ Key = $_; Name = [string]$pre.Source.Policies[$_].Name; BackupId = [string]$pre.Source.Policies[$_].BackupId } }) }
    }

    $holder = @{}
    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Advanced Auditing GPOs' -ScriptBlock {
        $holder.Result = Invoke-CcdcAdvancedAuditGpoLink -DraftPath $DraftPath -DeploymentParameter $supplied
        foreach ($p in $holder.Result.Policies) {
            Write-Status -Level Success "Imported and linked '$($p.Name)' at $($p.LinkedTo)" `
                -LogMessage "Imported advanced auditing GPO '$($p.Name)' (backup $($p.BackupId)) and linked at '$($p.LinkedTo)'" -State $State
        }
        if ($holder.Result.Pending.Count -gt 0) {
            Write-Status -Level Info "Deployment parameters not supplied (left unconfigured): $($holder.Result.Pending -join ', ')" -State $State
        }
    }
    return $holder.Result
}

function Invoke-CcdcDomainAuditDeployment {
    # Early-audit stage of Invoke-DomainHardening. Order: pre-flight validation (read only) -> import/link the new GPOs.
    # Callers have already run Backup-DomainGpos. Nothing is rolled back automatically: to undo, unlink or delete the GPO(s).
    # Returns @{ Status; Applied; Errors; Link }. Never throws.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$DraftPath,
        [hashtable]$DeploymentParameter,
        [string]$TranscriptionOutputDirectory,
        [string]$EventLogReaderSid,
        [string]$EventLogReaderSddl,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $r = [pscustomobject]@{ Status = 'NotRun'; Applied = $false; Errors = @(); Link = $null }
    $fail = {
        param([string]$Status, [string]$Message)
        $r.Status = $Status; $r.Errors = @($r.Errors) + $Message
        Write-Status -Level Warning "Advanced auditing GPOs: $Message" -State $State
        Add-HardeningWarning -State $State -Warning "[AUDIT GPO] $Message"
    }
    # Optional inputs are forwarded only when supplied; nothing here prompts.
    $inputs = @{}
    if ($DraftPath) { $inputs.DraftPath = $DraftPath }
    if ($DeploymentParameter -and $DeploymentParameter.Count -gt 0) { $inputs.DeploymentParameter = $DeploymentParameter }
    foreach ($n in 'TranscriptionOutputDirectory', 'EventLogReaderSid', 'EventLogReaderSddl') { if (Get-Variable -Name $n -ValueOnly) { $inputs[$n] = Get-Variable -Name $n -ValueOnly } }

    try { $null = Link-DomainAdvancedAuditGpos -ValidateOnly @inputs -State $State }
    catch {
        & $fail 'SkippedInvalidSource' "skipped before any change; the audit backup source or deployment parameters are invalid: $($_.Exception.Message)"
        return $r
    }

    $linkResult = $null
    try { $linkResult = Link-DomainAdvancedAuditGpos @inputs -State $State }
    catch {
        & $fail 'LinkFailed' "import/link failed: $($_.Exception.Message). Nothing is rolled back automatically; unlink or delete the new GPOs ('CCDC Domain Advanced Auditing - ...') if needed."
        return $r
    }
    $r.Link = $linkResult
    $keys = @(@($linkResult.Policies) | ForEach-Object { [string]$_.Key })
    if (-not $linkResult) { & $fail 'LinkFailed' 'import/link returned no result.'; return $r }
    if ($keys -notcontains 'DC' -or $keys -notcontains 'Server') {
        & $fail 'LinkFailed' "import/link result is incomplete (policies: $($keys -join ', '))."
        return $r
    }
    $r.Status = 'Applied'; $r.Applied = $true

    return $r
}
