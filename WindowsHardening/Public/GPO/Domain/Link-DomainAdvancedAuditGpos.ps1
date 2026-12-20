# Imports and links the two domain advanced-auditing GPOs (DC policy and server policy) from the bundled Windows-exported
# backups under Backups/DomainAudit in the active Core or full draft archive.
# An explicit -DraftPath can be the package folder, its Backups folder, or the indexed audit backup folder itself.
# Backup folders are found through manifest.xml (display name + policy=<Key> comment) and cross-checked against the index
# (BackupId, SHA-256 of every file); GUID folder names change on every re-export and are never hard-coded.
#
# Scope: DC policy -> Domain Controllers OU only. Server policy -> domain root with no WMI filter, so it reaches every
# domain-joined computer (member servers, DCs and workstations). A DC also processes the DC policy, linked closer, which wins.
# Security filtering is NOT used: Authenticated Users keeps Read+Apply (verified after linking) so processing never breaks.
# Links are not enforced so the DC policy, linked closer to DCs, wins on a DC.

$script:CcdcAuditGpoModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcAuditGpoModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcAuditGpoModuleRoot = Split-Path -Path $script:DataPath -Parent
}

function ConvertFrom-CseList {
    # Canonical CSE list: one "[CSE{tool1}{tool2}]" per CSE GUID (upper case, tools merged and sorted), sorted by CSE GUID.
    # Windows keeps one bracket per extension, so separate pairs of the same CSE merge. Same behavior as Tools\AuditGpo.
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Text)
    $byCse = New-Object 'System.Collections.Generic.SortedDictionary[string,System.Collections.Generic.SortedSet[string]]' ([StringComparer]::Ordinal)
    foreach ($m in [regex]::Matches([string]$Text, '\[((?:\{[0-9A-Fa-f-]{36}\})+)\]')) {
        $guids = @([regex]::Matches($m.Groups[1].Value.ToUpperInvariant(), '\{[0-9A-F-]{36}\}') | ForEach-Object { $_.Value })
        $cse = $guids[0]
        if (-not $byCse.ContainsKey($cse)) { $byCse[$cse] = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal) }
        foreach ($t in @($guids | Select-Object -Skip 1)) { [void]$byCse[$cse].Add($t) }
    }
    $entries = New-Object System.Collections.ArrayList
    foreach ($cse in $byCse.Keys) { [void]$entries.Add(('[{0}{1}]' -f $cse, (-join @($byCse[$cse])))) }
    return @($entries)
}

function Get-CcdcAuditGpoSpec {
    [CmdletBinding()]
    param([string]$SpecPath)
    if (-not $SpecPath) { $SpecPath = Join-Path (Join-Path $script:CcdcAuditGpoModuleRoot 'Data') 'AuditGpoSpec.psd1' }
    if (-not (Test-Path -LiteralPath $SpecPath -PathType Leaf)) { throw "Audit GPO spec not found: $SpecPath" }
    return (Import-PowerShellDataFile -LiteralPath $SpecPath)
}

function Get-CcdcAuditGpoExpectedContent {
    # What one policy must contain, derived from the spec by scope: audit subcategories and the canonical CSE list.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Spec, [Parameter(Mandatory=$true)][string]$Key)
    $policy = @($Spec.Policies | Where-Object { $_.Key -eq $Key })
    if ($policy.Count -ne 1) { throw "Spec must define exactly one policy with Key '$Key'." }
    $scopes = @($policy[0].Scopes)
    $pick = { param($items) @($items | Where-Object { $scopes -contains $_.Scope }) }
    $audit = & $pick $Spec.AuditSubcategories
    $kinds = New-Object System.Collections.ArrayList
    $registryPolicy = & $pick $Spec.RegistryPolicy
    $hasAppLocker = [bool]($Spec.AppLocker -and ($scopes -contains $Spec.AppLocker.Scope))
    if ($registryPolicy.Count -gt 0 -or $hasAppLocker) { [void]$kinds.Add('RegistryPol') }
    if ($hasAppLocker) { [void]$kinds.Add('AppLocker') }
    if ((& $pick $Spec.SecurityOptions).Count -gt 0) { [void]$kinds.Add('Security') }
    if ($audit.Count -gt 0) { [void]$kinds.Add('Audit') }
    if ((& $pick $Spec.StartupScripts).Count -gt 0) { [void]$kinds.Add('Scripts') }
    if ((& $pick $Spec.GppRegistry).Count -gt 0) { [void]$kinds.Add('GppRegistry') }
    $pairs = -join @($kinds | ForEach-Object { '[{0}{1}]' -f $Spec.CseRegistrations[$_].Cse, $Spec.CseRegistrations[$_].Tool })
    return @{ Key = $Key; DisplayName = [string]$policy[0].DisplayName; Audit = @($audit); CseKinds = @($kinds); CsePairs = @(ConvertFrom-CseList -Text $pairs) }
}

function Assert-CcdcAuditGpoAuditCsv {
    # Strict per-policy validation of audit.csv against the spec: exact header, every expected subcategory exactly once with the
    # expected name/setting/value, and no missing, duplicate, unexpected or malformed rows.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path, [Parameter(Mandatory=$true)][object[]]$Expected, [string]$Label = 'audit policy')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$Label audit.csv is missing: $Path" }
    $columns = @('Machine Name', 'Policy Target', 'Subcategory', 'Subcategory GUID', 'Inclusion Setting', 'Exclusion Setting', 'Setting Value')
    $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
    if ($lines.Count -eq 0 -or (([string]$lines[0]).TrimStart([char]0xFEFF)) -ne ($columns -join ',')) { throw "$Label audit.csv has an invalid header: $Path" }
    foreach ($line in @($lines | Select-Object -Skip 1)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$line) -and @(([string]$line) -split ',').Count -ne $columns.Count) {
            throw "$Label audit.csv contains a malformed row (wrong number of fields): $Path"
        }
    }
    $rows = @(Import-Csv -LiteralPath $Path -ErrorAction Stop)
    $names = @{ 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
    $byGuid = @{}
    foreach ($e in $Expected) { $byGuid[([string]$e.Guid).ToUpperInvariant()] = $e }
    $seen = @{}
    foreach ($row in $rows) {
        $props = @($row.PSObject.Properties.Name)
        if ($props.Count -ne $columns.Count -or @($columns | Where-Object { $props -notcontains $_ -or $null -eq $row.$_ }).Count -gt 0) {
            throw "$Label audit.csv contains a malformed row (wrong number of fields): $Path"
        }
        $id = ([string]$row.'Subcategory GUID').ToUpperInvariant()
        if (-not $byGuid.ContainsKey($id)) { throw "$Label audit.csv contains an unexpected subcategory '$id'." }
        if ($seen.ContainsKey($id)) { throw "$Label audit.csv duplicates subcategory '$id'." }
        $want = $byGuid[$id]
        if ($row.'Machine Name' -or $row.'Policy Target' -ne 'System' -or $row.'Subcategory' -ne $want.Name -or
            $row.'Inclusion Setting' -ne $names[[int]$want.Value] -or $row.'Exclusion Setting' -or [string]$row.'Setting Value' -ne [string][int]$want.Value) {
            throw "$Label audit.csv has unexpected values for subcategory '$($want.Name)' ($id)."
        }
        $seen[$id] = $true
    }
    $missing = @($byGuid.Keys | Where-Object { -not $seen.ContainsKey($_) } | ForEach-Object { $byGuid[$_].Name })
    if ($missing.Count -gt 0) { throw "$Label audit.csv is missing required subcategories: $($missing -join ', ')" }
}

function Assert-CcdcAuditGpoCse {
    # Every expected client-side extension and tool must be registered; compared in the canonical merged form.
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Actual, [Parameter(Mandatory=$true)][string[]]$ExpectedPairs, [string]$Label = 'GPO')
    $have = @{}
    foreach ($entry in @(ConvertFrom-CseList -Text $Actual)) {
        $g = @([regex]::Matches($entry, '\{[0-9A-F-]{36}\}') | ForEach-Object { $_.Value })
        $have[$g[0]] = @($g | Select-Object -Skip 1)
    }
    $missing = New-Object System.Collections.ArrayList
    foreach ($entry in $ExpectedPairs) {
        $g = @([regex]::Matches($entry, '\{[0-9A-F-]{36}\}') | ForEach-Object { $_.Value })
        if (-not $have.ContainsKey($g[0])) { [void]$missing.Add($g[0]); continue }
        foreach ($tool in @($g | Select-Object -Skip 1)) { if ($have[$g[0]] -notcontains $tool) { [void]$missing.Add("$($g[0])$tool") } }
    }
    if ($missing.Count -gt 0) { throw "$Label is missing client-side extension registration: $($missing -join ', ')" }
}

function Resolve-CcdcAuditGpoBackup {
    # Resolves both policy backups through manifest.xml and the index. Returns @{ Root; Policies = @{ Key = @{ Name; BackupId; Folder; AuditCsv } } }.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Spec, [string]$DraftPath)
    if (-not $DraftPath) { $DraftPath = Get-CcdcPackagedGpoBackupRoot -Folder DomainAudit }
    $candidates = @($DraftPath, (Join-Path $DraftPath 'DomainAudit'), (Join-Path $DraftPath 'Backups'), (Join-Path $DraftPath 'Backups/DomainAudit'))
    $root = $null
    foreach ($c in $candidates) {
        if ((Test-Path -LiteralPath (Join-Path $c 'manifest.xml') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $c $Spec.IndexFileName) -PathType Leaf)) { $root = $c; break }
    }
    if (-not $root) {
        throw "Advanced audit GPO backups (manifest.xml and $($Spec.IndexFileName)) were not found under '$DraftPath'. Pass the DomainAudit backup folder."
    }
    try { $index = Get-Content -LiteralPath (Join-Path $root $Spec.IndexFileName) -Raw -ErrorAction Stop | ConvertFrom-Json }
    catch { throw "Advanced audit GPO backup index is not valid JSON: $($_.Exception.Message)" }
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
        $entry = @($index.Policies | Where-Object { $_.Key -eq $policy.Key })
        if ($entry.Count -ne 1) { throw "The backup index has no single entry for policy $($policy.Key)." }
        if ($entry[0].DisplayName -ne $name -or ([string]$entry[0].BackupId) -ine $id) { throw "The backup index does not match manifest.xml for '$name'." }
        $auditCsv = $null
        foreach ($prop in $entry[0].Files.PSObject.Properties) {
            $file = $folder[0].FullName
            foreach ($seg in ($prop.Name -split '/')) { $file = Join-Path $file $seg }
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Backup '$name' is missing indexed file '$($prop.Name)'." }
            if ((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne ([string]$prop.Value)) { throw "Backup '$name' file '$($prop.Name)' does not match the index hash." }
            if ($prop.Name -like '*/Audit/audit.csv') { $auditCsv = $file }
        }
        if (-not $auditCsv) { throw "Backup '$name' has no indexed audit.csv." }
        $result.Policies[[string]$policy.Key] = @{ Name = $name; BackupId = "{$id}"; Folder = $folder[0].FullName; AuditCsv = $auditCsv }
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

function Get-CcdcAuditGpoSysvolPath {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Gpo)
    $domain = Get-ADDomain -ErrorAction Stop
    return "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($Gpo.Id)}"
}

function Test-CcdcAuditGpoImported {
    # Post-import verification against SYSVOL and the GPO object: strict audit.csv plus CSE registration.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Gpo, [Parameter(Mandatory=$true)][hashtable]$Expected)
    $domain = Get-ADDomain -ErrorAction Stop
    $csv = Get-CcdcAuditGpoSysvolPath -Gpo $Gpo
    foreach ($seg in 'Machine', 'Microsoft', 'Windows NT', 'Audit', 'audit.csv') { $csv = Join-Path $csv $seg }
    Assert-CcdcAuditGpoAuditCsv -Path $csv -Expected $Expected.Audit -Label "Imported '$($Expected.DisplayName)'"
    $adGpo = Get-ADObject -Identity "CN={$($Gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" -Properties gPCMachineExtensionNames -ErrorAction Stop
    Assert-CcdcAuditGpoCse -Actual ([string]$adGpo.gPCMachineExtensionNames) -ExpectedPairs $Expected.CsePairs -Label "Imported '$($Expected.DisplayName)'"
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
    # Read-only pre-flight shared by the linker and the orchestrator: resolves the backup source (manifest/index/file hashes),
    # checks audit.csv against the spec and validates the deployment parameters. Throws on any problem; changes nothing.
    [CmdletBinding()]
    param([string]$DraftPath, [hashtable]$DeploymentParameter = @{})
    $spec = Get-CcdcAuditGpoSpec
    $source = Resolve-CcdcAuditGpoBackup -Spec $spec -DraftPath $DraftPath
    $deploymentScript = Get-CcdcAuditStartupFile -Source $source -Name 'AuditDeploymentParameters.ps1'
    . $deploymentScript
    $expected = @{}
    foreach ($key in 'DC', 'Server') {
        $expected[$key] = Get-CcdcAuditGpoExpectedContent -Spec $spec -Key $key
        Assert-CcdcAuditGpoAuditCsv -Path $source.Policies[$key].AuditCsv -Expected $expected[$key].Audit -Label "Backup '$($source.Policies[$key].Name)'"
        $null = Resolve-AuditDeploymentParameters -Spec $spec -Supplied $DeploymentParameter -PolicyKey $key
    }
    return @{ Spec = $spec; Source = $source; Expected = $expected; DeploymentScript = $deploymentScript }
}

function Invoke-CcdcAdvancedAuditGpoLink {
    # Core logic; returns a result object. Validates the source and deployment parameters before changing anything.
    [CmdletBinding()]
    param([string]$DraftPath, [hashtable]$DeploymentParameter = @{})
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }
    $pre = Test-CcdcAdvancedAuditGpoSource -DraftPath $DraftPath -DeploymentParameter $DeploymentParameter
    $spec = $pre.Spec; $source = $pre.Source; $expected = $pre.Expected
    . $pre.DeploymentScript
    $specPath = Join-Path $script:CcdcAuditGpoModuleRoot 'Data/AuditGpoSpec.psd1'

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
        Test-CcdcAuditGpoImported -Gpo $gpo -Expected $expected[$key]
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
        [switch]$DnsAnalyticalCapacityApproved,
        [string]$SysmonPackagePath,
        [string]$SysmonPackageSha256,
        [string]$SysmonConfigPath,
        [string]$SysmonConfigSha256,
        [switch]$SysmonManageExisting,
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
    if ($DnsAnalyticalCapacityApproved) { $supplied['DnsAnalyticalCapacityApproved'] = 'true' }
    foreach ($n in 'SysmonPackagePath', 'SysmonPackageSha256', 'SysmonConfigPath', 'SysmonConfigSha256') {
        if ($PSBoundParameters.ContainsKey($n)) { $supplied[$n] = $PSBoundParameters[$n] }
    }
    if ($SysmonManageExisting) { $supplied['SysmonManageExisting'] = 'true' }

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

function Remove-CcdcLegacyDomainAuditGpo {
    # Plain deletion of the superseded 'CCDC v1 Domain Audit' GPO (links in the domain go with it). Absent is a no-op. Matched by
    # exact name only; no other GPO is touched. Supports -WhatIf.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$GpoName = 'CCDC v1 Domain Audit', [object]$State = $null)
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }
    $gpo = Find-CcdcGpoByName -Name $GpoName
    if (-not $gpo) {
        return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $null; Action = 'Absent' }
    }
    $gpoId = ([string]$gpo.Id).Trim('{', '}')
    if (-not $PSCmdlet.ShouldProcess("$GpoName ($gpoId)", 'Delete the legacy audit GPO')) {
        return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $gpoId; Action = 'WhatIf' }
    }
    Remove-GPO -Name $GpoName -ErrorAction Stop | Out-Null
    Write-Status -Level Success "Deleted legacy audit GPO '$GpoName' ($gpoId); the pre-hardening backup holds a copy." -State $State
    return [pscustomobject]@{ Success = $true; GpoName = $GpoName; GpoId = $gpoId; Action = 'Deleted' }
}

function Invoke-CcdcDomainAuditDeployment {
    # Early-audit stage of Invoke-DomainHardening. Order: pre-flight validation (read only) -> import/link the new GPOs -> delete the
    # legacy 'CCDC v1 Domain Audit' GPO (only after the new ones are linked, so auditing never lapses).
    # Callers have already run Backup-DomainGpos. Nothing is rolled back automatically: to undo, unlink or delete the GPO(s).
    # Returns @{ Status; Applied; Errors; Link; LegacyDelete }. Never throws.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$DraftPath,
        [hashtable]$DeploymentParameter,
        [string]$TranscriptionOutputDirectory,
        [string]$EventLogReaderSid,
        [string]$EventLogReaderSddl,
        [switch]$DnsAnalyticalCapacityApproved,
        [string]$SysmonPackagePath,
        [string]$SysmonPackageSha256,
        [string]$SysmonConfigPath,
        [string]$SysmonConfigSha256,
        [switch]$SysmonManageExisting,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $r = [pscustomobject]@{ Status = 'NotRun'; Applied = $false; Errors = @(); Link = $null; LegacyDelete = $null }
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
    if ($DnsAnalyticalCapacityApproved) { $inputs.DnsAnalyticalCapacityApproved = $true }
    foreach ($n in 'SysmonPackagePath', 'SysmonPackageSha256', 'SysmonConfigPath', 'SysmonConfigSha256') {
        if (Get-Variable -Name $n -ValueOnly) { $inputs[$n] = Get-Variable -Name $n -ValueOnly }
    }
    if ($SysmonManageExisting) { $inputs.SysmonManageExisting = $true }

    try { $null = Link-DomainAdvancedAuditGpos -ValidateOnly @inputs -State $State }
    catch {
        & $fail 'SkippedInvalidSource' "skipped before any change; the audit backup source or deployment parameters are invalid: $($_.Exception.Message)"
        return $r
    }

    $linkResult = $null
    try { $linkResult = Link-DomainAdvancedAuditGpos @inputs -State $State }
    catch {
        & $fail 'LinkFailed' "import/link failed: $($_.Exception.Message). Nothing is rolled back automatically; unlink or delete the new GPOs ('CCDC Domain Advanced Auditing - ...') if needed. The legacy audit GPO was not touched."
        return $r
    }
    $r.Link = $linkResult
    $keys = @(@($linkResult.Policies) | ForEach-Object { [string]$_.Key })
    if (-not $linkResult) { & $fail 'LinkFailed' 'import/link returned no result; the legacy audit GPO was not touched.'; return $r }
    if ($keys -notcontains 'DC' -or $keys -notcontains 'Server') {
        & $fail 'LinkFailed' "import/link result is incomplete (policies: $($keys -join ', ')); the legacy audit GPO was not touched."
        return $r
    }
    $r.Status = 'Applied'; $r.Applied = $true

    try { $r.LegacyDelete = Remove-CcdcLegacyDomainAuditGpo -State $State }
    catch {
        $r.Status = 'AppliedLegacyNotDeleted'
        & $fail $r.Status "the new audit GPOs are linked, but deleting 'CCDC v1 Domain Audit' failed: $($_.Exception.Message). Delete it by hand."
    }
    return $r
}
