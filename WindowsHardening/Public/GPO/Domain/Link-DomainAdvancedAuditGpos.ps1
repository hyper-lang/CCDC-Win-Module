# Imports and links the two domain advanced-auditing GPOs (DC policy and server policy) from the bundled Windows-exported
# backups under Backups/DomainAudit in the active Core or full draft archive.
# An explicit -DraftPath can be the package folder, its Backups folder, or the indexed audit backup folder itself.
# Backup folders are found through manifest.xml (display name + policy=<Key> comment) and cross-checked against the index
# (BackupId, SHA-256 of every file); GUID folder names change on every re-export and are never hard-coded.
#
# Scope: DC policy -> Domain Controllers OU only. Server policy -> domain root, filtered by the WMI filter
# 'CCDC Audit - Servers and Domain Controllers' (Win32_OperatingSystem ProductType <> 1: servers and DCs, not workstations).
# Security filtering is NOT used: Authenticated Users keeps Read+Apply (verified after linking) so processing never breaks.
# Links are not enforced so the DC policy, linked closer to DCs, wins on a DC.

$script:CcdcAuditGpoModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcAuditGpoModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcAuditGpoModuleRoot = Split-Path -Path $script:DataPath -Parent
}
$script:CcdcAuditGpoWmiFilterName = 'CCDC Audit - Servers and Domain Controllers'
$script:CcdcAuditGpoWmiFilterQuery = 'SELECT * FROM Win32_OperatingSystem WHERE ProductType <> "1"'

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

function Set-CcdcAuditGpoWmiFilter {
    # Creates (or updates in place) the WMI filter and attaches it to the GPO. Idempotent: one filter object, same query.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [string]$FilterName = $script:CcdcAuditGpoWmiFilterName, [string]$Query = $script:CcdcAuditGpoWmiFilterQuery)
    $domain = Get-ADDomain -ErrorAction Stop
    $container = "CN=SOM,CN=WMIPolicy,CN=System,$($domain.DistinguishedName)"
    $parm2 = '1;3;10;{0};WQL;root\CIMv2;{1};' -f $Query.Length, $Query
    $existing = @(Get-CcdcAuditGpoWmiFilterObject -FilterName $FilterName)
    if ($existing.Count -gt 1) { throw "More than one WMI filter named '$FilterName' exists; remove the duplicates first." }
    if ($existing.Count -eq 1) {
        $filterId = [string]$existing[0].'msWMI-ID'
        if ([string]$existing[0].'msWMI-Parm2' -ne $parm2) {
            Set-ADObject -Identity $existing[0].DistinguishedName -Replace @{ 'msWMI-Parm2' = $parm2 } -ErrorAction Stop
        }
    } else {
        $filterId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
        $stamp = [datetime]::UtcNow.ToString('yyyyMMddHHmmss.ffffff') + '-000'
        New-ADObject -Name $filterId -Type 'msWMI-Som' -Path $container -OtherAttributes @{
            'msWMI-Name' = $FilterName; 'msWMI-ID' = $filterId; 'msWMI-Author' = 'CCDC Hardening'
            'msWMI-Parm1' = 'Servers and domain controllers (not workstations) for the advanced auditing GPO'; 'msWMI-Parm2' = $parm2
            'msWMI-CreationDate' = $stamp; 'msWMI-ChangeDate' = $stamp } -ErrorAction Stop
    }
    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $gpoDn = "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)"
    $reference = '[{0};{1};0]' -f $domain.DNSRoot, $filterId
    $current = Get-ADObject -Identity $gpoDn -Properties gPCWQLFilter -ErrorAction Stop
    if ([string]$current.gPCWQLFilter -ne $reference) { Set-ADObject -Identity $gpoDn -Replace @{ gPCWQLFilter = $reference } -ErrorAction Stop }
    return $filterId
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

function Get-CcdcAuditGpoWmiFilterObject {
    # The WMI filter object(s) with the given name (0, 1 or more). Read only.
    [CmdletBinding()]
    param([string]$FilterName = $script:CcdcAuditGpoWmiFilterName)
    $domain = Get-ADDomain -ErrorAction Stop
    $container = "CN=SOM,CN=WMIPolicy,CN=System,$($domain.DistinguishedName)"
    return @(Get-ADObject -SearchBase $container -SearchScope OneLevel -LDAPFilter '(objectClass=msWMI-Som)' `
        -Properties 'msWMI-Name', 'msWMI-Parm2', 'msWMI-ID' -ErrorAction Stop | Where-Object { $_.'msWMI-Name' -eq $FilterName })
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

function Get-CcdcAuditGpoPreState {
    # Read-only capture, BEFORE any import/filter creation, of what exists: each audit GPO (id, status, WMI filter reference,
    # permissions, links at its own target) and the WMI filter (id, query). Used by Restore-DomainAuditGpos.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][hashtable]$Names, [Parameter(Mandatory = $true)][hashtable]$Targets)
    $domain = Get-ADDomain -ErrorAction Stop
    $policies = New-Object System.Collections.ArrayList
    foreach ($key in 'DC', 'Server') {
        $name = [string]$Names[$key]
        $gpo = Find-CcdcGpoByName -Name $name
        $entry = [ordered]@{ Key = $key; Name = $name; Existed = [bool]$gpo; Id = $null; Created = $null; GpoStatus = $null; WmiFilterReference = $null; Permissions = @(); Links = @() }
        if ($gpo) {
            $entry.Id = ([string]$gpo.Id).Trim('{', '}')
            # Creation time (UTC): a host baseline captured before this instant cannot have processed the GPO (re-run vs scope-expansion test).
            if ($gpo.PSObject.Properties["CreationTime"] -and $gpo.CreationTime) { $entry.Created = ([datetime]$gpo.CreationTime).ToUniversalTime().ToString('o') }
            $entry.GpoStatus = [string]$gpo.GpoStatus
            $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" -Properties gPCWQLFilter -ErrorAction Stop
            $entry.WmiFilterReference = [string]$adGpo.gPCWQLFilter
            $entry.Permissions = @(Get-GPPermission -Name $name -All -ErrorAction Stop | ForEach-Object {
                [ordered]@{ Name = [string]$_.Trustee.Name; SidType = [string]$_.Trustee.SidType; Permission = [string]$_.Permission } })
            $links = New-Object System.Collections.ArrayList
            foreach ($t in @($Targets.Values | Sort-Object -Unique)) {
                $link = @((Get-GPInheritance -Target $t -ErrorAction Stop).GpoLinks | Where-Object { $_.DisplayName -eq $name }) | Select-Object -First 1
                if ($link) { [void]$links.Add([ordered]@{ Target = $t; Enabled = [string]$link.Enabled; Enforced = [string]$link.Enforced; Order = [string]$link.Order }) }
            }
            $entry.Links = @($links)
        }
        [void]$policies.Add([pscustomobject]$entry)
    }
    $filters = @(Get-CcdcAuditGpoWmiFilterObject)
    if ($filters.Count -gt 1) { throw "More than one WMI filter named '$script:CcdcAuditGpoWmiFilterName' exists; remove the duplicates first." }
    $filter = [ordered]@{ Name = $script:CcdcAuditGpoWmiFilterName; Existed = ($filters.Count -eq 1); Id = $null; Parm2 = $null }
    if ($filters.Count -eq 1) { $filter.Id = [string]$filters[0].'msWMI-ID'; $filter.Parm2 = [string]$filters[0].'msWMI-Parm2' }
    return [pscustomobject]@{ Policies = @($policies); WmiFilter = [pscustomobject]$filter }
}

$script:CcdcAuditRollbackManifestName = 'AuditGpoRollback.json'

function Write-CcdcAuditRollbackManifest {
    # Writes AuditGpoRollback.json (+ .sha256) in the GPO backup folder. Phase Planned is written BEFORE the first mutation so a
    # run that fails half way is still restorable; the same file is rewritten with Phase Applied at the end.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$PreState, [Parameter(Mandatory = $true)][hashtable]$Targets,
        [Parameter(Mandatory = $true)][string]$Phase, $Applied = $null, [object[]]$Endpoints = @(), $Original = $null)
    $domain = Get-ADDomain -ErrorAction Stop
    $file = Join-Path $Path $script:CcdcAuditRollbackManifestName
    $created = if ($Original -and $Original.Created) { [string]$Original.Created } else { (Get-Date).ToString('o') }
    if ($Original) { $Endpoints = @($Original.Endpoints) }
    $manifest = [pscustomobject]@{
        SchemaVersion = 1; Phase = $Phase; Created = $created; Domain = [string]$domain.DNSRoot
        DomainDn = [string]$domain.DistinguishedName; Targets = [pscustomobject]$Targets
        Policies = @($PreState.Policies); WmiFilter = $PreState.WmiFilter; Endpoints = @($Endpoints); Applied = $Applied }
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $file -Encoding UTF8 -ErrorAction Stop
    (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash | Set-Content -LiteralPath "$file.sha256" -Encoding ASCII -ErrorAction Stop
    return $file
}

function Get-CcdcDomainAuditEndpoints {
    [CmdletBinding()]
    param()
    $domain = Get-ADDomain -ErrorAction Stop
    $byName = @{}
    foreach ($dc in @(Get-ADDomainController -Filter * -ErrorAction Stop)) {
        $name = if ($dc.HostName) { [string]$dc.HostName } else { [string]$dc.Name }
        if ($name) { $byName[$name.ToLowerInvariant()] = [pscustomobject]@{ ComputerName = $name; Role = 'DC'; SamAccountName = [string]$dc.Name } }
    }
    $computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties OperatingSystem, DNSHostName, SamAccountName -ErrorAction Stop)
    foreach ($computer in $computers) {
        if (-not ([string]$computer.OperatingSystem -match '^Windows Server\b')) { continue }
        $name = if ($computer.DNSHostName) { [string]$computer.DNSHostName } else { [string]$computer.Name }
        if (-not $name) { continue }
        $key = $name.ToLowerInvariant()
        if ($byName.ContainsKey($key)) { continue }
        $byName[$key] = [pscustomobject]@{ ComputerName = $name; Role = 'Server'; SamAccountName = [string]$computer.SamAccountName }
    }
    if ($byName.Count -eq 0) { throw 'No domain controllers or enabled Windows Server computers were discovered for baseline preparation.' }
    return @($byName.Values | Sort-Object Role, ComputerName)
}

function Initialize-CcdcDomainAuditRollback {
    # Captures every current endpoint before any legacy link removal or audit GPO import/link.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath, [string]$DraftPath)
    $spec = Get-CcdcAuditGpoSpec
    $domain = Get-ADDomain -ErrorAction Stop
    $targets = @{ DC = [string]$domain.DomainControllersContainer; Server = [string]$domain.DistinguishedName }
    if (-not $targets.DC) { throw 'Could not determine the Domain Controllers OU.' }
    $source = Resolve-CcdcAuditGpoBackup -Spec $spec -DraftPath $DraftPath
    $baselineScript = Get-CcdcAuditStartupFile -Source $source -Name 'AuditBaseline.ps1'
    $names = @{ DC = [string]$source.Policies['DC'].Name; Server = [string]$source.Policies['Server'].Name }
    $preState = Get-CcdcAuditGpoPreState -Names $names -Targets $targets
    $endpoints = New-Object System.Collections.ArrayList
    $captureFailures = New-Object System.Collections.ArrayList
    foreach ($endpoint in (Get-CcdcDomainAuditEndpoints)) {
        try { $r = Invoke-CcdcAuditEndpointBaseline -ComputerName $endpoint.ComputerName -Action Capture -Spec $spec -BaselineScript $baselineScript }
        catch { $r = @{ Computer = $endpoint.ComputerName; Status = 'Failed'; Valid = $false; Errors = @(); Error = $_.Exception.Message; Path = $null; CapturePoint = ''; PostGpo = $false; Host = ''; Role = '' } }
        $validIdentity = ([string]$r.Host -ieq [string]$endpoint.ComputerName -or [string]$r.Host -ieq ([string]$endpoint.ComputerName -split '\.')[0])
        $validRole = [string]$r.Role -eq [string]$endpoint.Role
        # A just-created orchestrator baseline only proves pre-GPO state when the
        # role's audit GPO did not exist before this deployment. On later scope
        # expansion, require an already validated Manual capture; orchestrator
        # timing alone cannot establish that this host has never processed policy.
        $rolePolicy = @($preState.Policies | Where-Object { [string]$_.Key -eq [string]$endpoint.Role } | Select-Object -First 1)
        $rolePolicyExists = $rolePolicy.Count -eq 1 -and [bool]$rolePolicy[0].Existed
        $freshEnrollment = [string]$r.CapturePoint -eq 'Orchestrator' -and $rolePolicy.Count -eq 1 -and -not $rolePolicyExists
        $manualEnrollment = [string]$r.CapturePoint -eq 'Manual'
        # Re-run of a deployment: the first (Orchestrator) baseline is kept ('Existing'). It is still a proven pre-GPO baseline when it
        # was captured before every audit GPO that applies to this role was created, so no policy can have been processed since.
        $applicable = @($preState.Policies | Where-Object { $_.Existed -and $_.Created -and ([string]$endpoint.Role -eq 'DC' -or [string]$_.Key -eq [string]$endpoint.Role) })
        $capturedAt = [datetime]::MinValue
        $capturedOk = [datetime]::TryParse([string]$r.CapturedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$capturedAt)
        $priorDeployment = [string]$r.CapturePoint -eq 'Orchestrator' -and [string]$r.Status -eq 'Existing' -and $rolePolicyExists -and $capturedOk -and
            @($applicable | Where-Object { $capturedAt -gt ([datetime]::Parse([string]$_.Created, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) }).Count -eq 0
        $validCapture = $r.Valid -and -not $r.Error -and -not $r.PostGpo -and ($freshEnrollment -or $manualEnrollment -or $priorDeployment) -and $validIdentity -and $validRole
        $row = [pscustomobject]@{ ComputerName = [string]$endpoint.ComputerName; SamAccountName = [string]$endpoint.SamAccountName; Role = [string]$endpoint.Role
            Status = [string]$r.Status; Valid = [bool]$validCapture; BaselinePath = [string]$r.Path; BaselineHost = [string]$r.Host
            CapturePoint = [string]$r.CapturePoint; PostGpo = [bool]$r.PostGpo; Errors = @(if ($r.Error) { [string]$r.Error } else { @($r.Errors) }) }
        [void]$endpoints.Add($row)
        if (-not $validCapture) {
            $reason = if ($r.Valid -and -not $r.PostGpo -and -not $freshEnrollment -and -not $manualEnrollment -and -not $priorDeployment) { 'newly scoped endpoint requires a validated Manual baseline because its role audit GPO already existed' } else { @($row.Errors) -join '; ' }
            [void]$captureFailures.Add("$($endpoint.ComputerName) ($($endpoint.Role)): $reason")
        }
    }
    $endpointFile = Join-Path $BackupPath 'AuditEndpointBaselines.json'
    $writeEndpointInventory = {
        param([bool]$RollbackReady, [string]$PreparationStatus)
        $inventory = [pscustomobject]@{ SchemaVersion = 1; CapturedUtc = [datetime]::UtcNow.ToString('o'); PreparationStatus = $PreparationStatus; RollbackReady = $RollbackReady; Endpoints = @($endpoints) }
        $inventory | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $endpointFile -Encoding UTF8 -ErrorAction Stop
        (Get-FileHash -LiteralPath $endpointFile -Algorithm SHA256 -ErrorAction Stop).Hash | Set-Content -LiteralPath "$endpointFile.sha256" -Encoding ASCII -ErrorAction Stop
    }
    if ($captureFailures.Count -gt 0) {
        & $writeEndpointInventory $false 'Failed'
        throw "Endpoint baseline preparation failed; backup is not rollback-ready and no audit policy changes were made. $($captureFailures -join '; ')"
    }
    & $writeEndpointInventory $false 'CapturesValidated'
    $null = Write-CcdcAuditRollbackManifest -Path $BackupPath -PreState $preState -Targets $targets -Phase 'Planned' -Endpoints @($endpoints)
    & $writeEndpointInventory $true 'Ready'
    return [pscustomobject]@{ Endpoints = @($endpoints); RollbackManifest = (Join-Path $BackupPath $script:CcdcAuditRollbackManifestName) }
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
    param([string]$DraftPath, [hashtable]$DeploymentParameter = @{}, [string]$RollbackPath)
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
    # Pre-existence capture (read only) before the first Import-GPO or filter creation; persisted next to the GPO backup.
    $names = @{ DC = [string]$source.Policies['DC'].Name; Server = [string]$source.Policies['Server'].Name }
    $manifestFile = $null; $originalManifest = $null
    if ($RollbackPath) {
        if (-not (Test-Path -LiteralPath $RollbackPath -PathType Container)) { throw "Rollback path '$RollbackPath' does not exist; run Backup-DomainGpos first and pass its folder." }
        $existingManifest = Join-Path $RollbackPath $script:CcdcAuditRollbackManifestName
        if (Test-Path -LiteralPath $existingManifest) {
            $hashProblem = Test-CcdcFileHashSidecar -File $existingManifest
            if ($hashProblem) { throw "Existing rollback manifest is not trusted: $hashProblem" }
            $originalManifest = Read-CcdcJsonFile -File $existingManifest
            if ([string]$originalManifest.Phase -ne 'Planned') { throw "A rollback manifest already exists in '$RollbackPath'. It holds the original pre-run state and is never overwritten; run Backup-DomainGpos again for a new backup folder." }
            if (@($originalManifest.Endpoints | Where-Object { -not $_.Valid }).Count -gt 0 -or @($originalManifest.Endpoints).Count -eq 0) {
                throw 'Existing rollback manifest does not contain a complete prepared endpoint baseline set.'
            }
            $preState = [pscustomobject]@{ Policies = @($originalManifest.Policies); WmiFilter = $originalManifest.WmiFilter }
            $targets = @{ DC = [string]$originalManifest.Targets.DC; Server = [string]$originalManifest.Targets.Server }
        } else {
            $preState = Get-CcdcAuditGpoPreState -Names $names -Targets $targets
        }
    }
    if ($RollbackPath -and -not $originalManifest) { $manifestFile = Write-CcdcAuditRollbackManifest -Path $RollbackPath -PreState $preState -Targets $targets -Phase 'Planned' }
    elseif ($RollbackPath) { $manifestFile = $existingManifest }
    $result = [pscustomobject]@{ Policies = @(); WmiFilterId = $null; Pending = @(); PreState = $preState; RollbackManifest = $manifestFile }
    $policies = New-Object System.Collections.ArrayList
    $pending = @{}
    foreach ($key in 'DC', 'Server') {
        $name = $source.Policies[$key].Name
        $gpo = Import-CcdcGpo -Name $name -BackupRoot $source.Root
        Test-CcdcAuditGpoImported -Gpo $gpo -Expected $expected[$key]
        if ($key -eq 'Server') { $result.WmiFilterId = Set-CcdcAuditGpoWmiFilter -GpoName $gpo.DisplayName }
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
    if ($manifestFile) {
        $applied = [pscustomobject]@{ WmiFilterId = $result.WmiFilterId; Policies = @($result.Policies | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Id = ([string]$_.Id).Trim('{', '}'); LinkedTo = $_.LinkedTo } }) }
        $null = Write-CcdcAuditRollbackManifest -Path $RollbackPath -PreState $preState -Targets $targets -Phase 'Applied' -Applied $applied -Original $originalManifest
    }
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
        # Folder returned by Backup-DomainGpos. When given, the pre-run existence state is saved there (AuditGpoRollback.json) before any change.
        [string]$RollbackPath,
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
        $holder.Result = Invoke-CcdcAdvancedAuditGpoLink -DraftPath $DraftPath -DeploymentParameter $supplied -RollbackPath $RollbackPath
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

function Test-CcdcAuditPreparationReady {
    # Returns $null when endpoint preparation is RollbackReady, otherwise the reason it is not. Read only.
    [CmdletBinding()]
    param([string]$BackupPath, $Preparation)
    if (-not $Preparation) { return 'endpoint preparation returned no result' }
    $endpoints = @($Preparation.Endpoints)
    if ($endpoints.Count -eq 0) { return 'endpoint preparation captured no endpoints' }
    if (@($endpoints | Where-Object { -not $_.Valid }).Count -gt 0) { return 'at least one endpoint baseline is not valid' }
    $manifest = Join-Path $BackupPath $script:CcdcAuditRollbackManifestName
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { return "the rollback manifest '$manifest' was not written" }
    $inventory = Join-Path $BackupPath 'AuditEndpointBaselines.json'
    $problem = Test-CcdcFileHashSidecar -File $inventory
    if ($problem) { return "endpoint baseline inventory is not trusted: $problem" }
    try { $doc = Read-CcdcJsonFile -File $inventory } catch { return "endpoint baseline inventory is unreadable: $($_.Exception.Message)" }
    if (-not $doc.RollbackReady -or [string]$doc.PreparationStatus -ne 'Ready') { return "endpoint baseline inventory is '$($doc.PreparationStatus)' and not RollbackReady" }
    return $null
}

function Invoke-CcdcDomainAuditDeployment {
    # Safe early-audit stage of Invoke-DomainHardening. Order: pre-flight validation (read only) -> legacy migration -> link.
    # Callers have already run Backup-DomainGpos and endpoint preparation. Every failure is reported and, once migration has
    # started, the policy side is rolled back from the saved transaction state (legacy links restored, new GPOs removed).
    # Returns @{ Status; Applied; RolledBack; Errors; Link }. Never throws.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        $Preparation,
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
    $r = [pscustomobject]@{ Status = 'NotRun'; Applied = $false; RolledBack = $false; Errors = @(); Link = $null }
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

    $notReady = Test-CcdcAuditPreparationReady -BackupPath $BackupPath -Preparation $Preparation
    if ($notReady) {
        & $fail 'SkippedNotReady' "skipped; legacy audit links were not touched because the backup is not rollback-ready ($notReady)."
        return $r
    }
    try { $null = Link-DomainAdvancedAuditGpos -ValidateOnly @inputs -State $State }
    catch {
        & $fail 'SkippedInvalidSource' "skipped before any change; the audit backup source or deployment parameters are invalid: $($_.Exception.Message)"
        return $r
    }

    $holder = @{}
    $migrationProblem = $null
    Invoke-HardeningOperation -State $State -OperationName 'Migrate Legacy Domain Audit GPO' -ScriptBlock {
        $holder.Migration = Invoke-DomainAuditGpoMigration -BackupPath $BackupPath -State $State
    }
    $m = $holder.Migration
    if (-not $m) { $migrationProblem = 'legacy migration failed or returned no result' }
    elseif (-not $m.Success) { $migrationProblem = "legacy migration reported failure (action '$($m.Action)')" }
    $linkProblem = $null
    if (-not $migrationProblem) {
        $linkResult = Link-DomainAdvancedAuditGpos -RollbackPath $BackupPath @inputs -State $State
        $r.Link = $linkResult
        $keys = @(@($linkResult.Policies) | ForEach-Object { [string]$_.Key })
        if (-not $linkResult) { $linkProblem = 'import/link failed or returned no result' }
        elseif ($keys -notcontains 'DC' -or $keys -notcontains 'Server') { $linkProblem = "import/link result is incomplete (policies: $($keys -join ', '))" }
    }
    $problem = if ($migrationProblem) { $migrationProblem } else { $linkProblem }
    if (-not $problem) {
        $r.Status = 'Applied'; $r.Applied = $true
        return $r
    }

    & $fail $(if ($migrationProblem) { 'MigrationFailed' } else { 'LinkFailed' }) "$problem; restoring the legacy audit links and removing anything this run created."
    try {
        $rb = Restore-DomainAuditGpos -BackupPath $BackupPath -PolicyOnly -State $State
        if ($rb -and $rb.Success) {
            $r.RolledBack = $true
            Write-Status -Level Info 'Policy-side rollback complete. If endpoints already processed the new policy, run Restore-DomainAuditGpos without -PolicyOnly to restore endpoint baselines.' -State $State
        } else {
            & $fail $r.Status "policy-side rollback did not complete cleanly: $(@($rb.Errors) -join '; '). Run Restore-DomainAuditGpos -BackupPath '$BackupPath' manually."
        }
    } catch {
        & $fail $r.Status "policy-side rollback failed: $($_.Exception.Message). Run Restore-DomainAuditGpos -BackupPath '$BackupPath' manually."
    }
    return $r
}
