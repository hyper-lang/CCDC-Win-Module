# Generated local policy bundle: model, archive writer, and the stale/altered
# check. Internal (not exported). Everything here is derived from catalog data
# through the Render-LocalPolicy.ps1 serializers; nothing is hand-authored.
#
# Layout of the archive (forward-slash names, sorted ordinally):
#   manifest.json                      IDs, gates, applicability, provenance, SHA-256 of every file
#   README.md                          index of sections, apply semantics, no-Restore statement
#   sections/<SectionId>/SECTION.md    per-section doc (purpose, settings, rationale, precedence, verification)
#   sections/<SectionId>/registry.txt  LGPO /t text for the section's RegistryPolicy entries
#   sections/<SectionId>/security.inf  LGPO /s template for the section's SecurityTemplate entries
#
# The per-section payloads are the import source. The catalog is rendered at
# BUILD time (tools/Build-LocalPolicyBundle.ps1); at run time
# Import-LocalPolicy -Bundle assembles one registry payload and one security
# template per channel from the selected sections' files (entries the
# selection dropped, e.g. for OS support, are left out) and imports each once.
# A bundle is only accepted (Assert-LocalBundleCurrent) when it is byte-identical
# to what the catalog renders now. -RenderFromCatalog is the on-box render
# fallback. No LGPO binary is ever part of a bundle.
#
# Output is deterministic: no timestamps, canonical JSON, LF text docs, fixed
# zip entry times and stored (uncompressed) entries, so the same catalog gives
# the same archive bytes on PowerShell 5.1 and 7.

$script:LocalBundleFormat = 'local-policy-bundle'
$script:LocalBundleVersion = 1
$script:LocalBundleMaxEntryBytes = 8MB
$script:LocalBundleMaxEntries = 2000

# Ordinal ordering so Linux (ICU) and Windows give identical bundle bytes.
function Sort-LocalBundleOrdinal {
    param([object[]]$Items, [scriptblock]$Key = { [string]$_ })
    $sorted = New-Object 'System.Collections.Generic.SortedDictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($item in @($Items)) {
        if ($null -eq $item) { continue }
        $k = [string](@($item | ForEach-Object $Key)[0])
        if ($sorted.ContainsKey($k)) { throw "Bundle: duplicate sort key '$k'." }
        $sorted.Add($k, $item)
    }
    return @($sorted.Values)
}

function Get-LocalBundleMember {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-LocalBundleSha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-LocalBundleUtf8Bytes {
    param([string]$Text)
    return ,([Text.UTF8Encoding]::new($false).GetBytes($Text))
}

# Catalog provenance hash: text normalized (no BOM, LF endings) so a CRLF
# checkout of the same catalog is not reported as stale.
function Get-LocalBundleCatalogFileHash {
    param([string]$Path)
    $text = [Text.UTF8Encoding]::new($false).GetString([IO.File]::ReadAllBytes($Path))
    $text = $text.TrimStart([char]0xFEFF) -replace "`r`n", "`n"
    return (Get-LocalBundleSha256 -Bytes (Get-LocalBundleUtf8Bytes -Text $text))
}

function ConvertTo-LocalBundleJsonString {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '"') { [void]$sb.Append('\"') }
        elseif ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($code -lt 32 -or $code -gt 126) { [void]$sb.Append('\u' + $code.ToString('x4')) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Canonical JSON: ordered dictionaries, arrays, strings, integers, booleans,
# null. Identical bytes on PowerShell 5.1 and 7 (ConvertTo-Json is not).
function ConvertTo-LocalBundleJson {
    param($Value, [int]$Level = 0)
    $pad = '  ' * ($Level + 1)
    $padEnd = '  ' * $Level
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [int] -or $Value -is [long]) { return ([long]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string]) { return (ConvertTo-LocalBundleJsonString -Text $Value) }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if ($keys.Count -eq 0) { return '{}' }
        $parts = foreach ($k in $keys) { $pad + (ConvertTo-LocalBundleJsonString -Text ([string]$k)) + ': ' + (ConvertTo-LocalBundleJson -Value $Value[$k] -Level ($Level + 1)) }
        return "{`n" + ($parts -join ",`n") + "`n" + $padEnd + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return '[]' }
        $parts = foreach ($i in $items) { $pad + (ConvertTo-LocalBundleJson -Value $i -Level ($Level + 1)) }
        return "[`n" + ($parts -join ",`n") + "`n" + $padEnd + ']'
    }
    throw "ConvertTo-LocalBundleJson: unsupported value type $($Value.GetType().FullName)."
}

function Format-LocalBundleInline {
    param($Value)
    if ($null -eq $Value) { return '' }
    $text = if ($Value -is [string]) { $Value } elseif ($Value -is [System.Collections.IEnumerable]) { (@($Value) | ForEach-Object { [string]$_ }) -join '; ' } else { [string]$Value }
    return (($text -replace '\s*[\r\n]+\s*', ' ').Trim())
}

function Get-LocalBundleOsKeys {
    param($Entry)
    $support = Get-LocalBundleMember $Entry 'OsSupport'
    if ($null -eq $support) { return @() }
    $names = if ($support -is [System.Collections.IDictionary]) { @($support.Keys) } else { @($support.PSObject.Properties | ForEach-Object Name) }
    return @(Sort-LocalBundleOrdinal -Items @($names | ForEach-Object { [string]$_ }))
}

function Get-LocalBundleApplyBasis {
    param([string]$Gate, $DefaultEnabled)
    if ($Gate -ceq 'None') { if ($DefaultEnabled -eq $true) { return 'Default' } else { return 'NotDefault' } }
    if ($Gate -cmatch '^OptIn:(.+)$') { return "OptIn:$($Matches[1])" }
    return "AccessChannel:$Gate"
}

function ConvertTo-LocalBundleEntryTarget {
    param($Entry)
    $channel = [string](Get-LocalBundleMember $Entry 'Channel')
    if ($channel -ceq 'SecurityTemplate') { return ([string](Get-LocalBundleMember $Entry 'TemplateSection') + ' / ' + [string](Get-LocalBundleMember $Entry 'TemplateKey')) }
    $name = [string](Get-LocalBundleMember $Entry 'ValueName')
    return ([string](Get-LocalBundleMember $Entry 'Key') + $(if ($name) { ' : ' + $name } else { '' }))
}

function ConvertTo-LocalBundleSectionDoc {
    param($Section, [bool]$Fixture)
    $id = [string]$Section.Id
    $gate = [string]$Section.Gate
    $basis = Get-LocalBundleApplyBasis -Gate $gate -DefaultEnabled $Section.DefaultEnabled
    $sb = New-Object System.Text.StringBuilder
    $nl = "`n"
    [void]$sb.Append("# $id$nl$nl")
    if ($Fixture) { [void]$sb.Append("> FIXTURE: machinery test section. Not approved policy; applied only with -AllowFixtureSections.$nl$nl") }
    [void]$sb.Append("**Name:** $(Format-LocalBundleInline $Section.DisplayName)$nl$nl")
    if ($Section.Description) { [void]$sb.Append("$(Format-LocalBundleInline $Section.Description)$nl$nl") }
    [void]$sb.Append("## Purpose$nl$nl$(Format-LocalBundleInline $Section.Purpose)$nl$nl")
    [void]$sb.Append("## Apply semantics$nl$nl")
    [void]$sb.Append("- Gate: $gate (default enabled: $(([string]$Section.DefaultEnabled).ToLowerInvariant()))$nl")
    [void]$sb.Append("- Selected when: $basis$nl")
    [void]$sb.Append("- Channels: $(Format-LocalBundleInline $Section.Channels)$nl")
    [void]$sb.Append("- $(Format-LocalBundleInline $Section.ApplySemantics)$nl$nl")
    [void]$sb.Append("## Precedence$nl$nl")
    [void]$sb.Append("- Domain counterpart: $(Format-LocalBundleInline $Section.DomainCounterpart)$nl")
    [void]$sb.Append("- On a domain member a domain GPO wins over local policy; see each setting below.$nl$nl")
    [void]$sb.Append("## Settings$nl$nl")
    $entries = @(Sort-LocalBundleOrdinal -Items @($Section.Entries) -Key { [string]$_.Id })
    if ($entries.Count -eq 0) { [void]$sb.Append("This section has no policy entries (it is applied by a direct mechanism).$nl$nl") }
    foreach ($e in $entries) {
        $reboot = Get-LocalBundleMember $e 'RequiresReboot'; $risk = Get-LocalBundleMember $e 'BreakageRisk'
        $prec = Get-LocalBundleMember $e 'DomainPrecedence'; $ev = Get-LocalBundleMember $e 'Evidence'; $rb = Get-LocalBundleMember $e 'Readback'
        [void]$sb.Append("### $([string]$e.Id)$nl$nl")
        [void]$sb.Append("- Channel: $([string]$e.Channel)$nl")
        [void]$sb.Append("- Target: $(Format-LocalBundleInline (ConvertTo-LocalBundleEntryTarget -Entry $e))$nl")
        if ($null -ne (Get-LocalBundleMember $e 'Type')) { [void]$sb.Append("- Value: $(Format-LocalBundleInline (Get-LocalBundleMember $e 'Type')) = $(Format-LocalBundleInline (Get-LocalBundleMember $e 'Data'))$nl") }
        elseif ($null -ne (Get-LocalBundleMember $e 'TemplateValue')) { [void]$sb.Append("- Value: $(Format-LocalBundleInline (Get-LocalBundleMember $e 'TemplateValue'))$nl") }
        [void]$sb.Append("- Effect: $(Format-LocalBundleInline (Get-LocalBundleMember $e 'Effect'))$nl")
        [void]$sb.Append("- Safety rationale: $(Format-LocalBundleInline (Get-LocalBundleMember $e 'SafetyRationale'))$nl")
        [void]$sb.Append("- Breakage risk: $(Format-LocalBundleInline (Get-LocalBundleMember $risk 'Level')) - $(Format-LocalBundleInline (Get-LocalBundleMember $risk 'Text'))$nl")
        [void]$sb.Append("- Requires reboot: $(Format-LocalBundleInline (Get-LocalBundleMember $reboot 'Value')) $(Format-LocalBundleInline (Get-LocalBundleMember $reboot 'Note'))$nl")
        $os = foreach ($k in (Get-LocalBundleOsKeys -Entry $e)) { $cell = Get-LocalBundleMember (Get-LocalBundleMember $e 'OsSupport') $k; "$k=$(Format-LocalBundleInline (Get-LocalBundleMember $cell 'Status'))" }
        [void]$sb.Append("- OS support: $(@($os) -join ', ')$nl")
        [void]$sb.Append("- Domain precedence: overlaps $(Format-LocalBundleInline (Get-LocalBundleMember $prec 'Overlaps')); $(Format-LocalBundleInline (Get-LocalBundleMember $prec 'Interaction'))$nl")
        [void]$sb.Append("- Evidence: $(Format-LocalBundleInline (Get-LocalBundleMember $ev 'Status')) $(Format-LocalBundleInline (Get-LocalBundleMember $ev 'Reference'))$nl")
        [void]$sb.Append("- Readback: $(Format-LocalBundleInline (Get-LocalBundleMember $rb 'Method')), expected $(Format-LocalBundleInline (Get-LocalBundleMember $rb 'Expected'))$nl$nl")
    }
    [void]$sb.Append("## Verification$nl$nl$(Format-LocalBundleInline $Section.Verification)$nl$nl")
    [void]$sb.Append("## Backup and revert$nl$nl")
    [void]$sb.Append("- Backup keys: $(Format-LocalBundleInline $Section.BackupKeys)$nl")
    [void]$sb.Append("- No automatic restore exists. Revert this section by hand from the one-shot pre-run backup (Restore-LocalHardeningSection -Section $id).$nl")
    return $sb.ToString()
}

function ConvertTo-LocalBundleReadme {
    param([object[]]$Rows)
    $nl = "`n"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("# Local policy bundle$nl$nl")
    [void]$sb.Append("Generated from the local catalog by tools/Build-LocalPolicyBundle.ps1. Never hand-edit: the runner rejects a bundle that differs from catalog-derived output.$nl$nl")
    [void]$sb.Append("- Per-section payloads are the import source: the catalog is rendered at build time, and at run time the selected sections' payloads are assembled from this bundle and imported once per channel (LGPO /t registry policy, LGPO /s security template). -RenderFromCatalog is the dev fallback that renders on the host instead.$nl")
    [void]$sb.Append("- Section selection follows the catalog gates: default sections apply, OptIn:<Switch> sections need -OptIn, access-channel sections need -AccessRestriction.$nl")
    [void]$sb.Append("- On a domain member the domain GPO takes precedence over local policy.$nl")
    [void]$sb.Append("- There is no automatic Restore. Revert a section by hand from the one-shot pre-run backup.$nl")
    [void]$sb.Append("- Auditing and ASR are held; no LGPO binary is included.$nl$nl")
    [void]$sb.Append("| Section | Fixture | Gate | Default | Channels | Entries |$nl|---|---|---|---|---|---|$nl")
    foreach ($r in $Rows) {
        [void]$sb.Append("| $($r.Id) | $(([string]$r.Fixture).ToLowerInvariant()) | $($r.Gate) | $(([string]$r.DefaultEnabled).ToLowerInvariant()) | $((@($r.Channels)) -join ', ') | $($r.EntryCount) |$nl")
    }
    return $sb.ToString()
}

# Builds the whole bundle in memory: Files = ordered { Path, Bytes } and Manifest.
function New-LocalBundleModel {
    [CmdletBinding()]
    param([string]$CatalogPath)

    $catalog = Resolve-LocalCatalogPath -CatalogPath $CatalogPath
    $sections = @(Assert-LocalCatalogReady -CatalogPath $catalog)
    $files = New-Object System.Collections.Generic.List[object]
    $manifestSections = @()
    $readmeRows = @()
    foreach ($s in @(Sort-LocalBundleOrdinal -Items $sections -Key { [string]$_.Id })) {
        $id = [string]$s.Id
        if ($id -cnotmatch '^[A-Za-z][A-Za-z0-9]*$') { throw "Bundle: section Id '$id' is not a safe path component." }
        $fixture = [bool](Test-LocalSectionIsFixture -Section $s -CatalogPath $catalog)
        $selection = [pscustomobject]@{ Selected = @([pscustomobject]@{ SectionId = $id; Channels = @($s.Channels); Entries = @($s.Entries) }) }
        $sectionFiles = @()
        $add = {
            param([string]$Path, [string]$Kind, [byte[]]$Bytes)
            $files.Add([pscustomobject]@{ Path = $Path; Bytes = $Bytes })
            [ordered]@{ path = $Path; kind = $Kind; length = $Bytes.Length; sha256 = (Get-LocalBundleSha256 -Bytes $Bytes) }
        }
        $sectionFiles += & $add "sections/$id/SECTION.md" 'doc' (Get-LocalBundleUtf8Bytes -Text (ConvertTo-LocalBundleSectionDoc -Section $s -Fixture $fixture))
        $reg = ConvertTo-LgpoRegistryText -Selection $selection
        if ($reg) { $sectionFiles += & $add "sections/$id/registry.txt" 'RegistryPolicy' ([byte[]](ConvertTo-LocalPolicyPayloadBytes -Text $reg -Format Registry)) }
        $sec = ConvertTo-LgpoSecurityTemplateText -Selection $selection
        if ($sec) { $sectionFiles += & $add "sections/$id/security.inf" 'SecurityTemplate' ([byte[]](ConvertTo-LocalPolicyPayloadBytes -Text $sec -Format SecurityTemplate)) }

        $gate = [string]$s.Gate
        $entryRows = @()
        foreach ($e in @(Sort-LocalBundleOrdinal -Items @($s.Entries) -Key { [string]$_.Id })) {
            $os = [ordered]@{}
            foreach ($k in (Get-LocalBundleOsKeys -Entry $e)) {
                $cell = Get-LocalBundleMember (Get-LocalBundleMember $e 'OsSupport') $k
                $row = [ordered]@{ status = [string](Get-LocalBundleMember $cell 'Status') }
                foreach ($b in 'MinBuild', 'MaxBuild') { $v = Get-LocalBundleMember $cell $b; if ($null -ne $v) { $row[$b.ToLowerInvariant()] = [long]$v } }
                $os[$k] = $row
            }
            $entryRows += [ordered]@{
                id = [string]$e.Id; channel = [string]$e.Channel; target = (Format-LocalBundleInline (ConvertTo-LocalBundleEntryTarget -Entry $e))
                readback = [string](Get-LocalBundleMember (Get-LocalBundleMember $e 'Readback') 'Method'); osSupport = $os
            }
        }
        $manifestSections += [ordered]@{
            id = $id; displayName = [string]$s.DisplayName; fixture = $fixture; gate = $gate
            defaultEnabled = [bool]$s.DefaultEnabled; appliesWhen = (Get-LocalBundleApplyBasis -Gate $gate -DefaultEnabled $s.DefaultEnabled)
            channels = [string[]]@($s.Channels); domainCounterpart = [string[]]@($s.DomainCounterpart)
            entries = $entryRows; files = $sectionFiles
        }
        $readmeRows += [pscustomobject]@{ Id = $id; Fixture = $fixture; Gate = $gate; DefaultEnabled = [bool]$s.DefaultEnabled; Channels = @($s.Channels); EntryCount = @($s.Entries).Count }
    }

    $readmeBytes = Get-LocalBundleUtf8Bytes -Text (ConvertTo-LocalBundleReadme -Rows $readmeRows)
    $files.Add([pscustomobject]@{ Path = 'README.md'; Bytes = $readmeBytes })

    $catalogFiles = @()
    foreach ($f in @(Sort-LocalBundleOrdinal -Items @(Get-LocalCatalogFile -CatalogPath $catalog) -Key { $_.Name })) { $catalogFiles += [ordered]@{ name = $f.Name; sha256 = (Get-LocalBundleCatalogFileHash -Path $f.FullName) } }
    $catalogSha = Get-LocalBundleSha256 -Bytes (Get-LocalBundleUtf8Bytes -Text ((@($catalogFiles | ForEach-Object { "$($_.name):$($_.sha256)" })) -join "`n"))
    $manifest = [ordered]@{
        format = $script:LocalBundleFormat
        version = $script:LocalBundleVersion
        generator = 'tools/Build-LocalPolicyBundle.ps1'
        provenance = [ordered]@{ source = 'WindowsHardening/Data/LocalCatalog'; catalogSha256 = $catalogSha; catalogFiles = $catalogFiles }
        channels = [string[]]@('RegistryPolicy', 'SecurityTemplate')
        held = [string[]]@('AuditPolicy', 'ASR')
        excludes = [string[]]@('LGPO binaries')
        sections = $manifestSections
        readme = [ordered]@{ path = 'README.md'; length = $readmeBytes.Length; sha256 = (Get-LocalBundleSha256 -Bytes $readmeBytes) }
    }
    $files.Add([pscustomobject]@{ Path = 'manifest.json'; Bytes = (Get-LocalBundleUtf8Bytes -Text ((ConvertTo-LocalBundleJson -Value $manifest) + "`n")) })

    $sorted = @(Sort-LocalBundleOrdinal -Items $files.ToArray() -Key { $_.Path })
    foreach ($f in $sorted) {
        if ($f.Path -match '(?i)\.(exe|dll|msi|sys|bat|cmd|ps1)$|lgpo') { throw "Bundle: refusing to include '$($f.Path)' (binaries and LGPO are never bundled)." }
    }
    return [pscustomobject]@{ Files = $sorted; Manifest = $manifest; CatalogPath = $catalog }
}

function Write-LocalBundleArchive {
    param($Model, [string]$OutputPath)
    Add-Type -AssemblyName System.IO.Compression
    $tmp = $OutputPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($f in $Model.Files) {
                $entry = $zip.CreateEntry($f.Path, [System.IO.Compression.CompressionLevel]::NoCompression)
                $entry.LastWriteTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
                $out = $entry.Open()
                try { $out.Write($f.Bytes, 0, $f.Bytes.Length) } finally { $out.Dispose() }
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
    Move-Item -LiteralPath $tmp -Destination $OutputPath -Force
}

function New-LocalPolicyBundle {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$OutputPath, [string]$CatalogPath)
    $model = New-LocalBundleModel -CatalogPath $CatalogPath
    $dir = Split-Path -Parent ([IO.Path]::GetFullPath($OutputPath))
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "Bundle output folder '$dir' does not exist." }
    Write-LocalBundleArchive -Model $model -OutputPath $OutputPath
    return [pscustomobject]@{ Path = $OutputPath; Sha256 = (Get-LocalBundleSha256 -Bytes ([IO.File]::ReadAllBytes($OutputPath))); FileCount = @($model.Files).Count; Manifest = $model.Manifest }
}

# Reads an archive into path -> bytes. Rejects anything that is not a plain
# flat file entry set within size limits; never extracts to disk.
function Read-LocalBundleArchive {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Policy bundle '$Path' does not exist." }
    Add-Type -AssemblyName System.IO.Compression
    $result = @{}
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        try { $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Read, $false) }
        catch { throw "Policy bundle '$Path' is not a readable zip archive: $($_.Exception.Message)" }
        try {
            if ($zip.Entries.Count -gt $script:LocalBundleMaxEntries) { throw "Policy bundle has too many entries ($($zip.Entries.Count))." }
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName
                if ($name -match '(^/)|(\\)|(^|/)\.\.(/|$)|:|/$|^$') { throw "Policy bundle entry name '$name' is not an allowed relative file path." }
                if ($result.ContainsKey($name.ToLowerInvariant())) { throw "Policy bundle has a duplicate entry '$name'." }
                if ($entry.Length -gt $script:LocalBundleMaxEntryBytes) { throw "Policy bundle entry '$name' is too large ($($entry.Length) bytes)." }
                $in = $entry.Open(); $ms = New-Object IO.MemoryStream
                try { $in.CopyTo($ms) } finally { $in.Dispose() }
                $result[$name.ToLowerInvariant()] = [pscustomobject]@{ Name = $name; Bytes = $ms.ToArray() }
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
    return $result
}

# Throws unless the bundle is exactly what the catalog renders now. The
# message says whether it was altered (content differs from its own manifest),
# stale (catalog changed since it was built) or otherwise not catalog-derived.
function Assert-LocalBundleCurrent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BundlePath, [string]$CatalogPath)

    $archive = Read-LocalBundleArchive -Path $BundlePath
    $archiveBytes = [IO.File]::ReadAllBytes($BundlePath)
    $manifestItem = $archive['manifest.json']
    if (-not $manifestItem) { throw "Policy bundle rejected: '$BundlePath' has no manifest.json." }
    try { $parsed = [Text.UTF8Encoding]::new($false).GetString($manifestItem.Bytes) | ConvertFrom-Json }
    catch { throw "Policy bundle rejected (altered): manifest.json is not valid JSON." }
    if ($parsed.format -cne $script:LocalBundleFormat -or $parsed.version -ne $script:LocalBundleVersion) { throw "Policy bundle rejected: unsupported format '$($parsed.format)' version '$($parsed.version)'." }

    $declared = @{}
    foreach ($s in @($parsed.sections)) { foreach ($f in @($s.files)) { $declared[[string]$f.path] = [string]$f.sha256 } }
    if ($parsed.readme) { $declared[[string]$parsed.readme.path] = [string]$parsed.readme.sha256 }
    foreach ($path in $declared.Keys) {
        $item = $archive[$path.ToLowerInvariant()]
        if (-not $item -or $item.Name -cne $path) { throw "Policy bundle rejected (altered): declared file '$path' is missing." }
        if ((Get-LocalBundleSha256 -Bytes $item.Bytes) -cne $declared[$path]) { throw "Policy bundle rejected (altered): '$path' does not match its manifest SHA-256." }
    }
    foreach ($item in $archive.Values) {
        if ($item.Name -ceq 'manifest.json') { continue }
        if (-not $declared.ContainsKey($item.Name)) { throw "Policy bundle rejected (altered): unexpected file '$($item.Name)' (binaries and undeclared files are not allowed)." }
    }

    $expected = New-LocalBundleModel -CatalogPath $CatalogPath
    if ([string]$parsed.provenance.catalogSha256 -cne [string]$expected.Manifest.provenance.catalogSha256) {
        throw "Policy bundle rejected (stale): it was built from a different catalog than '$($expected.CatalogPath)'. Rebuild it with tools/Build-LocalPolicyBundle.ps1."
    }
    $expectedNames = @($expected.Files | ForEach-Object { $_.Path })
    $actualNames = @(Sort-LocalBundleOrdinal -Items @($archive.Values | ForEach-Object { $_.Name }))
    if (($expectedNames -join '|') -cne ($actualNames -join '|')) { throw 'Policy bundle rejected: its file set does not match catalog-derived output. Rebuild it with tools/Build-LocalPolicyBundle.ps1.' }
    foreach ($f in $expected.Files) {
        $got = $archive[$f.Path.ToLowerInvariant()].Bytes
        if ((Get-LocalBundleSha256 -Bytes $got) -cne (Get-LocalBundleSha256 -Bytes $f.Bytes)) {
            throw "Policy bundle rejected: '$($f.Path)' differs from catalog-derived output. Rebuild it with tools/Build-LocalPolicyBundle.ps1."
        }
    }
    return [pscustomobject]@{
        Path = $BundlePath
        Sha256 = (Get-LocalBundleSha256 -Bytes $archiveBytes)
        CatalogSha256 = [string]$parsed.provenance.catalogSha256
        SectionIds = [string[]]@($parsed.sections | ForEach-Object { [string]$_.id })
        FileCount = @($expected.Files).Count
        # Verified archive bytes (lower-cased path -> Name/Bytes): the import reads these, never the file again.
        Archive = $archive
    }
}

# The selection must only name sections the verified bundle describes.
function Assert-LocalBundleCoversSelection {
    param([Parameter(Mandatory = $true)]$Bundle, [Parameter(Mandatory = $true)]$Selection)
    foreach ($id in @($Selection.SelectedIds)) {
        if (@($Bundle.SectionIds) -cnotcontains [string]$id) { throw "Policy bundle rejected: selected section '$id' is not in the bundle." }
    }
}


# ---- import-from-bundle assembly (used by Import-LocalPolicy -Bundle) ----
# The bundle was verified by Assert-LocalBundleCurrent; these helpers only read its
# verified bytes. A section file holds EVERY entry of its section, but the selection
# may have dropped entries (OS support, -SkipChannel), so blocks/rows are kept only
# when they match a selected entry's target. Payload text is never re-rendered.

function Assert-LocalBundleVerified {
    param($Bundle)
    if ($null -eq $Bundle -or -not $Bundle.PSObject.Properties['Sha256'] -or -not [string]$Bundle.Sha256 -or -not $Bundle.PSObject.Properties['Archive'] -or $null -eq $Bundle.Archive) {
        throw 'Import-LocalPolicy: -Bundle must be the verified result of Assert-LocalBundleCurrent (missing SHA-256 or archive); an unverified bundle is never imported.'
    }
}

function Get-LocalBundleSectionFile {
    param($Bundle, [string]$SectionId, [string]$FileName)
    $item = $Bundle.Archive[("sections/$SectionId/$FileName").ToLowerInvariant()]
    if ($item) { return $item.Bytes }
    return $null
}

# Concatenates the selected sections' registry.txt blocks (selection order), keeping only selected entries.
function Get-LocalBundleRegistryText {
    param([Parameter(Mandatory = $true)]$Bundle, [Parameter(Mandatory = $true)]$Selection)
    $sb = New-Object System.Text.StringBuilder
    foreach ($sel in @($Selection.Selected)) {
        $wanted = @{}
        foreach ($e in @($sel.Entries | Where-Object { $_ -and [string]$_.Channel -ceq 'RegistryPolicy' })) {
            $wanted[(([string]$e.Key).Substring(5).TrimEnd('\') + '|' + [string]$e.ValueName).ToLowerInvariant()] = [string]$e.Id
        }
        if ($wanted.Count -eq 0) { continue }
        $bytes = Get-LocalBundleSectionFile -Bundle $Bundle -SectionId ([string]$sel.SectionId) -FileName 'registry.txt'
        if ($null -eq $bytes) { throw "Import-LocalPolicy: bundle has no registry.txt for selected section '$($sel.SectionId)'." }
        $lines = @([Text.UTF8Encoding]::new($false).GetString($bytes) -split "`r`n")
        if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') { $lines = @($lines[0..($lines.Count - 2)]) }
        if ($lines.Count % 5 -ne 0) { throw "Import-LocalPolicy: bundle registry.txt for '$($sel.SectionId)' is not whole LGPO blocks." }
        $found = @{}
        for ($i = 0; $i -lt $lines.Count; $i += 5) {
            if ($lines[$i] -cne 'Computer' -or $lines[$i + 4] -ne '') { throw "Import-LocalPolicy: bundle registry.txt for '$($sel.SectionId)' has a malformed block at line $($i + 1)." }
            $target = ($lines[$i + 1] + '|' + $lines[$i + 2]).ToLowerInvariant()
            if (-not $wanted.ContainsKey($target)) { continue }
            $found[$target] = $true
            [void]$sb.Append(($lines[$i..($i + 4)] -join "`r`n") + "`r`n")
        }
        foreach ($t in $wanted.Keys) { if (-not $found.ContainsKey($t)) { throw "Import-LocalPolicy: bundle registry.txt for '$($sel.SectionId)' has no block for entry '$($wanted[$t])'." } }
    }
    return $sb.ToString()
}

# Merges the selected sections' security.inf files: one header, rows grouped per template section (first-seen order).
function Get-LocalBundleSecurityTemplateText {
    param([Parameter(Mandatory = $true)]$Bundle, [Parameter(Mandatory = $true)]$Selection)
    $order = New-Object System.Collections.Generic.List[string]
    $rowsBySection = @{}
    $header = $null
    foreach ($sel in @($Selection.Selected)) {
        $wanted = @{}
        foreach ($e in @($sel.Entries | Where-Object { $_ -and [string]$_.Channel -ceq 'SecurityTemplate' })) {
            $wanted[([string]$e.TemplateSection + '|' + [string]$e.TemplateKey).ToLowerInvariant()] = [string]$e.Id
        }
        if ($wanted.Count -eq 0) { continue }
        $bytes = Get-LocalBundleSectionFile -Bundle $Bundle -SectionId ([string]$sel.SectionId) -FileName 'security.inf'
        if ($null -eq $bytes) { throw "Import-LocalPolicy: bundle has no security.inf for selected section '$($sel.SectionId)'." }
        $text = [Text.UnicodeEncoding]::new($false, $true).GetString($bytes).TrimStart([char]0xFEFF)
        $current = $null; $fileHeader = New-Object System.Collections.Generic.List[string]; $found = @{}
        foreach ($line in @($text -split "`r?`n")) {
            if ($line -eq '') { continue }
            if ($line -match '^\[(.+)\]$') {
                $current = $Matches[1]
                if ($current -cin 'Unicode', 'Version') { $fileHeader.Add($line) }
                continue
            }
            if ($null -eq $current) { throw "Import-LocalPolicy: bundle security.inf for '$($sel.SectionId)' has a row before any header." }
            if ($current -cin 'Unicode', 'Version') { $fileHeader.Add($line); continue }
            $eq = $line.IndexOf('=')
            if ($eq -lt 1) { throw "Import-LocalPolicy: bundle security.inf for '$($sel.SectionId)' has a malformed row '$line'." }
            $target = ($current + '|' + $line.Substring(0, $eq)).ToLowerInvariant()
            if (-not $wanted.ContainsKey($target)) { continue }
            $found[$target] = $true
            if (-not $rowsBySection.ContainsKey($current)) { $rowsBySection[$current] = New-Object System.Collections.Generic.List[string]; $order.Add($current) }
            $rowsBySection[$current].Add($line)
        }
        foreach ($t in $wanted.Keys) { if (-not $found.ContainsKey($t)) { throw "Import-LocalPolicy: bundle security.inf for '$($sel.SectionId)' has no row for entry '$($wanted[$t])'." } }
        if ($null -eq $header) { $header = @($fileHeader) }
        elseif ((@($fileHeader) -join '|') -cne ($header -join '|')) { throw "Import-LocalPolicy: bundle security.inf header of '$($sel.SectionId)' differs from the first section's header." }
    }
    if ($order.Count -eq 0) { return '' }
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($h in $header) { $out.Add($h) }
    foreach ($sec in $order) { $out.Add('[' + $sec + ']'); foreach ($r in $rowsBySection[$sec]) { $out.Add($r) } }
    return ($out -join "`r`n") + "`r`n"
}

# One payload (bytes) per channel from the verified bundle, or $null when the channel has no entries.
# Target conflicts are checked on the selected entries first (the validator enforces registry targets
# globally but not security-template targets across sections).
function Get-LocalBundleChannelPayload {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Bundle, [Parameter(Mandatory = $true)]$Selection, [Parameter(Mandatory = $true)][ValidateSet('RegistryPolicy', 'SecurityTemplate')][string]$Channel)
    Assert-LocalBundleVerified -Bundle $Bundle
    foreach ($id in @($Selection.SelectedIds)) {
        if (@($Bundle.SectionIds) -cnotcontains [string]$id) { throw "Import-LocalPolicy: selected section '$id' is not in the bundle." }
    }
    $rows = @(Get-LocalPolicySelectedEntries -Selection $Selection -Channel $Channel)
    if ($rows.Count -eq 0) { return $null }
    Get-LocalPolicyTargetMap -Rows $rows -Template ($Channel -ceq 'SecurityTemplate')
    if ($Channel -ceq 'RegistryPolicy') {
        $text = Get-LocalBundleRegistryText -Bundle $Bundle -Selection $Selection
        if ($text -eq '') { return $null }
        return ,([byte[]](ConvertTo-LocalPolicyPayloadBytes -Text $text -Format Registry))
    }
    $text = Get-LocalBundleSecurityTemplateText -Bundle $Bundle -Selection $Selection
    if ($text -eq '') { return $null }
    return ,([byte[]](ConvertTo-LocalPolicyPayloadBytes -Text $text -Format SecurityTemplate))
}
