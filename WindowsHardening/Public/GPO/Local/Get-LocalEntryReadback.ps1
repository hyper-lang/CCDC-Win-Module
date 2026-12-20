# Read-only per-entry readback for the local hardening path (internal, not exported).
#
# Used by Test-LocalHardening and intended for reuse by Restore-LocalHardeningSection
# (call New-LocalReadbackContext once, then Get-LocalEntryReadback per entry).
#
# Contract: nothing here writes policy, registry, services or files other than a
# uniquely named temporary folder for `secedit /export`, which is always removed.
# Nothing here downloads, imports, refreshes or repairs. Native/IO boundaries are
# separate functions (Get-LocalVerifyRegistryValue, Invoke-LocalVerifySecedit,
# Get-LocalVerifyDomainFacts) so tests can shadow them.
#
# Status values per entry:
#   Applied     every required evidence source was read and matches the catalog.
#   Mismatch    at least one source was read and does NOT match (absent counts).
#   NoEvidence  the catalog entry cannot be checked by this readback (no method,
#               no registry target, held channel, unsupported type/root).
#   Unavailable a required source exists but could not be read (access denied,
#               native error, malformed Registry.pol, LGPO not usable offline).
#   Excluded    (set by Test-LocalHardening) selection removed the entry.
# Unsupported or unreadable evidence never yields Applied.

$script:LocalVerifyRegKindNames = @{ DWord = 'REG_DWORD'; String = 'REG_SZ'; ExpandString = 'REG_EXPAND_SZ'; MultiString = 'REG_MULTI_SZ'; Binary = 'REG_BINARY'; QWord = 'REG_QWORD' }
$script:LocalVerifyPolTypeNames = @{ 1 = 'REG_SZ'; 2 = 'REG_EXPAND_SZ'; 3 = 'REG_BINARY'; 4 = 'REG_DWORD'; 7 = 'REG_MULTI_SZ'; 11 = 'REG_QWORD' }
$script:LocalVerifyLgpoTypeNames = @{ DWORD = 'REG_DWORD'; QWORD = 'REG_QWORD'; SZ = 'REG_SZ'; EXSZ = 'REG_EXPAND_SZ'; MULTISZ = 'REG_MULTI_SZ'; BINARY = 'REG_BINARY' }

# ---------------------------------------------------------------- text helpers

function ConvertTo-LocalVerifyText {
    # Canonical text of a typed value. $Data is what .NET returned (live) or
    # already-decoded data. Returns $null when the type is unsupported.
    param([string]$Type, $Data)
    switch -CaseSensitive ($Type) {
        'REG_DWORD'     { return ([long]$Data -band 4294967295L).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'REG_QWORD'     { return [BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$Data), 0).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'REG_SZ'        { return [string]$Data }
        'REG_EXPAND_SZ' { return [string]$Data }
        'REG_MULTI_SZ'  { return (@($Data) | ForEach-Object { [string]$_ }) -join ';' }
        'REG_BINARY'    { return ((@([byte[]]@($Data)) | ForEach-Object { $_.ToString('x2') }) -join '') }
        default         { return $null }
    }
}

function ConvertFrom-LocalVerifyPolRecord {
    # Decodes a Registry.pol record (RegistryPol.ps1 shape) to @{Type;Text;Error}.
    param($Record)
    $type = $script:LocalVerifyPolTypeNames[[int]$Record.Type]
    if (-not $type) { return [pscustomobject]@{ Type = "REG_UNKNOWN($($Record.Type))"; Text = $null; Error = "unsupported Registry.pol value type $($Record.Type)" } }
    $bytes = [byte[]]$Record.Data
    try {
        switch ($type) {
            'REG_DWORD' { if ($bytes.Length -ne 4) { throw "DWORD data is $($bytes.Length) bytes" }; $text = [BitConverter]::ToUInt32($bytes, 0).ToString([Globalization.CultureInfo]::InvariantCulture) }
            'REG_QWORD' { if ($bytes.Length -ne 8) { throw "QWORD data is $($bytes.Length) bytes" }; $text = [BitConverter]::ToUInt64($bytes, 0).ToString([Globalization.CultureInfo]::InvariantCulture) }
            'REG_BINARY' { $text = ConvertTo-LocalVerifyText -Type $type -Data $bytes; if ($bytes.Length -eq 0) { $text = '' } }
            'REG_MULTI_SZ' {
                $s = [Text.Encoding]::Unicode.GetString($bytes)
                $parts = @($s.Split([char]0))
                # Strings are NUL separated and the list ends with an extra NUL.
                $parts = @($parts | Where-Object { $_ -ne '' })
                $text = $parts -join ';'
            }
            default { $text = [Text.Encoding]::Unicode.GetString($bytes).TrimEnd([char]0) }
        }
        return [pscustomobject]@{ Type = $type; Text = [string]$text; Error = $null }
    } catch { return [pscustomobject]@{ Type = $type; Text = $null; Error = "malformed stored data: $($_.Exception.Message)" } }
}

function Get-LocalVerifyRelativeKey {
    param([string]$Key)
    if ($Key -match '^(?i:HKLM)\\(.+)$') { return $Matches[1].TrimEnd('\') }
    return $null
}

# ------------------------------------------------------------ native boundaries

function Get-LocalVerifyRegistryValue {
    # Exact typed read, never expands REG_EXPAND_SZ, 64-bit view. Returns
    # Status Present|Absent|Unavailable (+ Type, Data, Error).
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName)
    $sub = Get-LocalVerifyRelativeKey -Key $Key
    if ($null -eq $sub) { return [pscustomobject]@{ Status = 'Unavailable'; Type = $null; Data = $null; Error = "unsupported registry root in '$Key'" } }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey($sub, $false)
        if ($null -eq $k) { return [pscustomobject]@{ Status = 'Absent'; Type = $null; Data = $null; Error = $null } }
        $names = @($k.GetValueNames())
        if (@($names | Where-Object { $_ -ieq $ValueName }).Count -eq 0) { return [pscustomobject]@{ Status = 'Absent'; Type = $null; Data = $null; Error = $null } }
        $kind = $k.GetValueKind($ValueName).ToString()
        $data = $k.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $type = $script:LocalVerifyRegKindNames[$kind]
        if (-not $type) { $type = "REG_$($kind.ToUpperInvariant())" }
        return [pscustomobject]@{ Status = 'Present'; Type = $type; Data = $data; Error = $null }
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; Type = $null; Data = $null; Error = "$($_.Exception.GetType().Name): $($_.Exception.Message)" }
    } finally {
        if ($k) { $k.Dispose() }
        if ($base) { $base.Dispose() }
    }
}

function Invoke-LocalVerifySecedit {
    # `secedit /export` only reads the security database into a temp INF. The
    # /log path keeps scesrv.log untouched. Returns ExitCode + Output.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ConfigPath, [Parameter(Mandatory = $true)][string]$LogPath)
    $ErrorActionPreference = 'Continue'   # 5.1 turns native stderr into terminating errors under Stop
    $out = @(& secedit.exe /export /cfg $ConfigPath /areas SECURITYPOLICY USER_RIGHTS /log $LogPath 2>&1)
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = (($out | ForEach-Object { "$_" }) -join "`n") }
}

function Get-LocalVerifyDomainFacts {
    # Read-only: domain membership and the display names of applied computer GPOs.
    [CmdletBinding()]
    param()
    $joined = $null; $gpos = @(); $err = $null
    try {
        try { $joined = [bool](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
        catch { $joined = [bool](Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop).PartOfDomain }
    } catch { $err = "domain membership query failed: $($_.Exception.Message)" }
    $base = $null; $hist = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $hist = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', $false)
        if ($hist) {
            foreach ($n in @($hist.GetSubKeyNames())) {
                $g = $hist.OpenSubKey($n, $false)
                try { $name = [string]$g.GetValue('DisplayName', '') } finally { $g.Dispose() }
                if ($name -and $name -ne 'Local Group Policy') { $gpos += $name }
            }
        }
    } catch { $err = (@($err, "applied-GPO history unreadable: $($_.Exception.Message)") | Where-Object { $_ }) -join '; ' }
    finally { if ($hist) { $hist.Dispose() }; if ($base) { $base.Dispose() } }
    return [pscustomobject]@{ Joined = $joined; Gpos = @($gpos); Error = $err }
}

# ------------------------------------------------------------ lazy evidence

function New-LocalReadbackContext {
    # PolicyPath = Machine Registry.pol; LgpoPath = optional operator-supplied LGPO.
    # Evidence is read lazily, once, and only when an entry needs it.
    [CmdletBinding()]
    param([string]$PolicyPath, [string]$LgpoPath)
    return @{ PolicyPath = (Get-LocalBackupRegistryRoot -PolicyRoot $PolicyPath); LgpoPath = $LgpoPath; Pol = $null; Sec = $null; Lgpo = $null; Domain = $null; Notes = (New-Object 'System.Collections.Generic.List[string]') }
}

function Get-LocalVerifyStored {
    param([hashtable]$Context)
    if ($null -eq $Context.Pol) {
        try { $Context.Pol = [pscustomobject]@{ Status = 'Available'; Records = @(Get-LocalRegistryPolRecords -Path $Context.PolicyPath); Error = $null } }
        catch { $Context.Pol = [pscustomobject]@{ Status = 'Unavailable'; Records = @(); Error = $_.Exception.Message }; $Context.Notes.Add("Stored policy unreadable: $($_.Exception.Message)") }
    }
    return $Context.Pol
}

function ConvertFrom-LocalVerifySecurityInf {
    param([string]$Text)
    $sections = @{}; $current = $null
    foreach ($line in ($Text -split "\r?\n")) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith(';')) { continue }
        if ($t -match '^\[(.+)\]$') { $current = $Matches[1]; if (-not $sections.ContainsKey($current)) { $sections[$current] = @{} }; continue }
        if ($null -ne $current -and $t -match '^(.+?)\s*=\s*(.*)$') { $sections[$current][$Matches[1].Trim()] = $Matches[2].Trim() }
    }
    return $sections
}

function Get-LocalVerifySecurity {
    param([hashtable]$Context)
    if ($null -ne $Context.Sec) { return $Context.Sec }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('local-verify-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
        $inf = Join-Path $dir 'export.inf'
        $r = Invoke-LocalVerifySecedit -ConfigPath $inf -LogPath (Join-Path $dir 'export.log')
        if ($null -eq $r -or $r.ExitCode -isnot [int] -or $r.ExitCode -ne 0) { throw "secedit /export failed (exit $(if ($r) { $r.ExitCode } else { '<none>' })): $(if ($r) { $r.Output })" }
        if (-not (Test-Path -LiteralPath $inf -PathType Leaf)) { throw 'secedit /export reported success but wrote no INF.' }
        $sections = ConvertFrom-LocalVerifySecurityInf -Text (Get-Content -LiteralPath $inf -Raw -ErrorAction Stop)
        if (-not $sections.ContainsKey('System Access') -and -not $sections.ContainsKey('Privilege Rights')) { throw 'secedit export contained no [System Access] or [Privilege Rights] section.' }
        $Context.Sec = [pscustomobject]@{ Status = 'Available'; Sections = $sections; Error = $null }
    } catch {
        $Context.Sec = [pscustomobject]@{ Status = 'Unavailable'; Sections = @{}; Error = $_.Exception.Message }
        $Context.Notes.Add("Security template export unavailable: $($_.Exception.Message)")
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
    return $Context.Sec
}

function ConvertFrom-LocalVerifyLgpoString {
    # Real `LGPO /parse` output doubles backslashes ('C:\\a') and separates MULTISZ strings with a literal '\0'.
    param([string]$Raw, [switch]$Split)
    $parts = New-Object 'System.Collections.Generic.List[string]'; $sb = New-Object System.Text.StringBuilder
    for ($k = 0; $k -lt $Raw.Length; $k++) {
        if ($Raw[$k] -eq '\' -and $k + 1 -lt $Raw.Length) {
            $nx = $Raw[$k + 1]
            if ($nx -eq '\') { $null = $sb.Append('\'); $k++; continue }
            if ($nx -eq '0' -and $Split) { $parts.Add($sb.ToString()); $null = $sb.Clear(); $k++; continue }
        }
        $null = $sb.Append($Raw[$k])
    }
    if ($Split) {
        if ($Raw -eq '') { return @() }
        if ($sb.Length -gt 0 -or $parts.Count -eq 0) { $parts.Add($sb.ToString()) }  # a trailing '\0' terminator adds no empty string
        return $parts.ToArray()
    }
    return $sb.ToString()
}

function ConvertFrom-LocalVerifyLgpoText {
    # `LGPO /parse /m` prints four-line records: Computer / key / value / TYPE:data.
    param([string]$Text)
    $records = @(); $lines = @($Text -split "\r?\n")
    for ($i = 0; $i + 3 -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -cne 'Computer') { continue }
        $data = $lines[$i + 3].Trim()
        $type = $null; $text = $null; $err = $null
        if ($data -match '^(DELETE|DELETEALLVALUES|CLEAR)(:.*)?$') { $type = $Matches[1] }
        elseif ($data -match '^(DWORD|QWORD|SZ|EXSZ|MULTISZ|BINARY):(.*)$') {
            $type = $script:LocalVerifyLgpoTypeNames[$Matches[1]]; $raw = $Matches[2]
            switch ($Matches[1]) {
                'DWORD'    { $n = 0L; if ($raw -match '^0x([0-9A-Fa-f]+)$') { $n = [Convert]::ToInt64($Matches[1], 16) } elseif (-not [long]::TryParse($raw, [ref]$n)) { $err = "unparseable DWORD '$raw'" }; $text = $n.ToString([Globalization.CultureInfo]::InvariantCulture) }
                'QWORD'    { $n = 0L; if (-not [long]::TryParse($raw, [ref]$n)) { $err = "unparseable QWORD '$raw'" }; $text = $n.ToString([Globalization.CultureInfo]::InvariantCulture) }
                'MULTISZ'  { $text = (@(ConvertFrom-LocalVerifyLgpoString -Raw $raw -Split)) -join ';' }
                'SZ'       { $text = ConvertFrom-LocalVerifyLgpoString -Raw $raw }
                'EXSZ'     { $text = ConvertFrom-LocalVerifyLgpoString -Raw $raw }
                'BINARY'   { $text = ($raw -replace '[^0-9A-Fa-f]', '').ToLowerInvariant() }
                default    { $text = $raw }
            }
        } else { $err = "unrecognized data token '$data'" }
        $records += [pscustomobject]@{ Key = $lines[$i + 1].Trim(); ValueName = $lines[$i + 2].Trim(); Type = $type; Text = $text; Error = $err }
        $i += 3
    }
    return $records
}

function Get-LocalVerifyLgpo {
    # Resolves LGPO with -NoDownload and parses the stored Machine policy. Any
    # failure is Unavailable evidence for LgpoParse entries only.
    param([hashtable]$Context)
    if ($null -ne $Context.Lgpo) { return $Context.Lgpo }
    try {
        $install = @{ NoDownload = $true }
        if ($Context.LgpoPath) { $install.LGPOPath = $Context.LgpoPath }
        $exe = Install-LGPO @install
        $pol = Get-LocalVerifyStored -Context $Context
        if ($pol.Status -ne 'Available') { throw "stored policy unreadable: $($pol.Error)" }
        if (-not (Test-Path -LiteralPath $Context.PolicyPath -PathType Leaf)) {
            $Context.Lgpo = [pscustomobject]@{ Status = 'Available'; Records = @(); Error = $null }   # nothing stored to parse
            return $Context.Lgpo
        }
        $r = Invoke-LgpoProcess -ExecutablePath $exe -ArgumentList @('/parse', '/m', $Context.PolicyPath)
        if ($null -eq $r -or $r.ExitCode -isnot [int] -or $r.ExitCode -ne 0) { throw "LGPO /parse failed (exit $(if ($r) { $r.ExitCode } else { '<none>' })): $(if ($r) { "$($r.StdOut) $($r.StdErr)" })" }
        $parsed = @(ConvertFrom-LocalVerifyLgpoText -Text ([string]$r.StdOut))
        if ($parsed.Count -eq 0 -and @($pol.Records).Count -gt 0) { throw 'LGPO /parse output contained no recognizable records although Registry.pol is not empty.' }
        $Context.Lgpo = [pscustomobject]@{ Status = 'Available'; Records = $parsed; Error = $null }
    } catch {
        $Context.Lgpo = [pscustomobject]@{ Status = 'Unavailable'; Records = @(); Error = $_.Exception.Message }
        $Context.Notes.Add("LGPO parse unavailable: $($_.Exception.Message)")
    }
    return $Context.Lgpo
}

function Get-LocalVerifyDomain {
    param([hashtable]$Context)
    if ($null -eq $Context.Domain) {
        try { $Context.Domain = Get-LocalVerifyDomainFacts }
        catch { $Context.Domain = [pscustomobject]@{ Joined = $null; Gpos = @(); Error = $_.Exception.Message } }
    }
    return $Context.Domain
}

# ------------------------------------------------------------ comparisons

function New-LocalVerifyEvidence {
    param([string]$State, [string]$Type, [string]$Text, [string]$Detail)
    return [pscustomobject]@{ State = $State; Type = $Type; Text = $Text; Detail = $Detail }
}

function Compare-LocalVerifyValue {
    # State: Match | Absent | Mismatch | Unavailable
    param([string]$ExpectedType, [string]$ExpectedText, [string]$ObservedType, $ObservedText, [string]$Label)
    if ($ObservedType -cne $ExpectedType) { return New-LocalVerifyEvidence -State 'Mismatch' -Type $ObservedType -Text $ObservedText -Detail "$Label type is $ObservedType, expected $ExpectedType" }
    if ([string]$ObservedText -cne $ExpectedText) { return New-LocalVerifyEvidence -State 'Mismatch' -Type $ObservedType -Text $ObservedText -Detail "$Label value '$ObservedText' differs from expected '$ExpectedText'" }
    return New-LocalVerifyEvidence -State 'Match' -Type $ObservedType -Text $ObservedText -Detail $null
}

function Get-LocalVerifyLive {
    param([string]$Key, [string]$ValueName, [string]$ExpectedType, [string]$ExpectedText)
    try { $v = Get-LocalVerifyRegistryValue -Key $Key -ValueName $ValueName }
    catch { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "live read failed: $($_.Exception.Message)" }
    if ($null -eq $v -or $v.Status -ceq 'Unavailable') { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "live read unavailable: $(if ($v) { $v.Error } else { 'no result' })" }
    if ($v.Status -ceq 'Absent') { return New-LocalVerifyEvidence -State 'Absent' -Detail 'live value is absent' }
    if ($v.Status -cne 'Present') { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "live read returned unknown status '$($v.Status)'" }
    $text = ConvertTo-LocalVerifyText -Type ([string]$v.Type) -Data $v.Data
    if ($null -eq $text) { return New-LocalVerifyEvidence -State 'Mismatch' -Type ([string]$v.Type) -Detail "live value has unsupported type $($v.Type)" }
    return Compare-LocalVerifyValue -ExpectedType $ExpectedType -ExpectedText $ExpectedText -ObservedType ([string]$v.Type) -ObservedText $text -Label 'live'
}

function Get-LocalVerifyStoredEvidence {
    param([hashtable]$Context, [string]$Key, [string]$ValueName, [string]$ExpectedType, [string]$ExpectedText)
    $pol = Get-LocalVerifyStored -Context $Context
    if ($pol.Status -ne 'Available') { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "stored policy unreadable: $($pol.Error)" }
    $rel = Get-LocalVerifyRelativeKey -Key $Key
    $hits = @($pol.Records | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq $ValueName })
    if ($hits.Count -gt 1) { return New-LocalVerifyEvidence -State 'Unavailable' -Detail 'stored policy has duplicate records for this value' }
    if ($hits.Count -eq 0) {
        $del = @($pol.Records | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq ('**del.' + $ValueName) })
        $why = if ($del.Count -gt 0) { 'stored policy holds a deletion directive for this value' } else { 'no stored policy record' }
        return New-LocalVerifyEvidence -State 'Absent' -Detail $why
    }
    $d = ConvertFrom-LocalVerifyPolRecord -Record $hits[0]
    if ($d.Error) { return New-LocalVerifyEvidence -State 'Mismatch' -Type $d.Type -Detail "stored record: $($d.Error)" }
    return Compare-LocalVerifyValue -ExpectedType $ExpectedType -ExpectedText $ExpectedText -ObservedType $d.Type -ObservedText $d.Text -Label 'stored'
}

function Get-LocalVerifyLgpoEvidence {
    param([hashtable]$Context, [string]$Key, [string]$ValueName, [string]$ExpectedType, [string]$ExpectedText)
    $l = Get-LocalVerifyLgpo -Context $Context
    if ($l.Status -ne 'Available') { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "LGPO parse unavailable: $($l.Error)" }
    $rel = Get-LocalVerifyRelativeKey -Key $Key
    $hits = @($l.Records | Where-Object { $_.Key -ieq $rel -and $_.ValueName -ieq $ValueName })
    if ($hits.Count -eq 0) { return New-LocalVerifyEvidence -State 'Absent' -Detail 'LGPO /parse shows no record' }
    if ($hits.Count -gt 1) { return New-LocalVerifyEvidence -State 'Unavailable' -Detail 'LGPO /parse shows duplicate records' }
    if ($hits[0].Error) { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "LGPO /parse record not understood: $($hits[0].Error)" }
    if (-not $hits[0].Type -or $hits[0].Type -notmatch '^REG_') { return New-LocalVerifyEvidence -State 'Mismatch' -Type ([string]$hits[0].Type) -Detail "LGPO /parse shows directive $($hits[0].Type)" }
    return Compare-LocalVerifyValue -ExpectedType $ExpectedType -ExpectedText $ExpectedText -ObservedType $hits[0].Type -ObservedText $hits[0].Text -Label 'LGPO parse'
}

function Get-LocalVerifySecurityEvidence {
    param([hashtable]$Context, $Entry, [string]$ExpectedText)
    $sec = Get-LocalVerifySecurity -Context $Context
    if ($sec.Status -ne 'Available') { return New-LocalVerifyEvidence -State 'Unavailable' -Detail "security export unavailable: $($sec.Error)" }
    $section = [string]$Entry.TemplateSection; $key = [string]$Entry.TemplateKey
    $table = $sec.Sections[$section]
    $found = $null
    if ($table) { foreach ($k in $table.Keys) { if ($k -ieq $key) { $found = [string]$table[$k]; break } } }
    if ($null -eq $found) { return New-LocalVerifyEvidence -State 'Absent' -Detail "[$section] $key is not present in the effective security export" }
    $norm = { param($s) ([string]$s).Trim().Trim('"') }
    if ($section -ceq 'Privilege Rights') {
        $a = @((& $norm $found) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object { $_.ToLowerInvariant() })
        $b = @((& $norm $ExpectedText) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object { $_.ToLowerInvariant() })
        $same = (($a | ForEach-Object { $_.ToLowerInvariant() }) -join ',') -ceq (($b | ForEach-Object { $_.ToLowerInvariant() }) -join ',')
    } else { $same = (& $norm $found) -ceq (& $norm $ExpectedText) }
    if ($same) { return New-LocalVerifyEvidence -State 'Match' -Text $found }
    return New-LocalVerifyEvidence -State 'Mismatch' -Text $found -Detail "security export [$section] $key is '$found', expected '$ExpectedText'"
}

function Get-LocalVerifyDomainEvidence {
    param([hashtable]$Context, $Entry)
    $overlaps = @($Entry.DomainPrecedence.Overlaps | Where-Object { $_ -and $_ -cne 'None' })
    if ($overlaps.Count -eq 0) { return [pscustomobject]@{ State = 'NotApplicable'; Overlaps = @(); Detail = 'catalog declares no domain GPO overlap' } }
    $f = Get-LocalVerifyDomain -Context $Context
    if ($null -eq $f.Joined) { return [pscustomobject]@{ State = 'Unknown'; Overlaps = $overlaps; Detail = "domain membership unknown: $($f.Error)" } }
    if ($f.Joined -eq $false) { return [pscustomobject]@{ State = 'NotDomainJoined'; Overlaps = $overlaps; Detail = 'not domain joined; no domain GPO can override local policy' } }
    if (@($f.Gpos).Count -gt 0) { return [pscustomobject]@{ State = 'DomainGposApplied'; Overlaps = $overlaps; Detail = "domain GPOs applied ($(@($f.Gpos) -join ', ')); a domain GPO wins over local policy for overlapping settings (value-level attribution is not available)" } }
    return [pscustomobject]@{ State = 'NoDomainGposObserved'; Overlaps = $overlaps; Detail = "domain joined; no applied domain GPO observed$(if ($f.Error) { ' (' + $f.Error + ')' })" }
}

# ------------------------------------------------------------ entry readback

function Get-LocalEntryReadback {
    # Returns one row. Never throws for evidence problems; they become
    # Unavailable/NoEvidence rows. Reusable: pass any catalog entry + context.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Entry, [Parameter(Mandatory = $true)][hashtable]$Context, [string]$SectionId)

    $row = [ordered]@{
        SectionId = $SectionId; EntryId = [string]$Entry.Id; Channel = [string]$Entry.Channel; Method = $null
        Status = $null; Reason = $null; Detail = $null; Expected = $null
        Live = $null; Stored = $null; LgpoParse = $null; Security = $null
        Activation = 'NotApplicable'; DomainPrecedence = $null
    }
    $finish = {
        param([string]$status, [string]$reason, [string]$detail)
        $row.Status = $status; $row.Reason = $reason; $row.Detail = $detail
        return [pscustomobject]$row
    }

    $rb = $Entry.Readback
    $method = if ($rb) { [string]$rb.Method } else { '' }
    $row.Method = $method
    if ($method -cnotin 'RegistryRead', 'LgpoParse', 'SecEditExport' -or $null -eq $rb.Expected -or [string]$rb.Expected -eq '') {
        return (& $finish 'NoEvidence' 'NoReadback' 'Entry has no usable Readback{Method,Expected}.')
    }
    $expectedText = [string]$rb.Expected
    $row.DomainPrecedence = Get-LocalVerifyDomainEvidence -Context $Context -Entry $Entry
    $channel = [string]$Entry.Channel

    if ($channel -ceq 'AuditPolicy') { return (& $finish 'NoEvidence' 'AuditHeld' 'The AuditPolicy channel is held; no audit readback exists.') }

    if ($method -ceq 'SecEditExport') {
        if ($channel -cne 'SecurityTemplate' -or -not $Entry.TemplateSection -or -not $Entry.TemplateKey) {
            return (& $finish 'NoEvidence' 'MethodChannelMismatch' 'SecEditExport needs a SecurityTemplate entry with TemplateSection and TemplateKey.')
        }
        $row.Expected = [pscustomobject]@{ Type = $null; Text = $expectedText }
        $ev = Get-LocalVerifySecurityEvidence -Context $Context -Entry $Entry -ExpectedText $expectedText
        $row.Security = $ev
        switch ($ev.State) {
            'Match'       { return (& $finish 'Applied' 'SecurityMatch' $null) }
            'Unavailable' { return (& $finish 'Unavailable' 'SecurityUnavailable' $ev.Detail) }
            default       { return (& $finish 'Mismatch' "Security$($ev.State)" $ev.Detail) }
        }
    }

    # RegistryRead / LgpoParse need a typed registry target.
    $type = [string]$Entry.Type
    if (-not $Entry.Key -or $null -eq $Entry.ValueName) { return (& $finish 'NoEvidence' 'NoRegistryTarget' "$method needs an entry with Key and ValueName.") }
    if ($null -eq (Get-LocalVerifyRelativeKey -Key ([string]$Entry.Key))) { return (& $finish 'NoEvidence' 'UnsupportedRegistryRoot' "Registry root of '$($Entry.Key)' is not HKLM.") }
    if ($type -cnotin 'REG_DWORD', 'REG_QWORD', 'REG_SZ', 'REG_EXPAND_SZ', 'REG_MULTI_SZ', 'REG_BINARY') { return (& $finish 'NoEvidence' 'UnsupportedType' "Registry type '$type' cannot be compared.") }
    if ($method -ceq 'LgpoParse' -and $channel -cne 'RegistryPolicy') { return (& $finish 'NoEvidence' 'MethodChannelMismatch' 'LgpoParse reads stored Machine policy and needs a RegistryPolicy entry.') }
    $row.Expected = [pscustomobject]@{ Type = $type; Text = $expectedText }

    $key = [string]$Entry.Key; $name = [string]$Entry.ValueName
    $live = Get-LocalVerifyLive -Key $key -ValueName $name -ExpectedType $type -ExpectedText $expectedText
    $row.Live = $live
    $sources = @($live)
    if ($channel -ceq 'RegistryPolicy') {
        $stored = Get-LocalVerifyStoredEvidence -Context $Context -Key $key -ValueName $name -ExpectedType $type -ExpectedText $expectedText
        $row.Stored = $stored; $sources += $stored
        if ($method -ceq 'LgpoParse') {
            $lg = Get-LocalVerifyLgpoEvidence -Context $Context -Key $key -ValueName $name -ExpectedType $type -ExpectedText $expectedText
            $row.LgpoParse = $lg; $sources += $lg
        }
        $row.Activation = if ($live.State -eq 'Unavailable' -or $stored.State -eq 'Unavailable') { 'Unknown' }
            elseif ($stored.State -eq 'Match' -and $live.State -eq 'Match') { 'Active' }
            elseif ($stored.State -eq 'Match') { 'StoredNotActive' }
            elseif ($live.State -eq 'Match') { 'LiveWithoutStoredPolicy' }
            else { 'NotActive' }
    }

    $bad = @($sources | Where-Object { $_.State -in 'Absent', 'Mismatch' })
    $unavail = @($sources | Where-Object { $_.State -eq 'Unavailable' })
    if ($bad.Count -gt 0) {
        $detail = (@($bad + $unavail | ForEach-Object { $_.Detail } | Where-Object { $_ })) -join '; '
        $dp = $row.DomainPrecedence
        if ($dp.State -eq 'DomainGposApplied') { $detail += '; ' + $dp.Detail }
        $reason = if ($live.State -eq 'Absent') { 'LiveAbsent' } elseif ($row.Activation -ceq 'LiveWithoutStoredPolicy') { 'NotInStoredPolicy' } elseif ($row.Activation -ceq 'StoredNotActive') { 'StoredNotActive' } else { 'ValueMismatch' }
        return (& $finish 'Mismatch' $reason $detail)
    }
    if ($unavail.Count -gt 0) { return (& $finish 'Unavailable' 'EvidenceUnavailable' ((@($unavail | ForEach-Object { $_.Detail })) -join '; ')) }
    return (& $finish 'Applied' 'AllEvidenceMatches' $null)
}
