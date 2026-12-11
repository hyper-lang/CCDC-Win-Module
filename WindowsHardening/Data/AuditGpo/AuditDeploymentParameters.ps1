# Deployment parameters of the domain auditing GPOs (AuditGpoSpec.psd1 DeploymentParameters).
# Values that must come from the deploying owner (transcript share, approved event-log reader group) are not in the GPO backups.
# This file validates them and writes them into an imported GPO with Set-GPRegistryValue, only for parameters that were supplied.
# Windows PowerShell 5.1 compatible; dot-source it (no side effects). The pure functions also run on Linux pwsh.

$script:BroadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7', 'S-1-5-2')

function Get-AuditDeploymentSpecPath {
    return (Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'AuditGpoSpec.psd1')
}

function Test-AuditDeploymentValue {
    # Validates a parameter value by its Type (UncPath, Sid, Sddl, Flag). Returns the value; throws a message naming the rule broken.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('UncPath', 'UncFile', 'Sha256', 'Sid', 'Sddl', 'Flag')][string]$Type, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value, [string]$Name = $Type, [string]$Extension)
    if ([string]::IsNullOrWhiteSpace($Value)) { throw "$Name must not be empty." }
    switch ($Type) {
        'UncFile' {
            # A file on a share (GPP Files copies it to every computer): \\server\share\[folder\]file.ext, no variables, no relative segments.
            if ($Value -notmatch '^\\\\[^\\]') { throw "$Name must be a UNC file path (\\server\share\file): '$Value'. A local path is not accepted (computers cannot read it)." }
            $segments = $Value.Substring(2) -split '\\'
            if ($segments.Count -lt 3) { throw "$Name must name a file below a share (\\server\share\file): '$Value'." }
            if ($segments[0] -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$') { throw "$Name has an invalid server name '$($segments[0])'." }
            for ($i = 1; $i -lt $segments.Count; $i++) {
                $seg = $segments[$i]
                if ($seg -eq '') { throw "$Name has an empty path segment (double or trailing backslash): '$Value'." }
                if ($seg -eq '.' -or $seg -eq '..') { throw "$Name must not contain '.' or '..' segments." }
                if ($seg -match '[/:*?"<>|%]') { throw "$Name segment '$seg' has an invalid character (variables are not allowed in a package path)." }
            }
            if ($Extension -and -not $segments[-1].EndsWith($Extension, [System.StringComparison]::OrdinalIgnoreCase)) { throw "$Name must be a $Extension file: '$Value'." }
        }
        'Sha256' {
            if ($Value -notmatch '^[0-9A-Fa-f]{64}$') { throw "$Name must be a SHA-256 value (64 hex characters): '$Value'." }
        }
        'UncPath' {
            if ($Value -notmatch '^\\\\[^\\]') { throw "$Name must be a UNC path (\\server\share\...): '$Value'. A local path is not accepted (no local transcript fallback)." }
            $segments = $Value.Substring(2) -split '\\'
            if ($segments.Count -lt 2) { throw "$Name must include a share: '$Value'." }
            if ($segments[0] -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$') { throw "$Name has an invalid server name '$($segments[0])'." }
            for ($i = 1; $i -lt $segments.Count; $i++) {
                $seg = $segments[$i]
                if ($seg -eq '') { throw "$Name has an empty path segment (double or trailing backslash): '$Value'." }
                if ($seg -eq '.' -or $seg -eq '..') { throw "$Name must not contain '.' or '..' segments." }
                if ($seg -eq '%COMPUTERNAME%' -and $i -gt 1) { continue }
                if ($seg -match '[/:*?"<>|%]') { throw "$Name segment '$seg' has an invalid character (only %COMPUTERNAME% is allowed as a variable, below the share)." }
            }
        }
        'Flag' {
            if ($Value -ne 'true') { throw "$Name is a switch; it is supplied by presence only (value 'true')." }
        }
        'Sid' {
            if ($Value -notmatch '^S-1-\d+(-\d+)+$') { throw "$Name must be a SID such as S-1-5-21-...-1234: '$Value'." }
            if ($script:BroadSids -contains $Value) { throw "$Name '$Value' is a broad group (Everyone, Authenticated Users, Users, Interactive, Anonymous, Network); name the approved read-only group instead." }
        }
        'Sddl' {
            # Minimal SDDL DACL reader (RawSecurityDescriptor is not available on non-Windows pwsh used for tests).
            $body = $Value
            $sacl = $body.IndexOf(')S:'); if ($sacl -ge 0) { $body = $body.Substring(0, $sacl + 1) }
            if ($body -notmatch '^(O:([A-Z]{2}|S-[0-9-]+))?(G:([A-Z]{2}|S-[0-9-]+))?D:(?<dacl>.*)$') { throw "$Name is not valid SDDL (expected [O:..][G:..]D:(ace)...): '$Value'." }
            $dacl = $Matches['dacl']
            $aces = [regex]::Matches($dacl, '\(([^()]*)\)')
            $flagsPart = $dacl -replace '\([^()]*\)', ''
            if ($aces.Count -eq 0 -or $flagsPart -notmatch '^(P|AI|AR|NO_ACCESS_CONTROL)*$') { throw "$Name has no valid DACL entries: '$Value'." }
            $alias = @{ SY = 'S-1-5-18'; BA = 'S-1-5-32-544'; WD = 'S-1-1-0'; AU = 'S-1-5-11'; BU = 'S-1-5-32-545'; IU = 'S-1-5-4'; AN = 'S-1-5-7'; NU = 'S-1-5-2' }
            $generic = @{ GA = 0x7; GR = 0x1; GW = 0x2; GX = 0x0; FA = 0x7; FR = 0x1; FW = 0x2 }
            $full = @{ 'S-1-5-18' = $false; 'S-1-5-32-544' = $false }
            foreach ($m in $aces) {
                $f = $m.Groups[1].Value -split ';'
                if ($f.Count -lt 6) { throw "$Name entry '($($m.Groups[1].Value))' must have six fields." }
                if ($f[0] -ne 'A') { throw "$Name may contain only allow entries (found type '$($f[0])')." }
                $sid = $f[5]; if ($alias.ContainsKey($sid)) { $sid = $alias[$sid] }
                if ($sid -notmatch '^S-1-\d+(-\d+)+$' -and $sid -notmatch '^[A-Z]{2}$') { throw "$Name entry has an invalid trustee '$($f[5])'." }
                if ($script:BroadSids -contains $sid) { throw "$Name grants access to the broad group $sid." }
                $mask = 0
                if ($f[2] -match '^0x[0-9A-Fa-f]+$') { $mask = [Convert]::ToInt64($f[2].Substring(2), 16) }
                else { foreach ($t in [regex]::Matches($f[2], '[A-Z]{2}')) { if ($generic.ContainsKey($t.Value)) { $mask = $mask -bor $generic[$t.Value] } } }
                if ($full.ContainsKey($sid) -and (($mask -band 0x7) -eq 0x7)) { $full[$sid] = $true }
            }
            if (-not $full['S-1-5-18'] -or -not $full['S-1-5-32-544']) { throw "$Name must grant SYSTEM and BUILTIN\Administrators full control (read, write, clear)." }
        }
    }
    return $Value
}

function Resolve-AuditDeploymentParameters {
    # Maps supplied parameter values to concrete registry writes. Nothing is written here.
    # Returns @{ Writes = @(@{ Key; Name; Type; Value; Rows; Parameter }); Pending = @(@{ Name; Gate; Apply; Rows }); Supplied = @(names) }.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Spec,
        [hashtable]$Supplied = @{},
        [ValidateSet('Server', 'DC')][string]$PolicyKey = 'Server'
    )
    $scopes = @('All'); if ($PolicyKey -eq 'DC') { $scopes += 'DC' }
    $defs = @($Spec.DeploymentParameters | Where-Object { $scopes -contains $_.Scope })
    $known = @($defs | ForEach-Object { $_.Name })
    foreach ($k in @($Supplied.Keys)) { if ($known -notcontains $k) { throw "Unknown deployment parameter '$k' (known: $($known -join ', '))." } }
    foreach ($d in $defs) {
        if ($d.AlternativeTo -and $Supplied.ContainsKey($d.Name) -and $Supplied.ContainsKey($d.AlternativeTo)) {
            throw "Supply only one of $($d.Name) and $($d.AlternativeTo)."
        }
    }
    $tokens = @{}
    $active = @{}
    # Groups (for example Sysmon): once any member is supplied, every member marked GroupRequired must be supplied as well.
    foreach ($g in @($defs | Where-Object { $_.Group } | ForEach-Object { [string]$_.Group } | Sort-Object -Unique)) {
        $members = @($defs | Where-Object { $_.Group -eq $g })
        if (@($members | Where-Object { $Supplied.ContainsKey($_.Name) }).Count -eq 0) { continue }
        $missing = @($members | Where-Object { $_.GroupRequired -and -not $Supplied.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
        if ($missing.Count -gt 0) { throw "Deployment parameter group '$g' must be supplied completely; missing: $($missing -join ', ')." }
    }
    foreach ($d in $defs) {
        if (-not $Supplied.ContainsKey($d.Name)) { continue }
        $ext = ''; if ($d.Extension) { $ext = [string]$d.Extension }
        $v = Test-AuditDeploymentValue -Type $d.Type -Value ([string]$Supplied[$d.Name]) -Name $d.Name -Extension $ext
        $tokens[$d.Name] = $v
        $active[$d.Name] = $true
        if ($d.Type -eq 'Sid' -and $d.SddlTemplate) {
            $sddl = $d.SddlTemplate.Replace('{' + $d.Name + '}', $v)
            $tokens['ChannelAccessSddl'] = (Test-AuditDeploymentValue -Type 'Sddl' -Value $sddl -Name "ACL built from $($d.Name)")
        }
        if ($d.Type -eq 'Sddl') { $tokens['ChannelAccessSddl'] = $v }
        if ($d.AlternativeTo) { $active[$d.AlternativeTo] = $true }
    }
    $writes = New-Object System.Collections.ArrayList
    $pending = New-Object System.Collections.ArrayList
    $files = New-Object System.Collections.ArrayList
    foreach ($d in $defs) {
        if (-not $active.ContainsKey($d.Name)) {
            # Pending only when neither the parameter nor its alternative was supplied.
            if (-not ($d.AlternativeTo -and $Supplied.ContainsKey($d.AlternativeTo))) {
                [void]$pending.Add(@{ Name = [string]$d.Name; Gate = [string]$d.Gate; Apply = [string]$d.Apply; Rows = @($d.Rows) })
            }
            continue
        }
        foreach ($w in @($d.Writes)) {
            $value = $w.Value
            if ($value -is [string]) {
                foreach ($t in @($tokens.Keys)) { $value = $value.Replace('{' + $t + '}', [string]$tokens[$t]) }
                if ($value -match '\{[A-Za-z][A-Za-z0-9]*\}') { throw "Unresolved token in value for $($w.Key)\$($w.Name): $value" }
            }
            [void]$writes.Add(@{ Key = [string]$w.Key; Name = [string]$w.Name; Type = [string]$w.Type; Value = $value; Rows = @($w.Rows); Parameter = [string]$d.Name })
        }
    }
    # GPP Files items (package/config copies). Source is the supplied UNC file; Target is a fixed path below the stage directory.
    foreach ($d in $defs) {
        if (-not $active.ContainsKey($d.Name)) { continue }
        foreach ($f in @($d.Files | Where-Object { $_ })) {
            $src = [string]$f.Source
            foreach ($t in @($tokens.Keys)) { $src = $src.Replace('{' + $t + '}', [string]$tokens[$t]) }
            if ($src -match '\{[A-Za-z][A-Za-z0-9]*\}') { throw "Unresolved token in Files source for $($d.Name): $src" }
            [void]$files.Add(@{ Source = $src; Target = [string]$f.Target; Rows = @($f.Rows); Parameter = [string]$d.Name })
        }
    }
    return @{ Writes = @($writes); Files = @($files); Pending = @($pending); Supplied = @($Supplied.Keys) }
}

function Merge-AuditGpoCseText {
    # Adds one client-side-extension pair (CSE GUID + tool GUID) to a gPCMachineExtensionNames value: [{cse}{tool}...][...].
    # Existing entries are kept; the pair is merged into the bracket of the same CSE (tools de-duplicated). Pure; case-insensitive.
    [CmdletBinding()]
    param([string]$Existing, [Parameter(Mandatory = $true)][string]$Cse, [Parameter(Mandatory = $true)][string]$Tool)
    $map = @{}
    foreach ($m in [regex]::Matches([string]$Existing, '\[([^\]]*)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[^}]*\}') | ForEach-Object { $_.Value.ToUpperInvariant() })
        if ($g.Count -eq 0) { continue }
        if (-not $map.ContainsKey($g[0])) { $map[$g[0]] = New-Object System.Collections.ArrayList }
        foreach ($t in @($g | Select-Object -Skip 1)) { if (-not $map[$g[0]].Contains($t)) { [void]$map[$g[0]].Add($t) } }
    }
    $c = $Cse.ToUpperInvariant(); $tl = $Tool.ToUpperInvariant()
    if (-not $map.ContainsKey($c)) { $map[$c] = New-Object System.Collections.ArrayList }
    if (-not $map[$c].Contains($tl)) { [void]$map[$c].Add($tl) }
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in @($map.Keys | Sort-Object)) { [void]$sb.Append('[' + $k + ((@($map[$k] | Sort-Object)) -join '') + ']') }
    return $sb.ToString()
}

function ConvertTo-AuditGppFilesXmlText {
    # GPP Files preference (Machine\Preferences\Files\Files.xml), action Update (copy when missing or different). Stable uids per
    # target path so a re-run produces the same items. Item order follows Items.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object[]]$Items, [string]$Changed = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    $esc = { param($t) [System.Security.SecurityElement]::Escape([string]$t) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="utf-8"?>' + "`r`n")
    [void]$sb.Append('<Files clsid="{215B2E53-57CE-475c-80FE-9EEC14635851}">')
    foreach ($i in $Items) {
        $md5 = [System.Security.Cryptography.MD5]::Create()
        try { $bytes = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('GppFiles|' + ([string]$i.Target).ToLowerInvariant())) } finally { $md5.Dispose() }
        $uid = '{' + ([guid]::new($bytes)).ToString().ToUpperInvariant() + '}'
        $name = [string]$i.Target; $name = $name.Substring($name.LastIndexOf('\') + 1)
        [void]$sb.Append(('<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="{0}" status="{0}" image="2" changed="{1}" uid="{2}">' -f (& $esc $name), $Changed, $uid))
        [void]$sb.Append(('<Properties action="U" fromPath="{0}" targetPath="{1}" readOnly="0" archive="1" hidden="0" suppress="0"/>' -f (& $esc $i.Source), (& $esc $i.Target)))
        [void]$sb.Append('</File>')
    }
    [void]$sb.Append('</Files>')
    return $sb.ToString()
}

function Set-AuditGpoFilesPreference {
    # Writes the GPP Files items into an imported GPO (SYSVOL Machine\Preferences\Files\Files.xml), registers the Files client-side
    # extension on the GPO and bumps the machine version (GPT.INI and AD together, so clients reprocess). Idempotent: identical items
    # and an existing registration change nothing. Returns @{ Changed; Path }. Requires the ActiveDirectory and GroupPolicy modules.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$GpoName,
        [Parameter(Mandatory = $true)][object[]]$Items,
        [string]$Server,
        [string]$Cse = '{7150F9BF-48AD-4DA4-A49C-29EF4A8369BA}',
        [string]$Tool = '{3BAE7319-6AE4-4BA5-AAEE-EA0BE9D8D4B4}'
    )
    $ad = @{ ErrorAction = 'Stop' }; if ($Server) { $ad.Server = $Server }
    $gpo = Get-GPO -Name $GpoName @ad
    $domain = Get-ADDomain @ad
    $guid = '{' + ([string]$gpo.Id).Trim('{', '}').ToUpperInvariant() + '}'
    $host1 = if ($Server) { $Server } else { [string]$domain.DNSRoot }
    $gpt = '\\{0}\SYSVOL\{1}\Policies\{2}' -f $host1, $domain.DNSRoot, $guid
    $dir = Join-Path $gpt 'Machine\Preferences\Files'
    $file = Join-Path $dir 'Files.xml'
    $new = ConvertTo-AuditGppFilesXmlText -Items $Items
    $strip = { param($t) [regex]::Replace([string]$t, ' changed="[^"]*"', '') }
    $same = $false
    if (Test-Path -LiteralPath $file -PathType Leaf) { $same = ((& $strip ([IO.File]::ReadAllText($file))) -ceq (& $strip $new)) }
    $dn = 'CN={0},CN=Policies,CN=System,{1}' -f $guid, $domain.DistinguishedName
    $adGpo = Get-ADObject -Identity $dn -Properties gPCMachineExtensionNames, versionNumber @ad
    $merged = Merge-AuditGpoCseText -Existing ([string]$adGpo.gPCMachineExtensionNames) -Cse $Cse -Tool $Tool
    $cseSame = ($merged -ceq [string]$adGpo.gPCMachineExtensionNames)
    if ($same -and $cseSame) { return @{ Changed = $false; Path = $file } }
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Write GPP Files items to $file")) { return @{ Changed = $false; Path = $file } }
    $iniPath = Join-Path $gpt 'GPT.INI'
    if (-not (Test-Path -LiteralPath $iniPath -PathType Leaf)) { throw "GPO GPT.INI is missing: $iniPath" }
    $ini = [IO.File]::ReadAllText($iniPath)
    $m = [regex]::Match($ini, '(?m)^Version=(\d+)')
    if (-not $m.Success) { throw "GPT.INI has no Version value: $iniPath" }
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop }
    [IO.File]::WriteAllText($file, $new, (New-Object System.Text.UTF8Encoding($false)))
    $v = [int64]$m.Groups[1].Value
    $next = (($v -band 0xFFFF0000) -bor ((($v -band 0xFFFF) + 1) -band 0xFFFF))
    Set-ADObject -Identity $dn -Replace @{ gPCMachineExtensionNames = $merged; versionNumber = [int]$next } @ad
    [IO.File]::WriteAllText($iniPath, ([regex]::Replace($ini, '(?m)^Version=\d+', "Version=$next")), [System.Text.Encoding]::ASCII)
    return @{ Changed = $true; Path = $file }
}

function Set-AuditGpoDeploymentParameters {
    # Applies the supplied deployment parameters to an imported auditing GPO (Set-GPRegistryValue). Unsupplied parameters change
    # nothing and are returned as Pending. Idempotent. Rollback is the GPO restore (Backup-DomainGpos) or deleting the values.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$GpoName,
        [ValidateSet('Server', 'DC')][string]$PolicyKey = 'Server',
        [string]$TranscriptionOutputDirectory,
        [string]$EventLogReaderSid,
        [string]$EventLogReaderSddl,
        [switch]$DnsAnalyticalCapacityApproved,
        [string]$SysmonPackagePath,
        [string]$SysmonPackageSha256,
        [string]$SysmonConfigPath,
        [string]$SysmonConfigSha256,
        [switch]$SysmonManageExisting,
        [string]$Server,
        [string]$SpecPath
    )
    if (-not $SpecPath) { $SpecPath = Get-AuditDeploymentSpecPath }
    $spec = Import-PowerShellDataFile -LiteralPath $SpecPath
    $supplied = @{}
    foreach ($n in 'TranscriptionOutputDirectory', 'EventLogReaderSid', 'EventLogReaderSddl', 'SysmonPackagePath', 'SysmonPackageSha256', 'SysmonConfigPath', 'SysmonConfigSha256') {
        if ($PSBoundParameters.ContainsKey($n)) { $supplied[$n] = $PSBoundParameters[$n] }
    }
    if ($DnsAnalyticalCapacityApproved) { $supplied['DnsAnalyticalCapacityApproved'] = 'true' }
    if ($SysmonManageExisting) { $supplied['SysmonManageExisting'] = 'true' }
    $plan = Resolve-AuditDeploymentParameters -Spec $spec -Supplied $supplied -PolicyKey $PolicyKey
    $applied = New-Object System.Collections.ArrayList
    foreach ($w in $plan.Writes) {
        if (-not $PSCmdlet.ShouldProcess("$GpoName $($w.Key)\$($w.Name)", "Set $($w.Type) '$($w.Value)'")) { continue }
        $args2 = @{ Name = $GpoName; Key = $w.Key; ValueName = $w.Name; Type = $w.Type; Value = $w.Value; ErrorAction = 'Stop' }
        if ($Server) { $args2.Server = $Server }
        for ($i = 1; $i -le 3; $i++) {
            try { $null = Set-GPRegistryValue @args2; break } catch { if ($i -ge 3) { throw }; Start-Sleep -Seconds 2 }
        }
        [void]$applied.Add($w)
    }
    # GPP Files items: only when Sysmon (or another Files-bearing parameter) was supplied; otherwise no Files item exists.
    $filesResult = $null
    if (@($plan.Files).Count -gt 0) {
        $fa = @{ GpoName = $GpoName; Items = @($plan.Files); WhatIf = $WhatIfPreference }
        if ($Server) { $fa.Server = $Server }
        $filesResult = Set-AuditGpoFilesPreference @fa
    }
    foreach ($p in $plan.Pending) { Write-Verbose "Deployment parameter $($p.Name) not supplied: $($p.Gate)" }
    return [pscustomobject]@{ Applied = @($applied); Files = @($plan.Files); FilesResult = $filesResult; Pending = @($plan.Pending) }
}
