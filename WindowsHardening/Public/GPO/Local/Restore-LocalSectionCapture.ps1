# Section restore helpers (internal). Used only by Restore-LocalHardeningSection.
#
# Everything here works from the one-shot backup folder written by
# New-LocalHardeningBackup (RegistryState.json + SectionArtifacts.json + artifacts).
# The current catalog is never read. There is no journal and no ownership state:
# the backup folder is the only input, and restore is an explicit operator action.
#
# Native/IO boundaries (shadowed by tests): Set-LocalRestoreRegistryValue,
# Remove-LocalRestoreRegistryValue, Invoke-LocalRestoreNetsh. LGPO and gpupdate go
# through Invoke-LocalImportNative -> Invoke-LgpoProcess; Registry.pol edits go
# through Set-LocalRegistryPolRecord.

$script:LocalRestoreKinds = @{ DWord = 'REG_DWORD'; QWord = 'REG_QWORD'; String = 'REG_SZ'; ExpandString = 'REG_EXPAND_SZ'; MultiString = 'REG_MULTI_SZ'; Binary = 'REG_BINARY' }
$script:LocalRestoreKnownFiles = @('LGPO', 'Registry.pol.snapshot', 'security.inf', 'audit.csv', 'firewall.wfw', 'firewall-policy.json')
$script:LocalRestoreChannels = @('RegistryPolicy', 'SecurityTemplate', 'AuditPolicy', 'Firewall')

# ---------------------------------------------------------------- boundaries

function Set-LocalRestoreRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
          [Parameter(Mandatory = $true)][string]$Kind, [AllowNull()]$Value)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.CreateSubKey($Matches[1])
        $k.SetValue($ValueName, $Value, [Microsoft.Win32.RegistryValueKind]$Kind)
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Test-LocalRestoreProtectedValue {
    # A service's own definition (DependOnService, ImagePath, Start, ...) under CurrentControlSet\Services\<name>.
    # Deleting one stops the service from starting (QA main-ee84ba8: LanmanWorkstation lost DependOnService, secure
    # channel died), so a restore NEVER deletes it even when the capture says absent: stock Windows always has them.
    param([string]$Key, [string]$ValueName)
    return ($Key -match '^(?i:HKLM)\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+$') -and ($ValueName -in 'DependOnService', 'DependOnGroup', 'ImagePath', 'Start', 'Type', 'ObjectName', 'ErrorControl')
}

function Remove-LocalRestoreRegistryValue {
    # Removes only the named value; the key (which may pre-exist) is left alone.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey($Matches[1], $true)
        if ($null -ne $k) { $k.DeleteValue($ValueName, $false) }
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Invoke-LocalRestoreNetsh {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string[]]$ArgumentList)
    $ErrorActionPreference = 'Continue'
    $out = @(& netsh.exe @ArgumentList 2>&1)
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = (($out | ForEach-Object { "$_" }) -join "`n") }
}

# ---------------------------------------------------------------- capture parsing

function Read-LocalRestoreJsonArray {
    param([string]$Path, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Restore capture is missing $Label ('$Path')." }
    $raw = [string](Get-Content -LiteralPath $Path -Raw -ErrorAction Stop)
    if ($raw.Trim() -notmatch '^\[') { throw "Restore capture $Label is not a JSON array." }
    try { return @($raw | ConvertFrom-Json -ErrorAction Stop | ForEach-Object { $_ }) }
    catch { throw "Restore capture $Label is malformed JSON: $($_.Exception.Message)" }
}

function ConvertTo-LocalRestoreInteger {
    param($Value, [decimal]$Min, [decimal]$Max, [string]$What)
    if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [decimal] -and $Value -isnot [double]) { throw "$What is not a number." }
    $n = [decimal]$Value
    if ($n -ne [math]::Floor($n) -or $n -lt $Min -or $n -gt $Max) { throw "$What is out of range." }
    return [long]$n
}

function ConvertTo-LocalRestoreLive {
    # Validates one captured live value and returns the typed value to write.
    param($Live, [string]$Label)
    if ($null -eq $Live -or $Live.Exists -isnot [bool]) { throw "$Label has no boolean Live.Exists." }
    if (-not $Live.Exists) { return [pscustomobject]@{ Exists = $false; Type = $null; Kind = $null; Value = $null; Text = $null } }
    $kind = [string]$Live.Type
    $type = $script:LocalRestoreKinds[$kind]
    if (-not $type -or $kind -cnotin $script:LocalRestoreKinds.Keys) { throw "$Label has unsupported live type '$kind'." }
    $d = $Live.Data
    switch ($kind) {
        'DWord' {
            $n = ConvertTo-LocalRestoreInteger -Value $d -Min -2147483648 -Max 4294967295 -What "$Label DWord data"
            $typed = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]($n -band 4294967295L)), 0)
        }
        'QWord' { $typed = ConvertTo-LocalRestoreInteger -Value $d -Min ([decimal][long]::MinValue) -Max ([decimal][long]::MaxValue) -What "$Label QWord data" }
        { $_ -in 'String', 'ExpandString' } { if ($d -isnot [string]) { throw "$Label $kind data is not a string." }; $typed = [string]$d }
        'MultiString' {
            if ($d -isnot [array]) { throw "$Label MultiString data is not an array." }
            foreach ($s in $d) { if ($s -isnot [string]) { throw "$Label MultiString data has a non-string element." } }
            $typed = [string[]]@($d)
        }
        'Binary' {
            if ($d -isnot [array]) { throw "$Label Binary data is not an array." }
            $bytes = @(foreach ($b in $d) { [byte](ConvertTo-LocalRestoreInteger -Value $b -Min 0 -Max 255 -What "$Label Binary byte") })
            $typed = [byte[]]$bytes
        }
    }
    $text = ConvertTo-LocalVerifyText -Type $type -Data $typed
    return [pscustomobject]@{ Exists = $true; Type = $type; Kind = $kind; Value = $typed; Text = [string]$text }
}

function ConvertFrom-LocalRestoreRecord {
    # Parses the captured Registry.pol record bytes through the one record parser.
    param([string]$Base64, [string]$Key, [string]$ValueName, [string]$Label)
    try { $bytes = [Convert]::FromBase64String($Base64) } catch { throw "$Label stored record is not valid base64." }
    try {
        $all = New-Object 'System.Collections.Generic.List[byte]'
        $all.AddRange([byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)); $all.AddRange([byte[]]$bytes)
        $recs = @(Get-LocalRegistryPolRecords -Bytes $all.ToArray())
    } catch { throw "$Label stored record is malformed: $($_.Exception.Message)" }
    $rel = ConvertTo-LocalRegistryPolKey -Key $Key
    if ($recs.Count -ne 1 -or $recs[0].Key -ine $rel -or $recs[0].ValueName -ine $ValueName) { throw "$Label stored record does not describe exactly that target." }
    $decoded = ConvertFrom-LocalVerifyPolRecord -Record $recs[0]
    if ($decoded.Error) { throw "$Label stored record is not restorable: $($decoded.Error)" }
    return [pscustomobject]@{ Bytes = [byte[]]$bytes; Type = $decoded.Type; Text = [string]$decoded.Text }
}

function Assert-LocalRestoreFile {
    param([string]$Folder, [string]$Name, [string]$Label)
    if ($Name -cnotin $script:LocalRestoreKnownFiles) { throw "$Label names unknown artifact '$Name'." }
    $full = [IO.Path]::GetFullPath((Join-Path $Folder $Name))
    if ((Split-Path -Parent $full) -ine $Folder.TrimEnd('\', '/')) { throw "$Label artifact '$Name' is not contained in the backup folder." }
    if (-not (Test-Path -LiteralPath $full)) { throw "$Label artifact '$Name' is missing from the backup folder." }
    if ((Get-Item -LiteralPath $full -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Label artifact '$Name' is a reparse point." }
    return $full
}

function Read-LocalRestoreCapture {
    # Validates everything needed for the requested sections BEFORE any mutation.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath, [Parameter(Mandatory = $true)][string[]]$Section)

    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) { throw "Backup folder '$BackupPath' does not exist." }
    $folder = [IO.Path]::GetFullPath($BackupPath).TrimEnd('\', '/')
    if (@($Section).Count -eq 0) { throw 'At least one -Section is required.' }
    foreach ($s in $Section) { if ([string]::IsNullOrWhiteSpace($s)) { throw 'Section names must not be empty.' } }
    if (@($Section | Select-Object -Unique).Count -ne @($Section).Count) { throw 'Duplicate -Section names.' }

    $index = @(Read-LocalRestoreJsonArray -Path (Join-Path $folder 'SectionArtifacts.json') -Label 'SectionArtifacts.json')
    $state = @(Read-LocalRestoreJsonArray -Path (Join-Path $folder 'RegistryState.json') -Label 'RegistryState.json')
    $ids = @($index | ForEach-Object { if ($_ -is [string] -or $null -eq $_.SectionId -or $_.SectionId -isnot [string] -or [string]::IsNullOrWhiteSpace($_.SectionId)) { throw 'SectionArtifacts.json has a row without a SectionId.' }; [string]$_.SectionId })
    if (@($ids | Select-Object -Unique).Count -ne $ids.Count) { throw 'SectionArtifacts.json has duplicate SectionIds.' }
    foreach ($row in $state) { if ($null -eq $row -or $row -is [string] -or $row.SectionId -isnot [string]) { throw 'RegistryState.json has a malformed row.' } }

    $targets = @{}; $security = @{}; $firewall = @(); $sectionRows = @()
    foreach ($name in $Section) {
        $entry = @($index | Where-Object { [string]$_.SectionId -ceq $name })
        if ($entry.Count -ne 1) { throw "Section '$name' is not in this backup (available: $($ids -join ', '))." }
        $e = $entry[0]; $label = "Section '$name'"
        foreach ($p in 'Artifacts', 'Files', 'Channels', 'Locators') { if ($null -eq $e.PSObject.Properties[$p] -or ($null -ne $e.$p -and $e.$p -is [string])) { throw "$label metadata '$p' is not a list." } }
        $channels = @($e.Channels | ForEach-Object { [string]$_ }); $files = @($e.Files | ForEach-Object { [string]$_ })
        foreach ($c in $channels) { if ($c -cnotin $script:LocalRestoreChannels) { throw "$label has unknown channel '$c'." } }
        if ($channels -ccontains 'AuditPolicy') { throw "$label includes the held AuditPolicy channel; audit restore is not supported." }
        foreach ($f in $files) { $null = Assert-LocalRestoreFile -Folder $folder -Name $f -Label $label }
        $locators = @($e.Locators | Where-Object { $null -ne $_ })

        # Registry targets: captured live + stored state rows, matched to locators by identity.
        $mine = @($state | Where-Object { [string]$_.SectionId -ceq $name })
        foreach ($row in $mine) {
            if ($row.Key -isnot [string] -or $row.Key -notmatch '^(?i:HKLM)\\[^\\].*[^\\]$' -or $row.Key -match '[\r\n]') { throw "Section '$name' has an invalid key identity in captured registry state: '$($row.Key)' (type $($row.Key.GetType().Name))." }
            if ($row.ValueName -isnot [string] -or $row.ValueName -match '[\r\n]') { throw "Section '$name' has an invalid captured registry value name." }
            $matches = @($locators | Where-Object {
                $regLocator = ([string]$_.Channel -ceq 'RegistryPolicy') -or
                    ([string]$_.Channel -ceq 'SecurityTemplate' -and [string]$_.TemplateSection -ceq 'Registry Values' -and $_.Key -and $null -ne $_.ValueName)
                $regLocator -and [string]$_.Key -ieq [string]$row.Key -and [string]$_.ValueName -ieq [string]$row.ValueName
            })
            if ($matches.Count -ne 1) { throw "Section '$name' captured registry state '$($row.Key)\\$($row.ValueName)' has no unique matching restore locator." }
        }
        foreach ($loc in $locators) {
            $isReg = ([string]$loc.Channel -ceq 'RegistryPolicy') -or ([string]$loc.Channel -ceq 'SecurityTemplate' -and [string]$loc.TemplateSection -ceq 'Registry Values' -and $loc.Key -and $null -ne $loc.ValueName)
            if (-not $isReg) { continue }
            if (@($mine | Where-Object { [string]$_.Key -ieq [string]$loc.Key -and [string]$_.ValueName -ieq [string]$loc.ValueName }).Count -ne 1) { throw "$label locator '$($loc.EntryId)' has no unique captured registry state." }
        }
        foreach ($row in $mine) {
            $tl = "$label target '$($row.Key)\$($row.ValueName)'"
            if ($row.Key -isnot [string] -or $row.Key -notmatch '^(?i:HKLM)\\[^\\].*[^\\]$' -or $row.Key -match '[\r\n]') { throw "$tl has an invalid key identity." }
            if ($row.ValueName -isnot [string]) { throw "$tl has an invalid value name." }
            if ($row.RegistryPolPresent -isnot [bool]) { throw "$tl has no boolean RegistryPolPresent." }
            $live = ConvertTo-LocalRestoreLive -Live $row.Live -Label $tl
            $stored = $null
            if ($row.RegistryPolPresent) {
                if ($row.RegistryPolRecord -isnot [string] -or $row.RegistryPolRecord -eq '') { throw "$tl is marked stored-present without record bytes." }
                $rec = ConvertFrom-LocalRestoreRecord -Base64 $row.RegistryPolRecord -Key $row.Key -ValueName $row.ValueName -Label $tl
                $stored = [pscustomobject]@{ Present = $true; Bytes = $rec.Bytes; Type = $rec.Type; Text = $rec.Text }
            } else {
                if ($null -ne $row.RegistryPolRecord -and [string]$row.RegistryPolRecord -ne '') { throw "$tl is marked stored-absent but carries record bytes." }
                $stored = [pscustomobject]@{ Present = $false; Bytes = $null; Type = $null; Text = $null }
            }
            $id = ([string]$row.Key).ToLowerInvariant() + '|' + ([string]$row.ValueName).ToLowerInvariant()
            $t = [pscustomobject]@{ SectionId = $name; Key = [string]$row.Key; ValueName = [string]$row.ValueName; Live = $live; Stored = $stored }
            if ($targets.ContainsKey($id)) {
                $o = $targets[$id]
                $same = ($o.Live.Exists -eq $live.Exists) -and ([string]$o.Live.Kind -ceq [string]$live.Kind) -and ([string]$o.Live.Text -ceq [string]$live.Text) -and ($o.Stored.Present -eq $stored.Present) -and ([Convert]::ToBase64String([byte[]]@($o.Stored.Bytes)) -ceq [Convert]::ToBase64String([byte[]]@($stored.Bytes)))
                if (-not $same) { throw "$tl is captured differently by sections '$($o.SectionId)' and '$name'." }
                continue
            }
            $targets[$id] = $t
        }

        # Non-registry security targets come from the captured security export.
        $secLocs = @($locators | Where-Object { [string]$_.Channel -ceq 'SecurityTemplate' -and [string]$_.TemplateSection -cne 'Registry Values' })
        if ($secLocs.Count -gt 0) {
            if ($channels -cnotcontains 'SecurityTemplate' -or $files -cnotcontains 'security.inf') { throw "$label has security targets but no captured security.inf." }
            $inf = ConvertFrom-LocalVerifySecurityInf -Text ([string](Get-Content -LiteralPath (Join-Path $folder 'security.inf') -Raw -ErrorAction Stop))
            foreach ($loc in $secLocs) {
                $sec = [string]$loc.TemplateSection; $key = [string]$loc.TemplateKey
                if ($sec -notmatch '^[A-Za-z][A-Za-z ]*$' -or $key -notmatch '^[\w\.\-]+$') { throw "$label security locator '$($loc.EntryId)' has an invalid section/key identity." }
                $table = $inf[$sec]; $found = $null
                if ($table) { foreach ($k in $table.Keys) { if ($k -ieq $key) { $found = [string]$table[$k]; break } } }
                if ($null -eq $found -and $sec -cne 'Privilege Rights') { throw "$label captured security export has no prior [$sec] $key; absence cannot be restored with a template." }
                if ($null -ne $found -and $found -match '[\r\n]') { throw "$label captured [$sec] $key value is malformed." }
                $sid = $sec.ToLowerInvariant() + '|' + $key.ToLowerInvariant()
                if (-not $security.ContainsKey($sid)) { $security[$sid] = [pscustomobject]@{ SectionId = $name; Section = $sec; Key = $key; Value = $(if ($null -eq $found) { '' } else { $found }); WasAbsent = ($null -eq $found -or $found.Trim() -eq '') } }
            }
        }
        if ($channels -ccontains 'Firewall') {
            if ($files -cnotcontains 'firewall.wfw') { throw "$label has a Firewall channel but no captured firewall.wfw." }
            $fwPath = Assert-LocalRestoreFile -Folder $folder -Name 'firewall.wfw' -Label $label
            if ((Get-Item -LiteralPath $fwPath).Length -eq 0) { throw "$label firewall export is empty." }
            $policyPath = $null
            if ($files -ccontains 'firewall-policy.json') {
                $policyPath = Assert-LocalRestoreFile -Folder $folder -Name 'firewall-policy.json' -Label $label
                $snap = Get-Content -LiteralPath $policyPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                if ($null -eq $snap -or $snap.Mode -cne 'Policy' -or $null -eq $snap.PSObject.Properties['Profiles'] -or $null -eq $snap.PSObject.Properties['Rules']) { throw "$label firewall-policy.json is malformed." }
            }
            $firewall += [pscustomobject]@{ SectionId = $name; Path = $fwPath; PolicyPath = $policyPath }
        }
        $sectionRows += [pscustomobject]@{ SectionId = $name; Channels = $channels }
    }
    return [pscustomobject]@{ BackupPath = $folder; Sections = @($sectionRows); Targets = @($targets.Values | Sort-Object Key, ValueName); Security = @($security.Values | Sort-Object Section, Key); Firewall = @($firewall) }
}

# ---------------------------------------------------------------- plan text

function Format-LocalRestoreAction {
    param($Plan)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($t in $Plan.Targets) {
        $lines.Add("[$($t.SectionId)] Registry.pol: " + $(if ($t.Stored.Present) { "restore stored record $($t.Key)\$($t.ValueName) ($($t.Stored.Type) = $($t.Stored.Text))" } else { "remove stored record $($t.Key)\$($t.ValueName) (absent when captured)" }))
    }
    foreach ($s in $Plan.Security) {
        $lines.Add("[$($s.SectionId)] LGPO /s security template: [$($s.Section)] $($s.Key) = " + $(if ($s.WasAbsent) { '<empty> (absent when captured)' } else { $s.Value }))
    }
    if ($Plan.Targets.Count -gt 0 -or $Plan.Security.Count -gt 0) { $lines.Add('Policy refresh: gpupdate /target:computer (after stored and security state, before live values)') }
    foreach ($t in $Plan.Targets) {
        $lines.Add("[$($t.SectionId)] Live registry: " + $(if ($t.Live.Exists) { "set $($t.Key)\$($t.ValueName) $($t.Live.Type) = $($t.Live.Text)" } else { "remove value $($t.Key)\$($t.ValueName) (absent when captured)" }))
    }
    foreach ($f in $Plan.Firewall) {
        if ($f.PolicyPath) {
            $lines.Add("[$($f.SectionId)] Firewall (local policy): remove the CCDC-Allow-* rules this run added to the local Group Policy store and reset the local-policy profile settings recorded in '$($f.PolicyPath)'. The whole-policy .wfw import is NOT used.")
            continue
        }
        $lines.Add("[$($f.SectionId)] Firewall: netsh advfirewall import '$($f.Path)'. BREADTH: this replaces the ENTIRE Windows Firewall policy (all profiles and every rule), not only this section's rules. No port is opened or verified afterwards; exactly the captured policy is put back.")
    }
    return @($lines)
}

# ---------------------------------------------------------------- security template + readback

function ConvertTo-LocalRestoreSecurityTemplate {
    param([object[]]$Security)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n")
    foreach ($g in @($Security | Group-Object Section)) {
        [void]$sb.Append("[$($g.Name)]`r`n")
        foreach ($s in $g.Group) { [void]$sb.Append("$($s.Key) = $($s.Value)`r`n") }
    }
    return $sb.ToString()
}

function Test-LocalRestoreReadback {
    # Reuses the shared readback seam; compares observed evidence to the CAPTURED state
    # (including absence), independently for live and stored sources.
    param($Plan, [string]$PolicyPath)
    $context = New-LocalReadbackContext -PolicyPath $PolicyPath
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $add = { param($section, $source, $target, $ok, $detail) $rows.Add([pscustomobject]@{ SectionId = $section; Source = $source; Target = $target; Ok = [bool]$ok; Detail = $detail }) }
    foreach ($t in $Plan.Targets) {
        $placeholder = 'restore-readback'
        $type = if ($t.Live.Exists) { $t.Live.Type } else { 'REG_DWORD' }
        $text = if ($t.Live.Exists -and [string]$t.Live.Text -ne '') { $t.Live.Text } else { $placeholder }
        $entry = [pscustomobject]@{ Id = "restore:$($t.Key)\$($t.ValueName)"; Channel = 'RegistryPolicy'; Key = $t.Key; ValueName = $t.ValueName; Type = $type; Readback = @{ Method = 'RegistryRead'; Expected = $text } }
        $r = Get-LocalEntryReadback -Entry $entry -Context $context -SectionId $t.SectionId
        $name = "$($t.Key)\$($t.ValueName)"
        if ($r.Status -ceq 'NoEvidence' -or $null -eq $r.Live -or $null -eq $r.Stored) { & $add $t.SectionId 'Live' $name $false "no readback evidence ($($r.Reason))"; & $add $t.SectionId 'Stored' $name $false "no readback evidence ($($r.Reason))"; continue }
        $lv = $r.Live
        if ($lv.State -ceq 'Unavailable') { & $add $t.SectionId 'Live' $name $false $lv.Detail }
        elseif (-not $t.Live.Exists -and $lv.State -cne 'Absent' -and (Test-LocalRestoreProtectedValue -Key $t.Key -ValueName $t.ValueName)) { & $add $t.SectionId 'Live' $name $true 'kept: a service definition value is never deleted' }
        elseif (-not $t.Live.Exists) { & $add $t.SectionId 'Live' $name ($lv.State -ceq 'Absent') $(if ($lv.State -ceq 'Absent') { 'absent as captured' } else { 'value present but was absent when captured' }) }
        else { $ok = ($lv.State -in 'Match', 'Mismatch') -and ([string]$lv.Type -ceq $t.Live.Type) -and ([string]$lv.Text -ceq [string]$t.Live.Text); & $add $t.SectionId 'Live' $name $ok $(if ($ok) { 'matches capture' } else { "live is $($lv.State) ($($lv.Type) '$($lv.Text)'), captured $($t.Live.Type) '$($t.Live.Text)'" }) }
        $st = $r.Stored
        if ($st.State -ceq 'Unavailable') { & $add $t.SectionId 'Stored' $name $false $st.Detail }
        elseif (-not $t.Stored.Present) { & $add $t.SectionId 'Stored' $name ($st.State -ceq 'Absent') $(if ($st.State -ceq 'Absent') { 'absent as captured' } else { 'stored record present but was absent when captured' }) }
        else { $ok = ($st.State -in 'Match', 'Mismatch') -and ([string]$st.Type -ceq $t.Stored.Type) -and ([string]$st.Text -ceq [string]$t.Stored.Text); & $add $t.SectionId 'Stored' $name $ok $(if ($ok) { 'matches capture' } else { "stored is $($st.State) ($($st.Type) '$($st.Text)'), captured $($t.Stored.Type) '$($t.Stored.Text)'" }) }
    }
    foreach ($s in $Plan.Security) {
        $expected = if ($s.WasAbsent) { 'restore-readback' } else { $s.Value }
        $entry = [pscustomobject]@{ Id = "restore:[$($s.Section)]$($s.Key)"; Channel = 'SecurityTemplate'; TemplateSection = $s.Section; TemplateKey = $s.Key; Readback = @{ Method = 'SecEditExport'; Expected = $expected } }
        $r = Get-LocalEntryReadback -Entry $entry -Context $context -SectionId $s.SectionId
        $name = "[$($s.Section)] $($s.Key)"; $ev = $r.Security
        if ($null -eq $ev -or $ev.State -ceq 'Unavailable') { & $add $s.SectionId 'Security' $name $false $(if ($ev) { $ev.Detail } else { "no readback evidence ($($r.Reason))" }) }
        elseif ($s.WasAbsent) { $ok = ($ev.State -ceq 'Absent') -or ([string]$ev.Text).Trim() -eq ''; & $add $s.SectionId 'Security' $name $ok $(if ($ok) { 'empty/absent as captured' } else { "security value is '$($ev.Text)' but was empty when captured" }) }
        else { $ok = ($ev.State -ceq 'Match'); & $add $s.SectionId 'Security' $name $ok $(if ($ok) { 'matches capture' } else { [string]$ev.Detail }) }
    }
    # PowerShell 7's array binder can throw "Argument types do not match" when
    # wrapping a generic List[object] that contains mixed adapter result types.
    # Return the concrete array directly; callers capture its rows with @().
    return $rows.ToArray()
}
