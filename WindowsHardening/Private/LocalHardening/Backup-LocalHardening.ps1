# One-shot local hardening pre-mutation backup. Internal helpers only.
# Backup consumes the filtered Select-LocalSection result. -Sections remains an
# internal compatibility input for focused boundary fixtures.
# New-LocalHardeningBackup must be called OUTSIDE Invoke-HardeningOperation (which swallows
# exceptions). Invoke-LocalBackupGatedRun is the minimal consumer: it captures once, outside any
# wrapper, then hands the same capture token to every later step. Full runner wiring is task 13.

function Get-LocalBackupRegistryRoot {
    param([string]$PolicyRoot)
    if ($PolicyRoot) { return $PolicyRoot }
    return (Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol')
}

function Invoke-LocalBackupNative {
    param([Parameter(Mandatory=$true)][string]$FilePath,[string[]]$ArgumentList,[Parameter(Mandatory=$true)][string]$OutputPath)
    $out = @(& $FilePath @ArgumentList 2>&1); $code = $LASTEXITCODE
    $out | Out-File -LiteralPath ($OutputPath + '.log') -Encoding UTF8
    if ($code -ne 0) { throw "Backup command '$FilePath $($ArgumentList -join ' ')' failed with exit code ${code}: $($out -join ' ')" }
}

function Invoke-LocalBackupCommand {
    param([string]$FilePath,[string[]]$ArgumentList,[string]$OutputPath)
    if ([IO.Path]::GetFileName($FilePath) -ieq 'LGPO.exe') {
        $result = Invoke-LgpoProcess -ExecutablePath $FilePath -ArgumentList $ArgumentList
        @("ExitCode: $($result.ExitCode)", 'StdOut:', $result.StdOut, 'StdErr:', $result.StdErr) |
            Set-Content -LiteralPath ($OutputPath + '.log') -Encoding UTF8
        if ($result.ExitCode -ne 0) { throw "LGPO $($ArgumentList -join ' ') failed with exit code $($result.ExitCode). StdOut: $($result.StdOut) StdErr: $($result.StdErr)" }
        return
    }
    Invoke-LocalBackupNative -FilePath $FilePath -ArgumentList $ArgumentList -OutputPath $OutputPath
}

function Get-LocalBackupSelectedSections {
    param($Selection,[object[]]$Sections,[string]$CatalogPath)
    if ($null -ne $Selection) {
        if ($null -eq $Selection.Selected) { throw 'New-LocalHardeningBackup: -Selection must be a Select-LocalSection result.' }
        $selected = @($Selection.Selected)
        foreach ($row in $selected) {
            if (-not $row.Selected -or $null -eq $row.Section -or $null -eq $row.Entries) { throw 'New-LocalHardeningBackup: malformed selected-section row.' }
        }
        return $selected
    }
    if ($null -eq $Sections) { throw 'New-LocalHardeningBackup: supply -Selection or -Sections.' }
    $result = @()
    foreach ($s in $Sections) {
        if ($s.Section) { $result += $s }
        else { $result += [pscustomobject]@{ Selected=$true; SectionId=$s.Id; Section=$s; Channels=@($s.Channels); Entries=@($s.Entries) } }
    }
    return $result
}

function Get-LocalBackupSelectedRegistryKeys {
    param($SelectedSections)
    $result = @()
    foreach ($row in $SelectedSections) {
        $section = $row.Section
        $bases = @($section.BackupKeys)
        $entries = @($row.Entries | Where-Object {
            $_.Channel -eq 'RegistryPolicy' -or
            ($_.Channel -eq 'SecurityTemplate' -and $_.TemplateSection -eq 'Registry Values' -and $_.Key -and $_.ValueName)
        })
        foreach ($base in $bases) {
            $names = @()
            foreach ($entry in $entries) {
                $key = ([string]$entry.Key).TrimEnd('\'); $root = ([string]$base).TrimEnd('\')
                if ($key -ieq $root) { $names += [string]$entry.ValueName }
                elseif ($key.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) { $names += ($key.Substring($root.Length + 1) + '\' + [string]$entry.ValueName) }
            }
            $result += [pscustomobject]@{ SectionId=[string]$row.SectionId; Key=[string]$base; ValueNames=[string[]]@($names | Select-Object -Unique) }
        }
    }
    return $result
}

function Test-LocalBackupSecurityInf {
    param([Parameter(Mandatory=$true)][string]$Path)
    $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    foreach ($header in '[Version]','[System Access]','[Privilege Rights]') {
        if ($text.IndexOf($header, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    }
    return $true
}

function New-LocalHardeningBackup {
    [CmdletBinding()]
    param(
        [object[]]$Sections,
        $Selection,
        [string]$CatalogPath,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [Parameter(Mandatory=$true)][string]$LgpoPath,
        [string]$PolicyRoot,
        [scriptblock]$RegistryReader,
        [scriptblock]$NativeRunner,
        [string]$Timestamp
    )
    if (-not $RegistryReader) {
        $RegistryReader = { param($key,$name) $p = 'Registry::HKEY_LOCAL_MACHINE\' + $key.Substring(5); try { if (-not (Test-Path -LiteralPath $p -ErrorAction Stop)) { return [pscustomobject]@{ Exists=$false } }; $k=Get-Item -LiteralPath $p -ErrorAction Stop; if ($k.GetValueNames() -notcontains $name) { return [pscustomobject]@{ Exists=$false } }; $kind=$k.GetValueKind($name).ToString(); $v=$k.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); return [pscustomobject]@{ Exists=$true; Type=$kind; Data=$v } } catch { throw "Could not read registry value '$key\$name': $($_.Exception.Message)" } }
    }
    if (-not $NativeRunner) { $NativeRunner = { param($file,$arguments,$out) Invoke-LocalBackupCommand -FilePath $file -ArgumentList $arguments -OutputPath $out } }
    if ($null -ne $Selection -and $Selection.CatalogPath) {
        if ($CatalogPath -and [IO.Path]::GetFullPath($CatalogPath) -ine [IO.Path]::GetFullPath([string]$Selection.CatalogPath)) {
            throw 'New-LocalHardeningBackup: -CatalogPath does not match the catalog path used to create -Selection.'
        }
        if (-not $CatalogPath) { $CatalogPath = [string]$Selection.CatalogPath }
    }
    $selectedSections = @(Get-LocalBackupSelectedSections -Selection $Selection -Sections $Sections -CatalogPath $CatalogPath)
    if (-not (Test-Path -LiteralPath $BackupRoot -PathType Container)) { New-Item -Path $BackupRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null }
    $stamp = if ($Timestamp) { $Timestamp } else { [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') }
    $folder = Join-Path $BackupRoot "LocalHardening_$stamp"
    $suffix = 0
    while (Test-Path -LiteralPath $folder) { $suffix++; $folder = Join-Path $BackupRoot "LocalHardening_${stamp}_$suffix" }
    New-Item -Path $folder -ItemType Directory -ErrorAction Stop | Out-Null
    try {
        $allKeys = @(Get-LocalBackupSelectedRegistryKeys -SelectedSections $selectedSections)
        $registryPol = Get-LocalBackupRegistryRoot -PolicyRoot $PolicyRoot
        $polRecords = @(Get-LocalRegistryPolRecords -Path $registryPol)
        $state = @(); $sectionIndex = @()
        foreach ($row in $selectedSections) {
            $s = $row.Section
            $sectionId = [string]$row.SectionId
            $names = @($allKeys | Where-Object SectionId -eq $sectionId)
            foreach ($keyInfo in $names) {
                foreach ($relative in @($keyInfo.ValueNames)) {
                    $leaf = $relative -split '\\'; $valueName = $leaf[-1]; $regKey = [string]$keyInfo.Key
                    if ($leaf.Count -gt 1) { $regKey += '\' + (($leaf[0..($leaf.Count-2)]) -join '\') }
                    $live = & $RegistryReader $regKey $valueName
                    $targetKey = ConvertTo-LocalRegistryPolKey -Key $regKey
                    $matches = @($polRecords | Where-Object { $_.Key -ieq $targetKey -and $_.ValueName -ieq $valueName })
                    if ($matches.Count -gt 1) { throw "Registry.pol contains duplicate records for $regKey\$valueName." }
                    $entryIds = @($row.Entries | Where-Object { $_.Key -ieq $regKey -and $_.ValueName -ieq $valueName } | ForEach-Object { [string]$_.Id })
                    $state += [pscustomobject]@{ SectionId=$sectionId; EntryIds=$entryIds; Key=$regKey; ValueName=$valueName; Live=$live; RegistryPolPresent=($matches.Count -eq 1); RegistryPolRecord=if ($matches.Count -eq 1) { [Convert]::ToBase64String($matches[0].Bytes) } else { $null } }
                }
            }
            $artifacts = @(foreach ($c in @($s.Channels)) { switch ($c) { RegistryPolicy { 'LGPO' } SecurityTemplate { 'SecurityTemplate' } AuditPolicy { 'AuditPolicy' } Firewall { 'Firewall' } } }) | Select-Object -Unique
            $files = @(foreach ($a in $artifacts) { switch ($a) { LGPO { 'LGPO'; 'Registry.pol.snapshot' } SecurityTemplate { 'security.inf' } AuditPolicy { 'audit.csv' } Firewall { 'firewall.wfw' } } }) | Select-Object -Unique
            $locators = @($row.Entries | ForEach-Object { [pscustomobject]@{ EntryId=[string]$_.Id; Channel=[string]$_.Channel; Key=$_.Key; ValueName=$_.ValueName; TemplateSection=$_.TemplateSection; TemplateKey=$_.TemplateKey; TemplateValue=$_.TemplateValue; RestoreSource=$_.RestoreSource } })
            $sectionIndex += [pscustomobject]@{ SectionId=$sectionId; Name=[string]$s.DisplayName; Description=[string]$s.Description; Gate=[string]$s.Gate; SelectionBasis=[string]$row.SelectionBasis; CatalogPath=$CatalogPath; Channels=@($row.Channels); Artifacts=@($artifacts); Locators=$locators; Files=@($files) }
        }
        $polFile = Join-Path $folder 'Registry.pol.snapshot'
        if (Test-Path -LiteralPath $registryPol -PathType Leaf) { Copy-Item -LiteralPath $registryPol -Destination $polFile -ErrorAction Stop } else { [IO.File]::WriteAllBytes($polFile,[byte[]](0x50,0x52,0x65,0x67,1,0,0,0)) }
        $lgpoBackup = Join-Path $folder 'LGPO'; New-Item -ItemType Directory -Path $lgpoBackup -Force | Out-Null; & $NativeRunner $LgpoPath @('/b',$lgpoBackup) (Join-Path $folder 'lgpo')
        if (-not (Test-Path -LiteralPath $lgpoBackup -PathType Container) -or @(Get-ChildItem -LiteralPath $lgpoBackup -Recurse -File).Count -eq 0) { throw 'LGPO /b returned success but produced no backup contents.' }
        $lgpoPol = @(Get-ChildItem -LiteralPath $lgpoBackup -Filter Registry.pol -Recurse -File | Where-Object { $_.FullName -match '(?i)[\\/]Machine[\\/]Registry\.pol$' })
        if ($lgpoPol.Count -gt 1) { throw 'LGPO /b produced multiple Machine Registry.pol artifacts.' }
        $storedRecords = @(); if ($lgpoPol.Count -eq 1) { $storedRecords = @(Get-LocalRegistryPolRecords -Path $lgpoPol[0].FullName) }
        foreach ($target in $state) {
            $found = @($storedRecords | Where-Object { $_.Key -ieq (ConvertTo-LocalRegistryPolKey -Key $target.Key) -and $_.ValueName -ieq $target.ValueName })
            if ($found.Count -gt 1) { throw "LGPO /b contains duplicate records for captured target '$($target.Key)\$($target.ValueName)'." }
            if (($found.Count -eq 1) -ne [bool]$target.RegistryPolPresent) { throw "LGPO /b Machine Registry.pol does not match captured policy target '$($target.Key)\$($target.ValueName)'." }
            if ($found.Count -eq 1 -and [Convert]::ToBase64String($found[0].Bytes) -ne [string]$target.RegistryPolRecord) { throw "LGPO /b Machine Registry.pol record differs from captured target '$($target.Key)\$($target.ValueName)'." }
        }
        if ($lgpoPol.Count -eq 0 -and $storedRecords.Count -ne 0) { throw 'LGPO /b Machine Registry.pol artifact is missing for captured stored policy.' }
        $fw = Join-Path $folder 'firewall.wfw'; & $NativeRunner 'netsh.exe' @('advfirewall','export',$fw) (Join-Path $folder 'firewall')
        if (-not (Test-Path -LiteralPath $fw -PathType Leaf) -or (Get-Item -LiteralPath $fw).Length -eq 0) { throw 'Firewall export returned success but produced no artifact.' }
        $audit = Join-Path $folder 'audit.csv'; & $NativeRunner 'auditpol.exe' @('/backup',"/file:$audit") (Join-Path $folder 'auditpol')
        if (-not (Test-Path -LiteralPath $audit -PathType Leaf) -or (Get-Item -LiteralPath $audit).Length -eq 0) { throw 'auditpol backup returned success but produced no artifact.' }
        $auditHeader = [string](Get-Content -LiteralPath $audit -TotalCount 1 -ErrorAction Stop)
        if ($auditHeader -notmatch '^\s*(\xEF\xBB\xBF|\uFEFF)?Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\s*$') { throw 'auditpol backup returned success but its CSV header is missing or malformed.' }
        $securitySections = @($selectedSections | Where-Object { $_.Channels -contains 'SecurityTemplate' })
        if ($securitySections.Count) {
            $sec = Join-Path $folder 'security.inf'; & $NativeRunner 'secedit.exe' @('/export','/cfg',$sec,'/areas','SECURITYPOLICY','USER_RIGHTS') (Join-Path $folder 'secedit')
            if (-not (Test-Path -LiteralPath $sec -PathType Leaf) -or (Get-Item -LiteralPath $sec).Length -eq 0 -or -not (Test-LocalBackupSecurityInf -Path $sec)) { throw 'Security template export returned success but its INF artifact is missing or malformed.' }
        }
        foreach ($entry in $sectionIndex) { foreach ($f in @($entry.Files)) { if (-not (Test-Path -LiteralPath (Join-Path $folder $f))) { throw "Section '$($entry.SectionId)' index names '$f' but it is not in the backup folder." } } }
        ConvertTo-Json -InputObject @($state) -Depth 12 | Set-Content -LiteralPath (Join-Path $folder 'RegistryState.json') -Encoding UTF8
        ConvertTo-Json -InputObject @($sectionIndex) -Depth 8 | Set-Content -LiteralPath (Join-Path $folder 'SectionArtifacts.json') -Encoding UTF8
        # Validate serialized artifacts before returning the capture token.
        $null = Get-Content -LiteralPath (Join-Path $folder 'RegistryState.json') -Raw | ConvertFrom-Json -ErrorAction Stop
        $null = Get-Content -LiteralPath (Join-Path $folder 'SectionArtifacts.json') -Raw | ConvertFrom-Json -ErrorAction Stop
        return [pscustomobject]@{ Path=$folder; CapturedAt=[datetime]::UtcNow; StatePath=(Join-Path $folder 'RegistryState.json'); IndexPath=(Join-Path $folder 'SectionArtifacts.json') }
    } catch { throw "Local hardening pre-mutation backup failed in '$folder': $($_.Exception.Message) [$($_.ScriptStackTrace)]" }
}


function Invoke-LocalBackupGatedRun {
    # Minimal consumer: capture once (outside any exception-swallowing wrapper), then give the
    # same token to every step. A capture failure propagates and no step runs.
    [CmdletBinding()]
    param(
        [object[]]$Sections,
        $Selection,
        [string]$CatalogPath,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [Parameter(Mandatory=$true)][string]$LgpoPath,
        [Parameter(Mandatory=$true)][scriptblock[]]$Step,
        [scriptblock]$StepRunner,
        [hashtable]$BackupParameter = @{}
    )
    $captureParams = @{} + $BackupParameter
    if ($null -ne $Selection) { $captureParams.Selection = $Selection }
    elseif ($null -ne $Sections) { $captureParams.Sections = $Sections }
    if ($CatalogPath) { $captureParams.CatalogPath = $CatalogPath }
    $capture = New-LocalHardeningBackup -BackupRoot $BackupRoot -LgpoPath $LgpoPath @captureParams
    if (-not $StepRunner) { $StepRunner = { param($block,$token) & $block $token } }
    foreach ($s in $Step) { & $StepRunner $s $capture }
    return $capture
}
