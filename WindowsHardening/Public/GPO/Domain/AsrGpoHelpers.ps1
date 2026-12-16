# Helpers for the Domain ASR GPO (spec loading and Defender prerequisite check-and-warn).
# Prerequisites are checked and warned about only here; the orchestrators call Enable-Defender separately (best-effort, 2026-12-14).
# See WindowsHardening/ASR-COVERAGE.md "Prerequisites".

function Get-CcdcAsrSpec {
    [CmdletBinding()]
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $script:DataPath 'AsrGpoSpec.psd1' }
    if (-not (Test-Path -LiteralPath $Path)) { throw "ASR spec not found: $Path" }
    Import-PowerShellDataFile -Path $Path
}

# Internal. Converts a Defender boolean-ish value to $true/$false, or $null when missing/unusable.
# Accepts [bool], 0/1 numerics, and the strings True/False/0/1.
function ConvertTo-CcdcAsrBool {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $t = ([string]$Value).Trim()
    if ($t -match '^(?i:true|1)$') { return $true }
    if ($t -match '^(?i:false|0)$') { return $false }
    return $null
}

# Internal. Converts MAPSReporting to $true (on) / $false (off) / $null (unusable).
# Accepts 0/1/2 (numeric or string) and the names Disabled/Basic/Advanced.
function ConvertTo-CcdcAsrMapsState {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    $t = ([string]$Value).Trim()
    if ($t -match '^(?i:disabled)$') { return $false }
    if ($t -match '^(?i:basic|advanced)$') { return $true }
    if ($t -match '^[0-2]$') { return ([int]$t -gt 0) }
    return $null
}

# Internal. Checks Defender prerequisites for ASR. Never throws for a prerequisite gap.
# Returns [pscustomobject] Ok (bool), Warnings (string[]), TamperProtected (bool or $null), PlatformVersion (string or $null).
function Test-DomainAsrPrerequisite {
    [CmdletBinding()]
    param([object]$State = $null, [object]$Spec = $null)

    $warnings = New-Object System.Collections.ArrayList
    $tamper = $null
    $platformVersion = $null
    $baselineName = 'CCDC v1 Defender Baseline'
    $add = {
        param([string]$Text)
        [void]$warnings.Add($Text)
        Write-Status -Level Warning -Tag ASR $Text -State $State
    }

    try {
        if (-not $Spec) { $Spec = Get-CcdcAsrSpec }
        $cloudRules = @(@($Spec.Rules) | Where-Object { $_.RequiresCloud } | ForEach-Object { $_.Name })
    } catch {
        $cloudRules = @()
        & $add "Could not load ASR spec to list cloud-dependent rules: $($_.Exception.Message)"
    }
    $cloudText = if ($cloudRules.Count -gt 0) { $cloudRules -join '; ' } else { 'cloud-dependent rules (prevalence, obfuscated scripts, ransomware)' }

    # (a) Defender Baseline GPO linked and enabled at the domain root.
    try {
        $rootDn = (Get-ADDomain -ErrorAction Stop).DistinguishedName
        $links = @((Get-GPInheritance -Target $rootDn -ErrorAction Stop).GpoLinks)
        $link = $links | Where-Object { $_.DisplayName -eq $baselineName } | Select-Object -First 1
        if (-not $link) {
            & $add "'$baselineName' is not linked at the domain root; real-time protection, cloud protection and Block at First Sight are not delivered domain-wide. Degraded rules: $cloudText."
        } elseif (-not $link.Enabled) {
            & $add "'$baselineName' is linked at the domain root but the link is disabled; Defender prerequisites are not delivered. Degraded rules: $cloudText."
        }
    } catch {
        & $add "Could not verify '$baselineName' link at the domain root: $($_.Exception.Message)"
    }

    # (b) Local Defender state (the DC running this tool). Member servers are not checked;
    # each member's Defender version (Get-MpComputerStatus AMProductVersion) must be checked on the member itself.
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            $mode = $st.AMRunningMode
            if ([string]::IsNullOrWhiteSpace([string]$mode)) {
                & $add 'Defender AV running mode (AMRunningMode) is not reported, which is typical of the old built-in Defender on Server 2016/2012 R2; primary/active status cannot be confirmed.'
            } elseif ($mode -ne 'Normal') {
                & $add "Defender AV running mode is '$mode' (not Normal); ASR rules require Defender AV as primary active antivirus and will not enforce. All ASR rules are degraded."
            }
            $verText = [string]$st.AMProductVersion
            $parsedVer = $null
            if (-not [string]::IsNullOrWhiteSpace($verText)) {
                $platformVersion = $verText.Trim()
                $m = [regex]::Match($platformVersion, '^\d+(\.\d+){1,3}')
                if ($m.Success) { try { $parsedVer = [version]$m.Value } catch { $parsedVer = $null } }
            }
            if ($null -eq $parsedVer) {
                & $add 'Defender AMProductVersion is missing or could not be parsed; ASR enforcement could not be verified on this host.'
            } elseif ($parsedVer -lt [version]'4.18') {
                & $add "Defender version $platformVersion is older than 4.18; ASR rules are delivered by GPO but are not expected to enforce on this host (Server 2016/2012 R2 need the updated Defender, KB4052623). All ASR rules are degraded."
            }
            $av = ConvertTo-CcdcAsrBool $st.AntivirusEnabled
            if ($null -eq $av) {
                & $add 'Defender AntivirusEnabled is missing, null or unusable; antivirus state could not be verified on this host. Affected rules: all ASR rules.'
            } elseif (-not $av) {
                & $add 'Defender antivirus is disabled on this host; ASR rules will not enforce. All ASR rules are degraded.'
            }
            $rtp = ConvertTo-CcdcAsrBool $st.RealTimeProtectionEnabled
            if ($null -eq $rtp) {
                & $add 'Defender RealTimeProtectionEnabled is missing, null or unusable; real-time protection could not be verified on this host. Affected rules: all ASR rules.'
            } elseif (-not $rtp) {
                & $add 'Defender real-time protection is off on this host; ASR rules require it. All ASR rules are degraded.'
            }
            if ($null -ne $st.IsTamperProtected) { $tamper = [bool]$st.IsTamperProtected }
        } catch {
            & $add "Get-MpComputerStatus failed: $($_.Exception.Message)"
        }
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $maps = ConvertTo-CcdcAsrMapsState $pref.MAPSReporting
            if ($null -eq $maps) {
                & $add "Defender MAPSReporting (cloud-delivered protection) is missing, null or unusable; it could not be verified on this host. Affected rules: $cloudText."
            } elseif (-not $maps) {
                & $add "Cloud-delivered protection (MAPS) is off on this host. Degraded rules: $cloudText."
            }
        } catch {
            & $add "Get-MpPreference failed: $($_.Exception.Message)"
        }
    } else {
        & $add 'Defender cmdlets (Get-MpComputerStatus) are not available on this host; local Defender state (AV mode, real-time protection, cloud protection) could not be verified.'
    }

    # (c) Tamper Protection: informational only.
    $tpText = switch ($tamper) { $true { 'on' } $false { 'off' } default { 'unknown' } }
    Write-Status -Level Info -Tag ASR "Tamper Protection is $tpText on this host. It is not GPO-configurable (Intune/Defender portal only) - known gap." -State $State

    [pscustomobject]@{
        Ok              = ($warnings.Count -eq 0)
        Warnings        = @($warnings)
        TamperProtected = $tamper
        PlatformVersion = $platformVersion
    }
}

# Internal. Resolves the bundled ASR backup root and validates both expected backups exist.
function Get-CcdcAsrGpoBackupRoot {
    [CmdletBinding()]
    param([string]$AsrBackupPath, [object]$Spec = $null, [string]$BackupRoot)

    if (-not $Spec) { $Spec = Get-CcdcAsrSpec }
    $root = if ($AsrBackupPath) { $AsrBackupPath } else { Get-CcdcPackagedGpoBackupRoot -Folder DomainAsr -BackupRoot $BackupRoot }
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        throw "ASR GPO backup folder not found: '$root'. Pass an existing ASR backup folder to -AsrBackupPath."
    }
    $names = @($Spec.Gpos.Main.Name, $Spec.Gpos.ExchangeWebshell.Name)
    Assert-CcdcDraftBackups -BackupRoot $root -RequiredNames $names -PackageLabel "ASR GPO backups at '$root'"
    return $root
}

# Internal. Detects Exchange servers. Returns [pscustomobject] Names (string[]) and Source
# ('AD configuration partition', 'Exchange Servers group' or 'None'). Never throws for "no Exchange".
# Does NOT use the hardening 'Mail' role selection (generic mail role, not Exchange).
function Find-CcdcExchangeServer {
    [CmdletBinding()]
    param([object]$State = $null)

    $names = New-Object System.Collections.ArrayList
    $source = 'Unresolved'
    $adVerifiedAbsent = $false
    $groupVerifiedAbsent = $false
    $adFailure = $null

    try {
        $configDn = $null
        if (Get-Command Get-ADRootDSE -ErrorAction SilentlyContinue) {
            $configDn = [string](Get-ADRootDSE -ErrorAction Stop).configurationNamingContext
        }
        if (-not $configDn) { $configDn = 'CN=Configuration,' + (Get-CcdcDomainRootDn) }
        $objs = @(Get-ADObject -SearchBase $configDn -LDAPFilter '(objectClass=msExchExchangeServer)' `
            -Properties name, dNSHostName -ErrorAction Stop)
        foreach ($o in $objs) {
            $n = $null
            if ($o.dNSHostName) { $n = ([string]$o.dNSHostName).Split('.')[0] }
            if (-not $n) { $n = [string]$o.Name }
            if ($n -and $names -notcontains $n) { [void]$names.Add($n) }
        }
        if ($names.Count -gt 0) { $source = 'AD configuration partition (msExchExchangeServer)' }
        else { $adVerifiedAbsent = $true }
    } catch {
        $msg = [string]$_.Exception.Message
        $id = [string]$_.FullyQualifiedErrorId
        # Missing Exchange schema/class/partition is a legitimate fallback case. Connectivity,
        # access and RPC errors are not evidence of absence.
        if ($msg -match 'invalid class|no such object|object not found|no object' -or $id -match 'ADIdentityNotFound') {
            $adVerifiedAbsent = $true
            Write-Status -Level Info -Tag ASR "Exchange schema/objects unavailable; trying group fallback: $msg" -State $State
        } else { $adFailure = "Exchange AD configuration query failed: $msg"; $source = 'Incomplete AD configuration discovery' }
    }

    if ($names.Count -eq 0) {
        try {
            $members = @(Get-ADGroupMember -Identity 'Exchange Servers' -ErrorAction Stop | Where-Object { $_.objectClass -eq 'computer' })
            foreach ($m in $members) {
                $n = [string]$m.Name
                if ($n -and $names -notcontains $n) { [void]$names.Add($n) }
            }
            if ($names.Count -gt 0) { $source = "'Exchange Servers' group membership (fallback)" }
            else { $groupVerifiedAbsent = $true }
        } catch {
            $msg = [string]$_.Exception.Message
            if ($msg -match 'cannot find|does not exist|no such group|object not found' -or [string]$_.FullyQualifiedErrorId -match 'ADIdentityNotFound') {
                $groupVerifiedAbsent = $true
            } else { throw "Exchange discovery incomplete: Exchange Servers group query failed: $msg" }
        }
    }

    if ($names.Count -eq 0 -and $adFailure) { throw "Exchange discovery incomplete: $adFailure; group fallback did not identify Exchange computers." }
    if ($names.Count -eq 0 -and $adVerifiedAbsent -and $groupVerifiedAbsent) { $source = 'Verified absence (schema and group fallback)' }
    elseif ($names.Count -eq 0) { throw 'Exchange discovery incomplete: applicability remains unresolved' }

    Write-Status -Level Info -Tag ASR "Exchange detection source: $source; servers found: $($names.Count)$(if ($names.Count -gt 0) { ' (' + ($names -join ', ') + ')' })" -State $State
    [pscustomobject]@{ Names = @($names); Source = $source; Applicability = $(if ($names.Count) { 'Applicable' } elseif ($source -like 'Verified absence*') { 'Absent' } else { 'Unresolved' }) }
}

# ASR-only fail-closed filter sequence. Resolve all targets before changing ACLs, preserve read
# access for broad principals, verify the resulting ACL before any link is enabled.
function Set-CcdcAsrWebshellFilter {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Name,[Parameter(Mandatory=$true)][AllowEmptyCollection()][string[]]$ComputerName,[switch]$AllowEmptyTargetSet)
    $resolved = @()
    foreach ($identity in @($ComputerName | Select-Object -Unique)) {
        $c = Get-ADComputer -Identity $identity -ErrorAction Stop
        if (-not $c -or [string]::IsNullOrWhiteSpace([string]$c.SamAccountName)) { throw "Could not resolve Exchange computer '$identity'." }
        $resolved += [string]$c.SamAccountName
    }
    if (-not $resolved.Count -and -not $AllowEmptyTargetSet) { throw 'No Exchange computers resolved; refusing Webshell filter.' }
    $permissions = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)
    $allowedTrustees = @($resolved) + @($resolved | ForEach-Object { ([string]$_).TrimEnd('$') })
    foreach ($p in $permissions) {
        $trustee = [string]$p.Trustee.Name
        if ([string]$p.Permission -match 'Apply' -and $trustee -notin $allowedTrustees) {
            # Replace every non-target Apply trustee, including unexpected groups/users.
            # GpoRead preserves policy visibility while removing application rights.
            $trusteeType = [string]$p.Trustee.TrusteeType
            if ($trusteeType -notin @('User','Group','Computer')) { $trusteeType = if ($trustee.EndsWith('$',[StringComparison]::Ordinal)) { 'Computer' } else { 'Group' } }
            Set-GPPermissions -Name $Name -TargetName $trustee -TargetType $trusteeType -PermissionLevel GpoRead -Replace -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
    foreach ($computer in $resolved) { Set-GPPermissions -Name $Name -TargetName $computer -TargetType Computer -PermissionLevel GpoApply -Replace -Confirm:$false -ErrorAction Stop | Out-Null }
    $after = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)
    foreach ($p in $after) {
        $t = [string]$p.Trustee.Name; $apply = [string]$p.Permission -match 'Apply'
        if ($apply -and $t -notin $allowedTrustees) { throw "Unsafe Webshell Apply permission remains for '$t'." }
    }
    foreach ($computer in $resolved) {
        $match = @($after | Where-Object { $_.Trustee.Name -eq $computer -and [string]$_.Permission -match 'Apply' })
        if (-not $match) { throw "Webshell Apply permission verification failed for '$computer'." }
    }
    return ,$resolved
}

# Inventory every direct domain, OU, and site link for a GPO before changing its ACL.
# A direct link anywhere in the forest can apply the policy, so an incomplete inventory fails closed.
function Get-CcdcAsrDirectWebshellLinks {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Name, [string]$AsrBackupPath)
    $domain = Get-ADDomain -ErrorAction Stop
    $targets = @([string]$domain.DistinguishedName)
    $targets += @(Get-ADOrganizationalUnit -Filter * -SearchBase $domain.DistinguishedName -SearchScope Subtree -ErrorAction Stop | ForEach-Object { [string]$_.DistinguishedName })
    $targets = @($targets | Where-Object { $_ } | Select-Object -Unique)
    try {
        $wanted = Get-GPO -Name $Name -ErrorAction Stop
        $wantedId = ([string]$wanted.Id).Trim('{}')
    } catch {
        # On first application the conditional Webshell GPO may not exist yet. Use
        # the bundled backup's source GPO GUID; only a definite not-found is safe
        # to treat this way. Permission/provider failures remain fail-closed.
        if ([string]$_.FullyQualifiedErrorId -notmatch '^Gpo(WithNameNotFound|NotFound)(,|$)') { throw }  # real Get-GPO -Name miss: GpoWithNameNotFound (lab-verified 2016/2019)
        # The caller already knows the ASR backup root (Link-DomainAsrGpo resolved it before
        # import). Never resolve it here: the no-argument fallback re-initializes the whole
        # draft environment mid-run (re-downloads/re-extracts Core, resets Additional state).
        if (-not $AsrBackupPath) { throw 'Get-CcdcAsrDirectWebshellLinks requires -AsrBackupPath.' }
        $backupRoot = Get-CcdcAsrGpoBackupRoot -AsrBackupPath $AsrBackupPath
        $backupIds = @()
        foreach ($dir in @(Get-ChildItem -LiteralPath $backupRoot -Directory -Force -ErrorAction Stop)) {
            $infoPath = Join-Path $dir.FullName 'bkupInfo.xml'
            if (-not (Test-Path -LiteralPath $infoPath -PathType Leaf)) { continue }
            [xml]$info = Get-Content -LiteralPath $infoPath -Raw -ErrorAction Stop
            $display = $info.SelectSingleNode("//*[local-name()='GPODisplayName']")
            if ($display -and $display.InnerText -ceq $Name) {
                $guidNode = $info.SelectSingleNode("//*[local-name()='GPOGuid']")
                if (-not $guidNode) { throw "Backup metadata for '$Name' has no source GPO identity." }
                $backupIds += ([string]$guidNode.InnerText).Trim('{}')
            }
        }
        if ($backupIds.Count -ne 1) { throw "Could not resolve exactly one bundled backup identity for GPO '$Name'." }
        $wantedId = $backupIds[0]
    }
    if ($wantedId -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { throw "GPO '$Name' returned an invalid identity." }
    $links = @()
    foreach ($target in $targets) {
        $inheritance = Get-GPInheritance -Target $target -ErrorAction Stop
        foreach ($link in @($inheritance.GpoLinks)) {
            if ([string]$link.GpoId -and ([string]$link.GpoId).Trim('{}') -ieq $wantedId) {
                $links += [pscustomobject]@{ Target=$target; GpoId=$wantedId; DisplayName=$Name; Enabled=[bool]$link.Enabled; Enforced=[bool]$link.Enforced; Order=[int]$link.Order }
            } elseif (-not [string]$link.GpoId -and [string]$link.DisplayName -eq $Name) {
                throw "GPO link at '$target' has no identity; refusing ambiguous name-only match."
            }
        }
    }
    $rootDse = Get-ADRootDSE -ErrorAction Stop
    $sitesDn = 'CN=Sites,' + [string]$rootDse.configurationNamingContext
    $sites = @(Get-ADObject -SearchBase $sitesDn -LDAPFilter '(objectClass=site)' -Properties distinguishedName,gPLink -ErrorAction Stop)
    foreach ($site in $sites) {
        $siteDn = [string]$site.DistinguishedName
        if ([string]::IsNullOrWhiteSpace($siteDn)) { throw 'Site enumeration returned an object without a distinguished name.' }
        # Throws on malformed data; an empty or whitespace-only gPLink means no links.
        $parsed = @(ConvertFrom-CcdcGpLink -Raw ([string]$site.gPLink) -Context "Site '$siteDn'")
        foreach ($entry in $parsed) {
            if ($entry.GpoId -ieq $wantedId) {
                $links += [pscustomobject]@{ Target=$siteDn; GpoId=$entry.GpoId; DisplayName=$Name; Enabled=$entry.Enabled; Enforced=$entry.Enforced; Order=$entry.Order }
            }
        }
    }
    return $links
}

# Internal. Parses an AD gPLink attribute value. Never guesses: any text that is not a clean
# sequence of [LDAP://<GPO DN>;<options>] segments throws. Empty or whitespace-only values (AD/GPMC
# leave a single space after the last link is removed) mean "no links".
# Order semantics (lab-verified on Server 2019, 2026-12-09): the LAST raw segment is GPMC link
# order 1 (highest precedence); the FIRST raw segment has the highest order number. Position is the
# 0-based raw index, Order is the GPMC order (count - Position). Options: bit 1 = disabled,
# bit 2 = enforced.
function ConvertFrom-CcdcGpLink {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Raw, [string]$Context = 'gPLink')
    if ([string]::IsNullOrWhiteSpace($Raw)) { return @() }
    $segRx = '\[LDAP://([^;\]]+);(\d+)\]'
    $ms = [regex]::Matches($Raw, $segRx, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $remainder = [regex]::Replace($Raw, $segRx, '', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($ms.Count -eq 0 -or -not [string]::IsNullOrWhiteSpace($remainder)) { throw "$Context has malformed gPLink data; refusing incomplete inventory." }
    $out = @()
    for ($i = 0; $i -lt $ms.Count; $i++) {
        $m = $ms[$i]
        $gpoDn = [string]$m.Groups[1].Value
        $flags = 0
        if (-not [int]::TryParse($m.Groups[2].Value, [ref]$flags) -or ($flags -band (-bnot 3))) { throw "$Context has unsupported gPLink options." }
        $g = [regex]::Match($gpoDn, '^CN=\{([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\},', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (-not $g.Success) { throw "$Context has a gPLink without a valid GPO GUID." }
        $out += [pscustomobject]@{
            Position = $i; Order = ($ms.Count - $i); GpoDn = $gpoDn; GpoId = $g.Groups[1].Value.ToUpperInvariant()
            Options = $flags; Enabled = (($flags -band 1) -eq 0); Enforced = (($flags -band 2) -ne 0); Segment = [string]$m.Value
        }
    }
    return $out
}

# Internal. Reads every site object and its raw gPLink from CN=Sites,<configurationNamingContext>.
# Returns an object with SitesDn, ConfigNc and Sites (Site, RawGpLink). Throws on any read problem.
function Get-CcdcAsrSiteSnapshot {
    [CmdletBinding()]
    param()
    $rootDse = Get-ADRootDSE -ErrorAction Stop
    $configNc = [string]$rootDse.configurationNamingContext
    if ([string]::IsNullOrWhiteSpace($configNc)) { throw 'Could not determine the configuration naming context.' }
    $sitesDn = 'CN=Sites,' + $configNc
    $sites = @()
    foreach ($site in @(Get-ADObject -SearchBase $sitesDn -LDAPFilter '(objectClass=site)' -Properties distinguishedName,gPLink -ErrorAction Stop)) {
        $dn = [string]$site.DistinguishedName
        if ([string]::IsNullOrWhiteSpace($dn)) { throw 'Site enumeration returned an object without a distinguished name.' }
        $sites += [pscustomobject]@{ Site = $dn; RawGpLink = [string]$site.gPLink }
    }
    return [pscustomobject]@{ SitesDn = $sitesDn; ConfigNc = $configNc; Sites = $sites }
}

# Captures the site links needed to roll the ASR GPOs back: domain and forest provenance, the
# identity of each ASR GPO (live GUID, or Existed=false), and for every site the raw gPLink plus a
# parsed view (GUID, enabled/enforced, GPMC order, IsAsr). Unrelated links are kept verbatim in the
# raw text so they can be preserved. Writes AsrSiteLinks.json into the Backup-DomainGpos folder and
# returns its path. Throws (never writes partial evidence) on any inspection failure.
function Backup-CcdcAsrSiteLinks {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupPath, [object]$State = $null)
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) { throw "Backup folder not found: '$BackupPath'." }
    $spec = Get-CcdcAsrSpec
    $domain = Get-ADDomain -ErrorAction Stop
    $gpos = @()
    foreach ($name in @([string]$spec.Gpos.Main.Name, [string]$spec.Gpos.ExchangeWebshell.Name)) {
        $g = $null
        try { $g = Get-GPO -Name $name -ErrorAction Stop } catch {
            # Only a definite not-found means the GPO did not exist before this run.
            if ([string]$_.FullyQualifiedErrorId -notmatch '^Gpo(WithNameNotFound|NotFound)(,|$)') { throw }  # real Get-GPO -Name miss: GpoWithNameNotFound (lab-verified 2016/2019)
        }
        if ($g) {
            $id = ([string]$g.Id).Trim('{}').ToUpperInvariant()
            if ($id -notmatch '^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$') { throw "ASR GPO '$name' returned an invalid GUID '$id'." }
            $gpos += [pscustomobject]@{ Name = $name; Existed = $true; GpoId = $id }
        } else {
            $gpos += [pscustomobject]@{ Name = $name; Existed = $false; GpoId = $null }
        }
    }
    $snap = Get-CcdcAsrSiteSnapshot
    $sites = @()
    foreach ($s in $snap.Sites) {
        $links = @()
        foreach ($e in @(ConvertFrom-CcdcGpLink -Raw $s.RawGpLink -Context "Site '$($s.Site)'")) {
            $asr = @($gpos | Where-Object { $_.GpoId -and $_.GpoId -ieq $e.GpoId }) | Select-Object -First 1
            $links += [pscustomobject]@{
                Position = $e.Position; Order = $e.Order; GpoDn = $e.GpoDn; GpoId = $e.GpoId
                Options = $e.Options; Enabled = $e.Enabled; Enforced = $e.Enforced
                IsAsr = [bool]$asr; AsrName = $(if ($asr) { $asr.Name } else { $null })
            }
        }
        $sites += [pscustomobject]@{ Site = $s.Site; RawGpLink = $s.RawGpLink; Links = @($links) }
    }
    $evidence = [pscustomobject]@{
        SchemaVersion = 1
        CapturedUtc   = (Get-Date).ToUniversalTime().ToString('o')
        Domain        = [string]$domain.DNSRoot
        DomainDn      = [string]$domain.DistinguishedName
        Forest        = [string]$domain.Forest
        SitesDn       = $snap.SitesDn
        Note          = 'Raw gPLink: the LAST segment is GPMC link order 1. Order here is the GPMC order.'
        Gpos          = @($gpos)
        Sites         = @($sites)
    }
    $path = Join-Path $BackupPath 'AsrSiteLinks.json'
    $json = $evidence | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
    $asrCount = @($sites | ForEach-Object { $_.Links } | Where-Object { $_.IsAsr }).Count
    Write-Status -Level Info -Tag ASR "Captured site links for ASR rollback: $(@($sites).Count) site(s), $asrCount existing ASR site link(s) -> $path" -State $State
    return $path
}

# Internal. Validates one ASR exclusion path lexically (no filesystem, no environment expansion, no
# dependence on the host OS path rules). Never throws.
# Returns [pscustomobject] Path (validated, normalized: trailing separator removed), Valid (bool),
# Reason (string), IsFolder (bool).
function Test-CcdcAsrExclusionPath {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Path)

    $p = if ($null -eq $Path) { '' } else { $Path.Trim() }
    $bad = { param([string]$Why) [pscustomobject]@{ Path = $p; Valid = $false; Reason = $Why; IsFolder = $false } }

    if ($p.Length -eq 0) { return (& $bad 'path is empty or whitespace') }
    if ($p -match '[\x00-\x1f]') { return (& $bad 'path contains control characters') }
    if ($p -match '[<>"|]') { return (& $bad 'path contains characters that are not valid in a Windows path') }
    if ($p -match '^\\\\[?.]') { return (& $bad 'device and extended-length prefixes (\\?\ and \\.\) are not allowed') }
    if ($p.Contains('/')) { return (& $bad 'forward slashes are not allowed; use backslashes only') }
    if ($p.Contains('*') -or $p.Contains('?')) { return (& $bad 'wildcards (* and ?) are not allowed; exclusions must name an exact file or folder') }

    $hadTrailingSep = $p.EndsWith('\')
    $body = $p
    while ($body.EndsWith('\')) { $body = $body.Substring(0, $body.Length - 1) }

    # Known environment roots, mapped to the lexical folder they stand for (NOT expanded on this host).
    $envMap = @{
        'windir' = @('windows'); 'systemroot' = @('windows')
        'programfiles' = @('program files'); 'programfiles(x86)' = @('program files (x86)')
        'programdata' = @('programdata'); 'allusersprofile' = @('programdata')
        'userprofile' = @('users', '<user>')
        'localappdata' = @('users', '<user>', 'appdata', 'local')
        'appdata' = @('users', '<user>', 'appdata', 'roaming')
        'temp' = @('users', '<user>', 'appdata', 'local', 'temp'); 'tmp' = @('users', '<user>', 'appdata', 'local', 'temp')
        'systemdrive' = @()
    }

    $rest = $null           # segments after the root as written
    $rootSegs = @()         # lexical segments the root stands for
    $isUnc = $false
    if ($body -match '^[A-Za-z]:$') { return (& $bad 'drive root is too broad') }
    if ($body -match '^[A-Za-z]:\\(.*)$') {
        $rest = $Matches[1]
    } elseif ($body -match '^%([^%\\]+)%(\\(.*))?$') {
        $envName = $Matches[1].ToLowerInvariant()
        $rest = $Matches[3]
        if (-not $envMap.ContainsKey($envName)) { return (& $bad "environment variable '%$($Matches[1])%' is not a supported root (use %windir%, %SystemRoot%, %ProgramFiles%, %ProgramFiles(x86)%, %ProgramData%, %USERPROFILE%, %TEMP%, %LOCALAPPDATA%, %APPDATA% or a drive path)") }
        $rootSegs = @($envMap[$envName])
    } elseif ($body.StartsWith('\\')) {
        $isUnc = $true
        $rest = $body.Substring(2)
    } else {
        return (& $bad 'path must be absolute (drive letter, UNC or %ENV% based); bare or unknown roots are not allowed')
    }
    if ($null -eq $rest) { $rest = '' }

    if ($rest.Length -gt 0 -and $rest.StartsWith('\')) { return (& $bad 'doubled path separator') }
    $restSegs = @()
    if ($rest.Length -gt 0) { $restSegs = @($rest -split '\\') }
    foreach ($s in $restSegs) {
        if ($s.Length -eq 0) { return (& $bad 'doubled path separator') }
        if ($s -eq '.' -or $s -eq '..') { return (& $bad "'$s' path segments are not allowed (path must be fully resolved)") }
        if ($s -match '[. ]$') { return (& $bad "segment '$s' ends with a dot or space, which Windows strips (hides the real folder)") }
        if ($s -match '~\d') { return (& $bad "segment '$s' looks like an 8.3 short name, which can hide a broad folder; use the long name") }
        if ($s.Contains(':')) { return (& $bad "segment '$s' contains ':' (drive or stream syntax is not allowed)") }
        if ($s.Contains('%')) { return (& $bad "segment '$s' contains an environment variable; only a leading %VAR% root is supported") }
    }

    $segs = @()
    if ($isUnc) {
        if ($restSegs.Count -lt 3) { return (& $bad 'UNC server or share root is too broad (use a specific folder or file below the share)') }
        if ($restSegs[0] -match '[%]|^[.]') { return (& $bad 'invalid UNC server name') }
        $share = $restSegs[1].ToLowerInvariant()
        if ($share -match '^[a-z]\$$' -or $share -eq 'admin$') {
            # Administrative share: judge the remainder as if it were a local path.
            $segs = @($restSegs[2..($restSegs.Count - 1)] | ForEach-Object { $_.ToLowerInvariant() })
            if ($share -eq 'admin$') { $segs = @('windows') + $segs }
        } else {
            $segs = @()   # ordinary share: system-folder rules do not apply
        }
    } else {
        $segs = @($rootSegs + $restSegs | ForEach-Object { ([string]$_).ToLowerInvariant() })
    }

    $isAdminShare = $isUnc -and $segs.Count -gt 0
    if (-not $isUnc -or $isAdminShare) {
        if ($segs.Count -eq 0) { return (& $bad 'drive root is too broad') }
        $first = $segs[0]
        $n = $segs.Count
        $broadMsg = 'bare system or environment root folder is too broad'
        if ($first -eq 'windows' -and $n -le 2 -and ($n -eq 1 -or @('system32', 'syswow64', 'temp') -contains $segs[1])) { return (& $bad $broadMsg) }
        if (@('program files', 'program files (x86)', 'programdata') -contains $first -and $n -eq 1) { return (& $bad $broadMsg) }
        if ($first -eq 'users') {
            if ($n -le 2) { return (& $bad 'Users folder or a user profile root is too broad') }
            if ($n -le 4 -and $segs[2] -eq 'appdata' -and ($n -eq 3 -or @('local', 'roaming') -contains $segs[3])) { return (& $bad $broadMsg) }
        }
        if (@('temp', 'tmp') -contains $segs[$n - 1]) { return (& $bad 'Temp folders are too broad') }
    }

    $norm = $body
    $leaf = $body.Substring($body.LastIndexOf('\') + 1)
    $isFolder = $hadTrailingSep -or ($leaf -notmatch '\.[^.]+$')
    [pscustomobject]@{ Path = $norm; Valid = $true; Reason = ''; IsFolder = $isFolder }
}

# Internal. Validates every path first (throws, writes nothing, if any is rejected), then writes the
# ASR-only exclusions to the GPO. With no paths, reads back and removes any leftover exclusion values.
function Set-CcdcAsrExclusion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [string[]]$Path = @(),
        [object]$Spec = $null,
        [object]$State = $null
    )
    if (-not $Spec) { $Spec = Get-CcdcAsrSpec }
    $reg = $Spec.Registry
    $paths = @($Path | Where-Object { $null -ne $_ })

    # Group Policy cmdlets report absent keys/values with the Windows file/path
    # not-found HRESULTs (and, on some builds, a GetGPRegistryValueNotFound id).
    # Do not infer absence from the message: access and RPC failures must surface.
    $isMissingSetting = {
        param($ErrorRecord)
        $id = [string]$ErrorRecord.FullyQualifiedErrorId
        $hr = [int]$ErrorRecord.Exception.HResult
        # FullyQualifiedErrorId includes the cmdlet type after a comma, e.g.
        # GetGPRegistryValueNotFound,Microsoft.GroupPolicy.Commands.GetRegistryValueCommand.
        # Lab-verified on Server 2016 and 2019: an absent key or value raises an ArgumentException
        # with id UnableToRetrievePolicyRegistryItem,...GetGPRegistryValueCommand and the text
        # 'The following Group Policy registry setting was not found'. Require id, type and text
        # together so other UnableToRetrievePolicyRegistryItem failures (access, RPC) still surface.
        $realMiss = ($id -match '(?i)^UnableToRetrievePolicyRegistryItem(,|$)' -and
            $ErrorRecord.Exception -is [System.ArgumentException] -and
            [string]$ErrorRecord.Exception.Message -match '(?i)registry setting was not found')
        return ($realMiss -or $id -match '(?i)^GetGPRegistryValue(NotFound|DoesNotExist)(,|$)' -or
            $hr -eq -2147024894 -or $hr -eq -2147024893) # 0x80070002 / 0x80070003
    }.GetNewClosure()

    if ($paths.Count -gt 0) {
        $checked = @($paths | ForEach-Object { Test-CcdcAsrExclusionPath -Path $_ })
        $rejected = @($checked | Where-Object { -not $_.Valid })
        if ($rejected.Count -gt 0) {
            $msg = ($rejected | ForEach-Object { "'$($_.Path)': $($_.Reason)" }) -join '; '
            throw "ASR exclusion path rejected, nothing was written: $msg"
        }
        $limited = @(@($Spec.Rules) | Where-Object { $_.ExclusionSupport -match 'Limited' } | ForEach-Object { $_.Name })
        $unique = @($checked | ForEach-Object { $_.Path } | Select-Object -Unique)

        Set-GPRegistryValue -Name $GpoName -Key $reg.AsrKey -ValueName $reg.ExclusionEnableValueName `
            -Type $reg.EnableValueType -Value $reg.ExclusionEnableValueData -ErrorAction Stop | Out-Null
        foreach ($p in $unique) {
            Set-GPRegistryValue -Name $GpoName -Key $reg.ExclusionsKey -ValueName $p `
                -Type $reg.ExclusionValueType -Value $reg.ExclusionValueData -ErrorAction Stop | Out-Null
            Write-Status -Level Success -Tag ASR "ASR exclusion added to '$GpoName': $p" -State $State
        }
        $verifiedEnable = Get-GPRegistryValue -Name $GpoName -Key $reg.AsrKey -ValueName $reg.ExclusionEnableValueName -ErrorAction Stop
        if ($verifiedEnable.Type -ne $reg.EnableValueType -or [string]$verifiedEnable.Value -ne [string]$reg.ExclusionEnableValueData) {
            throw "ASR exclusion enable value on '$GpoName' did not retain the configured value."
        }
        foreach ($p in $unique) {
            $verifiedPath = Get-GPRegistryValue -Name $GpoName -Key $reg.ExclusionsKey -ValueName $p -ErrorAction Stop
            if ($verifiedPath.Type -ne $reg.ExclusionValueType -or [string]$verifiedPath.Value -ne [string]$reg.ExclusionValueData) {
                throw "ASR exclusion path '$p' on '$GpoName' did not retain the configured value."
            }
        }
        Write-Status -Level Warning -Tag ASR "ASR exclusions apply to ALL ASR rules, not one rule. Excluded: $($unique -join '; ')" -State $State
        # Definite only when the caller wrote a trailing separator; IsFolder from a missing extension is a guess.
        $folderPaths = @($paths | Where-Object { ([string]$_).Trim() -match '[\\/]$' } | ForEach-Object { (Test-CcdcAsrExclusionPath -Path $_).Path })
        foreach ($p in $unique) {
            if ($folderPaths -contains $p) {
                Write-Status -Level Warning -Tag ASR "Folder exclusion '$p' also covers all of its subfolders and files." -State $State
            } else {
                # Path type cannot be determined reliably for domain targets (no filesystem queries), so be conservative.
                Write-Status -Level Warning -Tag ASR "Exclusion '$p': if this path is a directory on any target host, it also covers all of its subfolders and files (recursive scope); if it is a file, only that file." -State $State
            }
        }
        if ($limited.Count -gt 0) {
            Write-Status -Level Warning -Tag ASR "Microsoft's limited-support notes apply to Microsoft Defender Antivirus exclusions for files and folders. They do not indicate that the global ASR-only exclusions configured here are ineffective; the spec says global ASR-only exclusions are honored. Per-rule honoring of these global ASR-only exclusions was not lab-tested. Rules with limited Microsoft Defender Antivirus exclusion support for files and folders: $($limited -join '; ')" -State $State
        }
        return
    }

    # Default: no exclusions. Import-GPO replaced everything, so any value here is unexpected.
    $left = @()
    try {
        $left = @(Get-GPRegistryValue -Name $GpoName -Key $reg.ExclusionsKey -ErrorAction Stop |
            Where-Object { $_ -and $_.ValueName })
    } catch { if (-not (& $isMissingSetting $_)) { throw } }
    $enableLeft = $null
    try {
        $enableLeft = Get-GPRegistryValue -Name $GpoName -Key $reg.AsrKey -ValueName $reg.ExclusionEnableValueName -ErrorAction Stop
    } catch { if (-not (& $isMissingSetting $_)) { throw } }

    if ($left.Count -eq 0 -and -not $enableLeft) {
        Write-Status -Level Info -Tag ASR "ASR exclusions: none configured on '$GpoName' (default)" -State $State
        return
    }
    foreach ($v in $left) {
        Remove-GPRegistryValue -Name $GpoName -Key $reg.ExclusionsKey -ValueName $v.ValueName -ErrorAction Stop | Out-Null
    }
    if ($enableLeft) {
        Remove-GPRegistryValue -Name $GpoName -Key $reg.AsrKey -ValueName $reg.ExclusionEnableValueName -ErrorAction Stop | Out-Null
    }
    # Re-read both locations. Missing is acceptable here, but inspection errors
    # are not, and any value still present makes this operation fail.
    $remaining = @()
    try { $remaining = @(Get-GPRegistryValue -Name $GpoName -Key $reg.ExclusionsKey -ErrorAction Stop | Where-Object { $_ -and $_.ValueName }) }
    catch { if (-not (& $isMissingSetting $_)) { throw } }
    $remainingEnable = $null
    try { $remainingEnable = Get-GPRegistryValue -Name $GpoName -Key $reg.AsrKey -ValueName $reg.ExclusionEnableValueName -ErrorAction Stop }
    catch { if (-not (& $isMissingSetting $_)) { throw } }
    if ($remaining.Count -gt 0 -or $remainingEnable) {
        throw "ASR exclusion removal verification failed on '$GpoName'; one or more settings remain."
    }
    $names = @($left | ForEach-Object { $_.ValueName })
    Write-Status -Level Warning -Tag ASR "Unexpected leftover ASR exclusion setting(s) found on '$GpoName' after import and removed: $(if ($names.Count) { $names -join '; ' } else { $reg.ExclusionEnableValueName })" -State $State
}
