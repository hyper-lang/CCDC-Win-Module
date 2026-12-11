function Undo-DomainAsrGpo {
    <#
    .SYNOPSIS
        Rolls back the Domain ASR GPOs to the state captured by Backup-DomainGpos.
    .DESCRIPTION
        Handles only the ASR GPOs ('CCDC v1 ASR Rules', 'CCDC v1 ASR Exchange Webshell');
        no other GPO is ever restored, relinked, unlinked or removed.

        For each ASR GPO:
          - If the backup folder holds a backup with that display name (the GPO existed
            before the hardening run), the GPO is restored with Restore-GPO and its links
            are restored exactly per DomainGpoLinks.json (enabled, enforced, order). Any
            link to the GPO that is not in the inventory is removed.
          - If the GPO is absent from the backup (it was created by the run), every link
            to it is removed from the domain root and all OUs, then the GPO is deleted.
          - If it is absent from the backup and absent from the domain, nothing is done.

        Site links (Backup-DomainGpos does not record them) are restored from AsrSiteLinks.json by
        rewriting the site's gPLink: ASR links added by the run are removed, ASR links that existed
        are restored (enabled/enforced, order), and unrelated links keep their relative order. The
        evidence (domain/forest, GPO GUIDs vs backup metadata, parseable gPLink) is validated before
        any change. A legacy backup without AsrSiteLinks.json is accepted only when no ASR GPO is
        linked to any site now; otherwise rollback is refused.

        After undo, domain members drop the ASR policy values at the next group policy
        refresh (gpupdate /force or the normal interval); registry policy values under
        HKLM\SOFTWARE\Policies are removed when the GPO no longer applies. Values set
        locally with Set-MpPreference (for example by Enable-Defender) are NOT affected.
    .PARAMETER BackupPath
        The DomainGPOBackup_yyyyMMdd_HHmmss folder created by Backup-DomainGpos. Take it
        from the 'Pre-hardening domain GPO backup: <path>' status line that
        Invoke-DomainHardening prints (and logs) near the start of the GPO phase.
        The folder must contain DomainGpoLinks.json. Site links come from AsrSiteLinks.json
        (written by Invoke-DomainHardening right after the backup).
    .PARAMETER State
        Hardening state (optional; resolved automatically).
    .EXAMPLE
        Undo-DomainAsrGpo -BackupPath C:\Logs\DomainGPOBackup_20261209_101500 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # --- Validate the backup folder ---
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) {
        throw "Backup folder not found: '$BackupPath'. Use the path from the 'Pre-hardening domain GPO backup' status line."
    }
    $invPath = Join-Path $BackupPath 'DomainGpoLinks.json'
    if (-not (Test-Path -LiteralPath $invPath -PathType Leaf)) {
        throw "'$BackupPath' has no DomainGpoLinks.json; it is not a Backup-DomainGpos folder (or the link inventory failed). Refusing to roll back."
    }
    try {
        $inventory = Get-Content -LiteralPath $invPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Could not read '$invPath': $($_.Exception.Message)"
    }
    if ($null -eq $inventory -or $inventory.PSObject.Properties.Name -notcontains 'GpoLinks' -or
        $inventory.PSObject.Properties.Name -notcontains 'Domain' -or [string]::IsNullOrWhiteSpace([string]$inventory.Domain)) {
        throw "'$invPath' is not a valid Backup-DomainGpos inventory (Domain and GpoLinks are required)."
    }
    $domain = Get-ADDomain -ErrorAction Stop
    if ([string]$inventory.Domain -ine [string]$domain.DNSRoot) {
        throw "Inventory domain '$($inventory.Domain)' does not match current domain '$($domain.DNSRoot)'. Refusing rollback."
    }
    $invLinks = @($inventory.GpoLinks | Where-Object { $_ })
    foreach ($link in $invLinks) {
        if ([string]::IsNullOrWhiteSpace([string]$link.Target) -or [string]::IsNullOrWhiteSpace([string]$link.DisplayName) -or
            [string]::IsNullOrWhiteSpace([string]$link.GpoId) -or $null -eq $link.Order -or [int]$link.Order -lt 1 -or
            $null -eq $link.Enabled -or $null -eq $link.Enforced) {
            throw "'$invPath' contains an incomplete GpoLinks entry. Each entry needs Target, GpoId, DisplayName, Enabled, Enforced, and positive Order."
        }
    }

    # Index backups in the folder by GPO display name (bkupInfo.xml is a hidden file).
    $backupsByName = @{}
    $backupIds = @{}
    foreach ($dir in @(Get-ChildItem -LiteralPath $BackupPath -Directory -Force -ErrorAction Stop)) {
        $info = Join-Path $dir.FullName 'bkupInfo.xml'
        if (-not (Test-Path -LiteralPath $info -PathType Leaf)) { throw "Backup folder '$($dir.FullName)' is missing required hidden metadata bkupInfo.xml." }
        try {
            $xml = New-Object System.Xml.XmlDocument
            $xml.XmlResolver = $null
            $xml.Load($info)
        } catch { throw "Could not parse backup metadata '$info' as XML: $($_.Exception.Message)" }
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('gpo', 'http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest')
        $nameNode = $xml.SelectSingleNode('/gpo:BackupInst/gpo:GPODisplayName', $ns)
        $idNode = $xml.SelectSingleNode('/gpo:BackupInst/gpo:ID', $ns)
        $gpoNode = $xml.SelectSingleNode('/gpo:BackupInst/gpo:GPOGuid', $ns)
        $domainNode = $xml.SelectSingleNode('/gpo:BackupInst/gpo:GPODomain', $ns)
        $metaName = if ($nameNode) { $nameNode.InnerText.Trim() } else { '' }
        $metaId = if ($idNode) { $idNode.InnerText.Trim().Trim('{}') } else { '' }
        $metaGpo = if ($gpoNode) { $gpoNode.InnerText.Trim().Trim('{}') } else { '' }
        # Backup-DomainGpos writes GUIDs in the canonical D form (braces are
        # stripped above). Validate each group boundary, not just length/charset.
        $canonicalGuid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        if (-not $metaName -or $metaId -notmatch $canonicalGuid -or
            $metaGpo -notmatch $canonicalGuid -or -not $domainNode -or $domainNode.InnerText.Trim() -ine [string]$domain.DNSRoot) {
            throw "Backup metadata '$info' has missing/invalid identity fields or belongs to a different domain."
        }
        if ($dir.Name.Trim('{}') -ine $metaId) { throw "Backup folder '$($dir.Name)' does not match metadata backup ID '$metaId'." }
        if (-not (Test-Path -LiteralPath (Join-Path $dir.FullName 'Backup.xml') -PathType Leaf) -or
            -not (Test-Path -LiteralPath (Join-Path $dir.FullName 'DomainSysvol/GPO') -PathType Container)) {
            throw "Backup '$metaName' ($metaId) is incomplete; Backup.xml and DomainSysvol/GPO are required."
        }
        $key = $metaName.ToLowerInvariant()
        if ($backupsByName.ContainsKey($key)) { throw "Ambiguous backup evidence: more than one backup identifies GPO '$metaName'." }
        if ($backupIds.ContainsKey($metaId.ToLowerInvariant())) { throw "Ambiguous backup evidence: duplicate backup ID '$metaId'." }
        $backupsByName[$key] = [pscustomobject]@{ BackupId = $metaId; GpoId = $metaGpo }
        $backupIds[$metaId.ToLowerInvariant()] = $metaName
    }

    $spec = Get-CcdcAsrSpec
    $names = @([string]$spec.Gpos.Main.Name, [string]$spec.Gpos.ExchangeWebshell.Name)

    # Preflight the full target and link snapshot before executing any change.
    $domainDn = [string]$domain.DistinguishedName
    $targets = New-Object System.Collections.ArrayList
    [void]$targets.Add($domainDn)
    foreach ($ou in @(Get-ADOrganizationalUnit -Filter * -SearchBase $domainDn -SearchScope Subtree -ErrorAction Stop)) {
        if ($targets -notcontains $ou.DistinguishedName) { [void]$targets.Add($ou.DistinguishedName) }
    }
    foreach ($l in $invLinks) { if ($targets -notcontains $l.Target) { [void]$targets.Add([string]$l.Target) } }

    $currentByName = @{}
    foreach ($name in $names) {
        $current = @()
        foreach ($t in $targets) {
            try {
                $gl = @((Get-GPInheritance -Target $t -ErrorAction Stop).GpoLinks) | Where-Object { $_.DisplayName -eq $name }
            } catch { throw "Incomplete link enumeration for ASR GPO '$name' on '$t': $($_.Exception.Message). No rollback changes were made." }
            foreach ($liveLink in @($gl)) {
                $liveId = [string]$liveLink.GpoId
                if ([string]::IsNullOrWhiteSpace($liveId)) {
                    throw "Incomplete link enumeration for ASR GPO '$name' on '$t': the live link did not include its GPO GUID. No rollback changes were made."
                }
                $current += [pscustomobject]@{ Target = [string]$t; GpoId = $liveId.Trim('{}') }
            }
        }
        $currentByName[$name] = $current
    }
    foreach ($name in $names) {
        $key = $name.ToLowerInvariant()
        $hasInventoryLinks = @($invLinks | Where-Object { [string]$_.DisplayName -ieq $name }).Count -gt 0
        $isPreExisting = $backupsByName.ContainsKey($key)
        if ($hasInventoryLinks -and -not $isPreExisting) {
            throw "Inventory identifies '$name' as pre-existing, but no usable corresponding backup exists in '$BackupPath'. No rollback changes were made."
        }
        if ($isPreExisting) {
            $backupGpoId = [string]$backupsByName[$key].GpoId
            foreach ($link in @($invLinks | Where-Object { [string]$_.DisplayName -ieq $name })) {
                if ([string]$link.GpoId -notmatch '^[{]?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[}]?$' -or
                    ([string]$link.GpoId).Trim('{}') -ine $backupGpoId) {
                    throw "Inventory GpoId '$($link.GpoId)' for '$name' does not match backup GPOGuid '$backupGpoId'. No rollback changes were made."
                }
            }
        }
        foreach ($w in @($invLinks | Where-Object { [string]$_.DisplayName -ieq $name })) {
            if ($targets -notcontains [string]$w.Target) { throw "Inventory target '$($w.Target)' for '$name' was not included in link enumeration. No rollback changes were made." }
        }
    }

    # Inspect both ASR GPO objects before the first Restore/Link/Remove operation.
    # An inspection failure for the second GPO must not leave the first half-rolled back.
    $gpoByName = @{}
    foreach ($name in $names) {
        try { $gpoByName[$name] = Get-GPO -Name $name -ErrorAction Stop } catch {
            if ($_.Exception.Message -match '(?i)cannot find|not found|does not exist') { $gpoByName[$name] = $null }
            else { throw "Could not determine whether ASR GPO '$name' exists: $($_.Exception.Message). No rollback changes were made." }
        }
    }

    # A display name is not a GPO identity. Verify the live object and every
    # enumerated live link against the identity established by the inventory
    # and backup before using name-based GPMC mutation commands.
    foreach ($name in $names) {
        $key = $name.ToLowerInvariant()
        $isPreExisting = $backupsByName.ContainsKey($key)
        $expectedId = if ($isPreExisting) { [string]$backupsByName[$key].GpoId } else { $null }
        $liveGpo = $gpoByName[$name]
        if ($liveGpo) {
            $liveGpoId = [string]$liveGpo.Id
            if ($liveGpoId -notmatch '^[{]?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[}]?$') {
                throw "Live ASR GPO '$name' has no valid GUID identity. No rollback changes were made."
            }
            $liveGpoId = $liveGpoId.Trim('{}')
            if ($expectedId -and $liveGpoId -ine $expectedId) {
                throw "Live ASR GPO '$name' has GUID '$liveGpoId', which does not match planned backup GPO GUID '$expectedId'. No rollback changes were made."
            }
            if (-not $expectedId) { $expectedId = $liveGpoId }
        }
        foreach ($liveLink in @($currentByName[$name])) {
            if ([string]$liveLink.GpoId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -or
                ($expectedId -and [string]$liveLink.GpoId -ine $expectedId)) {
                throw "Live link for ASR GPO '$name' on '$($liveLink.Target)' has GUID '$($liveLink.GpoId)', which does not match the planned GPO identity '$expectedId'. No rollback changes were made."
            }
        }
    }



    # --- Site links ---
    # Sites are linked through the gPLink attribute on CN=Sites,<configNC>; Get-GPInheritance cannot
    # target them and Backup-DomainGpos does not record them. Link-DomainAsrGpo's evidence lives in
    # AsrSiteLinks.json (written by Backup-CcdcAsrSiteLinks next to the pre-hardening backup).
    # Everything is validated here, before the first mutation. Raw gPLink: the LAST segment is
    # GPMC link order 1 (lab-verified), see ConvertFrom-CcdcGpLink.
    $guidRx = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
    try { $siteSnap = Get-CcdcAsrSiteSnapshot } catch {
        throw "Could not inspect site links: $($_.Exception.Message). No rollback changes were made."
    }
    $liveSiteEntries = @{}
    foreach ($ls in $siteSnap.Sites) {
        try { $liveSiteEntries[[string]$ls.Site] = @(ConvertFrom-CcdcGpLink -Raw $ls.RawGpLink -Context "Site '$($ls.Site)'") } catch {
            throw "Could not parse live site links: $($_.Exception.Message). No rollback changes were made."
        }
    }
    $asrIds = @{}
    foreach ($name in $names) {
        $key = $name.ToLowerInvariant()
        if ($backupsByName.ContainsKey($key)) { $asrIds[([string]$backupsByName[$key].GpoId).ToUpperInvariant()] = $name }
        if ($gpoByName[$name]) { $asrIds[([string]$gpoByName[$name].Id).Trim('{}').ToUpperInvariant()] = $name }
    }
    $siteEvidencePath = Join-Path $BackupPath 'AsrSiteLinks.json'
    $retainedBySite = @{}
    if (Test-Path -LiteralPath $siteEvidencePath -PathType Leaf) {
        try { $siteEv = Get-Content -LiteralPath $siteEvidencePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch {
            throw "Could not read '$siteEvidencePath': $($_.Exception.Message). No rollback changes were made."
        }
        $evProps = if ($siteEv) { @($siteEv.PSObject.Properties.Name) } else { @() }
        foreach ($req in 'SchemaVersion','Domain','DomainDn','Forest','SitesDn','Gpos','Sites') {
            if ($evProps -notcontains $req) { throw "Site-link evidence '$siteEvidencePath' is missing '$req'. No rollback changes were made." }
        }
        if ([string]$siteEv.SchemaVersion -ne '1') { throw "Site-link evidence has unsupported SchemaVersion '$($siteEv.SchemaVersion)'. No rollback changes were made." }
        if ([string]$siteEv.Domain -ine [string]$domain.DNSRoot -or [string]$siteEv.DomainDn -ine $domainDn) {
            throw "Site-link evidence belongs to domain '$($siteEv.Domain)', not '$($domain.DNSRoot)'. No rollback changes were made."
        }
        if ([string]$siteEv.Forest -ine [string]$domain.Forest) {
            throw "Site-link evidence belongs to forest '$($siteEv.Forest)', not '$($domain.Forest)'. No rollback changes were made."
        }
        if ([string]$siteEv.SitesDn -ine [string]$siteSnap.SitesDn) {
            throw "Site-link evidence sites container '$($siteEv.SitesDn)' does not match '$($siteSnap.SitesDn)'. No rollback changes were made."
        }
        $evGpos = @($siteEv.Gpos)
        $evAsr = @{}
        foreach ($name in $names) {
            $rows = @($evGpos | Where-Object { [string]$_.Name -ieq $name })
            if ($rows.Count -ne 1) { throw "Site-link evidence must describe '$name' exactly once. No rollback changes were made." }
            $row = $rows[0]
            $backedUp = $backupsByName.ContainsKey($name.ToLowerInvariant())
            if ($row.Existed -isnot [bool] -or [bool]$row.Existed -ne $backedUp) {
                throw "Site-link evidence disagrees with the backup about whether '$name' existed. No rollback changes were made."
            }
            if ($backedUp) {
                $evId = ([string]$row.GpoId).Trim('{}')
                if ($evId -notmatch $guidRx -or $evId -ine [string]$backupsByName[$name.ToLowerInvariant()].GpoId) {
                    throw "Site-link evidence GpoId '$($row.GpoId)' for '$name' does not match backup GPOGuid '$($backupsByName[$name.ToLowerInvariant()].GpoId)'. No rollback changes were made."
                }
                $evAsr[$evId.ToUpperInvariant()] = $name
            } elseif ($null -ne $row.GpoId -and [string]$row.GpoId -ne '') {
                throw "Site-link evidence gives a GpoId for '$name', which the backup says did not exist. No rollback changes were made."
            }
        }
        $seenSites = @{}
        foreach ($evSite in @($siteEv.Sites)) {
            $siteDn = [string]$evSite.Site
            if ([string]::IsNullOrWhiteSpace($siteDn) -or -not $siteDn.EndsWith(',' + [string]$siteSnap.SitesDn, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Site-link evidence has a site '$siteDn' outside '$($siteSnap.SitesDn)'. No rollback changes were made."
            }
            if ($seenSites.ContainsKey($siteDn.ToLowerInvariant())) { throw "Site-link evidence lists site '$siteDn' twice. No rollback changes were made." }
            $seenSites[$siteDn.ToLowerInvariant()] = $true
            try { $parsed = @(ConvertFrom-CcdcGpLink -Raw ([string]$evSite.RawGpLink) -Context "Evidence for site '$siteDn'") } catch {
                throw "Site-link evidence is not usable: $($_.Exception.Message). No rollback changes were made."
            }
            $recorded = @($evSite.Links | Where-Object { $_ })
            if ($recorded.Count -ne $parsed.Count) { throw "Site-link evidence for '$siteDn' is inconsistent with its raw gPLink. No rollback changes were made." }
            $keep = @()
            for ($i = 0; $i -lt $parsed.Count; $i++) {
                $pe = $parsed[$i]; $re = $recorded[$i]
                $isAsr = $evAsr.ContainsKey($pe.GpoId)
                if ([string]$re.GpoId -ine $pe.GpoId -or [int]$re.Options -ne $pe.Options -or [int]$re.Order -ne $pe.Order -or
                    [bool]$re.IsAsr -ne $isAsr -or ($isAsr -and [string]$re.AsrName -ine $evAsr[$pe.GpoId])) {
                    throw "Site-link evidence for '$siteDn' is inconsistent with its raw gPLink. No rollback changes were made."
                }
                if ($isAsr) {
                    if ($pe.GpoDn -notmatch ('^(?i)CN=\{' + [regex]::Escape($pe.GpoId) + '\},CN=Policies,CN=System,' + [regex]::Escape($domainDn) + '$')) {
                        throw "Site-link evidence for '$siteDn' has an ASR link whose GPO DN '$($pe.GpoDn)' is not in this domain. No rollback changes were made."
                    }
                    $keep += $pe
                }
            }
            if ($keep.Count -gt 0) {
                if (-not $liveSiteEntries.ContainsKey($siteDn)) {
                    throw "Site '$siteDn' held an ASR link when captured but no longer exists. No rollback changes were made."
                }
                $retainedBySite[$siteDn] = @($keep | Sort-Object { [int]$_.Order })
            }
        }
        foreach ($k in $evAsr.Keys) { $asrIds[$k] = $evAsr[$k] }
    } else {
        # Legacy backup: no site evidence. Absence of evidence is never "no prior links".
        # Proceed only when it is unambiguous: no ASR GPO is linked to any site right now.
        $liveAsrSites = @()
        foreach ($sk in $liveSiteEntries.Keys) {
            if (@($liveSiteEntries[$sk] | Where-Object { $asrIds.ContainsKey($_.GpoId) }).Count -gt 0) { $liveAsrSites += $sk }
        }
        if ($liveAsrSites.Count -gt 0) {
            throw "'$BackupPath' has no AsrSiteLinks.json (legacy backup) and ASR GPOs are linked to site(s) $($liveAsrSites -join '; '). Prior site links cannot be determined, so rollback is refused. No rollback changes were made."
        }
        Write-Status -Level Warning -Tag ASR "'$BackupPath' has no AsrSiteLinks.json (legacy backup); no ASR site links exist now, so no site restoration is needed." -State $State
    }

    # Desired raw gPLink per site: live non-ASR links keep their relative order and raw text; retained
    # ASR links are inserted at their recorded GPMC order. Raw text lists the highest order number first.
    $sitePlans = @()
    foreach ($ls in $siteSnap.Sites) {
        $entries = @($liveSiteEntries[[string]$ls.Site])
        $final = New-Object System.Collections.ArrayList
        foreach ($e in @($entries | Sort-Object { [int]$_.Order })) {
            if (-not $asrIds.ContainsKey($e.GpoId)) { [void]$final.Add([string]$e.Segment) }
        }
        if ($retainedBySite.ContainsKey([string]$ls.Site)) {
            foreach ($r in $retainedBySite[[string]$ls.Site]) {
                $idx = [Math]::Min([Math]::Max([int]$r.Order, 1), $final.Count + 1)
                $final.Insert($idx - 1, ('[LDAP://' + $r.GpoDn + ';' + $r.Options + ']'))
            }
        }
        $raw = New-Object System.Collections.ArrayList
        for ($i = $final.Count - 1; $i -ge 0; $i--) { [void]$raw.Add($final[$i]) }
        $desired = ($raw.ToArray()) -join ''
        $sitePlans += [pscustomobject]@{ Site = [string]$ls.Site; Desired = $desired; Current = ([string]$ls.RawGpLink).Trim(); Changed = ($desired -cne ([string]$ls.RawGpLink).Trim()) }
    }

    $yn = { param($v) if ($v -is [bool]) { if ($v) { 'Yes' } else { 'No' } } elseif ("$v" -match '^(?i:yes|true)$') { 'Yes' } else { 'No' } }
    $readLinks = { param($t) @(@((Get-GPInheritance -Target $t -ErrorAction Stop).GpoLinks) | Where-Object { $_ }) }

    # Per-GPO plan (all decisions use the preflight snapshot).
    $plan = @{}
    foreach ($name in $names) {
        $key = $name.ToLowerInvariant()
        $plan[$name] = [pscustomobject]@{
            Wanted   = @($invLinks | Where-Object { [string]$_.DisplayName -ieq $name })
            BackupId = if ($backupsByName.ContainsKey($key)) { $backupsByName[$key].BackupId } else { $null }
            Current  = @($currentByName[$name])
            Gpo      = $gpoByName[$name]
        }
    }

    # Phase 1: restore content of pre-existing ASR GPOs.
    foreach ($name in $names) {
        $p = $plan[$name]
        if (-not $p.BackupId) { continue }
        if ($PSCmdlet.ShouldProcess($name, "Restore-GPO from backup $($p.BackupId)")) {
            # -Name and -BackupId are different Restore-GPO parameter sets (lab-verified), so restore by
            # backup ID; it targets the backed-up GPO's GUID, which preflight proved equals the live GPO.
            Restore-GPO -BackupId $p.BackupId -Path $BackupPath -ErrorAction Stop | Out-Null
            Write-Status -Level Success -Tag ASR "Restored '$name' from backup $($p.BackupId)" -State $State
        }
    }

    # Phase 1b: restore site links (before any new GPO is removed so no dangling site link is left).
    foreach ($sp in @($sitePlans | Where-Object { $_.Changed })) {
        if ($PSCmdlet.ShouldProcess($sp.Site, 'Restore the ASR site links (remove ASR links added by the run, restore earlier ones, keep unrelated links)')) {
            if ($sp.Desired -eq '') { Set-ADObject -Identity $sp.Site -Clear gPLink -ErrorAction Stop }
            else { Set-ADObject -Identity $sp.Site -Replace @{ gPLink = $sp.Desired } -ErrorAction Stop }
            Write-Status -Level Success -Tag ASR "Restored site links on $($sp.Site)" -State $State
        }
    }

    # Phase 2: remove links not retained, then GPOs created by this run.
    foreach ($name in $names) {
        $p = $plan[$name]
        if ($p.BackupId) {
            foreach ($c in $p.Current) {
                if (-not ($p.Wanted | Where-Object { $_.Target -eq $c.Target })) {
                    if ($PSCmdlet.ShouldProcess("$name on $($c.Target)", 'Remove link not present in the pre-hardening inventory')) {
                        Remove-GPLink -Name $name -Target $c.Target -ErrorAction Stop | Out-Null
                        Write-Status -Level Success -Tag ASR "Removed link '$name' from $($c.Target) (not in inventory)" -State $State
                    }
                }
            }
            continue
        }
        if (-not $p.Gpo -and $p.Current.Count -eq 0) {
            Write-Status -Level Info -Tag ASR "'$name' is not in the backup and does not exist in the domain; nothing to undo" -State $State
            continue
        }
        foreach ($c in $p.Current) {
            if ($PSCmdlet.ShouldProcess("$name on $($c.Target)", 'Remove link')) {
                Remove-GPLink -Name $name -Target $c.Target -ErrorAction Stop | Out-Null
                Write-Status -Level Success -Tag ASR "Removed link '$name' from $($c.Target)" -State $State
            }
        }
        if ($p.Gpo) {
            if ($PSCmdlet.ShouldProcess($name, 'Remove-GPO (not present before hardening)')) {
                Remove-GPO -Name $name -ErrorAction Stop | Out-Null
                Write-Status -Level Success -Tag ASR "Removed GPO '$name' (it was created by the hardening run)" -State $State
            }
        }
    }

    # Phase 3: reconcile all retained ASR links per container together. Link
    # positions are absolute among ALL links, and non-ASR links must never be
    # mutated, so each container is handled as one unit:
    #   - compute the final sequence: the live non-ASR links (current relative
    #     order) with the ASR links inserted at their inventory orders, ascending;
    #   - if the live ASR links already match, do nothing (idempotent);
    #   - otherwise park every existing retained ASR link at the end, then place
    #     the ASR links in ascending final position. After parking, the live
    #     state is [placed prefix][remaining non-ASR][unplaced ASR], so each
    #     placement lands in its final slot and later steps cannot shift it.
    $retained = @()
    foreach ($name in $names) { if ($plan[$name].BackupId) { $retained += @($plan[$name].Wanted | ForEach-Object { [pscustomobject]@{ Name = $name; Link = $_ } }) } }
    foreach ($t in @($retained | ForEach-Object { [string]$_.Link.Target } | Select-Object -Unique)) {
        $steps = @($retained | Where-Object { [string]$_.Link.Target -eq $t } | Sort-Object { [int]$_.Link.Order }, { $_.Name })
        # PowerShell 5.1 scalar PSCustomObjects do not expose the implicit
        # .Count property added in later editions. Preserve array shape.
        $live = @(& $readLinks $t)
        $satisfied = $true
        foreach ($s in $steps) {
            $m = @($live | Where-Object { [string]$_.DisplayName -ieq $s.Name }) | Select-Object -First 1
            if (-not $m -or [int]$m.Order -ne [int]$s.Link.Order -or (& $yn $m.Enabled) -ne (& $yn $s.Link.Enabled) -or (& $yn $m.Enforced) -ne (& $yn $s.Link.Enforced)) { $satisfied = $false }
        }
        if ($satisfied) { continue }

        $final = New-Object System.Collections.ArrayList
        foreach ($l in $live) { if ($names -notcontains [string]$l.DisplayName) { [void]$final.Add([string]$l.DisplayName) } }
        foreach ($s in $steps) {
            $idx = [Math]::Min([Math]::Max([int]$s.Link.Order, 1), $final.Count + 1)
            $final.Insert($idx - 1, $s.Name)
        }
        $liveCount = $live.Count
        foreach ($s in $steps) {
            $exists = [bool](@($live | Where-Object { [string]$_.DisplayName -ieq $s.Name }))
            if ($exists -and $PSCmdlet.ShouldProcess("$($s.Name) on $t", 'Move link to the end of the container (staging for ordered restore)')) {
                Set-GPLink -Name $s.Name -Target $t -Order $liveCount -ErrorAction Stop | Out-Null
            }
        }
        foreach ($s in $steps) {
            $name = $s.Name; $w = $s.Link
            $enabled = & $yn $w.Enabled
            $enforced = & $yn $w.Enforced
            $pos = $final.IndexOf($name) + 1
            $exists = [bool](@($live | Where-Object { [string]$_.DisplayName -ieq $name }))
            if ($PSCmdlet.ShouldProcess("$name on $t", "Restore link (enabled=$enabled, enforced=$enforced, order=$pos)")) {
                if ($exists) {
                    Set-GPLink -Name $name -Target $t -LinkEnabled $enabled -Enforced $enforced -Order $pos -ErrorAction Stop | Out-Null
                } else {
                    New-GPLink -Name $name -Target $t -LinkEnabled $enabled -Enforced $enforced -Order $pos -ErrorAction Stop | Out-Null
                    $liveCount++
                }
                Write-Status -Level Success -Tag ASR "Restored link '$name' on $t (enabled=$enabled, enforced=$enforced, order=$pos)" -State $State
            }
        }
    }

    # Phase 4: read back and verify the final ASR links against the inventory.
    if (-not $WhatIfPreference) {
        $problems = New-Object System.Collections.ArrayList
        foreach ($t in $targets) {
            $live = @(& $readLinks $t)
            $asrLive = @($live | Where-Object { $names -contains [string]$_.DisplayName })
            $expected = @($retained | Where-Object { [string]$_.Link.Target -eq [string]$t })
            if ($asrLive.Count -ne $expected.Count) {
                [void]$problems.Add("$t has $($asrLive.Count) ASR link(s), expected $($expected.Count)")
            }
            foreach ($e in $expected) {
                $got = @($asrLive | Where-Object { [string]$_.DisplayName -ieq $e.Name }) | Select-Object -First 1
                $wantEn = & $yn $e.Link.Enabled; $wantEf = & $yn $e.Link.Enforced
                if (-not $got) { [void]$problems.Add("$t is missing link '$($e.Name)'"); continue }
                if ([int]$got.Order -ne [int]$e.Link.Order -or (& $yn $got.Enabled) -ne $wantEn -or (& $yn $got.Enforced) -ne $wantEf) {
                    [void]$problems.Add("$t link '$($e.Name)' is order=$($got.Order) enabled=$(& $yn $got.Enabled) enforced=$(& $yn $got.Enforced); expected order=$($e.Link.Order) enabled=$wantEn enforced=$wantEf")
                }
            }
        }
        try { $afterSites = Get-CcdcAsrSiteSnapshot } catch { [void]$problems.Add("site read-back failed: $($_.Exception.Message)"); $afterSites = $null }
        if ($afterSites) {
            foreach ($sp in $sitePlans) {
                $a = @($afterSites.Sites | Where-Object { [string]$_.Site -eq $sp.Site }) | Select-Object -First 1
                if (-not $a) { [void]$problems.Add("site $($sp.Site) is missing after rollback"); continue }
                if (([string]$a.RawGpLink).Trim() -cne $sp.Desired) {
                    [void]$problems.Add("site $($sp.Site) gPLink is '$(([string]$a.RawGpLink).Trim())'; expected '$($sp.Desired)'")
                }
            }
        }
        if ($problems.Count -gt 0) {
            $msg = "ASR link rollback verification failed: " + ($problems -join '; ')
            Write-Error $msg -ErrorAction Continue
            throw $msg
        }
    }

    Write-Status -Level Info -Tag ASR 'ASR rollback done. Clients drop the ASR policy values at the next group policy refresh (gpupdate /force); values under Policies are removed when the GPO no longer applies. Settings applied locally with Set-MpPreference (for example by Enable-Defender) are not affected.' -State $State
}
