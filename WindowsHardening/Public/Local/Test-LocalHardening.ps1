#Requires -Version 5.1

# Test-LocalHardening.ps1 - Honest, read-only verification of the bulk local policy.
#
# Reads live registry values (typed, REG_EXPAND_SZ not expanded), the stored
# Machine Registry.pol (RegistryPol.ps1), the effective security template
# (secedit /export to a temp folder that is always removed) and, only for
# LgpoParse entries, LGPO /parse using an already-present LGPO (never a download).
# It never imports, refreshes (gpupdate), repairs, downloads or mutates, and it
# deliberately avoids Initialize-System/Initialize-Context (they download data
# files). State is explicit; OS facts come from $State.Context.OS or the
# import-time cache, never from a fresh logged detection.

function Test-LocalHardening {
    <#
    .SYNOPSIS
        Read-only readback of the bulk local policy: what is actually in effect.
    .DESCRIPTION
        Selects catalog sections the same way Invoke-LocalHardening does, then reads live registry values,
        the stored machine Registry.pol, the effective security template and (only for LgpoParse entries)
        LGPO /parse using an LGPO that is already present. It never imports, runs gpupdate, repairs,
        downloads or changes anything. Each entry reports Applied, Mismatch, NoEvidence, Unavailable or
        Excluded; a RegistryPolicy entry is Applied only when the live value and the stored policy record
        both match. NoEvidence and Unavailable are reported honestly and are never counted as Applied.
        See docs/local-verification.md.
    .PARAMETER State
        Existing run state. Default: a fresh state (no I/O).
    .PARAMETER CatalogPath
        Alternate catalog folder.
    .PARAMETER Selection
        A precomputed Select-LocalSection result; when given the selection switches below are not used.
    .PARAMETER OsFacts
        OS facts to select with. Default: State.Context.OS, then the import-time detection.
    .PARAMETER OptIn
        Opt-in catalog sections to include.
    .PARAMETER SkipSection
        Catalog sections to leave out.
    .PARAMETER SkipChannel
        Policy channels to leave out (RegistryPolicy, SecurityTemplate, Firewall).
    .PARAMETER AccessRestriction
        Access channels (RDP, WinRM, SSH) whose gated sections are included.
    .PARAMETER NoPrompt
        Do not prompt during selection.
    .PARAMETER AllowFixtureSections
        Include Machinery*Stub fixture sections. Never on a real machine.
    .PARAMETER LgpoPath
        Operator-supplied LGPO.exe for LgpoParse entries. Never downloaded here.
    .PARAMETER PolicyPath
        Machine Registry.pol path override (tests and lab).
    .EXAMPLE
        Test-LocalHardening -OptIn StrictAuth -SkipSection SmbAccess
    .EXAMPLE
        Test-LocalHardening -AccessRestriction RDP -LgpoPath C:\Tools\LGPO.exe
    #>
    [CmdletBinding()]
    param(
        [object]$State,
        [string]$CatalogPath,
        $Selection,
        $OsFacts,
        [string[]]$OptIn = @(),
        [string[]]$SkipSection = @(),
        [string[]]$SkipChannel = @(),
        [string[]]$AccessRestriction = @(),
        [switch]$NoPrompt,
        [switch]$AllowFixtureSections,
        [string]$LgpoPath,
        [string]$PolicyPath
    )

    $State = Resolve-HardeningState -State $State   # constructing a state does no I/O

    if ($null -eq $Selection) {
        if ($null -eq $OsFacts) {
            if ($State.Context -and $State.Context.OS) { $OsFacts = $State.Context.OS }
            elseif ($script:ImportOsInfo) { $OsFacts = $script:ImportOsInfo }
            else { throw 'Test-LocalHardening: no OS facts are available (State.Context.OS is empty and import-time detection failed). Pass -OsFacts or -Selection.' }
        }
        $sel = @{ OsFacts = $OsFacts; OptIn = $OptIn; SkipSection = $SkipSection; SkipChannel = $SkipChannel; AccessRestriction = $AccessRestriction }
        if ($CatalogPath) { $sel.CatalogPath = $CatalogPath }
        if ($NoPrompt) { $sel.NoPrompt = $true }
        if ($AllowFixtureSections) { $sel.AllowFixtureSections = $true }
        $Selection = Select-LocalSection @sel
    }
    if ($null -eq $Selection.Selected -or $null -eq $Selection.Excluded) { throw 'Test-LocalHardening: -Selection must be a Select-LocalSection result.' }

    $context = New-LocalReadbackContext -PolicyPath $PolicyPath -LgpoPath $LgpoPath
    $rows = New-Object 'System.Collections.Generic.List[object]'

    $excludedRow = {
        param($sectionId, $entry, $reason, $detail)
        [pscustomobject]@{
            SectionId = $sectionId; EntryId = [string]$entry.Id; Channel = [string]$entry.Channel
            Method = $(if ($entry.Readback) { [string]$entry.Readback.Method } else { '' })
            Status = 'Excluded'; Reason = $reason; Detail = $detail; Expected = $null
            Live = $null; Stored = $null; LgpoParse = $null; Security = $null
            Activation = 'NotApplicable'; DomainPrecedence = $null
        }
    }

    foreach ($item in @($Selection.Selected)) {
        foreach ($entry in @($item.Entries)) {
            $rows.Add((Get-LocalEntryReadback -Entry $entry -Context $context -SectionId ([string]$item.SectionId)))
        }
        foreach ($drop in @($item.ExcludedEntries)) {
            $entry = @($item.Section.Entries | Where-Object { [string]$_.Id -ceq [string]$drop.EntryId }) | Select-Object -First 1
            if ($null -eq $entry) { $entry = [pscustomobject]@{ Id = $drop.EntryId; Channel = ''; Readback = $null } }
            $rows.Add((& $excludedRow ([string]$item.SectionId) $entry ([string]$drop.Reason) 'Entry excluded by selection (OS support or skipped channel).'))
        }
    }
    foreach ($item in @($Selection.Excluded)) {
        foreach ($entry in @($item.Section.Entries)) {
            $rows.Add((& $excludedRow ([string]$item.SectionId) $entry ([string]$item.ExclusionReason) ([string]$item.ExclusionDetail)))
        }
    }

    $counts = [ordered]@{ Applied = 0; Mismatch = 0; NoEvidence = 0; Unavailable = 0; Excluded = 0 }
    foreach ($r in $rows) { $counts[[string]$r.Status]++ }
    $evaluated = $counts.Applied + $counts.Mismatch + $counts.NoEvidence + $counts.Unavailable
    $sections = @((@($Selection.Selected) + @($Selection.Excluded)) | ForEach-Object {
        $id = [string]$_.SectionId
        $mine = @($rows | Where-Object { $_.SectionId -ceq $id })
        [pscustomobject]@{
            SectionId = $id; Selected = [bool]$_.Selected; ExclusionReason = $_.ExclusionReason
            Applied = @($mine | Where-Object Status -eq 'Applied').Count
            NotApplied = @($mine | Where-Object { $_.Status -in 'Mismatch', 'NoEvidence', 'Unavailable' }).Count
            Excluded = @($mine | Where-Object Status -eq 'Excluded').Count
        }
    })

    return [pscustomobject]@{
        ReadOnly = $true
        OsKey = $Selection.OsKey
        Build = $Selection.Build
        CatalogPath = $Selection.CatalogPath
        PolicyPath = $context.PolicyPath
        Counts = [pscustomobject]$counts
        AllApplied = ($evaluated -gt 0 -and $counts.Applied -eq $evaluated)
        Sections = $sections
        Entries = $rows.ToArray()
        Notes = [string[]]$context.Notes.ToArray()
    }
}
