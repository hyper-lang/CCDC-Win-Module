# Read-only checks applied after Select-LocalSection and before render/apply.
# HostFacts is injectable so callers and tests can provide a stable snapshot.
function Test-LocalHostPreflight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Selection,
        $HostFacts
    )

    if ($null -eq $Selection -or $null -eq $Selection.Selected) { throw 'Test-LocalHostPreflight: -Selection must be a Select-LocalSection result.' }
    if ($null -eq $HostFacts) {
        $HostFacts = @{ BuildNumber = $Selection.Build; ThirdPartyAntivirus = 'Unknown' }
    }
    $build = $HostFacts.BuildNumber
    if ($null -ne $build -and "$build" -ne '') {
        $parsed = 0
        if (-not [int]::TryParse([string]$build, [ref]$parsed)) { throw "Test-LocalHostPreflight: BuildNumber '$build' is not an integer." }
        $build = $parsed
    } else { $build = $Selection.Build }
    $av = [string]$HostFacts.ThirdPartyAntivirus
    if (-not $av) { $av = 'Unknown' }
    if ($av -cnotin @('Present', 'Absent', 'Unknown')) { throw "Test-LocalHostPreflight: ThirdPartyAntivirus must be Present, Absent or Unknown (got '$av')." }

    $selected = @($Selection.Selected)
    $blocked = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]
    $caveats = New-Object System.Collections.Generic.List[object]
    foreach ($item in $selected) {
        $section = $item.Section
        if (@($item.Channels) -contains 'AuditPolicy') { $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; Reason='HeldAuditPolicy' }) }
        # Catalog adapter: explicit Held = $true or ApplicationStatus = Held.
        # This intentionally does not infer ASR identity from prose or names.
        if ($section.Held -eq $true -or [string]$section.ApplicationStatus -ceq 'Held') {
            $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; Reason='HeldSection' })
        }
        if ([string]$section.ApplicationStatus -ceq 'HeldASR' -or $section.HeldASR -eq $true) {
            $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; Reason='HeldASR' })
        }
        $isDefender = ([string]$section.Gate -ceq 'OptIn:Defender') -or ([string]$section.Id -ceq 'DefenderBaseline')
        if ($isDefender -and $av -ne 'Absent') {
            $warnings.Add("Selected Defender section '$($item.SectionId)': third-party antivirus is $($av.ToLowerInvariant()); review compatibility before applying.")
        }
        foreach ($entry in @($item.Entries)) {
            $cell = $null
            if ($entry.OsSupport -is [System.Collections.IDictionary]) { $cell = $entry.OsSupport[[string]$Selection.OsKey] }
            elseif ($entry.OsSupport -and $entry.OsSupport.PSObject.Properties[[string]$Selection.OsKey]) { $cell = $entry.OsSupport.([string]$Selection.OsKey) }
            if ($cell) {
                $min = $cell.MinBuild; $max = $cell.MaxBuild
                if ([string]$cell.Status -ceq 'Unsupported') {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsUnsupported' })
                } elseif ([string]$cell.Status -ceq 'Partial' -and $null -eq $min -and $null -eq $max) {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsPartialUnresolved' })
                } elseif ([string]$cell.Status -cnotin @('Supported','Partial')) {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsSupportMissing' })
                } elseif (($null -ne $min -and $min -isnot [int]) -or ($null -ne $max -and $max -isnot [int])) {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsBuildRestrictionInvalid' })
                } elseif (($null -ne $min -or $null -ne $max) -and $null -eq $build) {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsBuildUnresolved' })
                } elseif (($null -ne $min -and $build -lt $min) -or ($null -ne $max -and $build -gt $max)) {
                    $blocked.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Reason='OsBuildRestricted' })
                }
            }
            $reboot = $entry.RequiresReboot
            if ($reboot -and $reboot.Value -eq $true) { $caveats.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Kind='Reboot'; Note=[string]$reboot.Note }) }
            # Optional adapter fields for catalogs that explicitly record
            # service activation requirements; never parse free-form notes.
            foreach ($service in @($entry.RequiresServiceRestart)) {
                if ($service) { $caveats.Add([pscustomobject]@{ SectionId=$item.SectionId; EntryId=$entry.Id; Kind='ServiceRestart'; Note="Service restart may be required: $service" }) }
            }
        }
    }
    return [pscustomobject]@{
        CanProceed = ($blocked.Count -eq 0)
        SelectedIds = [string[]]@($selected | ForEach-Object { $_.SectionId })
        Blocked = [object[]]$blocked.ToArray()
        Warnings = [string[]]$warnings.ToArray()
        Caveats = [object[]]$caveats.ToArray()
        BuildNumber = $build
        ThirdPartyAntivirus = $av
        ReadOnly = $true
    }
}
