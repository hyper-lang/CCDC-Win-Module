#Requires -Version 5.1

# Invoke-LocalHardening.ps1 - Guarded bulk-import local hardening for non-domain-controller machines.
#
# Sequence (no journal, no ownership tracking, no Restore; the one-shot backup is a manual escape hatch):
#   1. Validate inputs, then Assert-LocalHardeningAllowed (refuses DCs / ambiguous roles) BEFORE any startup.
#   2. Start-HardeningRun (shared root, once). Startup audit: Initialize-System/Initialize-Context only
#      create the log folder, fetch missing module data files and set process-level TLS; Test-Prerequisites
#      is read-only. None of that changes host security configuration, so no shared boundary was altered.
#   3. Select-LocalSection -> Test-LocalHostPreflight -> Install-LGPO (all read-only / acquisition).
#   4. New-LocalHardeningBackup, deliberately OUTSIDE Invoke-HardeningOperation (which swallows errors):
#      a capture failure throws and no hardening step runs.
#   5. Shared steps (passwords, admin cleanup, VSS, CCDC users, Splunk) are called, never copied.
#      Set-FirewallConfiguration gets -PreserveSsh and the one-shot firewall export as -BackupPath.
#      Import-LocalPolicy gets the capture token; Test-LocalHardening is the verification step.
#      The remote-access prompt (when it fires) runs after startup, before section selection,
#      so its answer can feed both the selection and the firewall step.
#   Domain-only work (AD/OU, Backup-GPO, GPO linking) is never called. Remove-RemoteManagement is not
#   called either, so SSH, RDP and WinRM stay as they are (if it is ever added it must pass -SkipSSH).

function Invoke-LocalHardening {
    <#
    .SYNOPSIS
        Applies the curated local policy catalog in bulk to a non-domain-controller machine.
    .DESCRIPTION
        Refuses domain controllers. Takes one pre-run backup (LGPO /b, firewall, auditpol, catalog keys)
        before any change, then runs the shared account steps, the firewall (SSH 22 plus RDP/WinRM
        allowed), the LGPO bulk import and a read-only readback. When the run is interactive (a console is
        available) and the operator has not already given -ManagementPorts, -AccessRestriction or -FirewallPorts,
        it first asks which remote access the box needs (SSH, RDP, WinRM; Enter keeps all three) and applies
        exactly that: only the chosen ports stay open, and the RDP/WinRM close-down sections apply for the
        channels not chosen. With -NoPrompt, or with no console to answer, it keeps today's defaults and
        never waits on input. There is no Restore of the whole run;
        use Restore-LocalHardeningSection with the backup folder for a per-section revert.
        Machinery*Stub fixture sections are only used with -AllowFixtureSections.
    .PARAMETER BackupPath
        Parent folder for the one-shot backup. Default: LocalBackup under the hardening log folder.
    .PARAMETER BundlePath
        Pre-rendered policy bundle (LocalPolicy.zip from Build-LocalPolicyBundle.ps1) to import from. It is
        verified against catalog-derived output before startup or any change (a stale or altered bundle stops the
        run), then the selected sections' payloads are assembled from it and imported once per channel. Not the
        Registry.pol path (-PolicyPath).
    .PARAMETER DownloadBundle
        Pull LocalPolicy.zip from the repository (or -BundleUri) instead of using a local -BundlePath. This is the
        DEFAULT when none of -BundlePath, -DownloadBundle, -BundleUri or -RenderFromCatalog is given. If the
        download fails, a local BYU-CCDC repo copy (LocalPolicy.zip at the repo root, or beside the installed
        module where loader.ps1 places it) is used and a warning names the artifact, failure, local path,
        SHA-256 and age (a copy older than 14 days is flagged stale); with no copy the run stops before any change.
        The pulled bundle is verified exactly like -BundlePath, so an out-of-date copy is rejected.
    .PARAMETER BundleUri
        Alternate download URL for LocalPolicy.zip; implies -DownloadBundle.
    .PARAMETER RenderFromCatalog
        Dev/fallback switch: skip the bundle entirely and render the LGPO payloads from the catalog on this host
        (the pre-bundle behavior). Use it with an alternate -CatalogPath or when no bundle is obtainable. Cannot be
        combined with -BundlePath, -DownloadBundle or -BundleUri.
    .PARAMETER AllowFixtureSections
        Include Machinery*Stub fixture sections. Never use on a real competition machine.
    .PARAMETER OptIn
        Opt-in catalog sections to apply (for example StrictAuth, LsaProtection). Off by default.
    .PARAMETER SkipSection
        Catalog sections to leave out. Skips beat opt-ins.
    .PARAMETER SkipChannel
        Policy channels to leave out: RegistryPolicy, SecurityTemplate, Firewall.
    .PARAMETER AccessRestriction
        Access channels (RDP, WinRM, SSH) whose restricting sections are applied. Never on by default and
        -NoPrompt does not enable them. The interactive remote-access prompt adds the RDP/WinRM channels
        it was not asked for.
    .PARAMETER SkipFirewall
        Leave the firewall unchanged. -SkipChannel Firewall and -SkipSection FirewallBaseline do the same.
    .PARAMETER ManagementPorts
        Remote-access ports kept open in addition to TCP 22 (passed to Set-FirewallConfiguration
        with -PreserveSsh). Defaults to RDP 3389 and WinRM 5985/5986. Pass an empty array to keep
        only SSH. When given, the interactive remote-access prompt is skipped; the prompt's answer
        is exactly this parameter plus -AccessRestriction for the channels not chosen.
    .PARAMETER LgpoPath
        Operator-supplied LGPO.exe. Otherwise a usable local copy is used, or the official download after
        validation. LGPO is never bundled and offline hosts need this parameter.
    .PARAMETER PolicyPath
        Machine Registry.pol path override (tests and lab); unrelated to -BundlePath.
    .PARAMETER CatalogPath
        Alternate catalog folder.
    .NOTES
        SSH TCP 22 and the management ports (3389, 5985, 5986) are allowed and verified before the firewall
        is restricted. The run is refused before any change when a GPO-delivered block rule covers TCP 22 or
        local firewall rules cannot merge. Policy takes effect in the stored policy first; some settings
        need a service restart or later policy refresh, and a domain GPO still wins on domain members.
        No full-run Restore exists. See docs/local-step-disposition.md and docs/local-section-restore.md.
    .EXAMPLE
        Invoke-LocalHardening -NoPrompt -SplunkIP 192.0.2.5 -OptIn StrictAuth -SkipSection SmbAccess
    .EXAMPLE
        Invoke-LocalHardening -SkipPasswordChange -SkipSplunk -SkipVss -BundlePath .\LocalPolicy.zip -LgpoPath C:\Tools\LGPO.exe
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipPasswordChange,
        [switch]$SkipAdminUserRemoval,
        [switch]$SkipVss,
        [switch]$SkipFirewall,
        [string[]]$FirewallPorts,
        [string[]]$AdditionalPorts,
        [int[]]$ManagementPorts = @(3389, 5985, 5986),
        [switch]$NoPrompt,
        [string]$SaltPhrase,
        [string]$SplunkIP,
        [switch]$SkipSplunk,
        [string]$LogPath,
        [string]$BackupPath,
        [string]$CatalogPath,
        [string[]]$OptIn = @(),
        [string[]]$SkipSection = @(),
        [string[]]$SkipChannel = @(),
        [string[]]$AccessRestriction = @(),
        [switch]$AllowFixtureSections,
        [string]$LgpoPath,
        [string]$PolicyPath,
        [string]$BundlePath,
        [switch]$DownloadBundle,
        [string]$BundleUri,
        [switch]$RenderFromCatalog,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # ---- input validation and the DC refusal: nothing below has run yet ----
    if ($NoPrompt -and -not $SkipSplunk -and -not $SplunkIP) { throw 'Pass -SplunkIP or -SkipSplunk when using -NoPrompt.' }
    if ($SplunkIP -and -not (Test-HostAddress ($SplunkIP -replace ':\d+$', ''))) {
        throw "Invalid -SplunkIP '$SplunkIP': not an IP address or host name"
    }
    $ports = @(); $extraPorts = @()
    if (-not $SkipFirewall) {
        try {
            $ports = ConvertTo-PortList -Ports $FirewallPorts
            $extraPorts = ConvertTo-PortList -Ports $AdditionalPorts
        } catch { throw "Invalid FirewallPorts parameter: $($_.Exception.Message)" }
    }
    Assert-LocalHardeningAllowed -State $State

    # Pre-rendered bundle (default): must equal what the catalog renders now. Read-only; a stale or altered
    # bundle stops the run here, before startup, backup, LGPO acquisition or any mutation. The verified
    # bundle is the import source; -RenderFromCatalog opts out and renders on this host instead.
    $bundle = $null
    $bundleArtifact = $null
    if (($DownloadBundle -or $BundleUri) -and $BundlePath) { throw 'Use either -BundlePath or -DownloadBundle/-BundleUri, not both.' }
    if ($RenderFromCatalog -and ($DownloadBundle -or $BundleUri -or $BundlePath)) { throw '-RenderFromCatalog cannot be combined with -BundlePath, -DownloadBundle or -BundleUri.' }
    $defaultBundle = $false
    if (-not $RenderFromCatalog -and -not $BundlePath -and -not $DownloadBundle -and -not $BundleUri) { $DownloadBundle = $true; $defaultBundle = $true }
    if ($DownloadBundle -or $BundleUri) {
        if (-not $BundleUri) { $BundleUri = $script:CcdcLocalPolicyBundleUri }
        $pulledDir = Join-Path ([IO.Path]::GetTempPath()) ("CCDC-LocalPolicy-" + [guid]::NewGuid().ToString('N'))
        $BundlePath = Join-Path $pulledDir 'LocalPolicy.zip'
        $bundleArtifact = Resolve-CcdcArtifact -Name 'LocalPolicy.zip' -Uri $BundleUri -DestinationPath $BundlePath -PackageLabel 'local policy bundle' -State $State
    }
    if ($BundlePath) {
        try { $bundle = Assert-LocalBundleCurrent -BundlePath $BundlePath -CatalogPath $CatalogPath }
        catch {
            if ($defaultBundle) { throw "$($_.Exception.Message) (default bundle import; pass -RenderFromCatalog to render from the catalog on this host instead.)" }
            throw
        }
    }

    Start-HardeningRun -State $State -Title 'Local Hardening' -LogPath $LogPath -PrerequisiteFailurePrefix 'Local hardening pre-flight failed'
    # Startup refreshes OS facts; confirm the role again with them.
    Assert-LocalHardeningAllowed -State $State
    if ($bundleArtifact) {
        $lvl = if ($bundleArtifact.Source -eq 'Local') { 'Warning' } else { 'Info' }
        Write-Status -Level $lvl -LogOnly "Policy bundle source: $($bundleArtifact.Source) $($bundleArtifact.Origin); SHA-256 $($bundleArtifact.Sha256); age $($bundleArtifact.AgeDays) day(s)$(if ($bundleArtifact.Source -eq 'Local') { '; internet pull failed, local repo copy used' })" -State $State
    }

    # ---- remote-access prompt: runs before selection and the firewall so its answer feeds both ----
    # The choice is expressed with parameters that already exist: -ManagementPorts for the firewall
    # allows and -AccessRestriction for the RdpAccess / WinRmAccess close-down sections. Polarity is
    # deliberate: those sections DENY RDP / turn WinRM auto-config off, so a channel NOT chosen is
    # restricted, and a chosen one is simply left alone (never denied). -OptIn cannot select them:
    # Select-LocalSection rejects access channels passed as -OptIn.
    # The prompt fires only with a real console to answer it. Under -NoPrompt, or when input is not
    # an interactive console (remote SSH, WinRM, scheduled task), the run keeps today's defaults and
    # never waits: Read-Host would block forever there (a December 2026 lab run stalled at the
    # Splunk prompt with no console to answer it). An explicit -ManagementPorts, -AccessRestriction
    # or -FirewallPorts also skips the prompt: the operator already expressed the choice by
    # parameter (the Splunk precedent).
    $promptSetManagementPorts = $false
    if (-not $NoPrompt -and -not $PSBoundParameters.ContainsKey('ManagementPorts') -and -not $PSBoundParameters.ContainsKey('AccessRestriction') -and -not $PSBoundParameters.ContainsKey('FirewallPorts')) {
        if (Test-ConsoleInteractive) {
            try {
                $remoteAccess = @((Read-RemoteAccessChoice -State $State))
                $newPorts = @()
                if ($remoteAccess -contains 'RDP') { $newPorts += 3389 }
                if ($remoteAccess -contains 'WinRM') { $newPorts += 5985, 5986 }
                # Only record a change when the answer differs from today's default set; choosing
                # all three leaves the firewall call exactly as before.
                if (@(Compare-Object $newPorts @(3389, 5985, 5986)).Count -gt 0) {
                    $ManagementPorts = $newPorts
                    $promptSetManagementPorts = $true
                }
                $restrict = @()
                if ($remoteAccess -notcontains 'RDP') { $restrict += 'RDP' }
                if ($remoteAccess -notcontains 'WinRM') { $restrict += 'WinRM' }
                foreach ($gate in $restrict) {
                    $sectionId = if ($gate -eq 'RDP') { 'RdpAccess' } else { 'WinRmAccess' }
                    if ($SkipSection -contains $sectionId) {
                        Write-Status -Level Warning "Remote-access choice closes $gate, but $sectionId is in -SkipSection, so the policy close-down will not apply (the firewall port still closes)." -State $State
                    } elseif ($SkipChannel -contains 'RegistryPolicy') {
                        Write-Status -Level Warning "Remote-access choice closes $gate, but the RegistryPolicy channel is skipped, so the policy close-down will not apply (the firewall port still closes)." -State $State
                    }
                }
                $AccessRestriction = $restrict
                $keptPorts = @(@(22) + @($ManagementPorts) | Sort-Object -Unique)
                $chosenText = if ($remoteAccess.Count -gt 0) { $remoteAccess -join ', ' } else { 'none (SSH only)' }
                $restrictedText = if ($restrict.Count -gt 0) { $restrict -join ', ' } else { 'none' }
                Write-Status "Remote access chosen: $chosenText; firewall keeps TCP $($keptPorts -join ', '); close-down applies for: $restrictedText" -State $State
            } catch {
                Write-Status -Level Warning "Remote-access prompt failed ($($_.Exception.Message)); keeping today's defaults (SSH, RDP, WinRM open)." -State $State
            }
        } else {
            Write-Status -Level Skip 'Remote-access prompt skipped (no interactive console); keeping SSH, RDP, WinRM open.' -State $State
        }
    }

    # ---- read-only resolution: selection, preflight, LGPO ----
    if (-not $State.Context.OS) { throw 'Local hardening needs detected OS facts; OS detection failed.' }
    $selectArgs = @{ OsFacts = $State.Context.OS; OptIn = $OptIn; SkipSection = $SkipSection; SkipChannel = $SkipChannel; AccessRestriction = $AccessRestriction }
    if ($CatalogPath) { $selectArgs.CatalogPath = $CatalogPath }
    if ($NoPrompt) { $selectArgs.NoPrompt = $true }
    if ($AllowFixtureSections) { $selectArgs.AllowFixtureSections = $true }
    $selection = Select-LocalSection @selectArgs
    if ($bundle) {
        Assert-LocalBundleCoversSelection -Bundle $bundle -Selection $selection
        Write-Status "Policy bundle verified against the catalog: $($bundle.Path) (SHA-256 $($bundle.Sha256)); payloads are imported from the bundle" -State $State
    } else {
        Write-Status -Level Warning 'Rendering policy payloads from the catalog on this host (-RenderFromCatalog); no pre-rendered bundle is used.' -State $State
    }
    $preflight = Test-LocalHostPreflight -Selection $selection
    foreach ($w in @($preflight.Warnings)) { Write-Status -Level Warning $w -State $State }
    foreach ($c in @($preflight.Caveats)) { Write-Status -Level Warning "$($c.SectionId)/$($c.EntryId): $($c.Note)" -State $State }
    if (-not $preflight.CanProceed) {
        Flush-HardeningLog -State $State
        $why = @($preflight.Blocked | ForEach-Object { "$($_.SectionId)$(if ($_.EntryId) { '/' + $_.EntryId }):$($_.Reason)" }) -join ', '
        throw "Local hardening preflight did not pass; nothing was changed ($why)."
    }
    # ---- what will actually mutate (skips apply to policy and direct mechanisms alike) ----
    $firewallSkipped = [bool]($SkipFirewall -or ($SkipChannel -ccontains 'Firewall') -or ($SkipSection -ccontains 'FirewallBaseline'))
    $policyChannels = @(@('RegistryPolicy', 'SecurityTemplate') | Where-Object { $SkipChannel -cnotcontains $_ })
    $policyEntries = @(@($selection.Selected) | ForEach-Object { @($_.Entries) } | Where-Object { $_ -and ($policyChannels -ccontains [string]$_.Channel) })
    $policyWillRun = ($policyEntries.Count -gt 0)
    $anyEntries = (@(@($selection.Selected) | ForEach-Object { @($_.Entries) } | Where-Object { $_ }).Count -gt 0)
    $mutating = @()
    if (-not $SkipPasswordChange) { $mutating += 'passwords/accounts' }
    if (-not $SkipAdminUserRemoval) { $mutating += 'admin cleanup' }
    if (-not $SkipVss) { $mutating += 'vss' }
    if (-not $firewallSkipped) { $mutating += 'firewall' }
    if ($policyWillRun) { $mutating += 'policy' }
    if (-not $SkipSplunk) { $mutating += 'splunk' }
    $needBackup = ($mutating.Count -gt 0)
    $skippedNote = @()
    if ($SkipSection) { $skippedNote += "sections: $((@($SkipSection) | Where-Object { $_ }) -join ',')" }
    if ($SkipChannel) { $skippedNote += "channels: $((@($SkipChannel) | Where-Object { $_ }) -join ',')" }
    if ($skippedNote.Count -gt 0) { Write-Status -Level Skip "Skipped by operator - $($skippedNote -join '; ')" -State $State }

    $lgpo = $null
    if ($needBackup -or $policyWillRun) {
        $lgpoArgs = @{}
        if ($LgpoPath) { $lgpoArgs.LGPOPath = $LgpoPath }
        $lgpo = Install-LGPO @lgpoArgs
    }

    # ---- mandatory one-shot capture (whenever anything will mutate), outside the swallowing operation wrapper ----
    $capture = $null
    if ($needBackup) {
        if (-not $BackupPath) {
            $logDir = if ($State.LogFile) { Split-Path -Parent $State.LogFile } else { $script:DefaultLogPath }
            $BackupPath = Join-Path $logDir 'LocalBackup'
        }
        Write-Banner 'Local pre-run backup' -Style Inline -Log -State $State
        $backupArgs = @{ Selection = $selection; BackupRoot = $BackupPath; LgpoPath = $lgpo }
        if ($PolicyPath) { $backupArgs.PolicyRoot = $PolicyPath }
        try {
            $capture = New-LocalHardeningBackup @backupArgs
        } catch {
            Write-Status -Level Error "Pre-run backup failed; no hardening step was run: $($_.Exception.Message)" -State $State
            Flush-HardeningLog -State $State
            throw
        }
        Write-Status "Pre-run backup: $($capture.Path)" -State $State
    } else {
        Write-Status -Level Skip 'Pre-run backup skipped: every mutating step and channel is skipped, so nothing will change.' -State $State
    }

    # ---- shared steps (single implementations) ----
    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'Administrator password change, Zulu rotation, and CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        Set-AdministratorPassword -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 1/9'
    }
    if ($SkipAdminUserRemoval) {
        Write-Status -Level Skip 'Administrator-group membership cleanup skipped (-SkipAdminUserRemoval)' -State $State
    } else {
        Remove-AdminUsers -State $State -StepLabel 'Local 2/9'
    }
    if (-not $SkipPasswordChange) { Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 3/9' }
    if ($SkipVss) {
        Write-Status -Level Skip 'VSS snapshot skipped (-SkipVss)' -State $State
    } else {
        Write-Banner 'Pre-hardening VSS snapshot' -Style Inline -Log -State $State
        $null = New-HardeningVssSnapshot -State $State
    }

    # ---- firewall: direct mechanism, SSH 22 plus default RDP/WinRM kept, reusing the one-shot export ----
    if ($firewallSkipped) {
        Write-Status -Level Skip 'Firewall configuration skipped (-SkipFirewall, -SkipChannel Firewall or -SkipSection FirewallBaseline)' -State $State
    } else {
        # -ManagementPorts is passed only when the operator set it (explicitly, or through the
        # prompt): otherwise the call stays exactly as before and Set-FirewallConfiguration keeps
        # its own default (3389, 5985, 5986).
        $firewallArgs = @{
            NonInteractive  = $true
            Prompt          = (-not $NoPrompt)
            FirewallPorts   = $ports
            AdditionalPorts = $extraPorts
            PreserveSsh     = $true
            BackupPath      = (Join-Path $capture.Path 'firewall.wfw')
            State           = $State
            StepLabel       = 'Local 4/9'
        }
        if ($PSBoundParameters.ContainsKey('ManagementPorts') -or $promptSetManagementPorts) { $firewallArgs.ManagementPorts = $ManagementPorts }
        Set-FirewallConfiguration @firewallArgs
    }

    # ---- bulk policy import ----
    $channels = $policyChannels
    $importHolder = @{ Result = $null }
    if (-not $policyWillRun) {
        Write-Status -Level Skip 'No local policy entries selected (sections, channels or OS support); bulk import skipped' -State $State
    } else {
        Invoke-HardeningOperation -State $State -StepLabel 'Local 5/9' -OperationName 'Import Local Policy' -ScriptBlock {
            $importArgs = @{ Selection = $selection; Preflight = $preflight; Capture = $capture; LgpoPath = $lgpo; Channel = $channels }
            if ($bundle) { $importArgs.Bundle = $bundle }
            $logImport = {
                param($Records)
                foreach ($r in @($Records)) {
                    $out = ("$($r.StdOut) $($r.StdErr)").Trim()
                    if ($out.Length -gt 2000) { $out = $out.Substring(0, 2000) + '...' }
                    Write-Status "Import: $($r.Label) args [$(@($r.Arguments) -join ' ')] ExitCode $($r.ExitCode) Status $($r.Status)$(if ($out) { " Output: $out" })" -State $State
                }
            }
            try {
                $imp = Import-LocalPolicy @importArgs
            } catch {
                # A later command (e.g. the gpupdate refresh) can fail after /t and /s already ran: keep and log those records.
                $partial = @($_.Exception.Data['LocalImportResults'] | Where-Object { $null -ne $_ })
                if ($partial.Count -gt 0) {
                    $importHolder.Result = [pscustomobject]@{ Imported = @($partial | Where-Object { $_.Channel -ne 'Refresh' -and $_.Status -eq 'Succeeded' }).Count; Refreshed = $false; Results = $partial; CapturePath = [string]$capture.Path }
                    & $logImport $partial
                }
                throw
            }
            $importHolder.Result = $imp
            & $logImport $imp.Results
        }
    }

    # Best-effort Defender enable, attempted after the bulk import (which applies the default-on DefenderBaseline
    # section). Enable-Defender defaults to -Mode Audit and stands down when another AV is
    # active; a skip or failure is logged and never stops the run.
    try {
        $State.NextStepLabel = 'Local 5/9'
        Enable-Defender -State $State
    } catch {
        Write-Status -Level Warning "Enable-Defender did not complete ($($_.Exception.Message)); continuing." -State $State
    }

    if ($SkipSplunk) {
        Write-Status -Level Skip 'Splunk configuration skipped (-SkipSplunk)' -State $State
    } else {
        if ([string]::IsNullOrEmpty($SplunkIP)) {
            try { $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State }
            catch {
                $SplunkIP = $null
                Write-Status -Level Warning "Splunk address prompt failed ($($_.Exception.Message)); Splunk step skipped, everything else continues." -State $State
            }
        }
        if ([string]::IsNullOrEmpty($SplunkIP)) {
            Write-Status -Level Skip 'Splunk configuration skipped (no address)' -State $State
        } else {
            Install-Splunk -IP $SplunkIP -State $State -StepLabel 'Local 6/9'
        }
    }
    if (-not $SkipPasswordChange) { Create-CCDCUsers -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 7/9' }

    # ---- readback verification (never mutates); a definite Mismatch fails the step ----
    $holder = @{ Result = $null }
    if (-not $anyEntries) {
        Write-Status -Level Skip 'No local policy entries selected; readback skipped' -State $State
    } else {
        Invoke-HardeningOperation -State $State -StepLabel 'Local 8/9' -OperationName 'Verify Local Policy' -ScriptBlock {
            $verifyArgs = @{ State = $State; Selection = $selection; LgpoPath = $lgpo }
            if ($PolicyPath) { $verifyArgs.PolicyPath = $PolicyPath }
            $result = Test-LocalHardening @verifyArgs
            $holder.Result = $result
            $c = $result.Counts
            Write-Status "Readback: Applied $($c.Applied), Mismatch $($c.Mismatch), NoEvidence $($c.NoEvidence), Unavailable $($c.Unavailable), Excluded $($c.Excluded)" -State $State
            if ($c.NoEvidence -gt 0 -or $c.Unavailable -gt 0) {
                Write-Status -Level Warning 'Some entries could not be confirmed (NoEvidence/Unavailable); they are not reported as applied.' -State $State
            }
            if ($c.Mismatch -gt 0) { throw "Readback found $($c.Mismatch) entr$(if ($c.Mismatch -eq 1) { 'y' } else { 'ies' }) not in effect." }
        }
    }

    if ($capture) {
        Write-Status -Level Warning "No automatic restore exists. Pre-run backup: $($capture.Path) (see Restore-LocalHardeningSection)." -State $State
    } else {
        Write-Status -Level Warning 'No automatic restore exists and no pre-run backup was taken (nothing was changed).' -State $State
    }
    Complete-HardeningRun -State $State -Title 'Local Hardening Completed'
    $summary = Get-HardeningSummarySnapshot -State $State

    return [pscustomobject]@{
        SelectedSections = [string[]]@($selection.SelectedIds)
        BackupPath       = $(if ($capture) { [string]$capture.Path } else { $null })
        Import           = $importHolder.Result
        Verification     = $holder.Result
        Bundle           = $bundle
        Summary          = $summary
    }
}
