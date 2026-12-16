# Scoped rollback of the two domain advanced-auditing GPOs (Link-DomainAdvancedAuditGpos) and of the endpoint/directory state
# that outlives them. Windows PowerShell 5.1. ASCII only.
#
# Inputs (all in the folder returned by Backup-DomainGpos):
#   DomainGpoLinks.json(+.sha256)  GPO backup ids and every GPO link of the domain at backup time (placement, enabled, enforced, order)
#   AuditGpoRollback.json(+.sha256) pre-run existence of each audit GPO, its permissions/status/WMI filter reference and of the WMI
#                                  filter itself, written by Link-DomainAdvancedAuditGpos -RollbackPath BEFORE its first change
#   <GUID> folders + manifest.xml  the Backup-GPO -All backup
# Order of operations (see Tools\AuditGpo\README.md "Rollback"):
#   1. validate every manifest and read the current link inventory; nothing is changed when anything is wrong
#   2. policies: GPOs that existed are restored with Import-GPO from the backup (same name) and their links/permissions/WMI filter
#      reference/status are put back; GPOs this run created lose their links and are deleted
#   3. WMI filter: deleted only when this run created it (and no other GPO uses it); otherwise its query is restored
#   4. per endpoint: wait until the DC serving it shows the policy-side changes, then a COMPLETED computer-policy refresh
#      (gpupdate /target:computer /force /wait with exit code, timeout and completion-event checks; see Invoke-CcdcAuditGpUpdate)
#   5. per endpoint, only after 4 is confirmed: baseline restore (GPP tattoos, Security Options, audit policy, channels, SACLs,
#      features, services). An endpoint whose refresh is unconfirmed is NOT restored, is reported NotRestored and fails the run;
#      running the restore again is the retry (the policy side repeats as no-ops).
# Steps 4/5 run only when steps 2-3 completed without error, otherwise the next refresh would reapply the policy values.
# Limits: Windows Server cannot undo everything without a reboot or an external product (see README): values applied by a policy
# already in effect stay until the endpoint refreshes policy; a reboot may be needed for services that were started; channel and
# SACL restore is per host and requires the baseline captured before the audit GPOs were linked (a server first scoped later has
# a post-GPO baseline, see AuditBaseline.ps1 CAPTURE POINT). Settings owned by external products (Defender cloud, EDR) are not
# restored here. Sysmon (row 54) recovery runs per endpoint through Invoke-CcdcAuditEndpointSysmon (Invoke-AuditSysmonRestore of
# Install-AuditSysmon.ps1) after the refresh and BEFORE the baseline restore; its failure marks the endpoint SysmonRecoveryFailed,
# skips that endpoint's baseline restore and fails the run (rerun = retry). The product's own limits stay (Sysmon.Limitations in
# AuditGpoSpec.psd1: .evtx file and channel registration are product-managed).

$script:CcdcRestorePollSeconds = 5
$script:CcdcRestoreModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcRestoreModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcRestoreModuleRoot = Split-Path -Path $script:DataPath -Parent
}

function Test-CcdcFileHashSidecar {
    # $null when the file matches its .sha256 sidecar, otherwise a problem text.
    param([string]$File)
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { return "missing file: $File" }
    if (-not (Test-Path -LiteralPath "$File.sha256" -PathType Leaf)) { return "missing hash file: $File.sha256" }
    $want = ([string](Get-Content -LiteralPath "$File.sha256" -Raw -ErrorAction Stop)).Trim()
    $have = (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($want -ine $have) { return "hash mismatch (file was modified or is corrupt): $File" }
    return $null
}

function Read-CcdcJsonFile {
    param([string]$File)
    return ([System.IO.File]::ReadAllText($File) | ConvertFrom-Json)
}

function Test-CcdcAuditRollbackManifests {
    # Read-only validation of the rollback manifest, the link inventory and the GPO backup. Returns @{ Valid; Errors; Rollback; Links }.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath, [Parameter(Mandatory = $true)][hashtable]$Spec)
    $errors = New-Object System.Collections.ArrayList
    $out = @{ Valid = $false; Errors = @(); Rollback = $null; Links = $null }
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) {
        $out.Errors = @("Backup folder not found: $BackupPath"); return $out
    }
    $rbFile = Join-Path $BackupPath 'AuditGpoRollback.json'
    $lnFile = Join-Path $BackupPath 'DomainGpoLinks.json'
    foreach ($f in $rbFile, $lnFile) { $p = Test-CcdcFileHashSidecar -File $f; if ($p) { [void]$errors.Add($p) } }
    if ($errors.Count -gt 0) { $out.Errors = @($errors); return $out }
    $rb = $null; $ln = $null
    try { $rb = Read-CcdcJsonFile -File $rbFile } catch { [void]$errors.Add("AuditGpoRollback.json is not valid JSON: $($_.Exception.Message)") }
    try { $ln = Read-CcdcJsonFile -File $lnFile } catch { [void]$errors.Add("DomainGpoLinks.json is not valid JSON: $($_.Exception.Message)") }
    if ($errors.Count -gt 0) { $out.Errors = @($errors); return $out }

    $domain = Get-ADDomain -ErrorAction Stop
    if ($rb.SchemaVersion -ne 1) { [void]$errors.Add("unsupported rollback manifest schema '$($rb.SchemaVersion)'") }
    if (@('Planned', 'Applied') -notcontains [string]$rb.Phase) { [void]$errors.Add("rollback manifest has an unknown Phase '$($rb.Phase)'") }
    if ([string]$rb.Domain -ne [string]$domain.DNSRoot) { [void]$errors.Add("rollback manifest is for domain '$($rb.Domain)', this domain is '$($domain.DNSRoot)'") }
    if ($ln.SchemaVersion -ne 1) { [void]$errors.Add("unsupported link inventory schema '$($ln.SchemaVersion)'") }
    if ($ln.LinkInventoryComplete -ne $true) { [void]$errors.Add('the link inventory in the backup is marked incomplete; link placement cannot be restored') }
    if ([string]$ln.Domain -ne [string]$domain.DNSRoot) { [void]$errors.Add("link inventory is for domain '$($ln.Domain)', this domain is '$($domain.DNSRoot)'") }

    $policies = @($rb.Policies)
    foreach ($key in 'DC', 'Server') {
        $want = @($Spec.Policies | Where-Object { $_.Key -eq $key })
        $have = @($policies | Where-Object { $_.Key -eq $key })
        if ($want.Count -ne 1 -or $have.Count -ne 1) { [void]$errors.Add("rollback manifest must contain exactly one '$key' policy"); continue }
        $p = $have[0]
        if ([string]$p.Name -ne [string]$want[0].DisplayName) { [void]$errors.Add("policy '$key' has name '$($p.Name)', expected '$($want[0].DisplayName)'") }
        if ($p.Existed -isnot [bool]) { [void]$errors.Add("policy '$key' has no boolean Existed flag"); continue }
        if (-not $p.Existed) { continue }
        if ([string]$p.Id -notmatch '^[0-9A-Fa-f-]{36}$') { [void]$errors.Add("policy '$key' existed but has no valid Id"); continue }
        $rec = @($ln.Gpos | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })
        if ($rec.Count -ne 1 -or ([string]$rec[0].BackupId) -notmatch '^[0-9A-Fa-f-]{36}$') {
            [void]$errors.Add("policy '$key' existed ($($p.Id)) but the GPO backup has no single backup id for it"); continue
        }
        $folder = Join-Path $BackupPath ('{' + ([string]$rec[0].BackupId) + '}')
        $folderAlt = @(Get-ChildItem -LiteralPath $BackupPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq ('{' + [string]$rec[0].BackupId + '}') })
        if ($folderAlt.Count -ne 1) { [void]$errors.Add("backup folder for '$($p.Name)' is missing: $folder"); continue }
        foreach ($need in 'Backup.xml', 'bkupInfo.xml') {
            if (-not (Test-Path -LiteralPath (Join-Path $folderAlt[0].FullName $need) -PathType Leaf)) { [void]$errors.Add("backup of '$($p.Name)' lacks $need") }
        }
    }
    $endpointRows = @($rb.Endpoints)
    if ($endpointRows.Count -eq 0) { [void]$errors.Add('rollback manifest has no captured deployment endpoints') }
    foreach ($endpoint in $endpointRows) {
        if (-not $endpoint.ComputerName -or [string]$endpoint.Role -notin @('DC', 'Server') -or $endpoint.Valid -ne $true -or
            $endpoint.PostGpo -eq $true -or [string]$endpoint.CapturePoint -notin @('Orchestrator', 'Manual') -or -not $endpoint.BaselinePath) {
            [void]$errors.Add("deployment endpoint '$($endpoint.ComputerName)' has no valid pre-GPO baseline reference")
        }
    }
    $endpointFile = Join-Path $BackupPath 'AuditEndpointBaselines.json'
    $endpointHashProblem = Test-CcdcFileHashSidecar -File $endpointFile
    if ($endpointHashProblem) { [void]$errors.Add($endpointHashProblem) }
    elseif ($endpointRows.Count -gt 0) {
        try {
            $endpointManifest = Read-CcdcJsonFile -File $endpointFile
            if (@($endpointManifest.Endpoints).Count -ne $endpointRows.Count) { [void]$errors.Add('endpoint baseline inventory does not match the rollback manifest') }
            foreach ($e in $endpointRows) {
                if (@($endpointManifest.Endpoints | Where-Object { $_.ComputerName -ieq $e.ComputerName -and $_.Role -eq $e.Role -and $_.Valid -eq $true }).Count -ne 1) {
                    [void]$errors.Add("endpoint baseline inventory is missing '$($e.ComputerName)'")
                }
            }
        } catch { [void]$errors.Add("endpoint baseline inventory is not valid JSON: $($_.Exception.Message)") }
    }
    if (@($policies | Where-Object { $_.Existed -eq $true }).Count -gt 0 -and -not (Test-Path -LiteralPath (Join-Path $BackupPath 'manifest.xml') -PathType Leaf)) {
        [void]$errors.Add('manifest.xml of the GPO backup is missing')
    }
    $f = $rb.WmiFilter
    if (-not $f -or [string]$f.Name -ne 'CCDC Audit - Servers and Domain Controllers' -or $f.Existed -isnot [bool]) {
        [void]$errors.Add('rollback manifest has no valid WmiFilter entry')
    } elseif ($f.Existed -and (-not $f.Id -or -not $f.Parm2)) {
        [void]$errors.Add('rollback manifest says the WMI filter existed but records no Id/query')
    }
    foreach ($l in @($ln.GpoLinks)) {
        if (-not $l.Target -or -not ([string]$l.Target).EndsWith([string]$domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) { [void]$errors.Add("link inventory entry with an invalid target '$($l.Target)'") }
    }
    $out.Errors = @($errors); $out.Valid = ($errors.Count -eq 0); $out.Rollback = $rb; $out.Links = $ln
    return $out
}

function ConvertTo-CcdcYesNo {
    param($Value)
    if ($Value -is [bool]) { if ($Value) { return 'Yes' } else { return 'No' } }
    if ([string]$Value -match '^(true|yes)$') { return 'Yes' }
    return 'No'
}

function Test-CcdcLocalComputerName {
    param([string]$Name)
    $short = ([string]$env:COMPUTERNAME)
    if (-not $short) { $short = [System.Net.Dns]::GetHostName() }
    return ($Name -in @('.', 'localhost', '127.0.0.1') -or $Name -ieq $short -or $Name -ilike "$short.*")
}

function Invoke-CcdcAuditGpUpdate {
    # Completed computer-policy refresh on one endpoint. Returns @{ Computer; Ok; Confirmed; ExitCode; Evidence; Error }.
    # Ok is $true ONLY when gpupdate exited 0 inside the timeout AND a completion event newer than the start time was seen.
    # Why not Invoke-GPUpdate: that cmdlet only schedules a task on the remote computer and returns; it proves nothing about completion.
    # References:
    #  - gpupdate (Microsoft Learn, windows-commands/gpupdate): /target:computer limits the refresh to computer policy, /force reapplies
    #    all settings, /wait:<seconds> waits for processing to finish before returning (default 600, 0 = do not wait, -1 = indefinitely);
    #    when the wait expires the prompt returns but processing continues. The page documents no exit codes, so a zero exit code alone
    #    is not trusted: completion is confirmed from the event logs on the endpoint.
    #  - Completion evidence (observed Group Policy client behavior; Microsoft's event-ID reference page could not be fetched when this
    #    was written): Microsoft-Windows-GroupPolicy/Operational 8004 (computer policy processing finished) or System log source
    #    Microsoft-Windows-GroupPolicy 1500/1502 (computer settings processed), newer than the time gpupdate started. System 1129
    #    (processing failed, for example no DC reachable) newer than the start time is a failure. Only the events themselves count.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ComputerName, [ValidateRange(10, 3600)][int]$TimeoutSeconds = 300)
    $work = {
        param([int]$TimeoutSeconds)
        $r = @{ Ok = $false; Confirmed = $false; ExitCode = $null; Evidence = $null; Error = $null }
        try {
            $start = (Get-Date).AddSeconds(-1)
            $exe = 'gpupdate.exe'
            $p = Start-Process -FilePath $exe -ArgumentList @('/target:computer', '/force', "/wait:$TimeoutSeconds") -PassThru -WindowStyle Hidden -ErrorAction Stop
            if (-not $p.WaitForExit(($TimeoutSeconds + 30) * 1000)) {
                try { $p.Kill() } catch { }
                $r.Error = "gpupdate did not return within $($TimeoutSeconds + 30) seconds (timeout)"; return $r
            }
            $r.ExitCode = $p.ExitCode
            if ($p.ExitCode -ne 0) { $r.Error = "gpupdate exited with code $($p.ExitCode)"; return $r }
            $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
            do {
                $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-GroupPolicy'; Id = 1129; StartTime = $start } -ErrorAction SilentlyContinue)
                if ($fail.Count -gt 0) { $r.Error = 'Group Policy reported a processing failure (System event 1129) after the refresh started'; return $r }
                $op = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 8004; StartTime = $start } -ErrorAction SilentlyContinue)
                $sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-GroupPolicy'; Id = 1500, 1502; StartTime = $start } -ErrorAction SilentlyContinue)
                if ($op.Count -gt 0 -or $sys.Count -gt 0) {
                    $e = @($op + $sys | Sort-Object TimeCreated)[-1]
                    $r.Confirmed = $true; $r.Ok = $true; $r.Evidence = "event $($e.Id) at $($e.TimeCreated.ToString('s'))"; return $r
                }
                Start-Sleep -Seconds 2
            } while ((Get-Date) -lt $deadline)
            $r.Error = "no completion event (8004/1500/1502) appeared within $TimeoutSeconds seconds; the refresh is unconfirmed"
        } catch { $r.Error = $_.Exception.Message }
        return $r
    }
    try {
        $r = if (Test-CcdcLocalComputerName -Name $ComputerName) { & $work $TimeoutSeconds }
             else { Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ArgumentList $TimeoutSeconds -ScriptBlock $work }
        if ($r -isnot [hashtable]) { $r = @{ Ok = $false; Confirmed = $false; ExitCode = $null; Evidence = $null; Error = 'unexpected result from the endpoint' } }
    } catch { $r = @{ Ok = $false; Confirmed = $false; ExitCode = $null; Evidence = $null; Error = "unreachable: $($_.Exception.Message)" } }
    $r.Computer = $ComputerName
    if (-not $r.Confirmed) { $r.Ok = $false }
    return $r
}

# The domain controller serving an endpoint. $env:LOGONSERVER is only set for interactive-style logons; it is EMPTY in a service/scheduled/
# S4U (ssh) logon and in some WinRM sessions (lab finding, task 36), so fall back to the DC locator the machine itself would use
# (DsGetDcName through System.DirectoryServices.ActiveDirectory.Domain). Returns '' when neither works. Runs locally or remotely.
$script:CcdcEndpointLogonServerScript = {
    $s = [string]$env:LOGONSERVER
    if (-not $s) {
        try { $s = [string][System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController().Name } catch { $s = '' }
    }
    return $s
}

function Test-CcdcAuditPolicyConverged {
    # Policy-side changes (deleted GPOs, removed links, restored WMI filter reference) must be visible from the domain controller that
    # serves the endpoint before it refreshes, otherwise the refresh would reapply the old policy. $Expect = @{ Deleted = @(@{Id;Name});
    # LinkTargets = @{ <gpoId> = <target DNs> }; WmiReference = @{ <gpoId> = <value> }; DomainDn }. Returns @{ Ok; Dc; Error }.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ComputerName, [Parameter(Mandatory = $true)][hashtable]$Expect)
    try {
        $dc = if (Test-CcdcLocalComputerName -Name $ComputerName) { [string](& $script:CcdcEndpointLogonServerScript) } else { [string](Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ScriptBlock $script:CcdcEndpointLogonServerScript) }
        $dc = $dc.TrimStart('\')
        if (-not $dc) { return @{ Ok = $false; Dc = $null; Error = 'the endpoint reports no logon server' } }
        $pol = "CN=Policies,CN=System,$($Expect.DomainDn)"
        foreach ($d in @($Expect.Deleted)) {
            $left = @(Get-ADObject -Server $dc -SearchBase $pol -SearchScope OneLevel -LDAPFilter "(name={$(([string]$d.Id).Trim('{', '}'))})" -ErrorAction Stop)
            if ($left.Count -gt 0) { return @{ Ok = $false; Dc = $dc; Error = "domain controller $dc still has the deleted GPO '$($d.Name)'" } }
            foreach ($t in @($Expect.LinkTargets[([string]$d.Id).Trim('{', '}')])) {
                if (-not $t) { continue }
                $gl = [string](Get-ADObject -Server $dc -Identity $t -Properties gPLink -ErrorAction Stop).gPLink
                if ($gl -like "*$(([string]$d.Id).Trim('{', '}'))*") { return @{ Ok = $false; Dc = $dc; Error = "domain controller $dc still links '$($d.Name)' at $t" } }
            }
        }
        foreach ($id in @($Expect.WmiReference.Keys)) {
            $now = [string](Get-ADObject -Server $dc -Identity "CN={$id},$pol" -Properties gPCWQLFilter -ErrorAction Stop).gPCWQLFilter
            if ($now -ne [string]$Expect.WmiReference[$id]) { return @{ Ok = $false; Dc = $dc; Error = "domain controller $dc has not received the WMI filter reference restore for GPO $id" } }
        }
        return @{ Ok = $true; Dc = $dc; Error = $null }
    } catch { return @{ Ok = $false; Dc = $null; Error = $_.Exception.Message } }
}

function Invoke-CcdcAuditEndpointBaseline {
    # Runs the baseline Test or Restore on one computer (locally, or through Invoke-Command with the library text sent as script).
    # Returns @{ Computer; Valid; Errors; Restored; Failed; Error }. Restore validates the whole baseline first (no change on refusal).
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ComputerName, [Parameter(Mandatory = $true)][ValidateSet('Capture', 'Test', 'Restore')][string]$Action, [Parameter(Mandatory = $true)][hashtable]$Spec, [Parameter(Mandatory = $true)][string]$BaselineScript)
    $work = {
        param([string]$Action, [hashtable]$Spec)
        $r = @{ Valid = $false; Errors = @(); Restored = 0; Failed = 0; Error = $null }
        try {
            $root = Get-AuditBaselineDefaultRoot
            if ($Action -eq 'Capture') {
                $c = Invoke-AuditBaselineCapture -Spec $Spec -Root $root -CapturePoint Orchestrator
                $v = Test-AuditBaseline -Root $root -Spec $Spec
                $m = if ($v.Valid) { Read-AuditBaseline -Root $root } else { $null }
                $r.Status = $c.Status; $r.Valid = [bool]$v.Valid; $r.Errors = @($v.Errors)
                $r.Path = $c.Path; $r.CapturePoint = [string]$m.CapturePoint
                $r.PostGpo = [bool]$m.GpoProcessingMayHaveApplied; $r.Host = [string]$m.Host; $r.Role = [string]$m.Role
                $r.CapturedUtc = if ($m.CapturedUtc -is [datetime]) { $m.CapturedUtc.ToUniversalTime().ToString('o') } else { [string]$m.CapturedUtc }
                return $r
            }
            $v = Test-AuditBaseline -Root $root -Spec $Spec
            $r.Valid = [bool]$v.Valid; $r.Errors = @($v.Errors)
            if ($Action -eq 'Restore' -and $v.Valid) {
                $res = Restore-AuditBaseline -Spec $Spec -Root $root
                $r.Restored = $res.Restored; $r.Failed = $res.Failed
                $r.Results = @($res.Results)
            }
        } catch { $r.Error = $_.Exception.Message }
        return $r
    }
    try {
        if (Test-CcdcLocalComputerName -Name $ComputerName) {
            . $BaselineScript
            $r = & $work $Action $Spec
        } else {
            $lib = [System.IO.File]::ReadAllText($BaselineScript)
            # The baseline plan resolves the AppLocker policy XML next to AuditBaseline.ps1 ($PSScriptRoot). A scriptblock has no
            # $PSScriptRoot, so the remote copy is staged as files (library + XML); the capture then plans the same AppLocker items the
            # endpoint's own startup scripts validate against. Falls back to the plain scriptblock when staging/dot-sourcing is refused.
            $alFile = if ($Spec.AppLocker) { [string]$Spec.AppLocker.PolicyFile } else { '' }
            $alSrc = if ($alFile) { Join-Path (Split-Path -Parent $BaselineScript) $alFile } else { '' }
            $alXml = if ($alSrc -and (Test-Path -LiteralPath $alSrc -PathType Leaf)) { [System.IO.File]::ReadAllText($alSrc) } else { '' }
            $r = Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ArgumentList $lib, $Action, $Spec, $alFile, $alXml -ScriptBlock {
                param($lib, $Action, $Spec, $alFile, $alXml)
                $stage = $null; $loaded = $false
                if ($alFile -and $alXml) {
                    try {
                        $stage = Join-Path ([System.IO.Path]::GetTempPath()) ('ccdc-audit-lib-' + [guid]::NewGuid().ToString('N'))
                        $null = New-Item -Path $stage -ItemType Directory -Force
                        $utf8 = New-Object System.Text.UTF8Encoding($true)
                        [System.IO.File]::WriteAllText((Join-Path $stage 'AuditBaseline.ps1'), $lib, $utf8)
                        [System.IO.File]::WriteAllText((Join-Path $stage $alFile), $alXml, $utf8)
                        try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop } catch { }
                        . (Join-Path $stage 'AuditBaseline.ps1')
                        $loaded = $true
                    } catch { $loaded = $false }
                }
                if (-not $loaded) { . ([scriptblock]::Create($lib)) }
                $r = @{ Valid = $false; Errors = @(); Restored = 0; Failed = 0; Error = $null }
                try {
                    $root = Get-AuditBaselineDefaultRoot
                    if ($Action -eq 'Capture') {
                        $c = Invoke-AuditBaselineCapture -Spec $Spec -Root $root -CapturePoint Orchestrator
                        $v = Test-AuditBaseline -Root $root -Spec $Spec
                        $m = if ($v.Valid) { Read-AuditBaseline -Root $root } else { $null }
                        $r.Status = $c.Status; $r.Valid = [bool]$v.Valid; $r.Errors = @($v.Errors)
                        $r.Path = $c.Path; $r.CapturePoint = [string]$m.CapturePoint
                        $r.PostGpo = [bool]$m.GpoProcessingMayHaveApplied; $r.Host = [string]$m.Host; $r.Role = [string]$m.Role
                        $r.CapturedUtc = if ($m.CapturedUtc -is [datetime]) { $m.CapturedUtc.ToUniversalTime().ToString('o') } else { [string]$m.CapturedUtc }
                        return $r
                    }
                    $v = Test-AuditBaseline -Root $root -Spec $Spec
                    $r.Valid = [bool]$v.Valid; $r.Errors = @($v.Errors)
                    if ($Action -eq 'Restore' -and $v.Valid) { $res = Restore-AuditBaseline -Spec $Spec -Root $root; $r.Restored = $res.Restored; $r.Failed = $res.Failed }
                } catch { $r.Error = $_.Exception.Message }
                finally { if ($stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue } }
                return $r
            }
        }
    } catch { $r = @{ Valid = $false; Errors = @(); Restored = 0; Failed = 0; Error = "unreachable: $($_.Exception.Message)" } }
    $r.Computer = $ComputerName
    return $r
}

function Invoke-CcdcAuditEndpointSysmon {
    # Runs Invoke-AuditSysmonRestore (Install-AuditSysmon.ps1, dot-sourced with -NoRun) on one computer: locally, or through Invoke-Command with
    # the AuditBaseline.ps1 and Install-AuditSysmon.ps1 text sent as script (the same transport as Invoke-CcdcAuditEndpointBaseline).
    # Returns @{ Computer; Ok; Status; ExitCode; Error }. Ok is true only for a product ExitCode 0. A missing script, a transport failure,
    # an unusable result and a product failure are all Ok = false; the state/config validation lives in Invoke-AuditSysmonRestore
    # (corrupt or missing recovery data is refused before anything is changed) and a repeated call is a no-op (Status NOTHING).
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ComputerName, [Parameter(Mandatory = $true)][hashtable]$Spec, [string]$StateRoot,
        [Parameter(Mandatory = $true)][string]$BaselineScript, [Parameter(Mandatory = $true)][string]$SysmonScript)
    $fail = { param($why) @{ Computer = $ComputerName; Ok = $false; Status = 'FAIL'; ExitCode = $null; Error = $why } }
    foreach ($f in $BaselineScript, $SysmonScript) {
        if (-not $f -or -not (Test-Path -LiteralPath $f -PathType Leaf)) { return (& $fail "Sysmon recovery script not found ($f)") }
    }
    $work = {
        param([string]$Baseline, [string]$Install, $Spec, [string]$StateRoot)
        $r = @{ Ok = $false; Status = 'FAIL'; ExitCode = $null; Error = $null }
        try {
            . ([scriptblock]::Create($Baseline))
            $args2 = @{ NoRun = $true }
            if ($StateRoot) { $args2['StateRoot'] = $StateRoot }
            . ([scriptblock]::Create($Install)) @args2
            $out = @(Invoke-AuditSysmonRestore -Spec $Spec) | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
            if (-not $out -or -not $out.ContainsKey('ExitCode')) { $r.Error = 'Sysmon recovery returned no usable result' }
            else {
                $r.ExitCode = [int]$out.ExitCode; $r.Status = [string]$out.Status
                $r.Ok = ($r.ExitCode -eq 0)
                if (-not $r.Ok) { $r.Error = "Sysmon recovery failed (status $($out.Status), exit code $($out.ExitCode)); see sysmon.log on the endpoint" }
            }
        } catch { $r.Error = "Sysmon recovery error: $($_.Exception.Message)" }
        return $r
    }
    try {
        $baseline = [System.IO.File]::ReadAllText($BaselineScript)
        $install = [System.IO.File]::ReadAllText($SysmonScript)
        if (Test-CcdcLocalComputerName -Name $ComputerName) { $r = & $work $baseline $install $Spec $StateRoot }
        else { $r = Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ArgumentList $baseline, $install, $Spec, $StateRoot -ScriptBlock $work }
        $r = @($r) | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1
        if (-not $r) { return (& $fail 'Sysmon recovery returned no usable result') }
    } catch { return (& $fail "unreachable: $($_.Exception.Message)") }
    $r.Computer = $ComputerName
    return $r
}

function Restore-CcdcAuditGpoPermissions {
    # Puts the recorded trustees/permission levels back; trustees added since are set to None. Failures are returned, not thrown.
    param([string]$Name, [object[]]$Recorded)
    $problems = New-Object System.Collections.ArrayList
    $current = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)
    foreach ($r in $Recorded) {
        $level = [string]$r.Permission
        if ($level -notin @('GpoRead', 'GpoApply', 'GpoEdit', 'GpoEditDeleteModifySecurity')) { [void]$problems.Add("trustee '$($r.Name)' has unsupported level '$level'"); continue }
        $same = @($current | Where-Object { [string]$_.Trustee.Name -eq [string]$r.Name -and [string]$_.Permission -eq $level })
        if ($same.Count -gt 0) { continue }
        $type = switch ([string]$r.SidType) { 'User' { 'User' } 'Computer' { 'Computer' } default { 'Group' } }
        try { Set-GPPermission -Name $Name -TargetName ([string]$r.Name) -TargetType $type -PermissionLevel $level -Confirm:$false -ErrorAction Stop | Out-Null }
        catch { [void]$problems.Add("could not restore permission of '$($r.Name)': $($_.Exception.Message)") }
    }
    $recordedNames = @($Recorded | ForEach-Object { [string]$_.Name })
    foreach ($c in $current) {
        if ($recordedNames -contains [string]$c.Trustee.Name) { continue }
        try { Set-GPPermission -Name $Name -TargetName ([string]$c.Trustee.Name) -TargetType Group -PermissionLevel None -Confirm:$false -ErrorAction Stop | Out-Null }
        catch { [void]$problems.Add("could not remove added permission of '$($c.Trustee.Name)': $($_.Exception.Message)") }
    }
    return @($problems)
}

function Restore-CcdcAuditGpoLinks {
    # Makes the links of one existing GPO equal to the backed-up inventory (placement, enabled, enforced, order); links to the GPO
    # at targets that were not in the inventory are removed. Links of other GPOs are not touched.
    param([string]$Name, [string]$GpoId, [object[]]$Wanted, [string]$DomainDn)
    $inv = Get-CcdcDomainGpoLinkInventory -DomainDn $DomainDn
    if (-not $inv.Complete) { throw "current link inventory is incomplete: $(@($inv.Errors) -join '; ')" }
    $mine = @($inv.Links | Where-Object { $_.GpoId -ieq $GpoId -or $_.DisplayName -eq $Name })
    $wantTargets = @($Wanted | ForEach-Object { [string]$_.Target })
    foreach ($l in $mine) {
        if ($wantTargets -notcontains [string]$l.Target) { Remove-GPLink -Name $Name -Target ([string]$l.Target) -ErrorAction Stop | Out-Null }
    }
    foreach ($w in @($Wanted | Sort-Object { [int]$_.Order })) {
        $enabled = ConvertTo-CcdcYesNo $w.Enabled; $enforced = ConvertTo-CcdcYesNo $w.Enforced
        $have = @($mine | Where-Object { [string]$_.Target -eq [string]$w.Target })
        $params = @{ Name = $Name; Target = [string]$w.Target; LinkEnabled = $enabled; Enforced = $enforced; ErrorAction = 'Stop' }
        if ($w.Order) { $params.Order = [int]$w.Order }
        if ($have.Count -gt 0) { Set-GPLink @params | Out-Null } else { New-GPLink @params | Out-Null }
    }
}

function Restore-DomainAuditGpos {
    <#
    .SYNOPSIS
        Rolls back the two advanced-auditing GPOs and the endpoint/directory state they left behind.
    .DESCRIPTION
        Uses the folder created by Backup-DomainGpos (GPO backup, DomainGpoLinks.json) and the AuditGpoRollback.json that
        Link-DomainAdvancedAuditGpos -RollbackPath saved before it changed anything. Audit GPOs that existed are restored from
        the backup with their links, order, enabled/enforced state, permissions, status and WMI filter reference; GPOs and the WMI
        filter that the run created are deleted. Unrelated GPOs are never touched. After the policy side a documented gpupdate
        runs on the endpoints, then the baseline restore (GPP tattoos, Security Options, audit policy, event channels, SACLs,
        features, services) runs on each of them. Repeatable.
    .PARAMETER BackupPath
        Folder returned by Backup-DomainGpos.
    .PARAMETER ComputerName
        Endpoints (domain controllers and servers) whose baseline is restored. Default: this computer.
    .PARAMETER AllScopedComputers
        Adds every enabled domain computer whose OS is a Windows Server (includes domain controllers).
    .PARAMETER PolicyOnly
        Restore the GPOs, links and filter only; no gpupdate and no endpoint baseline restore.
    .PARAMETER ContinueOnEndpointFailure
        Without this switch an endpoint whose baseline is missing, invalid or unreachable stops the rollback before anything is changed.
        With it, such endpoints are skipped and reported (Success is then false).
    .PARAMETER ReplicationWaitSeconds
        Optional fixed wait between the policy removal and the endpoint work (default 0).
    .PARAMETER RefreshTimeoutSeconds
        Per endpoint limit for a completed computer-policy refresh (gpupdate /target:computer /force /wait plus a completion event).
        An endpoint whose refresh fails, times out or cannot be confirmed is NOT restored (Status NotRestored) and Success is false.
        Run the restore again to retry; the policy side is already done and repeats as no-ops.
    .PARAMETER ConvergenceTimeoutSeconds
        Per endpoint limit to wait until the domain controller serving the endpoint shows the policy-side changes (deleted GPOs, removed
        links, restored WMI filter reference). Not converged in time = endpoint NOT restored.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string[]]$ComputerName,
        [switch]$AllScopedComputers,
        [switch]$PolicyOnly,
        [switch]$ContinueOnEndpointFailure,
        [ValidateRange(0, 3600)][int]$ReplicationWaitSeconds = 0,
        [ValidateRange(10, 3600)][int]$RefreshTimeoutSeconds = 300,
        [ValidateRange(0, 3600)][int]$ConvergenceTimeoutSeconds = 120,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    foreach ($m in 'ActiveDirectory', 'GroupPolicy') { if (-not (Get-Module -Name $m)) { Import-Module $m -ErrorAction Stop } }
    $specPath = Join-Path (Join-Path $script:CcdcRestoreModuleRoot 'Data') 'AuditGpoSpec.psd1'
    $spec = Import-PowerShellDataFile -LiteralPath $specPath
    $domain = Get-ADDomain -ErrorAction Stop

    # ---- 1. validate everything before any mutation --------------------------------------------------------------------
    $v = Test-CcdcAuditRollbackManifests -BackupPath $BackupPath -Spec $spec
    if (-not $v.Valid) { throw ('Rollback refused, no changes made: ' + ($v.Errors -join '; ')) }
    $rb = $v.Rollback; $ln = $v.Links
    $domainDn = [string]$domain.DistinguishedName
    $inv0 = Get-CcdcDomainGpoLinkInventory -DomainDn $domainDn
    if (-not $inv0.Complete) { throw ('Rollback refused, no changes made: the current link inventory is incomplete: ' + (@($inv0.Errors) -join '; ')) }

    $computers = New-Object System.Collections.ArrayList
    if (-not $PolicyOnly) {
        $names = @($ComputerName | Where-Object { $_ })
        if ($AllScopedComputers) {
            $names += @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties OperatingSystem, DNSHostName -ErrorAction Stop |
                Where-Object { [string]$_.OperatingSystem -like '*Server*' } | ForEach-Object { if ($_.DNSHostName) { [string]$_.DNSHostName } else { [string]$_.Name } })
        }
        if ($names.Count -eq 0) { $names = @($rb.Endpoints | ForEach-Object { [string]$_.ComputerName }) }
        if ($names.Count -eq 0) { throw 'Rollback refused, no changes made: no captured deployment endpoints are recorded.' }
        foreach ($n in ($names | Sort-Object -Unique)) { [void]$computers.Add([string]$n) }
    }
    if ($computers.Count -gt 0) {
        $source = Resolve-CcdcAuditGpoBackup -Spec $spec
        $baselineScript = Get-CcdcAuditStartupFile -Source $source -Name 'AuditBaseline.ps1'
        $sysmonScript = Get-CcdcAuditStartupFile -Source $source -Name 'Install-AuditSysmon.ps1'
    }
    $endpointState = @{}
    $skipped = New-Object System.Collections.ArrayList
    foreach ($c in $computers) {
        $t = Invoke-CcdcAuditEndpointBaseline -ComputerName $c -Action Test -Spec $spec -BaselineScript $baselineScript
        $endpointState[$c] = $t
        if ($t.Error -or -not $t.Valid) {
            $why = if ($t.Error) { $t.Error } else { @($t.Errors) -join '; ' }
            if (-not $ContinueOnEndpointFailure) { throw "Rollback refused, no changes made: endpoint baseline on '$c' is not usable ($why). Fix it or pass -ContinueOnEndpointFailure." }
            [void]$skipped.Add($c)
        }
    }

    $result = [pscustomobject]@{
        Success = $false; Validated = $true; Policies = @(); WmiFilter = $null; LegacyAuditGpo = $null; GpUpdate = @(); Endpoints = @(); Errors = @(); Warnings = @(); BaselineRestoreRun = $false }
    $errors = New-Object System.Collections.ArrayList
    $warnings = New-Object System.Collections.ArrayList
    $expect = @{ DomainDn = $domainDn; Deleted = (New-Object System.Collections.ArrayList); LinkTargets = @{}; WmiReference = @{} }
    if (-not $PSCmdlet.ShouldProcess($BackupPath, 'Restore the advanced-auditing GPOs and endpoint baseline')) { return $result }

    # ---- 2. policies --------------------------------------------------------------------------------------------------
    $policyResults = New-Object System.Collections.ArrayList
    foreach ($key in 'Server', 'DC') {
        $p = @($rb.Policies | Where-Object { $_.Key -eq $key })[0]
        $name = [string]$p.Name
        $row = [ordered]@{ Key = $key; Name = $name; Action = $null; Error = $null }
        try {
            $gpo = Find-CcdcGpoByName -Name $name
            if (-not $p.Existed) {
                if (-not $gpo) { $row.Action = 'AlreadyAbsent' }
                else {
                    $delId = ([string]$gpo.Id).Trim('{', '}')
                    $expect.LinkTargets[$delId] = @($inv0.Links | Where-Object { $_.GpoId -ieq $delId -or $_.DisplayName -eq $name } | ForEach-Object { [string]$_.Target })
                    foreach ($l in @((Get-CcdcDomainGpoLinkInventory -DomainDn $domainDn).Links | Where-Object { $_.GpoId -ieq ([string]$gpo.Id).Trim('{', '}') -or $_.DisplayName -eq $name })) {
                        Remove-GPLink -Name $name -Target ([string]$l.Target) -ErrorAction Stop | Out-Null
                    }
                    Remove-GPO -Name $name -ErrorAction Stop | Out-Null
                    [void]$expect.Deleted.Add(@{ Id = $delId; Name = $name })
                    $row.Action = 'Deleted'
                }
            } else {
                $rec = @($ln.Gpos | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })[0]
                $backupId = '{' + ([string]$rec.BackupId).Trim('{', '}') + '}'
                Import-GPO -BackupId $backupId -Path $BackupPath -TargetName $name -CreateIfNeeded -ErrorAction Stop | Out-Null
                $gpo = Get-GPO -Name $name -ErrorAction Stop
                $problems = New-Object System.Collections.ArrayList
                $dn = "CN={$(([string]$gpo.Id).Trim('{', '}'))},CN=Policies,CN=System,$domainDn"
                try {
                    $now = [string](Get-ADObject -Identity $dn -Properties gPCWQLFilter -ErrorAction Stop).gPCWQLFilter
                    $was = [string]$p.WmiFilterReference
                    if ($now -ne $was) {
                        if ($was) { Set-ADObject -Identity $dn -Replace @{ gPCWQLFilter = $was } -ErrorAction Stop } else { Set-ADObject -Identity $dn -Clear gPCWQLFilter -ErrorAction Stop }
                    }
                } catch { [void]$problems.Add("WMI filter reference: $($_.Exception.Message)") }
                try { foreach ($x in @(Restore-CcdcAuditGpoPermissions -Name $name -Recorded @($p.Permissions))) { [void]$problems.Add($x) } }
                catch { [void]$problems.Add("permissions: $($_.Exception.Message)") }
                try { if ($p.GpoStatus -and [string]$gpo.GpoStatus -ne [string]$p.GpoStatus) { $gpo.GpoStatus = [string]$p.GpoStatus } }
                catch { [void]$problems.Add("GPO status: $($_.Exception.Message)") }
                try {
                    $wanted = @($ln.GpoLinks | Where-Object { ([string]$_.GpoId) -ieq ([string]$p.Id) })
                    Restore-CcdcAuditGpoLinks -Name $name -GpoId ([string]$gpo.Id).Trim('{', '}') -Wanted $wanted -DomainDn $domainDn
                } catch { [void]$problems.Add("links: $($_.Exception.Message)") }
                if ($problems.Count -gt 0) { throw ($problems -join '; ') }
                $expect.WmiReference[([string]$gpo.Id).Trim('{', '}')] = [string]$p.WmiFilterReference
                $row.Action = 'Restored'
            }
        } catch { $row.Error = $_.Exception.Message; [void]$errors.Add("policy ${key}: $($_.Exception.Message)") }
        [void]$policyResults.Add([pscustomobject]$row)
        Write-Status -Level $(if ($row.Error) { 'Warning' } else { 'Success' }) "Rollback of '$name': $(if ($row.Error) { $row.Error } else { $row.Action })" -State $State
    }
    $result.Policies = @($policyResults)

    # ---- 3. WMI filter ------------------------------------------------------------------------------------------------
    $f = $rb.WmiFilter
    $fres = [ordered]@{ Name = [string]$f.Name; Action = $null; Error = $null }
    try {
        $objs = @(Get-CcdcAuditGpoWmiFilterObject -FilterName ([string]$f.Name))
        if (-not $f.Existed) {
            if ($objs.Count -eq 0) { $fres.Action = 'AlreadyAbsent' }
            else {
                $users = @()
                foreach ($o in $objs) {
                    $id = [string]$o.'msWMI-ID'
                    $users += @(Get-ADObject -SearchBase "CN=Policies,CN=System,$domainDn" -SearchScope OneLevel -LDAPFilter "(gPCWQLFilter=*$id*)" -ErrorAction Stop)
                }
                if ($users.Count -gt 0) {
                    $fres.Action = 'KeptInUse'
                    [void]$warnings.Add("WMI filter '$($f.Name)' was created by the run but is still used by $($users.Count) GPO(s); it was not deleted.")
                } else {
                    foreach ($o in $objs) { Remove-ADObject -Identity $o.DistinguishedName -Confirm:$false -ErrorAction Stop }
                    $fres.Action = 'Deleted'
                }
            }
        } else {
            if ($objs.Count -eq 0) { $fres.Action = 'Missing'; [void]$warnings.Add("WMI filter '$($f.Name)' existed before the run but is gone now; it was not recreated.") }
            else {
                if ([string]$objs[0].'msWMI-Parm2' -ne [string]$f.Parm2) { Set-ADObject -Identity $objs[0].DistinguishedName -Replace @{ 'msWMI-Parm2' = [string]$f.Parm2 } -ErrorAction Stop; $fres.Action = 'QueryRestored' }
                else { $fres.Action = 'Unchanged' }
            }
        }
    } catch { $fres.Error = $_.Exception.Message; [void]$errors.Add("WMI filter: $($_.Exception.Message)") }
    $result.WmiFilter = [pscustomobject]$fres

    # The migration removes links from the legacy GPO but intentionally retains its object and settings.
    # Reconstruct only that GPO's links from the task-6 inventory; unrelated GPO links remain untouched.
    $legacyRecord = @($ln.Gpos | Where-Object { [string]$_.DisplayName -eq 'CCDC v1 Domain Audit' }) | Select-Object -First 1
    if ($legacyRecord) {
        $legacyId = ([string]$legacyRecord.GpoId).Trim('{', '}')
        $legacyLinks = @($ln.GpoLinks | Where-Object { ([string]$_.GpoId).Trim('{', '}') -ieq $legacyId })
        $legacyResult = [ordered]@{ Name = [string]$legacyRecord.DisplayName; GpoId = $legacyId; Action = $null; Error = $null }
        try {
            $legacyGpo = Find-CcdcGpoByName -Name ([string]$legacyRecord.DisplayName)
            if (-not $legacyGpo -or ([string]$legacyGpo.Id).Trim('{', '}') -ine $legacyId) {
                throw 'The backed-up legacy GPO is missing or its id changed; it was not recreated because migration never deletes the object.'
            }
            Restore-CcdcAuditGpoLinks -Name ([string]$legacyRecord.DisplayName) -GpoId $legacyId -Wanted $legacyLinks -DomainDn $domainDn
            $legacyResult.Action = if ($legacyLinks.Count -gt 0) { 'LinksRestored' } else { 'NoLinksInBackup' }
        } catch { $legacyResult.Error = $_.Exception.Message; [void]$errors.Add("legacy audit GPO links: $($_.Exception.Message)") }
        $result.LegacyAuditGpo = [pscustomobject]$legacyResult
    }

    # ---- 4/5. gpupdate, then baseline restore (only when the policy side is clean) -----------------------------------
    if ($PolicyOnly) {
        Write-Status -Level 'Warning' 'PolicyOnly: policy side restored; no policy refresh and no endpoint baseline restore will be run.' -State $State
        [void]$warnings.Add('PolicyOnly: no gpupdate and no endpoint baseline restore was run; GPP tattoos, Security Options, audit policy, channels, SACLs, features and services keep their current values.')
    } elseif ($errors.Count -gt 0) {
        [void]$warnings.Add('The policy restore had errors, so the endpoint baseline restore was NOT run (a policy refresh would reapply the values). Fix the errors and run Restore-DomainAuditGpos again; it is repeatable.')
    } else {
        if ($ReplicationWaitSeconds -gt 0) { Start-Sleep -Seconds $ReplicationWaitSeconds }
        # Per endpoint: (a) the serving DC shows the policy-side changes, (b) a COMPLETED computer-policy refresh is confirmed,
        # (c) only then the baseline restore. Anything else leaves that endpoint untouched, marks it NotRestored and fails the run.
        $gp = New-Object System.Collections.ArrayList
        $eps = New-Object System.Collections.ArrayList
        foreach ($c in $computers) {
            if ($skipped -contains $c) {
                [void]$eps.Add([pscustomobject]@{ Computer = $c; Status = 'Skipped'; Refreshed = $false; Restored = 0; Failed = 0; Error = 'baseline not usable' })
                [void]$errors.Add("endpoint ${c}: baseline not usable, skipped"); continue
            }
            $conv = $null
            $deadline = (Get-Date).AddSeconds($ConvergenceTimeoutSeconds)
            while ($true) {
                $conv = Test-CcdcAuditPolicyConverged -ComputerName $c -Expect $expect
                if ($conv.Ok -or (Get-Date) -ge $deadline) { break }
                if ($script:CcdcRestorePollSeconds -gt 0) { Start-Sleep -Seconds $script:CcdcRestorePollSeconds }
            }
            $g = $null
            if ($conv.Ok) { $g = Invoke-CcdcAuditGpUpdate -ComputerName $c -TimeoutSeconds $RefreshTimeoutSeconds; [void]$gp.Add($g) }
            if (-not $conv.Ok -or -not $g.Ok) {
                $why = if (-not $conv.Ok) { "policy changes not visible on its domain controller within $ConvergenceTimeoutSeconds seconds ($($conv.Error))" } else { "policy refresh not confirmed ($($g.Error))" }
                [void]$eps.Add([pscustomobject]@{ Computer = $c; Status = 'NotRestored'; Refreshed = $false; Restored = 0; Failed = 0; Error = $why })
                [void]$errors.Add("endpoint ${c}: NOT restored, $why. Re-run Restore-DomainAuditGpos to retry.")
                Write-Status -Level 'Warning' "Endpoint ${c}: baseline NOT restored, $why" -State $State
                continue
            }
            # Product recovery first (Sysmon), then the generic baseline. A failure leaves the baseline untouched and fails the run.
            $sy = Invoke-CcdcAuditEndpointSysmon -ComputerName $c -Spec $spec -BaselineScript $baselineScript -SysmonScript $sysmonScript
            if (-not $sy.Ok) {
                [void]$eps.Add([pscustomobject]@{ Computer = $c; Status = 'SysmonRecoveryFailed'; Refreshed = $true; Restored = 0; Failed = 0; Sysmon = [string]$sy.Status; Error = [string]$sy.Error })
                [void]$errors.Add("endpoint ${c}: Sysmon recovery failed, baseline NOT restored: $($sy.Error). Re-run Restore-DomainAuditGpos to retry.")
                Write-Status -Level 'Warning' "Endpoint ${c}: Sysmon recovery failed, baseline NOT restored: $($sy.Error)" -State $State
                continue
            }
            $r = Invoke-CcdcAuditEndpointBaseline -ComputerName $c -Action Restore -Spec $spec -BaselineScript $baselineScript
            # PartialFailure is intentional and must stay: when the directory SACL owner record is Missing, Corrupt or names another
            # DC, the 3 replicated AD SACL items are not restored here and are reported as failed (never claimed as restored).
            $status = if ($r.Error -or -not $r.Valid) { 'Refused' } elseif ($r.Failed -gt 0) { 'PartialFailure' } else { 'Restored' }
            [void]$eps.Add([pscustomobject]@{ Computer = $c; Status = $status; Refreshed = $true; Restored = $r.Restored; Failed = $r.Failed; Sysmon = [string]$sy.Status; Error = $r.Error })
            if ($status -ne 'Restored') { [void]$errors.Add("endpoint ${c}: $status $($r.Error)") }
        }
        $result.GpUpdate = @($gp)
        $result.Endpoints = @($eps)
        $result.BaselineRestoreRun = (@($eps | Where-Object { $_.Refreshed -and $_.Status -ne 'SysmonRecoveryFailed' }).Count -gt 0)
    }
    $result.Errors = @($errors); $result.Warnings = @($warnings)
    $result.Success = ($errors.Count -eq 0)
    return $result
}
