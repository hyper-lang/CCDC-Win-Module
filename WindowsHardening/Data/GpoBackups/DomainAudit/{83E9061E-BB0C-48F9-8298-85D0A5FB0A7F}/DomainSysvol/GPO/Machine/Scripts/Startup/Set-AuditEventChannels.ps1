# CCDC domain auditing: enable and size audit-relevant event channels (GPO startup script). Windows PowerShell 5.1.
#
# What it does, in order:
#   1. Captures the pre-state ONCE in the protected baseline (AuditBaseline.ps1, write-once, SHA-256 protected). If no baseline
#      exists and capture fails, nothing is changed (exit 1) so a rollback target always exists before the first change.
#   2. For every channel in $channels: absent channel = NOT-APPLICABLE (logged, not a failure); present channel is enabled, sized
#      and set to overwrite-oldest only when it differs (wevtutil sl /e is never sent for a channel that is already enabled,
#      because the classic logs reject /e with exit 87). Each channel gets up to $RetryCount attempts, every native exit
#      code is checked, and the result is verified with `wevtutil gl`.
#   3. DNS Server: Microsoft-Windows-DNSServer/Audit is REQUIRED on a DNS-role host (absent there = failure). The query channel
#      Microsoft-Windows-DNSServer/Analytical stays UNCHANGED unless the capacity gate DnsAnalyticalCapacityApproved is delivered
#      (deployment parameter, policy value HKLM\SOFTWARE\Policies\CCDC\AuditGpo\DnsAnalyticalCapacityApproved = 1).
#   4. Channel ACLs stay UNCHANGED unless the approved reader manifest is delivered: the EventLogReaderSid/EventLogReaderSddl
#      deployment parameter writes the 'Configure log access' policy value (HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\
#      <Application|Security|System|Setup>\ChannelAccess); the same SDDL is then applied to the non-classic channels with
#      `wevtutil sl /ca`. An invalid or inconsistent manifest is a failure and no ACL is changed.
#
# Exit code 1 when any channel failed. NOTE: a startup script runs at computer startup only (not at every policy refresh), so a
# failed channel is retried at the next startup or by running this script again by hand (elevated). Why no scheduled task: see
# Tools\AuditGpo\README.md "Event channel configuration".
#
# Restore: run `.\Set-AuditEventChannels.ps1 -Restore` elevated, with the GPO unlinked first (otherwise the next startup applies
# it again). It reapplies the captured enabled state, size, retention, auto-backup and channel ACL of every baseline channel.
# Logs: %ProgramData%\CCDC\AuditGpo\channels.log
[CmdletBinding()]
param(
    [switch]$Restore,
    # Test hook: define the functions only (dot-source), run nothing.
    [switch]$NoRun,
    [string]$StateRoot,
    [int]$RetryCount = 3,
    [int]$RetryDelaySeconds = 2
)
$ErrorActionPreference = 'Continue'
$script:Here = $PSScriptRoot
if (-not $StateRoot) { $StateRoot = Join-Path $env:ProgramData 'CCDC\AuditGpo' }
$script:StateRoot = $StateRoot
$script:LogPath = Join-Path $StateRoot 'channels.log'
$script:RetryCount = $RetryCount
$script:RetryDelaySeconds = $RetryDelaySeconds
$MiB = 1MB

# Name, size in MiB. Security/System/Application sizes are delivered by Event Log policy, not here.
# Each entry starts with a comma: without it the pipeline would unroll the pairs into one flat list of 32 items.
$channels = @(
    ,@('Microsoft-Windows-PowerShell/Operational', 128)
    ,@('Microsoft-Windows-TaskScheduler/Operational', 64)
    ,@('Microsoft-Windows-WMI-Activity/Operational', 64)
    ,@('Microsoft-Windows-WinRM/Operational', 64)
    ,@('Microsoft-Windows-Bits-Client/Operational', 64)
    ,@('Microsoft-Windows-NTLM/Operational', 64)
    ,@('Microsoft-Windows-SMBServer/Audit', 64)
    ,@('Microsoft-Windows-Windows Firewall With Advanced Security/Firewall', 64)
    ,@('Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity', 64)
    ,@('Microsoft-Windows-CodeIntegrity/Operational', 64)
    ,@('Microsoft-Windows-Windows Defender/Operational', 64)
    ,@('Microsoft-Windows-AppLocker/EXE and DLL', 64)
    ,@('Microsoft-Windows-AppLocker/MSI and Script', 64)
    ,@('Microsoft-Windows-AppLocker/Packaged app-Deployment', 64)
    ,@('Microsoft-Windows-AppLocker/Packaged app-Execution', 64)
    ,@('Microsoft-Windows-DNSServer/Audit', 64)
)
$script:DnsAuditChannel = 'Microsoft-Windows-DNSServer/Audit'
$script:DnsAnalyticalChannel = 'Microsoft-Windows-DNSServer/Analytical'
$script:DnsAnalyticalMiB = 64
$script:GateKey = 'SOFTWARE\Policies\CCDC\AuditGpo'
$script:GateName = 'DnsAnalyticalCapacityApproved'
$script:AclPolicyKeyRoot = 'SOFTWARE\Policies\Microsoft\Windows\EventLog'
$script:AclPolicyLogs = @('Application', 'Security', 'System', 'Setup')

# Support files travel next to this script in Scripts\Startup (spec and library) and in the repo under Data\.
foreach ($support in 'AuditBaseline.ps1', 'AuditDeploymentParameters.ps1') {
    $p = Join-Path $script:Here $support
    if (Test-Path -LiteralPath $p -PathType Leaf) { . $p }
}

function Write-ChannelLog {
    param([string]$Level, [string]$Message)
    $line = '{0} {1} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        $dir = Split-Path -Path $script:LogPath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        if ((Test-Path -LiteralPath $script:LogPath) -and (Get-Item -LiteralPath $script:LogPath).Length -gt 1MB) {
            Move-Item -LiteralPath $script:LogPath -Destination ($script:LogPath + '.old') -Force -ErrorAction Stop
        }
        Add-Content -LiteralPath $script:LogPath -Value $line -ErrorAction Stop
    } catch { }
    if ($Level -in 'FAIL', 'WARN') { Write-Warning $line } else { Write-Verbose $line }
}

function Get-ChannelFailureHint {
    # Actionable text for the wevtutil exit codes that matter here.
    param([string]$Text)
    if ($Text -match 'exit code (\d+)') {
        switch ([int]$Matches[1]) {
            5 { return 'access denied: run elevated (the startup script runs as SYSTEM) and check that no policy or security product blocks event log configuration' }
            13 { return 'invalid data: the channel ACL (SDDL) is rejected; review the approved EventLogReaderSddl/EventLogReaderSid value' }
            87 { return 'invalid parameter: this channel does not accept one of the options sent (classic logs reject /e); report the channel name' }
            1 { return 'wevtutil reported a generic failure; run the logged wevtutil command by hand for the full message' }
            15007 { return 'channel not found: the role/feature that owns this channel is not installed' }
            default { return 'run the logged wevtutil command by hand for the full message' }
        }
    }
    return ''
}

function Test-DnsRolePresent {
    # $true when the DNS Server service exists. Throws when the check itself fails (exit code other than 0 / 1060).
    $r = Invoke-BaselineNative -File 'sc.exe' -Arguments @('query', 'DNS')
    if ($r.ExitCode -eq 0) { return $true }
    if ($r.ExitCode -eq 1060) { return $false }
    throw "sc query DNS failed with exit code $($r.ExitCode): $($r.Output -join ' ')"
}

function Get-AuditChannelCapacityGate {
    $v = Get-BaselineRegistryValue -Hive 'HKLM' -Key $script:GateKey -Name $script:GateName
    return [bool]($v.Exists -and [int]$v.Value -eq 1)
}

function Get-AuditChannelAclManifest {
    # @{ Supplied; Sddl; Error }. Supplied = $false when no reader policy value exists (ACLs stay unchanged).
    $found = New-Object System.Collections.ArrayList
    foreach ($log in $script:AclPolicyLogs) {
        $v = Get-BaselineRegistryValue -Hive 'HKLM' -Key ($script:AclPolicyKeyRoot + '\' + $log) -Name 'ChannelAccess'
        if ($v.Exists -and -not [string]::IsNullOrWhiteSpace([string]$v.Value)) { [void]$found.Add([string]$v.Value) }
    }
    if ($found.Count -eq 0) { return @{ Supplied = $false; Sddl = $null; Error = $null } }
    $distinct = @($found | Sort-Object -Unique)
    if ($distinct.Count -gt 1) {
        return @{ Supplied = $true; Sddl = $null; Error = "the ChannelAccess policy values of the classic logs differ ($($distinct.Count) different ACLs); the approved manifest must be one ACL" }
    }
    try { $null = Test-AuditDeploymentValue -Type 'Sddl' -Value $distinct[0] -Name 'ChannelAccess manifest' }
    catch { return @{ Supplied = $true; Sddl = $null; Error = $_.Exception.Message } }
    return @{ Supplied = $true; Sddl = $distinct[0]; Error = $null }
}

function ConvertTo-ChannelAclKey {
    # Order-insensitive key of an SDDL for comparison (well-known SIDs folded to their aliases).
    param([string]$Sddl)
    $s = ($Sddl -replace '\s', '').ToUpperInvariant()
    foreach ($pair in @(@('S-1-5-18', 'SY'), @('S-1-5-32-544', 'BA'), @('S-1-1-0', 'WD'), @('S-1-5-11', 'AU'), @('S-1-5-32-545', 'BU'), @('S-1-5-4', 'IU'), @('S-1-5-7', 'AN'), @('S-1-5-2', 'NU'))) {
        $s = [regex]::Replace($s, '(?<![\d-])' + [regex]::Escape($pair[0]) + '(?![\d-])', $pair[1])
    }
    $first = $s.IndexOf('(')
    if ($first -lt 0) { return $s }
    $head = $s.Substring(0, $first)
    $aces = @([regex]::Matches($s, '\([^()]*\)') | ForEach-Object { $_.Value } | Sort-Object)
    return ($head + '|' + ($aces -join ''))
}

function Test-ChannelStateMatches {
    param($State, [int64]$Bytes, [bool]$IsAnalytic, [string]$Sddl)
    if (-not $State.Enabled -or [int64]$State.MaxSize -ne $Bytes) { return $false }
    if (-not $IsAnalytic -and $State.Retention) { return $false }
    if ($Sddl -and (ConvertTo-ChannelAclKey -Sddl $State.ChannelAccess) -ne (ConvertTo-ChannelAclKey -Sddl $Sddl)) { return $false }
    return $true
}

function Set-AuditChannel {
    # Configures one channel. Returns @{ Name; Status = OK | SET | NA | FAIL; Detail }.
    param([string]$Name, [int64]$Bytes, [string]$Sddl, [bool]$Required = $false)
    $lastError = $null
    for ($attempt = 1; $attempt -le $script:RetryCount; $attempt++) {
        try {
            $cur = Get-BaselineChannel -Name $Name
            if (-not $cur.Exists) {
                if ($Required) {
                    $msg = "required channel '$Name' is missing on a DNS Server role host; repair the DNS Server role or its event manifest"
                    Write-ChannelLog 'FAIL' "$Name $msg"
                    return @{ Name = $Name; Status = 'FAIL'; Detail = $msg }
                }
                Write-ChannelLog 'NA' "$Name (channel not present: role/feature not installed)"
                return @{ Name = $Name; Status = 'NA'; Detail = 'not present' }
            }
            $isAnalytic = ($cur.Type -in 'Analytic', 'Debug')
            if (Test-ChannelStateMatches -State $cur -Bytes $Bytes -IsAnalytic $isAnalytic -Sddl $Sddl) {
                Write-ChannelLog 'OK' "$Name (already configured)"
                return @{ Name = $Name; Status = 'OK'; Detail = 'already configured' }
            }
            $want = @{ Enabled = $true; Type = $cur.Type; MaxSize = $Bytes; Retention = $false; AutoBackup = [bool]$cur.AutoBackup; ChannelAccess = $null }
            if ($Sddl -and (ConvertTo-ChannelAclKey -Sddl $cur.ChannelAccess) -ne (ConvertTo-ChannelAclKey -Sddl $Sddl)) { $want.ChannelAccess = $Sddl }
            Set-BaselineChannel -Name $Name -State $want
            $after = Get-BaselineChannel -Name $Name
            if (-not $after.Exists -or -not (Test-ChannelStateMatches -State $after -Bytes $Bytes -IsAnalytic $isAnalytic -Sddl $Sddl)) {
                throw "verification with wevtutil gl failed after sl: enabled=$($after.Enabled) maxSize=$($after.MaxSize) retention=$($after.Retention)"
            }
            $aclText = 'ACL unchanged'; if ($want.ChannelAccess) { $aclText = 'ACL set from approved manifest' }
            Write-ChannelLog 'SET' "$Name enabled maxSize=$Bytes retention=false ($aclText)"
            return @{ Name = $Name; Status = 'SET'; Detail = 'configured' }
        } catch {
            $lastError = $_.Exception.Message
            $hint = Get-ChannelFailureHint -Text $lastError
            Write-ChannelLog 'WARN' "$Name attempt $attempt of $($script:RetryCount) failed: $lastError $(if ($hint) { '| action: ' + $hint })"
            if ($attempt -lt $script:RetryCount -and $script:RetryDelaySeconds -gt 0) { Start-Sleep -Seconds $script:RetryDelaySeconds }
        }
    }
    Write-ChannelLog 'FAIL' "$Name not configured after $($script:RetryCount) attempts: $lastError"
    return @{ Name = $Name; Status = 'FAIL'; Detail = $lastError }
}

function Get-AuditChannelSpec {
    param([string]$SpecPath)
    if (-not $SpecPath) {
        foreach ($c in @((Join-Path $script:Here 'AuditGpoSpec.psd1'), (Join-Path (Split-Path -Path $script:Here -Parent) 'AuditGpoSpec.psd1'))) {
            if (Test-Path -LiteralPath $c -PathType Leaf) { $SpecPath = $c; break }
        }
    }
    if (-not $SpecPath) { throw 'AuditGpoSpec.psd1 not found next to the script.' }
    return (Import-PowerShellDataFile -LiteralPath $SpecPath)
}

function Invoke-AuditEventChannelConfiguration {
    # Returns @{ ExitCode; Results }.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    $cap = Invoke-AuditBaselineCapture -Spec $Spec -Root $baselineRoot -CapturePoint StartupScript -PostGpo
    switch ($cap.Status) {
        'Captured' { Write-ChannelLog 'INFO' "baseline captured at $($cap.Path)" }
        'Existing' {
            if ($cap.Valid -eq $false) { Write-ChannelLog 'WARN' "existing baseline is NOT valid ($($cap.ValidationErrors -join '; ')); channels are configured but a restore will be refused until the baseline is repaired" }
            else { Write-ChannelLog 'INFO' 'baseline already captured (kept)' }
        }
        default {
            Write-ChannelLog 'FAIL' "baseline capture failed, no channel was changed: $($cap.Errors -join '; ')"
            return @{ ExitCode = 1; Results = @() }
        }
    }
    $legacy = Join-Path $script:StateRoot 'prior-channels.json'
    if ($cap.Status -eq 'Captured' -and (Test-Path -LiteralPath $legacy)) {
        Write-ChannelLog 'WARN' 'an older prior-channels.json exists: channels changed by the older script version are captured in their changed state; its file holds the earlier prior values'
    }

    $results = New-Object System.Collections.ArrayList
    $failed = 0

    $manifest = Get-AuditChannelAclManifest
    $sddl = $null
    if (-not $manifest.Supplied) { Write-ChannelLog 'INFO' 'channel ACL manifest not supplied: channel ACLs left unchanged' }
    elseif ($manifest.Error) { $failed++; Write-ChannelLog 'FAIL' "channel ACL manifest rejected, no channel ACL changed: $($manifest.Error)" }
    else { $sddl = $manifest.Sddl; Write-ChannelLog 'INFO' 'channel ACL manifest supplied: applied to the non-classic channels with wevtutil sl /ca' }

    $dnsRole = $false
    try { $dnsRole = Test-DnsRolePresent }
    catch { $failed++; Write-ChannelLog 'FAIL' "cannot determine the DNS Server role: $($_.Exception.Message)" }

    foreach ($channel in $channels) {
        $name = $channel[0]
        $required = ($dnsRole -and $name -eq $script:DnsAuditChannel)
        $r = Set-AuditChannel -Name $name -Bytes ([int64]$channel[1] * $MiB) -Sddl $sddl -Required $required
        [void]$results.Add($r); if ($r.Status -eq 'FAIL') { $failed++ }
    }

    # DNS Analytical: query telemetry with capacity impact; changed only when the gate is delivered.
    $gate = $false
    try { $gate = Get-AuditChannelCapacityGate } catch { $failed++; Write-ChannelLog 'FAIL' "cannot read the DNS Analytical capacity gate: $($_.Exception.Message)" }
    if (-not $gate) {
        Write-ChannelLog 'SKIP' "$($script:DnsAnalyticalChannel) left unchanged (capacity gate DnsAnalyticalCapacityApproved not delivered)"
        [void]$results.Add(@{ Name = $script:DnsAnalyticalChannel; Status = 'SKIP'; Detail = 'capacity gate not enabled' })
    } elseif (-not $dnsRole) {
        Write-ChannelLog 'NA' "$($script:DnsAnalyticalChannel) (not a DNS Server role host)"
        [void]$results.Add(@{ Name = $script:DnsAnalyticalChannel; Status = 'NA'; Detail = 'no DNS role' })
    } else {
        $r = Set-AuditChannel -Name $script:DnsAnalyticalChannel -Bytes ([int64]$script:DnsAnalyticalMiB * $MiB) -Sddl $sddl
        [void]$results.Add($r); if ($r.Status -eq 'FAIL') { $failed++ }
    }

    # Tally by hand: Group-Object cannot read hashtable keys on Windows PowerShell 5.1.
    $tally = @{}
    foreach ($r in $results) { $tally[$r.Status] = 1 + [int]$tally[$r.Status] }
    $summary = (@($tally.Keys | Sort-Object | ForEach-Object { '{0}={1}' -f $_, $tally[$_] })) -join ' '
    Write-ChannelLog 'INFO' "done: $summary failed=$failed"
    $code = 0; if ($failed -gt 0) { $code = 1 }
    return @{ ExitCode = $code; Results = @($results) }
}

function Invoke-AuditEventChannelRestore {
    # Reapplies the captured channel state (enabled, size, retention, auto-backup, ACL). The whole baseline is validated first.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    try { $res = Restore-AuditBaseline -Spec $Spec -Root $baselineRoot -Kind 'Channel' }
    catch {
        Write-ChannelLog 'FAIL' "restore refused, no channel changed: $($_.Exception.Message)"
        return @{ ExitCode = 1; Results = @() }
    }
    foreach ($r in $res.Results) {
        if ($r.Ok) { Write-ChannelLog 'RESTORED' $r.Id }
        else { Write-ChannelLog 'FAIL' "restore of $($r.Id) failed: $($r.Error) $(Get-ChannelFailureHint -Text $r.Error)" }
    }
    Write-ChannelLog 'INFO' "restore done: restored=$($res.Restored) failed=$($res.Failed)"
    $code = 0; if ($res.Failed -gt 0) { $code = 1 }
    return @{ ExitCode = $code; Results = @($res.Results) }
}

if (-not $NoRun) {
    $exitCode = 1
    try {
        if (-not (Get-Command -Name Invoke-AuditBaselineCapture -ErrorAction SilentlyContinue)) { throw 'AuditBaseline.ps1 / AuditDeploymentParameters.ps1 not found next to the script.' }
        $spec = Get-AuditChannelSpec
        if ($Restore) { $out = Invoke-AuditEventChannelRestore -Spec $spec } else { $out = Invoke-AuditEventChannelConfiguration -Spec $spec }
        $exitCode = $out.ExitCode
    } catch {
        Write-ChannelLog 'FAIL' "unexpected error: $($_.Exception.Message)"
    }
    exit $exitCode
}
