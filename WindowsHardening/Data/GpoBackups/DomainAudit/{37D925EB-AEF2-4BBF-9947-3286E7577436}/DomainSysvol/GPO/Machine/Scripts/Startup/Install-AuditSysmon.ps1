# CCDC domain auditing (row 54): Sysmon installer (GPO startup script, Windows PowerShell 5.1). CONDITIONAL delivery.
#
# Inputs come ONLY from the approved Sysmon deployment parameters (AuditGpoSpec.psd1 DeploymentParameters, group Sysmon):
#   GPP Files copied the approved Sysmon64.exe and the approved configuration XML to <StageDirectory> (default
#   %ProgramData%\CCDC\AuditGpo\Sysmon), and policy values under HKLM\SOFTWARE\Policies\CCDC\AuditGpo carry the approval record:
#   SysmonDeliveryApproved, SysmonPackageSha256, SysmonConfigSha256 and (optional) SysmonManageExisting.
#
# NO INPUT = EXPLICIT NO-OP: without SysmonDeliveryApproved the script logs NOOP, writes the state file and exits 0. It captures no
# baseline, changes nothing and runs nothing.
#
# With input, in order:
#   1. Baseline: capture once (write-once). No baseline, or a baseline that does not cover the items listed in Sysmon.RequiredBaselineItems
#      (an older payload) = no change, exit 1.
#   2. Identity: both staged files must exist and match the approved SHA-256 values. A missing file (share unreachable or GPP Files not
#      applied yet) or a mismatch is a failure (exit 1, nothing executed; the next startup retries). The verified files are then copied
#      to a protected folder (SYSTEM/Administrators only) and hashed AGAIN there; only that copy is ever executed.
#   3. Decision:
#        Sysmon absent                         -> install with `Sysmon64.exe -accepteula -i <config>`
#        installed by this script               -> replace the configuration only when it differs from the approved one
#        pre-existing, no SysmonManageExisting  -> leave untouched (status EXISTING)
#        pre-existing, SysmonManageExisting     -> replace only the CONFIGURATION when it differs (never the binary); the prior
#                                                  configuration file reported by the running Sysmon is copied first so it can be restored
#   4. Every native command exit code is checked; install and update are verified afterwards (service present and running). A failure
#      is exit 1 and never recorded as success. Repeated runs change nothing when the approved configuration is already active.
#
# Restore: `.\Install-AuditSysmon.ps1 -Restore` elevated, with the GPO unlinked first. Restore-DomainAuditGpos runs the same
# Invoke-AuditSysmonRestore on every endpoint (dot-sourced with -NoRun, locally or through Invoke-Command) after the completed policy
# refresh and before the baseline restore. An unreadable/corrupt state file is refused (exit 1), never treated as "nothing to restore". A Sysmon installed by this script is uninstalled
# (`-u force`); a pre-existing one is left installed and, when its configuration was replaced, the captured prior configuration is
# reapplied (a missing capture is reported as not restorable, exit 1). Product-managed effects that stay (Sysmon event log .evtx file,
# anything the product leaves after -u) are listed in AuditGpoSpec.psd1 Sysmon.Limitations.
# Logs: %ProgramData%\CCDC\AuditGpo\sysmon.log   State: %ProgramData%\CCDC\AuditGpo\sysmon-state.json
[CmdletBinding()]
param(
    [switch]$Restore,
    # Test hook: define the functions only (dot-source), run nothing.
    [switch]$NoRun,
    [string]$StateRoot,
    # Test hook: stage directory override (default: spec Sysmon.StageDirectory with environment variables expanded).
    [string]$StageRoot
)
$ErrorActionPreference = 'Continue'
$script:Here = $PSScriptRoot
if (-not $StateRoot) { $StateRoot = Join-Path $env:ProgramData 'CCDC\AuditGpo' }
$script:StateRoot = $StateRoot
$script:StageRoot = $StageRoot
$script:LogPath = Join-Path $StateRoot 'sysmon.log'
$script:StatePath = Join-Path $StateRoot 'sysmon-state.json'
$script:PolicyKey = 'HKLM:\SOFTWARE\Policies\CCDC\AuditGpo'

# Support files sit next to the script. When the text is dot-sourced from a script block (Restore-DomainAuditGpos sends the library
# text to the endpoint, so $PSScriptRoot is empty) the caller has already loaded AuditBaseline.ps1 and nothing is looked up.
if ($script:Here) {
    foreach ($support in 'AuditBaseline.ps1', 'AuditDeploymentParameters.ps1') {
        $p = Join-Path $script:Here $support
        if (Test-Path -LiteralPath $p -PathType Leaf) { . $p }
    }
}

function Write-SysmonLog {
    param([string]$Level, [string]$Message)
    $line = '{0} {1} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try {
        $dir = Split-Path -Path $script:LogPath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        Add-Content -LiteralPath $script:LogPath -Value $line -ErrorAction Stop
    } catch { }
    if ($Level -in 'FAIL', 'WARN') { Write-Warning $line } else { Write-Verbose $line }
}

function Read-SysmonState {
    if (-not (Test-Path -LiteralPath $script:StatePath -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $script:StatePath -Raw -ErrorAction Stop | ConvertFrom-Json) } catch { return $null }
}

function Write-SysmonState {
    # $State is a hashtable; written as JSON. Returns $true on success.
    param([Parameter(Mandatory = $true)][hashtable]$State)
    $State['UpdatedUtc'] = [datetime]::UtcNow.ToString('o')
    try {
        $dir = Split-Path -Path $script:StatePath -Parent
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop }
        ([pscustomobject]$State | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $script:StatePath -Encoding ASCII -ErrorAction Stop
        return $true
    } catch { Write-SysmonLog 'WARN' "cannot write $($script:StatePath): $($_.Exception.Message)"; return $false }
}

function ConvertTo-SysmonStateTable {
    # Existing state (PSCustomObject) -> hashtable so it can be updated and rewritten.
    param($State)
    $t = @{}
    if ($State) { foreach ($p in $State.PSObject.Properties) { $t[$p.Name] = $p.Value } }
    return $t
}

function Get-SysmonStageDirectory {
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    if ($script:StageRoot) { return $script:StageRoot }
    return [Environment]::ExpandEnvironmentVariables([string]$Spec.Sysmon.StageDirectory)
}

function Get-AuditSysmonPolicy {
    # Seam for tests. Reads the approval record delivered by policy. Returns @{ Approved; PackageSha256; ConfigSha256; ManageExisting }.
    $r = @{ Approved = $false; PackageSha256 = $null; ConfigSha256 = $null; ManageExisting = $false }
    if (-not (Test-Path -LiteralPath $script:PolicyKey)) { return $r }
    $v = Get-ItemProperty -LiteralPath $script:PolicyKey -ErrorAction SilentlyContinue
    if (-not $v) { return $r }
    $r.Approved = ($v.PSObject.Properties.Name -contains 'SysmonDeliveryApproved' -and [int]$v.SysmonDeliveryApproved -eq 1)
    if ($v.PSObject.Properties.Name -contains 'SysmonPackageSha256') { $r.PackageSha256 = [string]$v.SysmonPackageSha256 }
    if ($v.PSObject.Properties.Name -contains 'SysmonConfigSha256') { $r.ConfigSha256 = [string]$v.SysmonConfigSha256 }
    $r.ManageExisting = ($v.PSObject.Properties.Name -contains 'SysmonManageExisting' -and [int]$v.SysmonManageExisting -eq 1)
    return $r
}

function Get-AuditSysmonFileSha256 {
    # Seam for tests. Lowercase hex SHA-256 of a file; $null when the file is missing.
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($Path)
    try { return (([BitConverter]::ToString($sha.ComputeHash($fs))) -replace '-', '').ToLowerInvariant() }
    finally { $fs.Dispose(); $sha.Dispose() }
}

function Invoke-AuditSysmonCommand {
    # Seam for tests. Runs a Sysmon binary; returns @{ ExitCode; Output = string[] }. Callers check the exit code.
    param([Parameter(Mandatory = $true)][string]$File, [string[]]$Arguments = @())
    return (Invoke-BaselineNative -File $File -Arguments $Arguments)
}

function Get-AuditSysmonInstalledBinary {
    # Seam for tests. The binary a Sysmon service runs from (Sysmon installs a copy as <service name>.exe in the Windows folder).
    param([Parameter(Mandatory = $true)][string]$ServiceName)
    return (Join-Path $env:SystemRoot ($ServiceName + '.exe'))
}

function Get-AuditSysmonInstallation {
    # @{ Exists; ServiceName; Running; Binary } for the first Sysmon service found (spec Sysmon.Services order).
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    foreach ($name in @($Spec.Sysmon.Services)) {
        $svc = Get-BaselineService -Name $name
        if ($svc.Exists) { return @{ Exists = $true; ServiceName = [string]$name; Running = [bool]$svc.Running; Binary = (Get-AuditSysmonInstalledBinary -ServiceName $name) } }
    }
    return @{ Exists = $false; ServiceName = $null; Running = $false; Binary = $null }
}

function Get-AuditSysmonActiveConfig {
    # Reads the running configuration summary with `<binary> -c`. Returns @{ Ok; ConfigFile; Sha256 } (Sha256 only when the product reports a
    # SHA-256 value; with another hashing algorithm it is $null and the caller treats the configuration as unknown).
    param([Parameter(Mandatory = $true)][string]$Binary)
    $r = Invoke-AuditSysmonCommand -File $Binary -Arguments @('-c')
    if ($r.ExitCode -ne 0) { return @{ Ok = $false; ConfigFile = $null; Sha256 = $null; Detail = "exit code $($r.ExitCode)" } }
    $text = @($r.Output) -join "`n"
    $file = $null; $hash = $null
    $m = [regex]::Match($text, '(?im)^\s*-?\s*Config file:\s*(?<v>.+?)\s*$')
    if ($m.Success) { $file = $m.Groups['v'].Value }
    $h = [regex]::Match($text, '(?im)Config hash:\s*(?:SHA256=)?(?<v>[0-9A-Fa-f]{64})\s*$')
    if ($h.Success) { $hash = $h.Groups['v'].Value.ToLowerInvariant() }
    return @{ Ok = $true; ConfigFile = $file; Sha256 = $hash; Detail = '' }
}

function Initialize-SysmonRunFolder {
    # Copies the verified package and configuration into a protected folder and re-verifies the copies. Returns @{ Ok; Dir; Package; Config; Error }.
    param([string]$Stage, [string]$PackageName, [string]$ConfigName, [string]$PackageSha, [string]$ConfigSha)
    $dir = Join-Path $script:StateRoot 'Sysmon\run'
    try {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop }
        $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop
        if (Get-Command -Name Set-BaselineProtectedAcl -ErrorAction SilentlyContinue) { Set-BaselineProtectedAcl -Path $dir }
        $pkg = Join-Path $dir $PackageName; $cfg = Join-Path $dir $ConfigName
        Copy-Item -LiteralPath (Join-Path $Stage $PackageName) -Destination $pkg -Force -ErrorAction Stop
        Copy-Item -LiteralPath (Join-Path $Stage $ConfigName) -Destination $cfg -Force -ErrorAction Stop
        if ((Get-AuditSysmonFileSha256 -Path $pkg) -ne $PackageSha.ToLowerInvariant()) { return @{ Ok = $false; Error = 'the package copy in the protected run folder does not match the approved hash' } }
        if ((Get-AuditSysmonFileSha256 -Path $cfg) -ne $ConfigSha.ToLowerInvariant()) { return @{ Ok = $false; Error = 'the configuration copy in the protected run folder does not match the approved hash' } }
        return @{ Ok = $true; Dir = $dir; Package = $pkg; Config = $cfg }
    } catch { return @{ Ok = $false; Error = "cannot prepare the protected run folder: $($_.Exception.Message)" } }
}

function Save-SysmonPriorConfig {
    # Copies the configuration file the running Sysmon reported into the state folder. Returns @{ Captured; Path; Sha256; Reason }.
    param($Active)
    if (-not $Active.Ok) { return @{ Captured = $false; Reason = "the running configuration could not be read ($($Active.Detail))" } }
    if (-not $Active.ConfigFile) { return @{ Captured = $false; Reason = 'the running Sysmon reported no configuration file (default configuration or an unparsed report)' } }
    if (-not (Test-Path -LiteralPath $Active.ConfigFile -PathType Leaf)) { return @{ Captured = $false; Reason = "the reported configuration file '$($Active.ConfigFile)' no longer exists" } }
    try {
        $dir = Join-Path $script:StateRoot 'Sysmon'
        $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop
        if (Get-Command -Name Set-BaselineProtectedAcl -ErrorAction SilentlyContinue) { Set-BaselineProtectedAcl -Path $dir }
        $dest = Join-Path $dir 'prior-config.xml'
        Copy-Item -LiteralPath $Active.ConfigFile -Destination $dest -Force -ErrorAction Stop
        return @{ Captured = $true; Path = $dest; Sha256 = (Get-AuditSysmonFileSha256 -Path $dest); Source = [string]$Active.ConfigFile }
    } catch { return @{ Captured = $false; Reason = "copying the prior configuration failed: $($_.Exception.Message)" } }
}

function Invoke-AuditSysmonInstall {
    # Returns @{ ExitCode; Status }. Status: NOOP | INSTALLED | UPDATED | OK | EXISTING | FAIL.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    $sp = $Spec.Sysmon
    $policy = Get-AuditSysmonPolicy
    if (-not $policy.Approved) {
        Write-SysmonLog 'NOOP' 'no approved Sysmon deployment input (SysmonDeliveryApproved not set by policy); nothing changed, no baseline captured'
        $null = Write-SysmonState -State @{ Status = 'NoOp'; Detail = 'no approved Sysmon deployment input' }
        return @{ ExitCode = 0; Status = 'NOOP' }
    }
    foreach ($pair in @(@('SysmonPackageSha256', $policy.PackageSha256), @('SysmonConfigSha256', $policy.ConfigSha256))) {
        if ([string]$pair[1] -notmatch '^[0-9A-Fa-f]{64}$') {
            Write-SysmonLog 'FAIL' "$($pair[0]) from policy is missing or not a SHA-256 value; nothing was changed"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
    }
    $pkgSha = $policy.PackageSha256.ToLowerInvariant(); $cfgSha = $policy.ConfigSha256.ToLowerInvariant()

    $baselineRoot = Join-Path $script:StateRoot 'Baseline'
    $cap = Invoke-AuditBaselineCapture -Spec $Spec -Root $baselineRoot -CapturePoint StartupScript -PostGpo
    switch ($cap.Status) {
        'Captured' { Write-SysmonLog 'INFO' "baseline captured at $($cap.Path)" }
        'Existing' {
            if ($cap.Valid -eq $false) {
                Write-SysmonLog 'FAIL' "existing baseline is NOT valid ($($cap.ValidationErrors -join '; ')); Sysmon was not changed because the prior state could not be restored"
                return @{ ExitCode = 1; Status = 'FAIL' }
            }
        }
        default {
            Write-SysmonLog 'FAIL' "baseline capture failed, nothing was changed: $($cap.Errors -join '; ')"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
    }
    try { $missing = @(Get-AuditBaselineMissingItem -Root $baselineRoot -ItemId @($sp.RequiredBaselineItems)) }
    catch { Write-SysmonLog 'FAIL' "cannot read the baseline, nothing was changed: $($_.Exception.Message)"; return @{ ExitCode = 1; Status = 'FAIL' } }
    if ($missing.Count -gt 0) {
        Write-SysmonLog 'FAIL' "the baseline does not cover $($missing -join ', ') (captured by an older payload); nothing was changed. Recapture the baseline on this host before the first change."
        return @{ ExitCode = 1; Status = 'FAIL' }
    }

    # Identity of the staged files.
    $stage = Get-SysmonStageDirectory -Spec $Spec
    $pkgName = [string]$sp.PackageFileName; $cfgName = [string]$sp.ConfigFileName
    foreach ($f in @(@($pkgName, $pkgSha, 'package'), @($cfgName, $cfgSha, 'configuration'))) {
        $actual = Get-AuditSysmonFileSha256 -Path (Join-Path $stage $f[0])
        if (-not $actual) {
            Write-SysmonLog 'FAIL' "the approved $($f[2]) '$($f[0])' is not available in '$stage' (share unreachable or GPP Files not applied yet); nothing was executed, the next startup retries"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
        if ($actual -ne $f[1]) {
            Write-SysmonLog 'FAIL' "the staged $($f[2]) '$($f[0])' has SHA-256 $actual but the approved value is $($f[1]); nothing was executed"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
    }
    $run = Initialize-SysmonRunFolder -Stage $stage -PackageName $pkgName -ConfigName $cfgName -PackageSha $pkgSha -ConfigSha $cfgSha
    if (-not $run.Ok) { Write-SysmonLog 'FAIL' "$($run.Error); nothing was executed"; return @{ ExitCode = 1; Status = 'FAIL' } }

    $state = ConvertTo-SysmonStateTable -State (Read-SysmonState)
    $inst = Get-AuditSysmonInstallation -Spec $Spec
    $ours = ($state.ContainsKey('InstalledByUs') -and $state['InstalledByUs'] -eq $true)

    if (-not $inst.Exists) {
        # State first: a failure after the driver is placed must not make the next run mistake the partial install for a foreign one.
        $state['InstalledByUs'] = $true; $state['Status'] = 'Installing'; $state['PackageSha256'] = $pkgSha; $state['ConfigSha256'] = $cfgSha
        $state['PreExisting'] = $false; $state['ServiceName'] = $null
        if (-not (Write-SysmonState -State $state)) { Write-SysmonLog 'FAIL' 'cannot record the install intent, Sysmon was not installed'; return @{ ExitCode = 1; Status = 'FAIL' } }
        $r = Invoke-AuditSysmonCommand -File $run.Package -Arguments @('-accepteula', '-i', $run.Config)
        if ($r.ExitCode -ne 0) {
            Write-SysmonLog 'FAIL' "Sysmon install failed with exit code $($r.ExitCode): $(@($r.Output) -join ' ')"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
        $after = Get-AuditSysmonInstallation -Spec $Spec
        if (-not $after.Exists -or -not $after.Running) {
            Write-SysmonLog 'FAIL' 'Sysmon install reported success but the service is missing or not running'
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
        $state['Status'] = 'Installed'; $state['ServiceName'] = $after.ServiceName
        $null = Write-SysmonState -State $state
        Write-SysmonLog 'SET' "Sysmon installed as service $($after.ServiceName) with the approved configuration $cfgSha"
        return @{ ExitCode = 0; Status = 'INSTALLED' }
    }

    # Sysmon exists. A previous attempt that stopped after placing the service is still ours.
    $installing = ($state.ContainsKey('Status') -and $state['Status'] -eq 'Installing' -and $ours)
    if (-not $ours -and -not $policy.ManageExisting) {
        $state['PreExisting'] = $true; $state['Status'] = 'ExistingUntouched'; $state['ServiceName'] = $inst.ServiceName
        $null = Write-SysmonState -State $state
        Write-SysmonLog 'INFO' "Sysmon ($($inst.ServiceName)) already exists and was not installed by this script; left untouched (SysmonManageExisting not approved)"
        return @{ ExitCode = 0; Status = 'EXISTING' }
    }

    $active = Get-AuditSysmonActiveConfig -Binary $inst.Binary
    if ($active.Ok -and $active.Sha256 -and $active.Sha256 -eq $cfgSha) {
        if ($installing) { $state['Status'] = 'Installed'; $null = Write-SysmonState -State $state }
        Write-SysmonLog 'OK' 'Sysmon already runs the approved configuration (unchanged)'
        return @{ ExitCode = 0; Status = 'OK' }
    }
    if ($active.Ok -and -not $active.Sha256 -and $ours -and $state.ContainsKey('ConfigSha256') -and [string]$state['ConfigSha256'] -eq $cfgSha -and -not $installing) {
        Write-SysmonLog 'OK' 'Sysmon configuration unchanged since the last approved apply (the product reported no SHA-256 value)'
        return @{ ExitCode = 0; Status = 'OK' }
    }
    if (-not $ours) {
        # Pre-existing and approved for management: capture the prior configuration once, before the first replacement.
        if (-not ($state.ContainsKey('PriorConfig') -and $state['PriorConfig'])) {
            $prior = Save-SysmonPriorConfig -Active $active
            $state['PreExisting'] = $true; $state['ServiceName'] = $inst.ServiceName
            $state['PriorConfig'] = [pscustomobject]$prior
            if ($prior.Captured) { Write-SysmonLog 'INFO' "prior configuration copied from '$($prior.Source)' (SHA-256 $($prior.Sha256))" }
            else { Write-SysmonLog 'WARN' "prior configuration NOT captured: $($prior.Reason); it cannot be restored later" }
        }
    }
    $r = Invoke-AuditSysmonCommand -File $inst.Binary -Arguments @('-c', $run.Config)
    if ($r.ExitCode -ne 0) {
        Write-SysmonLog 'FAIL' "Sysmon configuration update failed with exit code $($r.ExitCode): $(@($r.Output) -join ' ')"
        $null = Write-SysmonState -State $state
        return @{ ExitCode = 1; Status = 'FAIL' }
    }
    $state['ConfigSha256'] = $cfgSha; $state['PackageSha256'] = $pkgSha
    if ($ours) { $state['Status'] = 'Installed' } else { $state['ConfigChangedByUs'] = $true; $state['Status'] = 'ConfigReplaced' }
    $null = Write-SysmonState -State $state
    Write-SysmonLog 'SET' "Sysmon ($($inst.ServiceName)) configuration replaced with the approved one $cfgSha"
    return @{ ExitCode = 0; Status = 'UPDATED' }
}

function Invoke-AuditSysmonRestore {
    # Returns @{ ExitCode; Status }. Status: NOTHING | UNINSTALLED | CONFIG-RESTORED | FAIL.
    param([Parameter(Mandatory = $true)][hashtable]$Spec)
    # A state file that exists but cannot be read or parsed is NOT "nothing to restore": the recovery data is corrupt, so refuse.
    if (Test-Path -LiteralPath $script:StatePath -PathType Leaf) {
        $raw = Read-SysmonState
        if (-not $raw -or $raw -isnot [pscustomobject]) {
            Write-SysmonLog 'FAIL' "restore: the recovery state file '$($script:StatePath)' is unreadable or corrupt; nothing was changed. Restore it from a copy or review Sysmon by hand."
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
    }
    $state = ConvertTo-SysmonStateTable -State (Read-SysmonState)
    if ($state.Count -eq 0 -or ((-not $state.ContainsKey('InstalledByUs') -or $state['InstalledByUs'] -ne $true) -and (-not $state.ContainsKey('ConfigChangedByUs') -or $state['ConfigChangedByUs'] -ne $true))) {
        Write-SysmonLog 'INFO' 'restore: this script changed nothing on this computer; nothing to restore'
        return @{ ExitCode = 0; Status = 'NOTHING' }
    }
    $inst = Get-AuditSysmonInstallation -Spec $Spec
    if ($state.ContainsKey('InstalledByUs') -and $state['InstalledByUs'] -eq $true) {
        if (-not $inst.Exists) {
            $state['InstalledByUs'] = $false; $state['Status'] = 'Uninstalled'; $null = Write-SysmonState -State $state
            Write-SysmonLog 'INFO' 'restore: the Sysmon service installed by this script is already gone'
            return @{ ExitCode = 0; Status = 'NOTHING' }
        }
        $r = Invoke-AuditSysmonCommand -File $inst.Binary -Arguments @('-u', 'force')
        if ($r.ExitCode -ne 0) {
            Write-SysmonLog 'FAIL' "restore: Sysmon uninstall failed with exit code $($r.ExitCode): $(@($r.Output) -join ' ')"
            return @{ ExitCode = 1; Status = 'FAIL' }
        }
        $after = Get-AuditSysmonInstallation -Spec $Spec
        if ($after.Exists) { Write-SysmonLog 'FAIL' 'restore: the Sysmon service still exists after the uninstall command'; return @{ ExitCode = 1; Status = 'FAIL' } }
        $state['InstalledByUs'] = $false; $state['Status'] = 'Uninstalled'; $null = Write-SysmonState -State $state
        Write-SysmonLog 'RESTORED' 'Sysmon installed by this script was uninstalled (the Sysmon event log file stays; see the spec limitations)'
        return @{ ExitCode = 0; Status = 'UNINSTALLED' }
    }
    # Pre-existing installation whose configuration was replaced.
    if (-not $inst.Exists) { Write-SysmonLog 'INFO' 'restore: the pre-existing Sysmon is no longer installed; nothing to restore'; return @{ ExitCode = 0; Status = 'NOTHING' } }
    $prior = $state['PriorConfig']
    if (-not $prior -or $prior.Captured -ne $true) {
        $why = 'it was never captured'; if ($prior -and $prior.Reason) { $why = [string]$prior.Reason }
        Write-SysmonLog 'FAIL' "restore: the prior Sysmon configuration cannot be restored ($why); Sysmon keeps the approved configuration"
        return @{ ExitCode = 1; Status = 'FAIL' }
    }
    $have = Get-AuditSysmonFileSha256 -Path ([string]$prior.Path)
    if (-not $have -or $have -ne ([string]$prior.Sha256).ToLowerInvariant()) {
        Write-SysmonLog 'FAIL' 'restore: the saved prior configuration is missing or its hash changed; nothing was reapplied'
        return @{ ExitCode = 1; Status = 'FAIL' }
    }
    $r = Invoke-AuditSysmonCommand -File $inst.Binary -Arguments @('-c', [string]$prior.Path)
    if ($r.ExitCode -ne 0) {
        Write-SysmonLog 'FAIL' "restore: reapplying the prior configuration failed with exit code $($r.ExitCode): $(@($r.Output) -join ' ')"
        return @{ ExitCode = 1; Status = 'FAIL' }
    }
    $state['ConfigChangedByUs'] = $false; $state['Status'] = 'ConfigRestored'; $null = Write-SysmonState -State $state
    Write-SysmonLog 'RESTORED' "the prior Sysmon configuration (SHA-256 $($prior.Sha256)) was reapplied"
    return @{ ExitCode = 0; Status = 'CONFIG-RESTORED' }
}

if (-not $NoRun) {
    $exitCode = 1
    try {
        if (-not (Get-Command -Name Invoke-AuditBaselineCapture -ErrorAction SilentlyContinue)) { throw 'AuditBaseline.ps1 not found next to the script.' }
        $specPath = $null
        foreach ($c in @((Join-Path $script:Here 'AuditGpoSpec.psd1'), (Join-Path (Split-Path -Path $script:Here -Parent) 'AuditGpoSpec.psd1'))) {
            if (Test-Path -LiteralPath $c -PathType Leaf) { $specPath = $c; break }
        }
        if (-not $specPath) { throw 'AuditGpoSpec.psd1 not found next to the script.' }
        $spec = Import-PowerShellDataFile -LiteralPath $specPath
        if ($Restore) { $out = Invoke-AuditSysmonRestore -Spec $spec } else { $out = Invoke-AuditSysmonInstall -Spec $spec }
        $exitCode = $out.ExitCode
    } catch {
        Write-SysmonLog 'FAIL' "unexpected error: $($_.Exception.Message)"
    }
    exit $exitCode
}
