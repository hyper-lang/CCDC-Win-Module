# CCDC domain auditing: versioned pre-state baseline capture and restore (endpoint and directory side).
# Windows PowerShell 5.1. ASCII only. Dot-source; the file defines functions only (no side effects).
#
# WHY: several effects delivered by the auditing GPOs persist after the GPO is unlinked or deleted (Security Options in
# GptTmpl.inf, advanced audit policy, GPP Registry, channel settings, firewall profile state, SACLs, services, features,
# role settings). Rollback must return the captured prior state, including absence. This library captures that state
# once, protects it, and restores it.
#
# CAPTURE POINT (decision, see Tools\AuditGpo\README.md "Baseline capture"):
#   1. Orchestrator (preferred): Invoke-AuditBaselineCapture runs on each DC/server BEFORE the audit GPOs are linked
#      (remote call or scheduled one-shot). State that exists before link time is then the true prior state.
#   2. Startup script (newly scoped servers, or hosts the orchestrator could not reach): the startup script calls
#      Invoke-AuditBaselineCapture -CapturePoint StartupScript -PostGpo before it mutates anything. GPO processing has
#      already run by then, so Registry.pol values, Security Options (GptTmpl.inf), GPP Registry values and the
#      advanced audit policy MAY already be overwritten and the manifest records GpoProcessingMayHaveApplied = true.
#      Channel settings, firewall profile state (when no firewall policy applied yet), SACLs, services, features and
#      role settings are not touched by GPO processing and are still true prior state.
#   Either way the baseline is write-once: a second run finds the existing baseline and never overwrites it.
#
# Layout: <Root>\baseline-v1\manifest.json, manifest.sha256, auditpol-backup.csv. <Root> and the baseline folder carry a
# protected ACL (SYSTEM and Administrators only). The folder is built in a staging directory and moved into place with
# one rename, so a half-written baseline never exists and a second capture cannot overwrite the first.

$script:AuditBaselineSchemaVersion = 1
$script:AuditBaselineFolder = 'baseline-v1'
$script:AuditBaselineTrustedSids = @('S-1-5-18', 'S-1-5-32-544')

function Get-AuditBaselineDefaultRoot {
    if ($env:ProgramData) { return (Join-Path $env:ProgramData 'CCDC\AuditGpo\Baseline') }
    return (Join-Path ([IO.Path]::GetTempPath()) 'CCDC-AuditGpo-Baseline')
}

# ---------------------------------------------------------------- low-level primitives (replaceable in tests)

function Invoke-BaselineNative {
    # Runs a native command and returns @{ ExitCode; Output = string[] }.
    param([Parameter(Mandatory = $true)][string]$File, [string[]]$Arguments = @())
    # Windows PowerShell 5.1 turns native stderr into terminating errors under $ErrorActionPreference = 'Stop'.
    $ErrorActionPreference = 'Continue'
    $out = & $File @Arguments 2>&1
    $code = $LASTEXITCODE
    return @{ ExitCode = $code; Output = @($out | ForEach-Object { [string]$_ }) }
}

function Get-BaselineHostInfo {
    $role = 'Server'
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.DomainRole -ge 4) { $role = 'DC' } elseif ($cs.DomainRole -le 1) { $role = 'Workstation' }
    } catch { }
    return @{ Host = [string]$env:COMPUTERNAME; Role = $role }
}

function Get-BaselineHiveKey {
    # Opens a registry key read-only (or writable). Returns $null when the key is absent.
    param([string]$Hive, [string]$Key, [switch]$Writable)
    $root = switch ($Hive) {
        'HKLM' { [Microsoft.Win32.Registry]::LocalMachine }
        default { throw "Unsupported hive '$Hive'." }
    }
    return $root.OpenSubKey($Key, [bool]$Writable)
}

function Get-BaselineRegistryValue {
    # Returns @{ KeyExists; Exists; Type; Value }. Absent value: Exists = $false. Type uses RegistryValueKind names.
    param([string]$Hive, [string]$Key, [string]$Name)
    $k = Get-BaselineHiveKey -Hive $Hive -Key $Key
    if (-not $k) { return @{ KeyExists = $false; Exists = $false; Type = $null; Value = $null } }
    try {
        if ($k.GetValueNames() -notcontains $Name) { return @{ KeyExists = $true; Exists = $false; Type = $null; Value = $null } }
        $kind = $k.GetValueKind($Name)
        $raw = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        return @{ KeyExists = $true; Exists = $true; Type = [string]$kind; Value = (ConvertTo-BaselineValue -Type ([string]$kind) -Raw $raw) }
    } finally { $k.Close() }
}

function Set-BaselineRegistryValue {
    param([string]$Hive, [string]$Key, [string]$Name, [string]$Type, $Value)
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.CreateSubKey($Key)
    try { $k.SetValue($Name, (ConvertFrom-BaselineValue -Type $Type -Value $Value), [Microsoft.Win32.RegistryValueKind]$Type) } finally { $k.Close() }
}

function Remove-BaselineRegistryValue {
    # Deletes the value; with -DeleteKeyIfEmpty also deletes the key when nothing is left in it.
    param([string]$Hive, [string]$Key, [string]$Name, [switch]$DeleteKeyIfEmpty)
    $k = Get-BaselineHiveKey -Hive $Hive -Key $Key -Writable
    if (-not $k) { return }
    try {
        if ($k.GetValueNames() -contains $Name) { $k.DeleteValue($Name, $false) }
        $empty = ($k.GetValueNames().Count -eq 0 -and $k.SubKeyCount -eq 0)
    } finally { $k.Close() }
    if ($DeleteKeyIfEmpty -and $empty) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($Key, $false) }
}

function ConvertTo-BaselineValue {
    # JSON-safe representation of a registry value.
    param([string]$Type, $Raw)
    switch ($Type) {
        'Binary' { return [Convert]::ToBase64String([byte[]]$Raw) }
        'QWord' { return ([int64]$Raw).ToString() }
        'DWord' { return [int]$Raw }
        'MultiString' { return @($Raw | ForEach-Object { [string]$_ }) }
        default { return [string]$Raw }
    }
}

function ConvertFrom-BaselineValue {
    param([string]$Type, $Value)
    switch ($Type) {
        'Binary' { return (, [byte[]][Convert]::FromBase64String([string]$Value)) }
        'QWord' { return [int64]$Value }
        'DWord' { return [int]$Value }
        'MultiString' { return (, [string[]]@($Value)) }
        default { return [string]$Value }
    }
}

function Get-BaselineSddl {
    # Audit (SACL) section of an object's security descriptor as SDDL; '' when it has no SACL. $null when the object is absent.
    param([string]$Provider, [string]$Path)
    if ($Provider -eq 'AD') { $psPath = "AD:\$Path" } else { $psPath = $Path }
    if (-not (Test-Path -LiteralPath $psPath)) { return $null }
    # The registry and AD providers reject -LiteralPath for Get-Acl -Audit on Windows PowerShell 5.1 (verified on Windows Server 2016:
    # the AD provider reports '//RootDSE/<DN>' not found); use -Path there.
    if ($Provider -in 'Registry', 'AD') { $acl = Get-Acl -Path $psPath -Audit } else { $acl = Get-Acl -LiteralPath $psPath -Audit }
    return [string]$acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Audit)
}

function ConvertFrom-BaselineEmptySaclSddl {
    # A SACL that is present but holds no ACE reads back as 'S:AI' (auto-inherited), 'S:PAI' (protected) and so on. Returns
    # @{ Protected = [bool] } for exactly that shape, $null for '' (no SACL) and for any SDDL that carries ACEs.
    param([string]$Sddl)
    if ($Sddl -cmatch '^S:(?<flags>(?:P|AI|AR)+)$') { return @{ Protected = ($Matches['flags'] -cmatch 'P') } }
    return $null
}

function Set-BaselineEmptySacl {
    # .NET (SetSecurityDescriptorSddlForm + Set-Acl) silently drops a zero-ACE SACL, so a key that was captured as 'S:AI' came back as
    # no SACL at all (lab-verified on Windows Server 2019, task 83). SetNamedSecurityInfo with an empty, non-null ACL keeps it present
    # and re-evaluates inheritance (UNPROTECTED) or pins it (PROTECTED), which reproduces the captured 'S:AI' / 'S:PAI' state.
    param([string]$Provider, [string]$Path, [bool]$Protected)
    if ($Provider -eq 'Registry') {
        if ($Path -notmatch '^HKLM:\\') { throw "Empty-SACL restore supports HKLM registry paths only: '$Path'." }
        $name = $Path -replace '^HKLM:\\', 'MACHINE\'; $objectType = 4
    } elseif ($Provider -eq 'FileSystem') { $name = $Path; $objectType = 1 } else { throw "Empty-SACL restore is not supported for provider '$Provider'." }
    if (-not ('CcdcBaselineSaclNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class CcdcBaselineSaclNative {
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern uint SetNamedSecurityInfo(string name, int objType, uint secInfo, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool InitializeAcl(IntPtr acl, uint len, uint rev);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValue(string system, string name, out long luid);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state, uint len, IntPtr prev, IntPtr retLen);
  [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenThreadToken(IntPtr thread, uint access, bool openAsSelf, out IntPtr token);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentThread();
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [StructLayout(LayoutKind.Sequential, Pack=1)] struct TokenPrivileges { public uint Count; public long Luid; public uint Attributes; }
  // .NET enables SeSecurityPrivilege itself before writing a SACL; the native call must do the same (a remoting token has it disabled).
  public static void EnableSecurityPrivilege() {
    // A WinRM pipeline thread impersonates the remote logon: the privilege must be enabled on the thread token that SetNamedSecurityInfo uses.
    IntPtr token; if (!OpenThreadToken(GetCurrentThread(), 0x28, true, out token)) { if (Marshal.GetLastWin32Error() != 1008) throw new System.ComponentModel.Win32Exception(); if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new System.ComponentModel.Win32Exception(); }
    try {
      TokenPrivileges tp = new TokenPrivileges(); tp.Count = 1; tp.Attributes = 2;
      if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out tp.Luid)) throw new System.ComponentModel.Win32Exception();
      if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
      if (Marshal.GetLastWin32Error() != 0) throw new System.ComponentModel.Win32Exception("SeSecurityPrivilege is not held by this token.");
    } finally { CloseHandle(token); }
  }
}
'@
    }
    [CcdcBaselineSaclNative]::EnableSecurityPrivilege()
    $acl = [Runtime.InteropServices.Marshal]::AllocHGlobal(8)
    try {
        if (-not [CcdcBaselineSaclNative]::InitializeAcl($acl, 8, 2)) { throw 'InitializeAcl failed for the empty SACL.' }
        # SACL_SECURITY_INFORMATION 0x8 | PROTECTED 0x40000000 or UNPROTECTED 0x10000000
        $info = [uint32]8 -bor $(if ($Protected) { [uint32]0x40000000 } else { [uint32]0x10000000 })
        $rc = [CcdcBaselineSaclNative]::SetNamedSecurityInfo($name, $objectType, $info, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, $acl)
        if ($rc -ne 0) { throw "SetNamedSecurityInfo failed for '$Path' with error $rc." }
    } finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($acl) }
}

function Set-BaselineSddl {
    # Replaces only the audit section; the DACL and owner are not touched.
    param([string]$Provider, [string]$Path, [string]$Sddl)
    $emptySacl = ConvertFrom-BaselineEmptySaclSddl -Sddl $Sddl
    if ($null -ne $emptySacl -and $Provider -in 'Registry', 'FileSystem') { Set-BaselineEmptySacl -Provider $Provider -Path $Path -Protected ([bool]$emptySacl.Protected); return }
    if ($Provider -eq 'AD') { $psPath = "AD:\$Path" } else { $psPath = $Path }
    if ($Provider -in 'Registry', 'AD') { $acl = Get-Acl -Path $psPath -Audit } else { $acl = Get-Acl -LiteralPath $psPath -Audit }
    $acl.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Audit)
    if ($Provider -in 'Registry', 'AD') { Set-Acl -Path $psPath -AclObject $acl } else { Set-Acl -LiteralPath $psPath -AclObject $acl }
}

function Set-BaselineProtectedAcl {
    # Protected ACL: SYSTEM and Administrators full control, no inheritance from the parent.
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    if ($item.PSIsContainer) { $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' }
    foreach ($sid in $script:AuditBaselineTrustedSids) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', $inherit, 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-BaselineAclInfo {
    # @{ OwnerSid; Rules = @(@{ Sid; Type ('Allow'/'Deny'); Rights }) } for a file or directory.
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
        @{ Sid = $_.IdentityReference.Value; Type = [string]$_.AccessControlType; Rights = [string]$_.FileSystemRights; Inherited = [bool]$_.IsInherited }
    })
    return @{ OwnerSid = $owner; Rules = $rules; Protected = [bool]$acl.AreAccessRulesProtected }
}

function Test-BaselineAclTrusted {
    # Returns a list of problems (empty when the path is owned and writable only by SYSTEM/Administrators).
    param([string]$Path)
    $problems = New-Object System.Collections.Generic.List[string]
    $info = Get-BaselineAclInfo -Path $Path
    if ($script:AuditBaselineTrustedSids -notcontains $info.OwnerSid) { $problems.Add("owner of '$Path' is $($info.OwnerSid), expected SYSTEM or Administrators") }
    foreach ($r in $info.Rules) {
        if ($r.Type -ne 'Allow') { continue }
        if ($script:AuditBaselineTrustedSids -contains $r.Sid) { continue }
        $problems.Add("'$Path' grants $($r.Rights) to untrusted principal $($r.Sid)")
    }
    return @($problems)
}

function Get-BaselineFixedDriveRoots {
    return @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { $_.RootDirectory.FullName })
}

function Get-BaselineDomainNc {
    try { return [string](Get-ADDomain -ErrorAction Stop).DistinguishedName } catch { return $null }
}

function Get-BaselineSysvolPolicies {
    # Local path of the domain's Policies folder. The SYSVOL share points at <root>\sysvol, which holds one junction per domain
    # DNS name (for example, C:\Windows\SYSVOL\sysvol\source.example.invalid\Policies); '<share path>\Policies' does not exist.
    param([string]$DnsRoot)
    $share = Get-SmbShare -Name SYSVOL -ErrorAction Stop
    if (@($share).Count -ne 1 -or -not $share.Path) { throw 'Could not resolve the local SYSVOL share path.' }
    if (-not $DnsRoot) { $DnsRoot = [string](Get-ADDomain -ErrorAction Stop).DNSRoot }
    if (-not $DnsRoot) { throw 'Could not resolve the domain DNS name for the SYSVOL Policies path.' }
    return (([string]$share.Path).TrimEnd('\') + '\' + $DnsRoot + '\Policies')
}

function Get-AuditRuleRights {
    # Numeric rights of an audit rule. The .NET rule types name this property by provider (ActiveDirectoryRights, FileSystemRights,
    # RegistryRights); none of them has a 'Rights' property (lab-verified on Windows Server 2016), which stand-ins may use.
    param($Rule)
    foreach ($n in 'ActiveDirectoryRights', 'FileSystemRights', 'RegistryRights', 'Rights') {
        if ($Rule.PSObject.Properties[$n]) { return [int64]$Rule.PSObject.Properties[$n].Value }
    }
    return [int64]0
}

function Get-BaselineFirewallProfile {
    param([string]$Name)
    $p = Get-NetFirewallProfile -Name $Name -ErrorAction Stop
    return @{
        Enabled = [string]$p.Enabled; LogAllowed = [string]$p.LogAllowed; LogBlocked = [string]$p.LogBlocked
        LogFileName = [string]$p.LogFileName; LogMaxSizeKilobytes = [int]$p.LogMaxSizeKilobytes
    }
}

function Set-BaselineFirewallProfile {
    param([string]$Name, $State)
    Set-NetFirewallProfile -Name $Name -Enabled ([string]$State.Enabled) -LogAllowed ([string]$State.LogAllowed) `
        -LogBlocked ([string]$State.LogBlocked) -LogFileName ([string]$State.LogFileName) `
        -LogMaxSizeKilobytes ([int]$State.LogMaxSizeKilobytes) -ErrorAction Stop
}

function Test-BaselineOptionalFeatureName {
    # DISM optional-feature names (client OS and Server) start with 'MicrosoftWindows'; Server Manager role/feature names do not.
    param([string]$Name)
    return ($Name -like 'MicrosoftWindows*')
}

function Get-BaselineFeature {
    # @{ Exists; Installed; InstallState; Mechanism }. Exists = $false when the feature is unknown on this OS or the matching
    # cmdlet is unavailable (Get-WindowsFeature is Server only). Mechanism: 'ServerFeature' (Get-WindowsFeature) or
    # 'OptionalFeature' (Get-WindowsOptionalFeature, DISM names such as MicrosoftWindowsPowerShellV2Root).
    param([string]$Name)
    $none = @{ Exists = $false; Installed = $false; InstallState = $null; Mechanism = $null }
    if (Test-BaselineOptionalFeatureName -Name $Name) {
        if (-not (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)) { return $none }
        $o = $null
        try { $o = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop }
        catch {
            # A feature name this image does not contain is absence, not a read failure.
            if ($_.Exception.Message -match 'not (recognized|found)|unknown feature|0x800f080c|does not exist') { return $none }
            throw
        }
        if (-not $o) { return $none }
        $st = [string]$o.State
        return @{ Exists = $true; Installed = ($st -eq 'Enabled' -or $st -eq 'EnablePending'); InstallState = $st; Mechanism = 'OptionalFeature' }
    }
    if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { return $none }
    $f = Get-WindowsFeature -Name $Name -ErrorAction Stop
    if (-not $f) { return $none }
    return @{ Exists = $true; Installed = [bool]$f.Installed; InstallState = [string]$f.InstallState; Mechanism = 'ServerFeature' }
}

function Set-BaselineFeature {
    # Installs/enables (Present) or uninstalls/disables (Absent) one feature and CHECKS the command result. Never restarts the
    # computer and never removes the payload (Uninstall-WindowsFeature without -Remove keeps the files in the component store, so
    # a later reinstall needs no source media). Returns @{ Success; RestartNeeded; Message }; throws only on a cmdlet exception.
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('Present', 'Absent')][string]$Ensure,
        [string]$Source
    )
    if (Test-BaselineOptionalFeatureName -Name $Name) {
        if ($Ensure -eq 'Present') {
            $r = Enable-WindowsOptionalFeature -Online -FeatureName $Name -All -NoRestart -ErrorAction Stop
        } else {
            $r = Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop
        }
        # These cmdlets throw on failure; a result without RestartNeeded is treated as success only when it is not null.
        if ($null -eq $r) { return @{ Success = $false; RestartNeeded = $false; Message = "${Name}: the feature cmdlet returned no result" } }
        return @{ Success = $true; RestartNeeded = [bool]$r.RestartNeeded; Message = "$Name $Ensure ok" }
    }
    if ($Ensure -eq 'Present') {
        $splat = @{ Name = $Name; ErrorAction = 'Stop' }
        if ($Source) { $splat.Source = $Source }
        $r = Install-WindowsFeature @splat
    } else {
        $r = Uninstall-WindowsFeature -Name $Name -ErrorAction Stop
    }
    if ($null -eq $r) { return @{ Success = $false; RestartNeeded = $false; Message = "${Name}: the feature cmdlet returned no result" } }
    $restart = $false
    if ($r.RestartNeeded -and [string]$r.RestartNeeded -ne 'No') { $restart = $true }
    $code = [string]$r.ExitCode
    return @{ Success = [bool]$r.Success; RestartNeeded = $restart; Message = "$Name $Ensure exit=$code" }
}

function Get-BaselineSmbConfig {
    # @{ Exists; Values = @{ property = bool|$null } }. Side: Server (Get-SmbServerConfiguration) or Client
    # (Get-SmbClientConfiguration). Exists = $false when the cmdlet is unavailable; a property the build does not expose is $null.
    param([ValidateSet('Server', 'Client')][string]$Side, [string[]]$Properties)
    $cmd = 'Get-Smb' + $Side + 'Configuration'
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { return @{ Exists = $false; Values = @{} } }
    $cfg = & $cmd -ErrorAction Stop
    $vals = @{}
    foreach ($p in $Properties) {
        if ($cfg -and ($cfg.PSObject.Properties.Name -contains $p) -and $null -ne $cfg.$p) { $vals[$p] = [bool]$cfg.$p } else { $vals[$p] = $null }
    }
    return @{ Exists = $true; Values = $vals }
}

function Set-BaselineSmbConfig {
    # Sets ONE audit property (never Reset-Smb*, never signing/encryption enforcement). -Force suppresses the confirmation prompt.
    param([ValidateSet('Server', 'Client')][string]$Side, [string]$Property, [bool]$Value)
    $params = @{ $Property = $Value; Force = $true; ErrorAction = 'Stop' }
    if ($Side -eq 'Server') { Set-SmbServerConfiguration @params } else { Set-SmbClientConfiguration @params }
}

# ---------------------------------------------------------------- audit policy / channels / services / IIS

function Get-BaselineAppCmd {
    $p = Join-Path ([string]$env:SystemRoot) 'System32\inetsrv\appcmd.exe'
    if ($env:SystemRoot -and (Test-Path -LiteralPath $p)) { return $p }
    return $null
}

function ConvertFrom-BaselineWevtutil {
    # Parses `wevtutil gl` output into a flat state table.
    param([string[]]$Lines)
    $s = @{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*(enabled|type|owningPublisher|isolation|channelAccess|logFileName|retention|autoBackup|maxSize):\s*(.*?)\s*$') {
            $s[$Matches[1]] = $Matches[2]
        }
    }
    if (-not $s.ContainsKey('enabled')) { return $null }
    return @{
        Exists = $true
        Enabled = ($s['enabled'] -eq 'true'); Type = [string]$s['type']
        Retention = ($s['retention'] -eq 'true'); AutoBackup = ($s['autoBackup'] -eq 'true')
        MaxSize = [int64]$s['maxSize']; ChannelAccess = [string]$s['channelAccess']
    }
}

function Get-BaselineChannel {
    param([string]$Name)
    $r = Invoke-BaselineNative -File 'wevtutil.exe' -Arguments @('gl', $Name)
    if ($r.ExitCode -ne 0) {
        # Exit code 15007 (and text 'not found') means the channel is absent because the role/feature is not installed.
        if (($r.Output -join ' ') -match 'not found|cannot find|15007|specified channel') { return @{ Exists = $false } }
        throw "wevtutil gl '$Name' failed with exit code $($r.ExitCode): $($r.Output -join ' ')"
    }
    $state = ConvertFrom-BaselineWevtutil -Lines $r.Output
    if (-not $state) { throw "wevtutil gl '$Name' returned unparseable output." }
    return $state
}

function Set-BaselineChannel {
    param([string]$Name, $State)
    $args = @('sl', $Name, ('/ms:' + [int64]$State.MaxSize))
    # The classic Security/System/Application logs reject /e (exit 87, lab-verified); only send it when it must change.
    $current = Get-BaselineChannel -Name $Name
    # An enabled Analytic/Debug channel rejects size/ACL changes (exit 15022, lab-verified): disable it first, then apply everything.
    if ($current.Exists -and $current.Enabled -and $State.Type -in @('Analytic', 'Debug')) {
        $d = Invoke-BaselineNative -File 'wevtutil.exe' -Arguments @('sl', $Name, '/e:false', '/q:true')
        if ($d.ExitCode -ne 0) { throw "wevtutil sl '$Name' /e:false failed with exit code $($d.ExitCode): $($d.Output -join ' ')" }
        $current = @{ Exists = $true; Enabled = $false }
    }
    if (-not $current.Exists -or [bool]$current.Enabled -ne [bool]$State.Enabled) { $args += ('/e:' + ([string]([bool]$State.Enabled)).ToLower()) }
    if ($State.Type -notin @('Analytic', 'Debug')) {
        # Send retention/autoBackup only when they differ from the live channel: wevtutil validates the pair together, so resending an
        # unchanged but unusual captured pair (Application was observed with retention=false and autoBackup=true) is rejected with
        # exit 87 even though nothing needs to change (verified on Windows Server 2016).
        if (-not $current.Exists -or $null -eq $current.Retention -or [bool]$current.Retention -ne [bool]$State.Retention) { $args += ('/rt:' + ([string]([bool]$State.Retention)).ToLower()) }
        if (-not $current.Exists -or $null -eq $current.AutoBackup -or [bool]$current.AutoBackup -ne [bool]$State.AutoBackup) { $args += ('/ab:' + ([string]([bool]$State.AutoBackup)).ToLower()) }
    }
    if ($State.ChannelAccess) { $args += ('/ca:' + $State.ChannelAccess) }
    # Analytic/Debug channels ask for confirmation when they are enabled; without /q:true wevtutil waits for input forever
    # (verified with Microsoft-Windows-DNSServer/Analytical on Windows Server 2016).
    if ($State.Type -in @('Analytic', 'Debug')) { $args += '/q:true' }
    $r = Invoke-BaselineNative -File 'wevtutil.exe' -Arguments $args
    if ($r.ExitCode -ne 0) { throw "wevtutil sl '$Name' failed with exit code $($r.ExitCode): $($r.Output -join ' ')" }
}

function Get-BaselineService {
    # @{ Exists; StartMode = auto | delayed-auto | demand | disabled | boot | system; Running = $true/$false }
    param([string]$Name)
    $r = Invoke-BaselineNative -File 'sc.exe' -Arguments @('qc', $Name)
    if ($r.ExitCode -eq 1060) { return @{ Exists = $false } }
    if ($r.ExitCode -ne 0) { throw "sc qc '$Name' failed with exit code $($r.ExitCode): $($r.Output -join ' ')" }
    $line = @($r.Output | Where-Object { $_ -match 'START_TYPE' })
    if ($line.Count -eq 0 -or $line[0] -notmatch 'START_TYPE\s*:\s*(\d+)') { throw "sc qc '$Name' output has no START_TYPE." }
    $mode = switch ([int]$Matches[1]) { 0 { 'boot' } 1 { 'system' } 2 { 'auto' } 3 { 'demand' } 4 { 'disabled' } default { throw "Unknown START_TYPE for '$Name'." } }
    if ($mode -eq 'auto' -and $line[0] -match 'DELAYED') { $mode = 'delayed-auto' }
    $q = Invoke-BaselineNative -File 'sc.exe' -Arguments @('query', $Name)
    $stateLine = @($q.Output | Where-Object { $_ -match 'STATE\s*:\s*(\d+)' })
    $running = ($q.ExitCode -eq 0 -and $stateLine.Count -gt 0 -and $stateLine[0] -match 'STATE\s*:\s*4\b')
    return @{ Exists = $true; StartMode = $mode; Running = $running }
}

function Set-BaselineService {
    # Restores the start mode and, when Running is $false/$true (captured), the running state. Some protected services (AppIDSvc on
    # Windows Server 2016) refuse "sc config" back to a lower start mode with access denied once changed; the Start registry
    # value of the service is then written directly (lab-verified), delayed-auto additionally needs DelayedAutostart.
    param([string]$Name, [string]$StartMode, $Running = $null)
    $r = Invoke-BaselineNative -File 'sc.exe' -Arguments @('config', $Name, 'start=', $StartMode)
    if ($r.ExitCode -ne 0) {
        $codes = @{ boot = 0; system = 1; auto = 2; 'delayed-auto' = 2; demand = 3; disabled = 4 }
        if ($r.ExitCode -eq 5 -and $codes.ContainsKey($StartMode)) {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name
            Set-ItemProperty -LiteralPath $key -Name Start -Value $codes[$StartMode] -ErrorAction Stop
            Set-ItemProperty -LiteralPath $key -Name DelayedAutostart -Value ([int]($StartMode -eq 'delayed-auto')) -ErrorAction Stop
        } else { throw "sc config '$Name' failed with exit code $($r.ExitCode): $($r.Output -join ' ')" }
    }
    if ($null -ne $Running) {
        $now = Get-BaselineService -Name $Name
        if ($Running -eq $false -and $now.Running) { $null = Invoke-BaselineNative -File 'sc.exe' -Arguments @('stop', $Name) }
        elseif ($Running -eq $true -and -not $now.Running) { $null = Invoke-BaselineNative -File 'sc.exe' -Arguments @('start', $Name) }
    }
}

function Get-BaselineIisAttribute {
    # Captures the selected siteDefaults attribute and all explicit site-level overrides.
    param([string]$Attribute)
    $appcmd = Get-BaselineAppCmd
    if (-not $appcmd) { return @{ Exists = $false; Value = $null; Sites = @() } }
    $r = Invoke-BaselineNative -File $appcmd -Arguments @('list', 'config', '-section:system.applicationHost/sites', '/xml')
    if ($r.ExitCode -ne 0) { throw "appcmd list config failed for $Attribute with exit code $($r.ExitCode)." }
    try { [xml]$xml = ($r.Output -join "`n") } catch { throw "appcmd returned invalid IIS sites XML: $($_.Exception.Message)" }
    $root = $xml.SelectSingleNode('/configuration/system.applicationHost/sites')
    if (-not $root) { throw 'appcmd XML did not contain system.applicationHost/sites.' }
    $defaults = $root.SelectSingleNode('siteDefaults/logFile')
    if (-not $defaults -or -not $defaults.HasAttribute($Attribute)) { throw "IIS siteDefaults.logFile.$Attribute was not readable." }
    $sites = New-Object System.Collections.ArrayList
    foreach ($site in @($root.SelectNodes('site'))) {
        $log = $site.SelectSingleNode('logFile')
        if ($log -and $log.HasAttribute($Attribute)) { [void]$sites.Add(@{ Name = [string]$site.GetAttribute('name'); Value = [string]$log.GetAttribute($Attribute) }) }
    }
    return @{ Exists = $true; Value = [string]$defaults.GetAttribute($Attribute); Sites = @($sites) }
}

function Set-BaselineIisAttribute {
    param([string]$Attribute, [string]$Value, [string]$SiteName)
    $appcmd = Get-BaselineAppCmd
    if (-not $appcmd) { throw 'appcmd.exe not found; cannot restore IIS logging.' }
    if ($SiteName) {
        $safeName = $SiteName.Replace("'", "''")
        $setting = "-[name='$safeName'].logFile.${Attribute}:$Value"
    } else { $setting = "/siteDefaults.logFile.${Attribute}:$Value" }
    $r = Invoke-BaselineNative -File $appcmd -Arguments @('set', 'config', '-section:system.applicationHost/sites', $setting, '/commit:apphost')
    if ($r.ExitCode -ne 0) { throw "appcmd set config failed for $Attribute with exit code $($r.ExitCode)." }
}

function Set-BaselineIisW3cLogging {
    param([Parameter(Mandatory = $true)][hashtable]$Desired)
    foreach ($attribute in @($Desired.Keys)) {
        $value = [string]$Desired[$attribute]
        $state = Get-BaselineIisAttribute -Attribute $attribute
        if (-not $state.Exists) { throw "IIS siteDefaults $attribute could not be read." }
        if ([string]$state.Value -ne $value) { Set-BaselineIisAttribute -Attribute $attribute -Value $value }
        foreach ($site in @($state.Sites)) {
            if ([string]$site.Value -ne $value) { Set-BaselineIisAttribute -Attribute $attribute -Value $value -SiteName ([string]$site.Name) }
        }
        $check = Get-BaselineIisAttribute -Attribute $attribute
        if (-not $check.Exists -or [string]$check.Value -ne $value) { throw "IIS siteDefaults $attribute read-back did not match." }
        foreach ($site in @($check.Sites)) { if ([string]$site.Value -ne $value) { throw "IIS site '$($site.Name)' $attribute read-back did not match." } }
    }
}

function Save-BaselineAuditPolicy {
    param([string]$FilePath)
    $r = Invoke-BaselineNative -File 'auditpol.exe' -Arguments @('/backup', "/file:$FilePath")
    if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $FilePath)) { throw "auditpol /backup failed with exit code $($r.ExitCode): $($r.Output -join ' ')" }
}

function Restore-BaselineAuditPolicyFile {
    param([string]$FilePath)
    $r = Invoke-BaselineNative -File 'auditpol.exe' -Arguments @('/restore', "/file:$FilePath")
    if ($r.ExitCode -ne 0) { throw "auditpol /restore failed with exit code $($r.ExitCode): $($r.Output -join ' ')" }
}

# ---------------------------------------------------------------- hashing

function Get-BaselineFileHash {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (([BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path)))) -replace '-', '').ToLower() } finally { $sha.Dispose() }
}

# ---------------------------------------------------------------- plan

function Split-BaselineRegistryPath {
    # 'HKLM\a\b' + name, 'MACHINE\a\b\Name' (Security Option), or Hive 'HKEY_LOCAL_MACHINE' + Key + Name.
    param([string]$FullPath)
    $parts = $FullPath -split '\\', 2
    $hive = switch ($parts[0]) { { $_ -in 'HKLM', 'MACHINE', 'HKEY_LOCAL_MACHINE' } { 'HKLM' } default { throw "Unsupported registry hive '$($parts[0])'." } }
    return @{ Hive = $hive; Rest = $parts[1] }
}

function New-AuditBaselinePlan {
    # Derives the capture/restore plan from the spec. Role: DC includes Scope 'DC' items; anything else only Scope 'All'.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Spec,
        [ValidateSet('DC', 'Server', 'Workstation')][string]$Role = 'Server',
        # Bundled AppLocker policy XML (Data\AuditGpo\<Spec.AppLocker.PolicyFile>); default resolves next to this file.
        [string]$AppLockerPolicyPath,
        # Omit replicated AD SACL items (baseline captured after the directory writer already changed them is meaningless).
        [switch]$ExcludeAdSacl
    )
    if (-not $AppLockerPolicyPath -and $Spec.AppLocker -and $PSScriptRoot) { $AppLockerPolicyPath = Join-Path $PSScriptRoot $Spec.AppLocker.PolicyFile }
    $scopes = @('All'); if ($Role -eq 'DC') { $scopes += 'DC' }
    $inScope = { param($items) @($items | Where-Object { $scopes -contains $_.Scope }) }
    $planItems = New-Object System.Collections.ArrayList
    $seen = @{}
    $add = { param($h) if (-not $seen.ContainsKey($h.Id)) { $seen[$h.Id] = $true; [void]$planItems.Add($h) } }

    foreach ($i in (& $inScope $Spec.RegistryPolicy)) {
        $p = Split-BaselineRegistryPath -FullPath $i.Key
        & $add @{ Id = "Registry:$($p.Hive)\$($p.Rest)|$($i.Name)"; Kind = 'Registry'; Hive = $p.Hive; Key = $p.Rest; Name = [string]$i.Name; Source = 'RegistryPolicy' }
    }
    foreach ($i in (& $inScope $Spec.SecurityOptions)) {
        $p = Split-BaselineRegistryPath -FullPath $i.Path
        $leaf = $p.Rest.LastIndexOf('\')
        $key = $p.Rest.Substring(0, $leaf); $name = $p.Rest.Substring($leaf + 1)
        & $add @{ Id = "Registry:$($p.Hive)\$key|$name"; Kind = 'Registry'; Hive = $p.Hive; Key = $key; Name = $name; Source = 'SecurityOptions' }
    }
    foreach ($i in (& $inScope $Spec.GppRegistry)) {
        $p = Split-BaselineRegistryPath -FullPath ($i.Hive + '\' + $i.Key)
        & $add @{ Id = "Registry:$($p.Hive)\$($p.Rest)|$($i.Name)"; Kind = 'Registry'; Hive = $p.Hive; Key = $p.Rest; Name = [string]$i.Name; Source = 'GppRegistry' }
    }
    # Deployment-parameter values are applied to the GPO only when supplied, but when supplied they persist on endpoints, so
    # every possible target value is captured before policy application (absent values restore as absent).
    foreach ($d in (& $inScope $Spec.DeploymentParameters)) {
        foreach ($w in @($d.Writes)) {
            $p = Split-BaselineRegistryPath -FullPath $w.Key
            & $add @{ Id = "Registry:$($p.Hive)\$($p.Rest)|$($w.Name)"; Kind = 'Registry'; Hive = $p.Hive; Key = $p.Rest; Name = [string]$w.Name; Source = 'DeploymentParameters' }
        }
    }
    # AppLocker (row 52): the SrpV2 collection modes and rule values come from the bundled policy XML.
    if ($Spec.AppLocker -and ($scopes -contains $Spec.AppLocker.Scope) -and $AppLockerPolicyPath -and (Test-Path -LiteralPath $AppLockerPolicyPath -PathType Leaf)) {
        [xml]$alXml = Get-Content -LiteralPath $AppLockerPolicyPath -Raw
        foreach ($c in @($alXml.SelectNodes('/AppLockerPolicy/RuleCollection'))) {
            $colKey = 'HKLM\' + $Spec.AppLocker.RegistryRoot + '\' + $c.Type
            $cp = Split-BaselineRegistryPath -FullPath $colKey
            & $add @{ Id = "Registry:$($cp.Hive)\$($cp.Rest)|EnforcementMode"; Kind = 'Registry'; Hive = $cp.Hive; Key = $cp.Rest; Name = 'EnforcementMode'; Source = 'AppLocker' }
            foreach ($r in @($c.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
                $rk = $cp.Rest + '\' + ([string]$r.Id).ToLowerInvariant()
                & $add @{ Id = "Registry:$($cp.Hive)\$rk|Value"; Kind = 'Registry'; Hive = $cp.Hive; Key = $rk; Name = 'Value'; Source = 'AppLocker' }
            }
        }
    }
    & $add @{ Id = 'AuditPolicy'; Kind = 'AuditPolicy'; Source = 'AuditSubcategories' }
    $b = $Spec.Baseline
    foreach ($c in @($b.Channels)) { & $add @{ Id = "Channel:$c"; Kind = 'Channel'; Name = [string]$c; Source = 'Baseline.Channels' } }
    foreach ($f in @($b.FirewallProfiles)) { & $add @{ Id = "Firewall:$f"; Kind = 'Firewall'; Name = [string]$f; Source = 'Baseline.FirewallProfiles' } }
    foreach ($t in (& $inScope $b.SaclTargets)) {
        if ($ExcludeAdSacl -and $t.Provider -eq 'AD') { continue }
        & $add @{ Id = "Sacl:$($t.Provider):$($t.Path)"; Kind = 'Sacl'; Provider = [string]$t.Provider; Path = [string]$t.Path; Source = 'Baseline.SaclTargets' }
    }
    foreach ($s in @($b.Services)) { & $add @{ Id = "Service:$s"; Kind = 'Service'; Name = [string]$s; Source = 'Baseline.Services' } }
    foreach ($f in @($b.Features)) { & $add @{ Id = "Feature:$f"; Kind = 'Feature'; Name = [string]$f; Source = 'Baseline.Features' } }
    foreach ($m in @($b.SmbAudit)) {
        & $add @{ Id = "SmbAudit:$($m.Side)"; Kind = 'SmbAudit'; Side = [string]$m.Side; Properties = @($m.Properties); Source = 'Baseline.SmbAudit' }
    }
    foreach ($r in @($b.RoleSettings)) {
        & $add @{ Id = "RoleSetting:$($r.Role)"; Kind = 'RoleSetting'; Role = [string]$r.Role; Attributes = @($r.Attributes); Source = 'Baseline.RoleSettings' }
    }
    return @($planItems)
}

# ---------------------------------------------------------------- capture of one item

function Expand-BaselineSaclPath {
    # Expands tokens; returns the list of concrete targets (empty when a token cannot be resolved, e.g. no domain).
    param([string]$Provider, [string]$Path)
    if ($Path -eq '<FixedDriveRoots>') { return @(Get-BaselineFixedDriveRoots) }
    if ($Path -eq '<DefaultStartup>') { return @((Join-Path ([string]$env:SystemDrive) 'Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp')) }
    if ($Path -like '*<DomainNC>*') {
        $nc = Get-BaselineDomainNc
        if (-not $nc) { return @() }
        return @($Path.Replace('<DomainNC>', $nc))
    }
    if ($Path -eq '<AdminSDHolder>') {
        $nc = Get-BaselineDomainNc
        if (-not $nc) { return @() }
        return @("CN=AdminSDHolder,CN=System,$nc")
    }
    if ($Path -eq '<SysvolPolicies>') {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) { return @() }
        Import-Module ActiveDirectory -ErrorAction Stop
        return @(Get-BaselineSysvolPolicies)
    }
    return @([Environment]::ExpandEnvironmentVariables($Path))
}

function Get-AuditBaselineItemState {
    # Captures one plan item. Returns the item (plan fields + state). Throws on a read failure (absence is not a failure).
    param([Parameter(Mandatory = $true)]$Item, [Parameter(Mandatory = $true)][string]$StagingDir)
    $out = @{}; foreach ($k in $Item.Keys) { $out[$k] = $Item[$k] }
    switch ($Item.Kind) {
        'Registry' {
            $v = Get-BaselineRegistryValue -Hive $Item.Hive -Key $Item.Key -Name $Item.Name
            $out.KeyExists = [bool]$v.KeyExists; $out.Exists = [bool]$v.Exists; $out.Type = $v.Type; $out.Value = $v.Value
        }
        'AuditPolicy' {
            $file = Join-Path $StagingDir 'auditpol-backup.csv'
            Save-BaselineAuditPolicy -FilePath $file
            $out.Exists = $true; $out.File = 'auditpol-backup.csv'; $out.Sha256 = Get-BaselineFileHash -Path $file
        }
        'Channel' {
            $s = Get-BaselineChannel -Name $Item.Name
            $out.Exists = [bool]$s.Exists
            if ($s.Exists) { foreach ($k in 'Enabled', 'Type', 'Retention', 'AutoBackup', 'MaxSize', 'ChannelAccess') { $out[$k] = $s[$k] } }
        }
        'Firewall' {
            $s = Get-BaselineFirewallProfile -Name $Item.Name
            $out.Exists = $true; $out.State = $s
        }
        'Sacl' {
            $targets = New-Object System.Collections.ArrayList
            foreach ($path in (Expand-BaselineSaclPath -Provider $Item.Provider -Path $Item.Path)) {
                $sddl = Get-BaselineSddl -Provider $Item.Provider -Path $path
                if ($null -eq $sddl) { [void]$targets.Add(@{ Path = $path; Exists = $false; Sddl = $null }) }
                else { [void]$targets.Add(@{ Path = $path; Exists = $true; Sddl = $sddl }) }
            }
            $out.Targets = @($targets)
            $out.Exists = ($targets.Count -gt 0)
        }
        'Service' {
            $s = Get-BaselineService -Name $Item.Name
            $out.Exists = [bool]$s.Exists; if ($s.Exists) { $out.StartMode = $s.StartMode; if ($null -ne $s.Running) { $out.Running = [bool]$s.Running } }
        }
        'Feature' {
            $s = Get-BaselineFeature -Name $Item.Name
            $out.Exists = [bool]$s.Exists; $out.Installed = [bool]$s.Installed
            $out.InstallState = $s.InstallState; $out.Mechanism = $s.Mechanism
        }
        'SmbAudit' {
            $s = Get-BaselineSmbConfig -Side $Item.Side -Properties @($Item.Properties)
            $out.Exists = [bool]$s.Exists
            # Values: property -> bool, or $null when the build does not expose the property (nothing to restore).
            $out.Values = $s.Values
        }
        'RoleSetting' {
            $vals = @{}; $present = $true
            foreach ($a in $Item.Attributes) {
                $s = Get-BaselineIisAttribute -Attribute $a
                if (-not $s.Exists) { $present = $false; break }
                $vals[$a] = @{ Default = $s.Value; Sites = @($s.Sites) }
            }
            $out.Exists = $present; $out.Values = $vals
        }
        default { throw "Unknown baseline item kind '$($Item.Kind)'." }
    }
    return $out
}

# ---------------------------------------------------------------- capture

function Invoke-AuditBaselineCapture {
    <#
    Captures the baseline once. Returns @{ Status = Captured | Existing | Failed; Path; Errors; Valid }.
    Existing: a baseline folder is already present; nothing is read or written (first baseline is kept, even if corrupt;
    Valid reports its state so an operator can decide). Failed: one or more items could not be read; nothing is
    written, so a later run retries from scratch.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Spec,
        [string]$Root = (Get-AuditBaselineDefaultRoot),
        [ValidateSet('Orchestrator', 'StartupScript', 'Manual')][string]$CapturePoint = 'Orchestrator',
        [switch]$PostGpo,
        # Set when a directory SACL owner record already exists: the AD SACL is then post-change, so AD items are not captured.
        [switch]$ExcludeAdSacl
    )
    $final = Join-Path $Root $script:AuditBaselineFolder
    if (Test-Path -LiteralPath $final) {
        $v = Test-AuditBaseline -Root $Root
        return @{ Status = 'Existing'; Path = $final; Errors = @(); Valid = [bool]$v.Valid; ValidationErrors = @($v.Errors) }
    }
    $hostInfo = Get-BaselineHostInfo
    $plan = New-AuditBaselinePlan -Spec $Spec -Role $hostInfo.Role -ExcludeAdSacl:$ExcludeAdSacl

    $null = New-Item -Path $Root -ItemType Directory -Force
    Set-BaselineProtectedAcl -Path $Root
    $staging = Join-Path $Root ('staging-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $staging -ItemType Directory -Force
    try {
        Set-BaselineProtectedAcl -Path $staging
        $captured = New-Object System.Collections.ArrayList
        $errors = New-Object System.Collections.Generic.List[string]
        foreach ($item in $plan) {
            try { [void]$captured.Add((Get-AuditBaselineItemState -Item $item -StagingDir $staging)) }
            catch { $errors.Add("$($item.Id): $($_.Exception.Message)") }
        }
        if ($errors.Count -gt 0) { return @{ Status = 'Failed'; Path = $null; Errors = @($errors); Valid = $false } }

        $manifest = [ordered]@{
            SchemaVersion = $script:AuditBaselineSchemaVersion
            SpecSchemaVersion = $Spec.SchemaVersion
            Host = $hostInfo.Host
            Role = $hostInfo.Role
            CapturedUtc = [datetime]::UtcNow.ToString('o')
            CapturePoint = $CapturePoint
            GpoProcessingMayHaveApplied = [bool]$PostGpo
            AdSaclExcluded = [bool]$ExcludeAdSacl
            Complete = $true
            ItemCount = $captured.Count
            Items = @($captured)
        }
        $json = $manifest | ConvertTo-Json -Depth 8
        $mPath = Join-Path $staging 'manifest.json'
        [IO.File]::WriteAllText($mPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText((Join-Path $staging 'manifest.sha256'), (Get-BaselineFileHash -Path $mPath), [System.Text.Encoding]::ASCII)
        try { [IO.Directory]::Move($staging, $final) }
        catch {
            # Lost a race with a concurrent capture: the other baseline wins, ours is discarded.
            if (Test-Path -LiteralPath $final) { return @{ Status = 'Existing'; Path = $final; Errors = @(); Valid = $null } }
            throw
        }
        return @{ Status = 'Captured'; Path = $final; Errors = @(); Valid = $true }
    } finally {
        if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# ---------------------------------------------------------------- validation

function Read-AuditBaseline {
    # Returns the parsed manifest or throws. Used after Test-AuditBaseline passed.
    param([string]$Root = (Get-AuditBaselineDefaultRoot))
    $mPath = Join-Path (Join-Path $Root $script:AuditBaselineFolder) 'manifest.json'
    return ([System.Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($mPath)) | ConvertFrom-Json)
}

function Get-AuditBaselineMissingItem {
    # Ids from -ItemId that the captured baseline does not contain (a baseline written by an older payload version does not cover
    # newer targets, and a script must not change a target whose prior state was never recorded). Throws when it cannot be read.
    param([string]$Root = (Get-AuditBaselineDefaultRoot), [Parameter(Mandatory = $true)][string[]]$ItemId)
    $have = @{}
    foreach ($i in @((Read-AuditBaseline -Root $Root).Items)) { $have[[string]$i.Id] = $true }
    return @($ItemId | Where-Object { -not $have.ContainsKey($_) })
}

function Get-AuditBaselineMissingIisCoverage {
    param([Parameter(Mandatory = $true)]$Item, [string[]]$Attribute = @('logFormat', 'period', 'logExtFileFlags'))
    $missing = New-Object System.Collections.ArrayList
    foreach ($a in $Attribute) {
        if (-not $Item.Values -or -not $Item.Values.$a -or $null -eq $Item.Values.$a.Default -or $null -eq $Item.Values.$a.Sites) {
            [void]$missing.Add("RoleSetting:IIS.Values.$a.Default/Sites")
        }
    }
    return @($missing)
}

function Test-AuditBaseline {
    <#
    Validates a baseline without changing anything. Returns @{ Valid; Errors }. Checks: files present, ACL and owner
    trusted, SHA-256 matches, JSON parses, schema version, Complete flag, ItemCount, per-item shape, host match, aux file
    hashes, and (when -Spec is given) that every planned item is present.
    #>
    [CmdletBinding()]
    param([string]$Root = (Get-AuditBaselineDefaultRoot), [hashtable]$Spec)
    $errors = New-Object System.Collections.Generic.List[string]
    $dir = Join-Path $Root $script:AuditBaselineFolder
    $mPath = Join-Path $dir 'manifest.json'; $hPath = Join-Path $dir 'manifest.sha256'
    foreach ($p in @($dir, $mPath, $hPath)) { if (-not (Test-Path -LiteralPath $p)) { $errors.Add("missing: $p") } }
    if ($errors.Count -gt 0) { return @{ Valid = $false; Errors = @($errors) } }

    foreach ($p in @($Root, $dir, $mPath, $hPath)) {
        try { foreach ($x in (Test-BaselineAclTrusted -Path $p)) { $errors.Add($x) } } catch { $errors.Add("cannot read ACL of '$p': $($_.Exception.Message)") }
    }
    $expected = ([IO.File]::ReadAllText($hPath)).Trim().ToLower()
    if ((Get-BaselineFileHash -Path $mPath) -ne $expected) { $errors.Add('manifest hash mismatch (manifest was modified or is corrupt)') }
    if ($errors.Count -gt 0) { return @{ Valid = $false; Errors = @($errors) } }

    $m = $null
    try { $m = Read-AuditBaseline -Root $Root } catch { $errors.Add("manifest is not valid JSON: $($_.Exception.Message)") }
    if (-not $m) { return @{ Valid = $false; Errors = @($errors) } }
    if ($m.SchemaVersion -ne $script:AuditBaselineSchemaVersion) { $errors.Add("unsupported schema version '$($m.SchemaVersion)'") }
    if ($m.Complete -ne $true) { $errors.Add('manifest is not marked Complete') }
    $items = @($m.Items)
    if ($m.ItemCount -ne $items.Count) { $errors.Add("ItemCount $($m.ItemCount) does not match $($items.Count) items") }
    $hostNow = (Get-BaselineHostInfo).Host
    if ($m.Host -ne $hostNow) { $errors.Add("manifest was captured on '$($m.Host)', this host is '$hostNow'") }
    $ids = @{}
    foreach ($i in $items) {
        if (-not $i.Id -or -not $i.Kind) { $errors.Add('item without Id/Kind'); continue }
        $ids[[string]$i.Id] = $true
        if ($i.Kind -eq 'AuditPolicy') {
            $f = Join-Path $dir ([string]$i.File)
            if (-not (Test-Path -LiteralPath $f)) { $errors.Add("missing audit policy file $($i.File)") }
            elseif ((Get-BaselineFileHash -Path $f) -ne [string]$i.Sha256) { $errors.Add("audit policy file hash mismatch ($($i.File))") }
        }
        if ($i.Kind -eq 'Registry' -and $i.Exists -and -not $i.Type) { $errors.Add("registry item $($i.Id) exists but has no Type") }
    }
    if ($Spec) {
        foreach ($p in (New-AuditBaselinePlan -Spec $Spec -Role ([string]$m.Role))) {
            if (-not $ids.ContainsKey($p.Id)) { $errors.Add("incomplete: planned item $($p.Id) is not in the baseline") }
        }
    }
    return @{ Valid = ($errors.Count -eq 0); Errors = @($errors) }
}

# ---------------------------------------------------------------- persistent directory SACL writer record

# The single writer of replicated AD SACL changes is recorded in AD (adminDescription of CN=Policies,CN=System) when it
# applies the rules, so the record replicates to every DC and survives PDC role transfers. Format:
#   CCDC-AuditGpo-SaclOwner:v1;host=<NetBIOS name>;utc=<round-trip UTC>
# Empty value = Missing (nobody has claimed). Any other value that does not match = Corrupt (never overwritten, never trusted).
$script:DirectorySaclOwnerPrefix = 'CCDC-AuditGpo-SaclOwner:v1;'

function Get-DirectorySaclOwnerRecord {
    # @{ State = Missing | Valid | Corrupt | Unavailable; Owner; Error }
    try {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) { return @{ State = 'Unavailable'; Owner = $null; Error = 'ActiveDirectory module not available' } }
        Import-Module ActiveDirectory -ErrorAction Stop
        $nc = Get-BaselineDomainNc
        if (-not $nc) { return @{ State = 'Unavailable'; Owner = $null; Error = 'domain naming context not resolved' } }
        $obj = Get-ADObject -Identity ("CN=Policies,CN=System," + $nc) -Properties adminDescription -ErrorAction Stop
        $raw = [string]$obj.adminDescription
    } catch { return @{ State = 'Unavailable'; Owner = $null; Error = $_.Exception.Message } }
    return (ConvertFrom-DirectorySaclOwnerRecord -Raw $raw)
}

function ConvertFrom-DirectorySaclOwnerRecord {
    param([string]$Raw)
    if ([string]::IsNullOrWhiteSpace($Raw)) { return @{ State = 'Missing'; Owner = $null; Error = $null } }
    if ($Raw -match '^CCDC-AuditGpo-SaclOwner:v1;host=([A-Za-z0-9_-]{1,63});utc=[0-9TZ:.+-]+$') { return @{ State = 'Valid'; Owner = $Matches[1]; Error = $null } }
    return @{ State = 'Corrupt'; Owner = $null; Error = 'adminDescription of the Policies container is not a valid owner record' }
}

function Set-DirectorySaclOwnerRecord {
    # Claims (Owner given) or clears (-Clear) the record. Refuses to overwrite a corrupt/foreign value or another owner.
    param([string]$Owner, [switch]$Clear)
    $cur = Get-DirectorySaclOwnerRecord
    if ($cur.State -in @('Corrupt', 'Unavailable')) { throw "directory SACL owner record unusable ($($cur.State)): $($cur.Error)" }
    if ($Clear) {
        if ($cur.State -eq 'Missing') { return }
        if ($cur.Owner -ine $Owner) { throw "directory SACL owner record belongs to '$($cur.Owner)', not '$Owner'" }
    } elseif ($cur.State -eq 'Valid' -and $cur.Owner -ine $Owner) { throw "directory SACL owner record belongs to '$($cur.Owner)'" }
    $dn = "CN=Policies,CN=System," + (Get-BaselineDomainNc)
    if ($Clear) { Set-ADObject -Identity $dn -Clear adminDescription -ErrorAction Stop }
    else { Set-ADObject -Identity $dn -Replace @{ adminDescription = ($script:DirectorySaclOwnerPrefix + 'host=' + $Owner + ';utc=' + [datetime]::UtcNow.ToString('o')) } -ErrorAction Stop }
}

function Test-IsDirectorySaclOwner {
    # True only for a Valid record naming this host.
    param($Record = (Get-DirectorySaclOwnerRecord))
    return ($Record.State -eq 'Valid' -and [string]$env:COMPUTERNAME -ieq [string]$Record.Owner)
}

# ---------------------------------------------------------------- restore

function Restore-AuditBaselineItem {
    param([Parameter(Mandatory = $true)]$Item, [Parameter(Mandatory = $true)][string]$Dir, [string]$FeatureSource, [switch]$DirectorySaclOwner)
    switch ($Item.Kind) {
        'Registry' {
            if ($Item.Exists) {
                Set-BaselineRegistryValue -Hive $Item.Hive -Key $Item.Key -Name $Item.Name -Type ([string]$Item.Type) -Value $Item.Value
            } else {
                # Absent goes back to absent (value removed, never set empty); a key that did not exist is removed if now empty.
                Remove-BaselineRegistryValue -Hive $Item.Hive -Key $Item.Key -Name $Item.Name -DeleteKeyIfEmpty:(-not $Item.KeyExists)
            }
        }
        'AuditPolicy' { Restore-BaselineAuditPolicyFile -FilePath (Join-Path $Dir ([string]$Item.File)) }
        'Channel' { if ($Item.Exists) { Set-BaselineChannel -Name $Item.Name -State $Item } }
        'Firewall' { Set-BaselineFirewallProfile -Name $Item.Name -State $Item.State }
        'Sacl' {
            foreach ($t in @($Item.Targets)) {
                if (-not $t.Exists) { continue }
                # AD naming-context SACLs replicate. Only the persisted owner record's DC (which holds the pre-change baseline) restores them;
                # every DC restores its own SYSVOL SACL from its machine-local baseline.
                if ($Item.Provider -eq 'AD' -and -not $DirectorySaclOwner) {
                    throw "replicated AD SACL restore for '$($Item.Id)' requires this DC to be the recorded directory SACL owner; no AD security descriptor was changed"
                }
                Set-BaselineSddl -Provider $Item.Provider -Path $t.Path -Sddl ([string]$t.Sddl)
            }
        }
        'Service' {
            if ($Item.Exists) {
                $run = $null; if ($null -ne $Item.Running) { $run = [bool]$Item.Running }
                Set-BaselineService -Name $Item.Name -StartMode ([string]$Item.StartMode) -Running $run
            }
        }
        'Feature' {
            # Bidirectional: a feature that was NOT installed at capture and is installed now is removed; a feature that WAS
            # installed at capture and is absent now is reinstalled. Command results are checked; failures throw with the
            # prerequisite that is missing (source media, availability) instead of reporting success. No automatic restart.
            if ($Item.Exists) {
                $now = Get-BaselineFeature -Name $Item.Name
                if (-not $Item.Installed) {
                    if ($now.Installed) {
                        $r = Set-BaselineFeature -Name $Item.Name -Ensure Absent
                        if (-not $r.Success) { throw "feature $($Item.Name) could not be removed: $($r.Message)" }
                        return @{ RestartNeeded = [bool]$r.RestartNeeded; Note = "feature $($Item.Name) removed" }
                    }
                } elseif (-not $now.Installed) {
                    if (-not $now.Exists) {
                        throw ("feature $($Item.Name) was installed at capture but is not available on this host now (capture InstallState '$($Item.InstallState)'); " +
                            'reinstall needs a matching Windows image or capability source and cannot be done by this restore')
                    }
                    $r = $null
                    try { $r = Set-BaselineFeature -Name $Item.Name -Ensure Present -Source $FeatureSource }
                    catch {
                        throw ("feature $($Item.Name) could not be reinstalled: $($_.Exception.Message). Current InstallState '$($now.InstallState)'. " +
                            'If the payload was removed, rerun with -FeatureSource pointing to matching install media (for example <drive>:\sources\sxs) or a WIM source.')
                    }
                    if (-not $r.Success) { throw "feature $($Item.Name) reinstall reported failure: $($r.Message)" }
                    return @{ RestartNeeded = [bool]$r.RestartNeeded; Note = "feature $($Item.Name) reinstalled" }
                }
            }
        }
        'SmbAudit' {
            # Only properties captured with a value (supported build) are restored, one at a time, and only when they differ.
            if ($Item.Exists) {
                $now = Get-BaselineSmbConfig -Side $Item.Side -Properties @($Item.Properties)
                foreach ($p in @($Item.Properties)) {
                    $was = $Item.Values.$p
                    if ($null -eq $was) { continue }
                    if ($now.Values[$p] -ne [bool]$was) { Set-BaselineSmbConfig -Side $Item.Side -Property $p -Value ([bool]$was) }
                }
            }
        }
        'RoleSetting' {
            if ($Item.Exists) {
                foreach ($a in $Item.Attributes) {
                    $state = $Item.Values.$a
                    if ($state -is [string]) { Set-BaselineIisAttribute -Attribute $a -Value ([string]$state); continue }
                    Set-BaselineIisAttribute -Attribute $a -Value ([string]$state.Default)
                    foreach ($site in @($state.Sites)) { Set-BaselineIisAttribute -Attribute $a -Value ([string]$site.Value) -SiteName ([string]$site.Name) }
                }
            }
        }
        default { throw "Unknown baseline item kind '$($Item.Kind)'." }
    }
}

function Restore-AuditBaseline {
    <#
    Restores every captured item. The whole manifest is validated first; if it is incomplete, mismatched, corrupt or
    its ACL/owner is untrusted, NOTHING is changed and the function throws. Item failures do not stop the run; the
    result lists them. The baseline is kept after restore (restore is repeatable).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Spec, [string]$Root = (Get-AuditBaselineDefaultRoot), [string[]]$Kind,
        # Restore only these item ids (for example 'Feature:PowerShell-V2'); the whole manifest is still validated first.
        [string[]]$ItemId,
        # Install source for a feature that has to be reinstalled and whose payload is gone (Install-WindowsFeature -Source).
        [string]$FeatureSource
    )
    $v = Test-AuditBaseline -Root $Root -Spec $Spec
    if (-not $v.Valid) { throw ('Baseline refused, no changes made: ' + ($v.Errors -join '; ')) }
    $dir = Join-Path $Root $script:AuditBaselineFolder
    $m = Read-AuditBaseline -Root $Root
    $results = New-Object System.Collections.ArrayList
    # The replicated directory writer is the DC named in the persisted owner record (not whoever is PDC now), so a PDC
    # transfer after apply cannot move restore authority to a DC whose baseline is post-change.
    $directorySaclOwner = Test-IsDirectorySaclOwner
    foreach ($item in @($m.Items)) {
        if ($Kind -and $Kind -notcontains $item.Kind) { continue }
        if ($ItemId -and $ItemId -notcontains $item.Id) { continue }
        if (-not $PSCmdlet.ShouldProcess($item.Id, 'Restore captured state')) { continue }
        try {
            $out = @(Restore-AuditBaselineItem -Item $item -Dir $dir -FeatureSource $FeatureSource -DirectorySaclOwner:$directorySaclOwner)
            $restart = $false; $note = $null
            foreach ($o in $out) { if ($o -is [hashtable] -and $o.ContainsKey('RestartNeeded')) { $restart = [bool]$o.RestartNeeded; $note = $o.Note } }
            [void]$results.Add(@{ Id = $item.Id; Ok = $true; Error = $null; RestartNeeded = $restart; Note = $note })
        }
        catch { [void]$results.Add(@{ Id = $item.Id; Ok = $false; Error = $_.Exception.Message; RestartNeeded = $false; Note = $null }) }
    }
    $adResults = @($results | Where-Object { $_.Id -like 'Sacl:AD:*' })
    if ($directorySaclOwner -and $adResults.Count -gt 0 -and @($adResults | Where-Object { -not $_.Ok }).Count -eq 0) {
        # AD is back to the pre-change state, so the claim ends; a later apply claims again from a fresh baseline.
        try { Set-DirectorySaclOwnerRecord -Owner ([string]$env:COMPUTERNAME) -Clear }
        catch { [void]$results.Add(@{ Id = 'DirectorySaclOwnerRecord'; Ok = $false; Error = $_.Exception.Message; RestartNeeded = $false; Note = $null }) }
    }
    $failed = @($results | Where-Object { -not $_.Ok })
    $restartItems = @($results | Where-Object { $_.RestartNeeded })
    return @{ Restored = ($results.Count - $failed.Count); Failed = $failed.Count; RestartNeeded = ($restartItems.Count -gt 0); Results = @($results) }
}
