[CmdletBinding()]
param([switch]$Restore, [switch]$NoRun, [string]$StateRoot, [string]$ScriptDirectory)
$ErrorActionPreference = 'Stop'
$base = if ($ScriptDirectory) { $ScriptDirectory } else { $PSScriptRoot }
. (Join-Path $base 'AuditBaseline.ps1')
$specPath = Join-Path (Split-Path -Parent $base) 'AuditGpoSpec.psd1'
if (-not (Test-Path -LiteralPath $specPath -PathType Leaf)) { $specPath = Join-Path $base 'AuditGpoSpec.psd1' }
$spec = Import-PowerShellDataFile -LiteralPath $specPath
$script:AuditTargetSaclSpec = $spec
$script:AuditTargetSaclItemIds = @($spec.Baseline.SaclTargets | Where-Object { $_.Scope -eq 'All' } | ForEach-Object { "Sacl:$($_.Provider):$($_.Path)" })
$root = if ($StateRoot) { Join-Path $StateRoot 'Baseline' } else { Get-AuditBaselineDefaultRoot }
$logRoot = if ($StateRoot) { $StateRoot } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CCDC\AuditGpo' } else { Join-Path ([IO.Path]::GetTempPath()) 'CCDC-AuditGpo' }
$log = Join-Path $logRoot 'targeted-sacl.log'

function Write-AuditSaclLog {
    param([string]$Level, [string]$Message)
    $parent = Split-Path -Parent $log
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -Path $parent -ItemType Directory -Force | Out-Null }
    Add-Content -LiteralPath $log -Value ('{0} [{1}] {2}' -f [datetime]::UtcNow.ToString('o'), $Level, $Message)
}

function Get-AuditSaclTargets {
    $all = @(
        @{ Provider = 'FileSystem'; Path = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp') }
        @{ Provider = 'FileSystem'; Path = (Join-Path $env:SystemDrive 'Users\Default\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp') }
        @{ Provider = 'FileSystem'; Path = (Join-Path $env:SystemRoot 'System32\Tasks') }
        @{ Provider = 'FileSystem'; Path = (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') }
        @{ Provider = 'Registry'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' }
        @{ Provider = 'Registry'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' }
        @{ Provider = 'Registry'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Services' }
        @{ Provider = 'Registry'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' }
        @{ Provider = 'Registry'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' }
    )
    return @($all)
}

function Test-AuditSaclEquivalent {
    param($Rule, $Identity, $Rights, $Flags)
    if ($null -eq $Flags) { $Flags = [System.Security.AccessControl.InheritanceFlags]::None }
    if ($Rule.IdentityReference -ne $Identity -or (($Rule.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -eq 0)) { return $false }
    # InheritOnly rules are propagated to descendants but do not audit this object.
    # Treat missing PropagationFlags as None for simple stand-ins and older providers.
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    if ($null -ne $Rule.PSObject.Properties['PropagationFlags']) { $propagation = $Rule.PropagationFlags }
    # This rule must cover the target and all descendant levels. NoPropagateInherit
    # would stop the audit ACE after the immediate child.
    if (($propagation -band ([System.Security.AccessControl.PropagationFlags]::InheritOnly -bor [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit)) -ne 0) { return $false }
    if (($Rule.InheritanceFlags -band $Flags) -ne $Flags) { return $false }
    return (((Get-AuditRuleRights -Rule $Rule) -band [int64]$Rights) -eq [int64]$Rights)
}

function Get-AuditObjectAcl { param($Target) if ($Target.Provider -eq 'Registry') { return (Get-Acl -Path $Target.Path -Audit) }; return (Get-Acl -LiteralPath $Target.Path -Audit) }
function Save-AuditObjectAcl { param($Target, $Acl) if ($Target.Provider -eq 'Registry') { Set-Acl -Path $Target.Path -AclObject $Acl } else { Set-Acl -LiteralPath $Target.Path -AclObject $Acl } }
function Get-AuditObjectAuditRules { param($Acl) return @($Acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier])) }
function Add-AuditObjectAuditRule { param($Acl, $Rule) [void]$Acl.AddAuditRule($Rule) }
function New-AuditObjectIdentity { return (New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')) }
function New-AuditObjectRule {
    param($Provider, $Path, $Identity, $IsContainer)
    if ($Provider -eq 'Registry') {
        $rights = [System.Security.AccessControl.RegistryRights]'SetValue, CreateSubKey, Delete, ChangePermissions'
        # Service configuration is stored under child keys of Services. Audit the
        # container and propagate to child keys so writes/deletes there are covered.
        $flags = [System.Security.AccessControl.InheritanceFlags]::None
        if ($Path -match '\\SYSTEM\\CurrentControlSet\\Services\\?$') {
            $flags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
        }
        return New-Object System.Security.AccessControl.RegistryAuditRule($Identity, $rights, $flags, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AuditFlags]::Success)
    }
    $rights = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, CreateFiles, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, WriteAttributes'
    $flags = [System.Security.AccessControl.InheritanceFlags]::None
    if ($IsContainer) { $flags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' }
    return New-Object System.Security.AccessControl.FileSystemAuditRule($Identity, $rights, $flags, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AuditFlags]::Success)
}

function Set-AuditTargetSacl {
    param($Target)
    $provider = [string]$Target.Provider; $path = [string]$Target.Path
    if (-not (Test-Path -Path $path)) { Write-AuditSaclLog 'MISSING' "$provider target does not exist: $path"; return }
    $acl = Get-AuditObjectAcl -Target $Target
    $identity = New-AuditObjectIdentity
    $isContainer = $false
    if ($provider -eq 'FileSystem') { $isContainer = [bool](Get-Item -LiteralPath $path -Force).PSIsContainer }
    $rule = New-AuditObjectRule -Provider $provider -Path $path -Identity $identity -IsContainer $isContainer
    $rights = Get-AuditRuleRights -Rule $rule; $flags = $rule.InheritanceFlags
    $existing = @(Get-AuditObjectAuditRules -Acl $acl)
    foreach ($current in $existing) { if (Test-AuditSaclEquivalent -Rule $current -Identity $identity -Rights $rights -Flags $flags) { return } }
    Add-AuditObjectAuditRule -Acl $acl -Rule $rule
    Save-AuditObjectAcl -Target $Target -Acl $acl
    # Read back the audit section to catch access denied or provider failures before reporting success.
    $null = Get-BaselineSddl -Provider $provider -Path $path
    Write-AuditSaclLog 'SET' "Added success audit rule to $provider target: $path"
}

function Invoke-AuditTargetedSacl {
    try {
        if (-not $Restore) {
            $capture = Invoke-AuditBaselineCapture -Spec $script:AuditTargetSaclSpec -Root $root -CapturePoint StartupScript -PostGpo
            if ($capture.Status -notin @('Captured', 'Existing')) { throw "Baseline capture failed: $($capture.Errors -join '; ')" }
        }
        $validation = Test-AuditBaseline -Root $root -Spec $script:AuditTargetSaclSpec
        if (-not $validation.Valid) { throw "Baseline validation failed: $($validation.Errors -join '; ')" }
        $ids = @($script:AuditTargetSaclItemIds)
        $missing = @(Get-AuditBaselineMissingItem -Root $root -ItemId $ids)
        if ($missing.Count -gt 0) {
            Write-AuditSaclLog 'FAIL' "Baseline lacks required SACL coverage ($($missing -join ', ')); refusing mutation."
            return 1
        }
        if ($Restore) {
            $result = Restore-AuditBaseline -Spec $script:AuditTargetSaclSpec -Root $root -Kind Sacl -ItemId $ids
            if ($result.Failed -gt 0) { throw "SACL restore failed: $(($result.Results | Where-Object { -not $_.Ok } | ForEach-Object { $_.Id + ': ' + $_.Error }) -join '; ')" }
            Write-AuditSaclLog 'RESTORED' 'Restored captured audit SDDL for scoped SACL targets.'
            return 0
        }
        $failures = 0
        foreach ($target in (Get-AuditSaclTargets)) {
            try { Set-AuditTargetSacl -Target $target }
            catch { $failures++; Write-AuditSaclLog 'FAIL' "$($target.Provider) target $($target.Path): $($_.Exception.Message)" }
        }
        if ($failures -gt 0) { return 1 }
        return 0
    } catch {
        Write-AuditSaclLog 'FAIL' $_.Exception.Message
        Write-Error $_ -ErrorAction Continue
        return 1
    }
}

if (-not $NoRun) { exit (Invoke-AuditTargetedSacl) }
