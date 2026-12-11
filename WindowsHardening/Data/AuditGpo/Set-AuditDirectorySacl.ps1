[CmdletBinding()]
param([switch]$Restore, [switch]$NoRun, [string]$StateRoot, [string]$ScriptDirectory)
$ErrorActionPreference = 'Stop'
$base = if ($ScriptDirectory) { $ScriptDirectory } else { $PSScriptRoot }
. (Join-Path $base 'AuditBaseline.ps1')
$specPath = Join-Path (Split-Path -Parent $base) 'AuditGpoSpec.psd1'
if (-not (Test-Path -LiteralPath $specPath -PathType Leaf)) { $specPath = Join-Path $base 'AuditGpoSpec.psd1' }
$spec = Import-PowerShellDataFile -LiteralPath $specPath
$root = if ($StateRoot) { Join-Path $StateRoot 'Baseline' } else { Get-AuditBaselineDefaultRoot }
$logRoot = if ($StateRoot) { $StateRoot } elseif ($env:ProgramData) { Join-Path $env:ProgramData 'CCDC\AuditGpo' } else { Join-Path ([IO.Path]::GetTempPath()) 'CCDC-AuditGpo' }
$log = Join-Path $logRoot 'directory-sacl.log'
$script:DirectorySaclIds = @($spec.Baseline.SaclTargets | Where-Object { $_.Scope -eq 'DC' } | ForEach-Object { "Sacl:$($_.Provider):$($_.Path)" })

function Write-DirectorySaclLog {
    param([string]$Level, [string]$Message)
    $parent = Split-Path -Parent $log
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -Path $parent -ItemType Directory -Force | Out-Null }
    Add-Content -LiteralPath $log -Value ('{0} [{1}] {2}' -f [datetime]::UtcNow.ToString('o'), $Level, $Message)
}

function Get-DirectoryAuditTargets {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) { throw 'ActiveDirectory PowerShell module is required on a domain controller.' }
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $domainNc = [string]$domain.DistinguishedName
    if (-not $domainNc) { throw 'Could not resolve the domain naming context.' }
    $adminSdHolder = (Get-ADObject -Identity ("CN=AdminSDHolder,CN=System," + $domainNc) -Properties DistinguishedName -ErrorAction Stop).DistinguishedName
    $policies = Get-BaselineSysvolPolicies -DnsRoot ([string]$domain.DNSRoot)
    return @(
        @{ Provider = 'AD'; Path = $domainNc; Scope = 'DomainRoot'; Rights = 'CreateChild, DeleteChild, WriteDacl, WriteOwner, WriteProperty, Delete' },
        @{ Provider = 'AD'; Path = $adminSdHolder; Scope = 'AdminSDHolder'; Rights = 'WriteDacl, WriteOwner, WriteProperty, Delete' },
        @{ Provider = 'AD'; Path = ("CN=Policies,CN=System," + $domainNc); Scope = 'PoliciesContainer'; Rights = 'CreateChild, DeleteChild, WriteDacl, WriteOwner, WriteProperty, Delete' },
        @{ Provider = 'FileSystem'; Path = $policies; Scope = 'SysvolPolicies'; Rights = 'WriteData, AppendData, CreateFiles, CreateDirectories, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership, WriteAttributes' }
    )
}

function Test-DirectorySaclEquivalent {
    param($Rule, $Identity, $Rights, $Flags, $InheritanceType, [string]$Provider)
    if ([string]$Rule.IdentityReference -ne [string]$Identity) { return $false }
    if (($Rule.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -eq 0) { return $false }
    if (((Get-AuditRuleRights -Rule $Rule) -band [int64]$Rights) -ne [int64]$Rights) { return $false }
    if ($Provider -eq 'AD') {
        # Our rules apply to all properties/objects (empty ObjectType and InheritedObjectType). A rule scoped to one attribute
        # or one child class does not cover them, so it is not equivalent.
        $empty = [guid]::Empty
        foreach ($n in 'ObjectType', 'InheritedObjectType') {
            if ($Rule.PSObject.Properties[$n] -and [guid]$Rule.$n -ne $empty) { return $false }
        }
        return ([string]$Rule.InheritanceType -eq [string]$InheritanceType)
    }
    if (($Rule.InheritanceFlags -band $Flags) -ne $Flags) { return $false }
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    if ($Rule.PSObject.Properties['PropagationFlags']) { $prop = $Rule.PropagationFlags }
    return (($prop -band ([System.Security.AccessControl.PropagationFlags]::InheritOnly -bor [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit)) -eq 0)
}

function Test-IsDomainPdcEmulator {
    param($Domain)
    $pdc = ([string]$Domain.PDCEmulator).Split('.')[0]
    return ([string]$env:COMPUTERNAME -ieq $pdc)
}

function Add-DirectoryTargetAuditRule {
    param($Target)
    $path = [string]$Target.Path
    if (-not (Test-Path -LiteralPath $(if ($Target.Provider -eq 'AD') { "AD:\$path" } else { $path }))) {
        Write-DirectorySaclLog 'MISSING' "$($Target.Scope) target does not exist: $path"; return
    }
    if ($Target.Provider -eq 'AD') { $acl = Get-Acl -Path "AD:\$path" -Audit } else { $acl = Get-Acl -LiteralPath $path -Audit }
    $identity = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $rightsType = if ($Target.Provider -eq 'AD') { [System.DirectoryServices.ActiveDirectoryRights] } else { [System.Security.AccessControl.FileSystemRights] }
    $rights = [System.Enum]::Parse($rightsType, [string]$Target.Rights)
    $isContainer = $Target.Provider -eq 'AD' -or [bool](Get-Item -LiteralPath $path -Force).PSIsContainer
    $flags = [System.Security.AccessControl.InheritanceFlags]::None
    if ($Target.Scope -eq 'SysvolPolicies' -and $isContainer) { $flags = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' }
    $inheritanceType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
    if ($Target.Scope -eq 'PoliciesContainer') { $inheritanceType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All }
    if ($Target.Provider -eq 'AD') {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($identity, $rights, [System.Security.AccessControl.AuditFlags]::Success, $inheritanceType)
    } else {
        $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($identity, $rights, $flags, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AuditFlags]::Success)
    }
    foreach ($existing in @($acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if (Test-DirectorySaclEquivalent -Rule $existing -Identity $identity -Rights $rights -Flags $flags -InheritanceType $inheritanceType -Provider $Target.Provider) { return }
    }
    [void]$acl.AddAuditRule($rule)
    if ($Target.Provider -eq 'AD') { Set-Acl -Path "AD:\$path" -AclObject $acl } else { Set-Acl -LiteralPath $path -AclObject $acl }
    $null = Get-BaselineSddl -Provider $Target.Provider -Path $path
    Write-DirectorySaclLog 'SET' "Added $($Target.Scope) success audit rule: $path"
}

function Invoke-AuditDirectorySacl {
    # AD writer authority follows the persisted owner record (see Get-DirectorySaclOwnerRecord), never the current PDC role:
    #   Owner  : record names this host -> apply/restore AD rules (this host holds the pre-change AD baseline).
    #   Claim  : record Missing and this host is the PDC emulator -> write the record, then apply.
    #   Other  : record names another DC (also after a PDC transfer) -> AD skipped here; run on the recorded DC.
    #   Refuse : record Corrupt/Unavailable -> AD skipped, exit 1; a foreign value is never overwritten.
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -ErrorAction Stop
        $isPdc = Test-IsDomainPdcEmulator -Domain $domain
        $record = Get-DirectorySaclOwnerRecord
        $me = [string]$env:COMPUTERNAME
        $adMode = 'Other'
        if ($record.State -eq 'Valid' -and $me -ieq [string]$record.Owner) { $adMode = 'Owner' }
        elseif ($record.State -eq 'Missing' -and $isPdc -and -not $Restore) { $adMode = 'Claim' }
        elseif ($record.State -in @('Corrupt', 'Unavailable')) { $adMode = 'Refuse' }
        $adActive = $adMode -in @('Owner', 'Claim')
        $targets = @(Get-DirectoryAuditTargets)
        if (-not $Restore) {
            $capture = Invoke-AuditBaselineCapture -Spec $spec -Root $root -CapturePoint StartupScript -PostGpo -ExcludeAdSacl:($record.State -ne 'Missing')
            if ($capture.Status -notin @('Captured', 'Existing')) { throw "Baseline capture failed: $($capture.Errors -join '; ')" }
        }
        $validation = Test-AuditBaseline -Root $root -Spec $spec
        if (-not $validation.Valid) { throw "Baseline validation failed: $($validation.Errors -join '; ')" }
        # AD baseline items are required only where this host will write or restore AD; elsewhere they are meaningless.
        $requiredIds = @($script:DirectorySaclIds | Where-Object { $adActive -or $_ -notlike 'Sacl:AD:*' })
        $missing = @(Get-AuditBaselineMissingItem -Root $root -ItemId $requiredIds)
        if ($missing.Count) { Write-DirectorySaclLog 'FAIL' "Baseline lacks required directory/SYSVOL SACL coverage ($($missing -join ', ')); refusing mutation."; return 1 }
        if ($adMode -eq 'Refuse') { Write-DirectorySaclLog 'FAIL' "Directory SACL owner record is $($record.State) ($($record.Error)); AD SACL left unchanged." }
        elseif ($adMode -eq 'Other') { Write-DirectorySaclLog 'SKIP' "AD SACL is owned by '$($record.Owner)' (record state $($record.State)); run on that DC. SYSVOL Policies SACL is processed locally." }
        if ($Restore) {
            $restoreIds = @($script:DirectorySaclIds | Where-Object { $adActive -or $_ -notlike 'Sacl:AD:*' })
            $result = Restore-AuditBaseline -Spec $spec -Root $root -Kind Sacl -ItemId $restoreIds
            if ($result.Failed) { throw "SACL restore failed: $(($result.Results | Where-Object { -not $_.Ok } | ForEach-Object { $_.Id + ': ' + $_.Error }) -join '; ')" }
            if ($adMode -eq 'Refuse') { return 1 }; return 0
        }
        if ($adMode -eq 'Claim') {
            try { Set-DirectorySaclOwnerRecord -Owner $me; Write-DirectorySaclLog 'SET' "Recorded $me as directory SACL owner." }
            catch { Write-DirectorySaclLog 'FAIL' "Could not record directory SACL owner: $($_.Exception.Message)"; $adActive = $false; $adMode = 'Refuse' }
        }
        $failures = 0
        foreach ($target in $targets) {
            if ($target.Provider -eq 'AD' -and -not $adActive) { continue }
            try { Add-DirectoryTargetAuditRule -Target $target }
            catch { $failures++; Write-DirectorySaclLog 'FAIL' "$($target.Scope) target $($target.Path): $($_.Exception.Message)" }
        }
        if ($failures -or $adMode -eq 'Refuse') { return 1 }; return 0
    } catch { Write-DirectorySaclLog 'FAIL' $_.Exception.Message; Write-Error $_ -ErrorAction Continue; return 1 }
}

if (-not $NoRun) { exit (Invoke-AuditDirectorySacl) }
