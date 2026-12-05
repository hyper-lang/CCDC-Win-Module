#Requires -Version 5.1

<#
.SYNOPSIS
    Captures and validates pre-hardening recovery artifacts and inventories.
.NOTES
    A run is authorized for mutation only when its versioned manifest is durably
    written with Status=Ready after every required artifact has been validated.
    Partial runs are retained and remain Status=Preparing or Status=Failed.
#>

function Get-LocalGpoBackupRunPath {
    [CmdletBinding()]
    param([string]$LogPath, [object]$State = $null)

    $configuredRecoveryDirectory = [string]$script:ConfiguredRecoveryDirectory
    if (-not [string]::IsNullOrWhiteSpace($configuredRecoveryDirectory)) {
        $basePath = $configuredRecoveryDirectory
    } else {
        $basePath = $LogPath
        if ([string]::IsNullOrWhiteSpace($basePath)) {
            if ($State -and $State.Context -and $State.Context.LogPath) {
                $basePath = [string]$State.Context.LogPath
            } else {
                $basePath = 'C:\Windows\Logs\Hardening'
            }
        }
        $basePath = Join-Path $basePath 'LocalGpoBackups'
    }

    $runName = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [guid]::NewGuid().ToString('N')
    return Join-Path $basePath $runName
}

function Invoke-LocalGpoBackupNativeCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath,

        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList
    )

    try {
        $nativeOutput = @(& $ExecutablePath @ArgumentList 2>&1)
        $nativeExitCode = $LASTEXITCODE
    } catch {
        throw "Could not start backup command '$ExecutablePath': $($_.Exception.Message)"
    }

    $outputText = ''
    if ($nativeOutput.Count -gt 0) {
        $outputText = ($nativeOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
    }
    if ($null -eq $nativeExitCode) {
        throw "Backup command '$ExecutablePath' did not return a native process exit code."
    }
    if ([int]$nativeExitCode -ne 0) {
        throw "Backup command '$ExecutablePath' failed with exit code $nativeExitCode. Output: $outputText"
    }

    return [pscustomobject]@{
        ExitCode = [int]$nativeExitCode
        Output   = $outputText
    }
}

function Set-LocalGpoRecoveryDirectoryPermissions {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        # The supported runner is Windows-only. This permits isolated unit
        # tests to exercise preparation on other hosts without pretending that
        # Windows ACLs were applied there.
        return [pscustomobject]@{ Status = 'NotApplicableNonWindows'; Principals = @() }
    }

    $security = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $security.SetAccessRuleProtection($true, $false)
    foreach ($existingRule in @($security.Access)) {
        $security.RemoveAccessRuleSpecific($existingRule)
    }
    $fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $sidText
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $fullControl, $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $null = $security.AddAccessRule($rule)
    }

    Set-Acl -LiteralPath $Path -AclObject $security -ErrorAction Stop
    $verifiedAcl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $verifiedAcl.AreAccessRulesProtected) {
        throw "Recovery directory ACL inheritance could not be disabled for '$Path'."
    }

    $allowedSids = @('S-1-5-18', 'S-1-5-32-544')
    $verifiedPrincipals = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rule in $verifiedAcl.Access) {
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) {
            $identitySid = $null
            try {
                $identitySid = if ($rule.IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
                    $rule.IdentityReference.Value
                } else {
                    $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
                }
            } catch {
                throw "Recovery directory '$Path' has an unresolvable allowed principal '$($rule.IdentityReference.Value)'."
            }
            if ($identitySid -notin $allowedSids) {
                throw "Recovery directory '$Path' grants access to an unexpected principal '$($rule.IdentityReference.Value)'."
            }
            if (([System.Security.AccessControl.FileSystemRights]$rule.FileSystemRights -band $fullControl) -ne $fullControl) {
                throw "Recovery directory '$Path' does not grant Full Control to '$($rule.IdentityReference.Value)'."
            }
            if (-not $verifiedPrincipals.Contains($identitySid)) { $verifiedPrincipals.Add($identitySid) }
        }
    }
    foreach ($requiredSid in $allowedSids) {
        if (-not $verifiedPrincipals.Contains($requiredSid)) {
            throw "Recovery directory '$Path' does not grant access to required principal '$requiredSid'."
        }
    }

    return [pscustomobject]@{ Status = 'Protected'; Principals = $allowedSids }
}

function Get-LocalGpoRelativePath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $rootFullPath = [IO.Path]::GetFullPath($Root)
    $pathFullPath = [IO.Path]::GetFullPath($Path)
    $separator = [IO.Path]::DirectorySeparatorChar
    if (-not $rootFullPath.EndsWith([string]$separator)) { $rootFullPath += $separator }
    $rootUri = [Uri]::new($rootFullPath)
    $pathUri = [Uri]::new($pathFullPath)
    if (-not $rootUri.IsBaseOf($pathUri)) {
        throw "Recovery artifact '$pathFullPath' is outside run directory '$rootFullPath'."
    }
    $relative = [Uri]::UnescapeDataString($rootUri.MakeRelativeUri($pathUri).ToString())
    return $relative.Replace('/', [string]$separator)
}

function Sync-LocalGpoBackupFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    $stream = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
        $stream.Flush($true)
    } catch {
        throw "Could not durably flush recovery artifact '$Path': $($_.Exception.Message)"
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-LocalGpoBackupFileMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$BackupRoot
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Expected recovery artifact was not created: '$Path'."
    }
    Sync-LocalGpoBackupFile -Path $Path
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.Length -le 0) {
        throw "Recovery artifact is empty: '$Path'."
    }
    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
    return [pscustomobject]@{
        RelativePath = Get-LocalGpoRelativePath -Root $BackupRoot -Path $Path
        Length       = [long]$item.Length
        SHA256       = [string]$hash.Hash
        LastWriteUtc = $item.LastWriteTimeUtc.ToString('o')
    }
}

function Write-LocalGpoDurableText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [switch]$Replace
    )

    $encoding = New-Object System.Text.UTF8Encoding($false)
    $bytes = $encoding.GetBytes($Text)
    $stream = $null
    try {
        $mode = if ($Replace) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::CreateNew }
        $stream = [System.IO.File]::Open($Path, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } catch {
        throw "Could not durably write '$Path': $($_.Exception.Message)"
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Save-LocalGpoBackupManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ManifestPath
    )

    $Manifest.UpdatedAtUtc = [DateTime]::UtcNow.ToString('o')
    $json = ConvertTo-Json -InputObject $Manifest -Depth 12
    $temporaryPath = '{0}.{1}.tmp' -f $ManifestPath, [guid]::NewGuid().ToString('N')
    $previousPath = '{0}.{1}.previous' -f $ManifestPath, [guid]::NewGuid().ToString('N')
    try {
        Write-LocalGpoDurableText -Path $temporaryPath -Text ($json + [Environment]::NewLine)
        if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
            [System.IO.File]::Replace($temporaryPath, $ManifestPath, $previousPath)
        } else {
            [System.IO.File]::Move($temporaryPath, $ManifestPath)
        }
        Sync-LocalGpoBackupFile -Path $ManifestPath
        $null = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if (Test-Path -LiteralPath $previousPath -PathType Leaf) {
            Remove-Item -LiteralPath $previousPath -Force -ErrorAction Stop
        }
    } catch {
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        throw "Could not save the recovery manifest '$ManifestPath': $($_.Exception.Message)"
    }
}

function Add-LocalGpoManifestArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Kind,
        [Parameter(Mandatory = $true)][bool]$Required,
        [Parameter(Mandatory = $true)][string]$Status,
        [string]$Path,
        [string]$SourcePath,
        [string]$Reason,
        [long]$Length = 0,
        [string]$SHA256,
        [string]$LastWriteUtc
    )

    $relativePath = $null
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $relativePath = Get-LocalGpoRelativePath -Root $Manifest.BackupPath -Path $Path
    }
    $artifact = [pscustomobject]@{
        Name         = $Name
        Kind         = $Kind
        Required     = $Required
        Status       = $Status
        RelativePath = $relativePath
        SourcePath   = $SourcePath
        Reason       = $Reason
        Length       = $Length
        SHA256       = $SHA256
        LastWriteUtc = $LastWriteUtc
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    $Manifest.Artifacts = @($Manifest.Artifacts) + @($artifact)
    return $artifact
}

function Set-LocalGpoManifestArtifactStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Status,
        [string]$Path,
        [string]$Reason,
        [long]$Length = 0,
        [string]$SHA256,
        [string]$LastWriteUtc
    )

    $artifact = @($Manifest.Artifacts | Where-Object Name -eq $Name | Select-Object -Last 1)
    if ($artifact.Count -eq 0) {
        throw "Recovery manifest has no pending artifact record named '$Name'."
    }
    $artifact[0].Status = $Status
    $artifact[0].Reason = $Reason
    $artifact[0].Length = $Length
    $artifact[0].SHA256 = $SHA256
    $artifact[0].LastWriteUtc = $LastWriteUtc
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $artifact[0].RelativePath = Get-LocalGpoRelativePath -Root $Manifest.BackupPath -Path $Path
    } else {
        $artifact[0].RelativePath = $null
    }
}

function Assert-LocalGpoBackupFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description did not create the expected backup file '$Path'."
    }
    if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Length -le 0) {
        throw "$Description created an empty backup file at '$Path'."
    }
}

function Assert-LocalGpoBackupArtifactContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('LGPOXml', 'SecurityTemplate', 'AuditPolicyCsv', 'GptIni', 'RegistryPol', 'FirewallExport')][string]$Kind
    )

    Assert-LocalGpoBackupFile -Path $Path -Description $Kind
    switch ($Kind) {
        'LGPOXml' {
            try { [xml]$document = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop }
            catch { throw "LGPO Backup.xml is not valid XML at '$Path': $($_.Exception.Message)" }
            if ($null -eq $document.DocumentElement) { throw "LGPO Backup.xml has no root element at '$Path'." }
        }
        'SecurityTemplate' {
            $content = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
            if ($content -notmatch '(?im)^\s*\[Version\]\s*$') {
                throw "secedit /export output is not a valid security template: '$Path'."
            }
        }
        'AuditPolicyCsv' {
            $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
            if ($lines.Count -lt 2 -or $lines[0] -notmatch '(?i)(Machine Name|Policy Target|Subcategory)') {
                throw "auditpol /backup output is not a valid audit-policy CSV: '$Path'."
            }
            try { $null = $lines | ConvertFrom-Csv -ErrorAction Stop }
            catch { throw "auditpol /backup output could not be parsed as CSV at '$Path': $($_.Exception.Message)" }
        }
        'GptIni' {
            $content = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
            if ($content -notmatch '(?im)^\s*\[General\]\s*$') {
                throw "The copied gpt.ini is not valid local Group Policy metadata: '$Path'."
            }
        }
        'RegistryPol' {
            $stream = [System.IO.File]::OpenRead($Path)
            try {
                $header = New-Object byte[] 4
                $read = $stream.Read($header, 0, $header.Length)
            } finally { $stream.Dispose() }
            if ($read -ne 4 -or [Text.Encoding]::ASCII.GetString($header) -ne 'PReg') {
                throw "The copied Registry.pol file has an invalid PReg header: '$Path'."
            }
        }
        'FirewallExport' {
            # netsh's WFW format is binary and has no stable public parser.
            # A nonempty file plus a durable SHA-256 check is the available
            # validation before any firewall mutation.
        }
    }
}

function Get-LocalGpoMachineIdentity {
    [CmdletBinding()]
    param()

    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $machineGuid = $null
    try {
        $machineGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
    } catch {
        throw "Could not capture the machine GUID for the recovery manifest: $($_.Exception.Message)"
    }
    if ([string]::IsNullOrWhiteSpace($machineGuid)) {
        throw 'The machine GUID is empty; recovery artifacts cannot be associated with a machine.'
    }
    if ([string]::IsNullOrWhiteSpace([string]$computer.Name)) {
        throw 'The computer name is empty; recovery artifacts cannot be associated with a machine.'
    }

    return [pscustomobject]@{
        ComputerName  = [string]$computer.Name
        Domain        = [string]$computer.Domain
        PartOfDomain  = [bool]$computer.PartOfDomain
        DomainRole    = [int]$computer.DomainRole
        MachineGuid   = $machineGuid
        OSCaption     = [string]$operatingSystem.Caption
        OSVersion     = [string]$operatingSystem.Version
        OSBuildNumber = [string]$operatingSystem.BuildNumber
        Architecture  = [string]$operatingSystem.OSArchitecture
    }
}

# Process-local memo of validated predecessor candidates (see Get-LocalGpoOwnershipHistoryCandidate).
$script:LocalGpoValidatedCandidateCache = @{}

function Get-LocalGpoOwnershipHistoryHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Get-LocalGpoRecoveryScopeIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath)

    $fullBackupPath = [IO.Path]::GetFullPath($BackupPath)
    $scopePath = [IO.Path]::GetFullPath((Split-Path -Parent $fullBackupPath))
    $normalizedPath = $scopePath.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    if ([string]::IsNullOrWhiteSpace($normalizedPath)) { $normalizedPath = [IO.Path]::GetPathRoot($scopePath) }
    $pathIdentity = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { $normalizedPath.ToUpperInvariant() } else { $normalizedPath }
    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Path = $scopePath
        Identity = Get-LocalGpoOwnershipHistoryHash -Text ('LocalGpoRecoveryScope:' + $pathIdentity)
    }
}

function Test-LocalGpoOwnershipHistoryPathEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Left, [Parameter(Mandatory = $true)][string]$Right)

    $comparison = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    return [string]::Equals([IO.Path]::GetFullPath($Left), [IO.Path]::GetFullPath($Right), $comparison)
}

function Get-LocalGpoOwnershipHistoryRecordHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Record)

    $json = ConvertTo-Json -InputObject $Record -Depth 24 -Compress
    return Get-LocalGpoOwnershipHistoryHash -Text $json
}

function Get-LocalGpoOwnershipHistoryDocumentHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$History)

    $payload = [ordered]@{}
    foreach ($property in $History.PSObject.Properties) {
        if ($property.Name -cne 'SHA256') { $payload[$property.Name] = $property.Value }
    }
    $serialized = ConvertTo-Json -InputObject $payload -Depth 12 -Compress
    $normalized = ConvertFrom-Json -InputObject $serialized -ErrorAction Stop
    $json = ConvertTo-Json -InputObject $normalized -Depth 12 -Compress
    return Get-LocalGpoOwnershipHistoryHash -Text $json
}

function Get-LocalGpoLegacyOwnershipHistoryDocumentHash {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$History)

    $payload = [ordered]@{}
    foreach ($property in $History.PSObject.Properties) {
        if ($property.Name -cne 'SHA256') { $payload[$property.Name] = $property.Value }
    }
    $json = ConvertTo-Json -InputObject $payload -Depth 12 -Compress
    return Get-LocalGpoOwnershipHistoryHash -Text $json
}

function Get-LocalGpoOwnershipHistoryResourceIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$MutationIntent)

    $entry = $MutationIntent.Entry
    $type = [string]$entry.Type
    $identity = [string]$entry.Identity
    if ([string]::IsNullOrWhiteSpace($type) -or [string]::IsNullOrWhiteSpace($identity)) { return $null }
    if ($type -eq 'FirewallRule' -or $type -eq 'FirewallRpcTransformation') {
        $store = [string]$entry.Store
        $name = [string]$entry.ResourceName
        $instanceId = [string]$entry.ResourceInstanceId
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) {
            # Historical links identify individual rules by exact InstanceID.
            return $null
        }
        return ('{0}:{1}:InstanceID:{2}' -f $identity, $store, $instanceId)
    }
    if ($type -eq 'LocalGroupMembership') {
        $groupSid = [string]$MutationIntent.IntendedState.GroupSid
        $principalSid = [string]$MutationIntent.IntendedState.PrincipalSid
        if ($groupSid -notmatch '^S-1-\d+(?:-\d+){1,14}$' -or $principalSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') { return $null }
        return ('LocalGroupMembership:{0}:{1}' -f $groupSid, $principalSid)
    }
    return ('{0}:{1}' -f $type, $identity)
}

function Get-LocalGpoOwnershipHistoryResourceIdentities {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$MutationIntent)

    $entry = $MutationIntent.Entry
    $type = [string]$entry.Type
    $identity = [string]$entry.Identity
    if ([string]::IsNullOrWhiteSpace($type) -or [string]::IsNullOrWhiteSpace($identity)) { return @() }

    $resources = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $addResource = {
        param([string]$Value)
        if (-not [string]::IsNullOrWhiteSpace($Value) -and $seen.Add($Value)) { $resources.Add($Value) }
    }

    if ($type -in @('MachineRegistryPolValue', 'MachineRegistryValue')) {
        $path = [string]$MutationIntent.IntendedState.Path
        $name = [string]$MutationIntent.IntendedState.Name
        if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($name)) {
            if ($identity -match '^MachineRegistryPol:HKLM\\(.+)$') {
                $target = $Matches[1]
                $separator = $target.LastIndexOf([char]92)
                if ($separator -gt 0) { $path = 'HKLM:' + [char]92 + $target.Substring(0, $separator); $name = $target.Substring($separator + 1) }
            } elseif ($identity -match '^RegistryValue:HKLM:\\(.+):([^:]+)$') {
                $path = 'HKLM:' + [char]92 + $Matches[1]
                $name = $Matches[2]
            }
        }
        if ([string]::IsNullOrWhiteSpace($path) -or [string]::IsNullOrWhiteSpace($name)) { return @() }
        $normalizedPath = $path -replace '^HKLM:\\', ('HKLM' + [char]92)
        $normalizedPath = $normalizedPath -replace '/', [string][char]92
        $normalizedPath = $normalizedPath.TrimEnd([char]92)
        & $addResource ('RegistryValue:' + $normalizedPath + [char]92 + $name)
        return $resources.ToArray()
    }

    if ($type -in @('Service', 'DirectServiceConfiguration', 'SystemServicePolicy', 'WinRMService')) {
        $serviceName = [string]$MutationIntent.IntendedState.ServiceName
        if ([string]::IsNullOrWhiteSpace($serviceName) -and $identity -match '^(?:Service|SystemServicePolicy):(.+)$') { $serviceName = $Matches[1] }
        if ([string]::IsNullOrWhiteSpace($serviceName)) { return @() }
        & $addResource ('Service:' + $serviceName.ToUpperInvariant())
        return $resources.ToArray()
    }

    if ($type -eq 'FirewallRule' -or $type -eq 'FirewallRpcTransformation') {
        $store = [string]$entry.Store
        $name = [string]$entry.ResourceName
        $instanceId = [string]$entry.ResourceInstanceId
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name)) { return @() }
        if ($type -eq 'FirewallRpcTransformation' -and [string]::IsNullOrWhiteSpace($instanceId)) { return @() }
        if (-not [string]::IsNullOrWhiteSpace($instanceId)) {
            & $addResource ('FirewallRule:' + $store + ':' + $name + ':' + $instanceId)
        }
        & $addResource ('FirewallRuleCollection:' + $store + ':' + $name)
        if ($type -eq 'FirewallRpcTransformation') {
            foreach ($generatedName in @([string]$MutationIntent.IntendedState.RpcRuleName, [string]$MutationIntent.IntendedState.ResidualRuleName)) {
                if ([string]::IsNullOrWhiteSpace($generatedName)) { return @() }
                & $addResource ('FirewallRuleCollection:localhost:' + $generatedName)
            }
        }
        return $resources.ToArray()
    }

    if ($type -eq 'LocalGroupMembership') {
        $groupSid = [string]$MutationIntent.IntendedState.GroupSid
        $principalSid = [string]$MutationIntent.IntendedState.PrincipalSid
        if ($groupSid -notmatch '^S-1-\d+(?:-\d+){1,14}$' -or $principalSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') { return @() }
        & $addResource ('LocalGroupMembership:{0}:{1}' -f $groupSid.ToUpperInvariant(), $principalSid.ToUpperInvariant())
        return $resources.ToArray()
    }

    if ($type -eq 'NetworkAdapterBinding') {
        $adapterIdentity = [string]$MutationIntent.IntendedState.AdapterIdentity
        if ([string]::IsNullOrWhiteSpace($adapterIdentity)) { return @() }
        if (Get-Command ConvertTo-LocalGpoStableAdapterIdentity -CommandType Function -ErrorAction SilentlyContinue) {
            $adapterIdentity = ConvertTo-LocalGpoStableAdapterIdentity -Value $adapterIdentity
        }
        if ([string]::IsNullOrWhiteSpace($adapterIdentity)) { return @() }
        & $addResource ('NetworkAdapterBinding:' + $adapterIdentity.ToUpperInvariant() + ':MS_TCPIP6')
        return $resources.ToArray()
    }

    if ($type -eq 'Configuration' -and [string]$MutationIntent.IntendedState.Setting -eq 'NetBIOS') {
        $adapterIdentity = [string]$MutationIntent.IntendedState.AdapterIdentity
        if ([string]::IsNullOrWhiteSpace($adapterIdentity)) { return @() }
        if (Get-Command ConvertTo-LocalGpoStableAdapterIdentity -CommandType Function -ErrorAction SilentlyContinue) {
            $adapterIdentity = ConvertTo-LocalGpoStableAdapterIdentity -Value $adapterIdentity
        }
        if ([string]::IsNullOrWhiteSpace($adapterIdentity)) { return @() }
        & $addResource ('NetworkAdapterNetBIOS:' + $adapterIdentity.ToUpperInvariant() + ':TCPIPNETBIOSOPTIONS')
        return $resources.ToArray()
    }

    if ($type -eq 'FirewallProfile') {
        $store = [string]$entry.Store
        $name = [string]$entry.ResourceName
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name)) { return @() }
        & $addResource ('FirewallProfile:' + $store + ':' + $name)
        return $resources.ToArray()
    }

    & $addResource ($type + ':' + $identity)
    return $resources.ToArray()
}

function Add-LocalGpoOwnershipHistoryFirewallMappingResources {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ResourceIdentities,
        [Parameter(Mandatory = $true)]$Mapping
    )

    $resources = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($resource in @($ResourceIdentities)) { if (-not [string]::IsNullOrWhiteSpace([string]$resource) -and $seen.Add([string]$resource)) { $resources.Add([string]$resource) } }
    $store = [string]$Mapping.PolicyStore
    $name = [string]$Mapping.Name
    if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or
        [string]::IsNullOrWhiteSpace([string]$Mapping.OriginalInstanceID) -or [string]::IsNullOrWhiteSpace([string]$Mapping.RecreatedInstanceID)) {
        throw 'Validated firewall InstanceID mapping has an incomplete resource identity.'
    }
    foreach ($instanceId in @([string]$Mapping.OriginalInstanceID, [string]$Mapping.RecreatedInstanceID)) {
        $resource = 'FirewallRule:' + $store + ':' + $name + ':' + $instanceId
        if ($seen.Add($resource)) { $resources.Add($resource) }
    }
    $collection = 'FirewallRuleCollection:' + $store + ':' + $name
    if ($seen.Add($collection)) { $resources.Add($collection) }
    return $resources.ToArray()
}

function ConvertTo-LocalGpoOwnershipHistoryLifecycleStatus {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$ForwardEvent,
        [AllowNull()][string]$RecoveryEvent,
        [switch]$OpenMutation,
        [switch]$ActiveSession
    )

    if ($RecoveryEvent -eq 'RecoveryCompleted') { return 'Recovered' }
    if ($RecoveryEvent -eq 'RecoveryPartial') { return 'Partial' }
    if ($RecoveryEvent -in @('RecoveryUncertain', 'RecoveryIntent')) { return 'Interrupted' }
    if ($OpenMutation -or $ForwardEvent -eq 'MutationUncertain') { return 'Interrupted' }
    switch ($ForwardEvent) {
        'MutationCompleted' { return 'Completed' }
        'MutationPartial' { return 'Partial' }
        'MutationFailed' { return 'Failed' }
        default { return 'Interrupted' }
    }
}

function ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) {
        if ($Value.Offset -ne [TimeSpan]::Zero) { return $null }
        return $Value
    }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -ne [DateTimeKind]::Utc) { return $null }
        return [DateTimeOffset]$Value
    }
    $parsed = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed) -or $parsed.Offset -ne [TimeSpan]::Zero) { return $null }
    return $parsed
}

function Get-LocalGpoOwnershipHistoryRecoveryStates {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$OwnershipState
    )

    $states = @{}
    $diagnostics = New-Object 'System.Collections.Generic.List[object]'
    $firewallInstanceMappings = New-Object 'System.Collections.Generic.List[object]'
    $registryJournalPath = Join-Path ([string]$Manifest.BackupPath) 'registry-policy-recovery.jsonl'
    if (Test-Path -LiteralPath $registryJournalPath -PathType Leaf) {
        try {
            $recoveryState = Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $Manifest -OwnershipState $OwnershipState
            foreach ($mutationId in @($recoveryState.Entries.Keys)) {
                $entry = $recoveryState.Entries[$mutationId]
                $terminal = $entry.Terminal
                $event = if ($null -eq $terminal) { 'RecoveryIntent' } else { [string]$terminal.Event }
                $states[[string]$mutationId] = [pscustomobject]@{
                    Event = $event
                    Sequence = if ($null -eq $terminal) { [int]$entry.Intent.Sequence } else { [int]$terminal.Sequence }
                    AtUtc = if ($null -eq $terminal) { [string]$entry.Intent.AtUtc } else { [string]$terminal.AtUtc }
                    Source = 'registry-policy-recovery.jsonl'
                }
            }
        } catch {
            $diagnostics.Add([pscustomobject]@{ Code = 'InvalidRecoveryEvidence'; Message = "Registry-policy recovery evidence is invalid: $($_.Exception.Message)" })
        }
    }

    $aggregatePath = Join-Path ([string]$Manifest.BackupPath) 'owned-state-recovery.json'
    if (Test-Path -LiteralPath $aggregatePath -PathType Leaf) {
        try {
            $effects = @(Get-LocalGpoAggregateRecoveryEffects -OwnershipState $OwnershipState)
            $dependencies = Get-LocalGpoAggregateRecoveryDependencies -Effects $effects -Manifest $Manifest
            $progress = Read-LocalGpoAggregateRecoveryProgress -Manifest $Manifest -Effects $effects -Dependencies @($dependencies.Chains)
            if ($null -ne $progress) {
                foreach ($progressEffect in @($progress.Effects | Where-Object { [string]$_.Kind -eq 'Mutation' })) {
                    $mutationId = [string]$progressEffect.MutationId
                    if ([string]::IsNullOrWhiteSpace($mutationId)) { continue }
                    $event = switch ([string]$progressEffect.Status) {
                        { $_ -in @('Restored', 'AlreadyRestored') } { 'RecoveryCompleted'; break }
                        'Partial' { 'RecoveryPartial'; break }
                        'InProgress' { 'RecoveryIntent'; break }
                        'Failed' { 'RecoveryFailed'; break }
                        { $_ -in @('Uncertain', 'Unresolved', 'Conflict', 'Unsupported') } { 'RecoveryUncertain'; break }
                        default { $null }
                    }
                    if ($null -ne $event) {
                        $aggregateState = [pscustomobject]@{
                            Event = $event
                            Sequence = [int]$progress.Sequence
                            AtUtc = [string]$progressEffect.UpdatedAtUtc
                            Source = 'owned-state-recovery.json'
                        }
                        $currentState = if ($states.ContainsKey($mutationId)) { $states[$mutationId] } else { $null }
                        $aggregateAt = ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp -Value $aggregateState.AtUtc
                        $currentAt = if ($null -eq $currentState) { $null } else { ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp -Value $currentState.AtUtc }
                        if ($null -eq $currentState -or ($null -ne $aggregateAt -and ($null -eq $currentAt -or $aggregateAt -ge $currentAt))) {
                            $states[$mutationId] = $aggregateState
                        }
                    }
                }
                foreach ($mapping in @($progress.FirewallInstanceMappings)) { $firewallInstanceMappings.Add($mapping) }
            }
        } catch {
            $diagnostics.Add([pscustomobject]@{ Code = 'InvalidRecoveryEvidence'; Message = "Aggregate recovery evidence is invalid: $($_.Exception.Message)" })
        }
    }

    return [pscustomobject]@{
        States = $states
        Diagnostics = $diagnostics.ToArray()
        FirewallInstanceMappings = $firewallInstanceMappings.ToArray()
    }
}

function Copy-LocalGpoOwnershipHistoryCandidate {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Candidate)

    # Shallow copies of the candidate and each effect so callers that annotate their
    # result cannot alter the memoized copy.
    $copy = New-Object psobject
    foreach ($property in $Candidate.PSObject.Properties) {
        $value = $property.Value
        if ($property.Name -ceq 'Effects') {
            $clones = New-Object 'System.Collections.Generic.List[object]'
            foreach ($effect in @($value)) {
                $clone = New-Object psobject
                foreach ($effectProperty in $effect.PSObject.Properties) { Add-Member -InputObject $clone -NotePropertyName $effectProperty.Name -NotePropertyValue $effectProperty.Value }
                $clones.Add($clone)
            }
            $value = $clones.ToArray()
        }
        Add-Member -InputObject $copy -NotePropertyName $property.Name -NotePropertyValue $value
    }
    return $copy
}

function Get-LocalGpoOwnershipHistoryCandidate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$RecoveryScopePath,
        [Parameter(Mandatory = $true)]$ExpectedMachineIdentity
    )

    $fullManifestPath = [IO.Path]::GetFullPath($ManifestPath)
    $runPath = Split-Path -Parent $fullManifestPath
    $runRelativePath = $null
    try { $runRelativePath = Get-LocalGpoRelativePath -Root $RecoveryScopePath -Path $runPath }
    catch { throw "History candidate is outside the configured recovery scope: $($_.Exception.Message)" }
    if ([IO.Path]::GetFileName($runPath) -ne [string]$runRelativePath -or
        -not [string]::Equals([IO.Path]::GetFileName($fullManifestPath), 'run-manifest.json', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'History candidate is not a direct recovery-scope child with the expected manifest name.'
    }
    if (Get-Command Assert-LocalGpoRecoveryPathNoReparsePoint -CommandType Function -ErrorAction SilentlyContinue) {
        Assert-LocalGpoRecoveryPathNoReparsePoint -Path $fullManifestPath -Root $RecoveryScopePath
    }

    try { $manifest = Get-Content -LiteralPath $fullManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The history candidate manifest could not be parsed: $($_.Exception.Message)" }
    if ([string]$manifest.Status -in @('Preparing', 'Failed')) {
        return [pscustomobject]@{
            Status = 'Incomplete'
            RunRelativePath = [string]$runRelativePath
            Diagnostic = [pscustomobject]@{ Code = 'InterruptedPreparation'; RunRelativePath = [string]$runRelativePath; Message = "Preparation status '$($manifest.Status)' has no authorized ownership effects." }
            Run = $null
            Effects = @()
        }
    }
    if ([string]$manifest.Status -ne 'Ready') { throw "The history candidate has unsupported preparation status '$($manifest.Status)'." }
    # Process-local memo of fully validated siblings. Both hashes are recomputed from the
    # files on every call, so any edit to the manifest or journal misses the cache and
    # is revalidated in full. Never persisted; trust does not cross processes.
    $manifestSha256 = [string](Get-FileHash -LiteralPath $fullManifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $candidateCacheKey = $null
    if ($null -ne $manifest.PSObject.Properties['Ownership'] -and $null -ne $manifest.Ownership) {
        $journalPathForHash = $null
        try { $journalPathForHash = Get-LocalGpoOwnershipJournalPath -Manifest $manifest } catch { $journalPathForHash = $null }
        if ($null -ne $journalPathForHash -and (Test-Path -LiteralPath $journalPathForHash -PathType Leaf)) {
            $journalSha256 = [string](Get-FileHash -LiteralPath $journalPathForHash -Algorithm SHA256 -ErrorAction Stop).Hash
            $identityText = (@('ComputerName', 'Domain', 'PartOfDomain', 'DomainRole', 'MachineGuid', 'OSCaption', 'OSVersion', 'OSBuildNumber', 'Architecture' |
                ForEach-Object { [string]$ExpectedMachineIdentity.$_ }) -join '|').ToUpperInvariant()
            # Recovery evidence files change resolved lifecycle states, so they are part of the key.
            $evidenceHashes = foreach ($evidenceName in @('registry-policy-recovery.jsonl', 'owned-state-recovery.json')) {
                $evidencePath = Join-Path ([string]$manifest.BackupPath) $evidenceName
                if (Test-Path -LiteralPath $evidencePath -PathType Leaf) { [string](Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256 -ErrorAction Stop).Hash } else { 'absent' }
            }
            $candidateCacheKey = (@($fullManifestPath, [IO.Path]::GetFullPath($RecoveryScopePath), $identityText, $manifestSha256, $journalSha256) + @($evidenceHashes) -join '||')
            if ($null -eq $script:LocalGpoValidatedCandidateCache) { $script:LocalGpoValidatedCandidateCache = @{} }
            if ($script:LocalGpoValidatedCandidateCache.ContainsKey($candidateCacheKey)) {
                # Manifest/journal/evidence hashes matched, but artifacts are not in the key: re-hash them on every hit.
                Assert-LocalGpoBackupManifestArtifacts -Manifest $manifest
                return (Copy-LocalGpoOwnershipHistoryCandidate -Candidate $script:LocalGpoValidatedCandidateCache[$candidateCacheKey])
            }
        }
    }
    if ([string]$manifest.SchemaVersion -notin @('1.2.0', '1.3.0', '1.4.0', '1.5.0', '1.6.0')) {
        throw "The history candidate has unsupported manifest schema '$($manifest.SchemaVersion)'."
    }
    $startedAtUtc = ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp -Value $manifest.StartedAtUtc
    if ($null -eq $startedAtUtc) {
        throw 'The history candidate has an invalid UTC start time.'
    }
    if (-not [string]::Equals([IO.Path]::GetFullPath([string]$manifest.BackupPath), [IO.Path]::GetFullPath($runPath), [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$manifest.RunId, [IO.Path]::GetFileName($runPath), [StringComparison]::Ordinal)) {
        throw 'The history candidate manifest path or RunId does not match its recovery directory.'
    }
    $recordedScope = $null
    if ($null -ne $manifest.PSObject.Properties['RecoveryScope']) {
        $recordedScope = $manifest.RecoveryScope
        $expectedScope = Get-LocalGpoRecoveryScopeIdentity -BackupPath $runPath
        if ([string]$recordedScope.SchemaVersion -ne '1.0.0' -or
            -not (Test-LocalGpoOwnershipHistoryPathEqual -Left ([string]$recordedScope.Path) -Right $RecoveryScopePath) -or
            -not [string]::Equals([string]$recordedScope.Identity, [string]$expectedScope.Identity, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The history candidate recovery-scope identity is invalid or belongs to another directory.'
        }
    } elseif (-not (Test-LocalGpoOwnershipHistoryPathEqual -Left (Split-Path -Parent $runPath) -Right $RecoveryScopePath)) {
        throw 'A legacy history candidate is outside the inferred physical recovery scope.'
    }

    Assert-LocalGpoBackupManifestReady -Manifest $manifest -ManifestPath $fullManifestPath
    foreach ($propertyName in @('ComputerName', 'Domain', 'PartOfDomain', 'DomainRole', 'MachineGuid', 'OSCaption', 'OSVersion', 'OSBuildNumber', 'Architecture')) {
        if (-not [string]::Equals([string]$manifest.MachineIdentity.$propertyName, [string]$ExpectedMachineIdentity.$propertyName, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The history candidate belongs to a different machine ('$propertyName' mismatch)."
        }
    }

    if ($null -eq $manifest.Ownership) {
        return [pscustomobject]@{
            Status = 'Incomplete'
            RunRelativePath = [string]$runRelativePath
            Diagnostic = [pscustomobject]@{ Code = 'MissingOwnershipSession'; RunRelativePath = [string]$runRelativePath; Message = 'The ready backup has no ownership session or mutation journal.' }
            Run = $null
            Effects = @()
        }
    }
    if ([string]$manifest.Ownership.SchemaVersion -ne '2.0.0' -or
        [string]$manifest.Ownership.Status -notin @('Active', 'Closed', 'Uncertain') -or
        [string]$manifest.Ownership.JournalRelativePath -cne 'ownership-journal.jsonl') {
        throw 'The history candidate has invalid ownership-session metadata.'
    }
    $sourceSessionGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$manifest.Ownership.SessionId, [ref]$sourceSessionGuid)) {
        throw 'The history candidate has an invalid ownership-session identifier.'
    }
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    $recoveryStates = Get-LocalGpoOwnershipHistoryRecoveryStates -Manifest $manifest -OwnershipState $journalState
    $sourceManifestRelativePath = Join-Path ([string]$runRelativePath) 'run-manifest.json'
    $runLink = [pscustomobject]@{
        SourceRunRelativePath = [string]$runRelativePath
        SourceRunId = [string]$manifest.RunId
        SourceManifestRelativePath = $sourceManifestRelativePath
        SourceManifestSHA256 = $manifestSha256
        SourceSessionId = [string]$manifest.Ownership.SessionId
        SourceManifestSchemaVersion = [string]$manifest.SchemaVersion
        SourceOwnershipStatus = [string]$manifest.Ownership.Status
        SourceScopeBinding = if ($null -eq $recordedScope) { 'LegacyPhysicalScope' } else { 'RecordedScope' }
    }

    $journalRecords = @(Get-LocalGpoOwnershipJournalRecords -Manifest $manifest)
    # Per-call indexes replace per-mutation linear scans of the journal.
    $intentIndex = @{}
    $sequenceIndex = @{}
    foreach ($journalRecord in $journalRecords) {
        $recordMutationId = [string]$journalRecord.MutationId
        if ([string]$journalRecord.Event -eq 'MutationIntent') {
            if (-not $intentIndex.ContainsKey($recordMutationId)) { $intentIndex[$recordMutationId] = New-Object 'System.Collections.Generic.List[object]' }
            $intentIndex[$recordMutationId].Add($journalRecord)
        }
        $sequenceKey = [string]$journalRecord.Sequence + '|' + $recordMutationId
        if (-not $sequenceIndex.ContainsKey($sequenceKey)) { $sequenceIndex[$sequenceKey] = New-Object 'System.Collections.Generic.List[object]' }
        $sequenceIndex[$sequenceKey].Add($journalRecord)
    }
    $effects = New-Object 'System.Collections.Generic.List[object]'
    foreach ($mutationId in @($journalState.Mutations.Keys | Sort-Object { [int]$journalState.Mutations[$_].Intent.Sequence })) {
        $mutation = $journalState.Mutations[$mutationId]
        $intent = $mutation.Intent
        $terminal = $mutation.Terminal
        # Hashtable keys are case-insensitive; the -ceq filter keeps the original exact-case match.
        # @(if ...) keeps a single record an array; a bare if-assignment unrolls it and 5.1 has no .Count on a scalar PSCustomObject.
        $intentRecord = @(if ($intentIndex.ContainsKey([string]$mutationId)) { @($intentIndex[[string]$mutationId] | Where-Object { [string]$_.MutationId -ceq [string]$mutationId }) })
        if ($intentRecord.Count -ne 1) { throw "History candidate mutation '$mutationId' has no unique journal intent record." }
        $terminalRecord = @()
        if ($null -ne $terminal) {
            $terminalKey = [string]$terminal.Sequence + '|' + [string]$mutationId
            $terminalRecord = @(if ($sequenceIndex.ContainsKey($terminalKey)) { @($sequenceIndex[$terminalKey] | Where-Object { [string]$_.MutationId -ceq [string]$mutationId }) })
            if ($terminalRecord.Count -ne 1) { throw "History candidate mutation '$mutationId' has no unique journal outcome record." }
        }
        $resourceIdentities = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $intent)
        if ($resourceIdentities.Count -eq 0) { throw "History candidate mutation '$mutationId' has no stable canonical resource set." }
        $resourceIdentity = Get-LocalGpoOwnershipHistoryResourceIdentity -MutationIntent $intent
        if ([string]::IsNullOrWhiteSpace([string]$resourceIdentity)) { $resourceIdentity = [string]$resourceIdentities[0] }
        $effectId = 'Mutation:' + [string]$mutationId
        foreach ($mapping in @($recoveryStates.FirewallInstanceMappings | Where-Object { [string]$_.EffectId -ceq $effectId })) {
            $resourceIdentities = @(Add-LocalGpoOwnershipHistoryFirewallMappingResources -ResourceIdentities $resourceIdentities -Mapping $mapping)
        }
        $forwardEvent = if ($null -eq $terminal) { $null } else { [string]$terminal.Event }
        $recoveryState = if ($recoveryStates.States.ContainsKey([string]$mutationId)) { $recoveryStates.States[[string]$mutationId] } else { $null }
        $lifecycle = ConvertTo-LocalGpoOwnershipHistoryLifecycleStatus -ForwardEvent $forwardEvent `
            -RecoveryEvent $(if ($null -eq $recoveryState) { $null } else { [string]$recoveryState.Event }) `
            -OpenMutation:($null -eq $terminal) -ActiveSession:([string]$manifest.Ownership.Status -eq 'Active')
        $effects.Add([pscustomobject]@{
            SourceRunRelativePath = [string]$runRelativePath
            SourceRunId = [string]$manifest.RunId
            SourceManifestRelativePath = $sourceManifestRelativePath
            SourceSessionId = [string]$manifest.Ownership.SessionId
            MutationId = [string]$mutationId
            IntentSequence = [int]$intent.Sequence
            TerminalSequence = if ($null -eq $terminal) { $null } else { [int]$terminal.Sequence }
            EntryId = [string]$intent.Entry.EntryId
            ResourceIdentity = [string]$resourceIdentity
            ResourceIdentities = @($resourceIdentities)
            ForwardEvent = $forwardEvent
            IntentSHA256 = Get-LocalGpoOwnershipHistoryRecordHash -Record $intentRecord[0]
            TerminalSHA256 = if ($null -eq $terminal) { $null } else { Get-LocalGpoOwnershipHistoryRecordHash -Record $terminalRecord[0] }
            Intent = $intentRecord[0]
            Terminal = if ($null -eq $terminal) { $null } else { $terminalRecord[0] }
            ForwardStatus = if ($null -eq $terminal) { 'Interrupted' } else { ConvertTo-LocalGpoOwnershipHistoryLifecycleStatus -ForwardEvent ([string]$terminal.Event) }
            RecoveryStatus = if ($null -eq $recoveryState) { $null } else { [string]$recoveryState.Event }
            LifecycleStatus = $lifecycle
            RecoveryEvidence = $recoveryState
        })
    }
    $diagnostics = New-Object 'System.Collections.Generic.List[object]'
    if ([string]$manifest.Ownership.Status -eq 'Active') {
        $diagnostics.Add([pscustomobject]@{ Code = 'InterruptedSession'; RunRelativePath = [string]$runRelativePath; Message = 'The prior ownership session remains Active and may have ended before durable closure.' })
    }
    foreach ($diagnostic in @($recoveryStates.Diagnostics)) {
        $diagnostics.Add([pscustomobject]@{ Code = [string]$diagnostic.Code; RunRelativePath = [string]$runRelativePath; Message = [string]$diagnostic.Message })
    }
    $validatedCandidate = [pscustomobject]@{
        # Status reports whether machine, manifest, session, journal, and
        # resource identities validate. ResolutionStatus records uncertainty
        # such as a still-active session; consumers must inspect each effect's
        # LifecycleStatus and the diagnostics before treating an effect as live.
        Status = 'Validated'
        ResolutionStatus = if ($diagnostics.Count -gt 0) { 'Ambiguous' } else { 'Complete' }
        RunRelativePath = [string]$runRelativePath
        StartedAtUtc = $startedAtUtc.ToString('o')
        Diagnostic = $null
        Run = $runLink
        Effects = $effects.ToArray()
        FirewallInstanceMappings = $recoveryStates.FirewallInstanceMappings
        Diagnostics = $diagnostics.ToArray()
    }
    if ($null -ne $candidateCacheKey) { $script:LocalGpoValidatedCandidateCache[$candidateCacheKey] = (Copy-LocalGpoOwnershipHistoryCandidate -Candidate $validatedCandidate) }
    return $validatedCandidate
}

function New-LocalGpoOwnershipHistoryDocument {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ManifestPath
    )

    $resolvedManifestPath = [IO.Path]::GetFullPath($ManifestPath)
    $currentRunPath = [IO.Path]::GetFullPath([string]$Manifest.BackupPath)
    $expectedManifestPath = [IO.Path]::GetFullPath((Join-Path $currentRunPath 'run-manifest.json'))
    if (-not [string]::Equals($resolvedManifestPath, $expectedManifestPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The ownership-history capture manifest path does not match the current recovery run directory.'
    }
    if ($null -eq $Manifest.MachineIdentity -or [string]::IsNullOrWhiteSpace([string]$Manifest.MachineIdentity.MachineGuid)) {
        throw 'The current recovery manifest has no validated machine identity for ownership-history capture.'
    }
    $scope = Get-LocalGpoRecoveryScopeIdentity -BackupPath $currentRunPath
    if ($null -ne $Manifest.PSObject.Properties['RecoveryScope']) {
        $scopeMatches = Test-LocalGpoOwnershipHistoryPathEqual -Left ([string]$Manifest.RecoveryScope.Path) -Right ([string]$scope.Path)
        $identityMatches = [string]::Equals([string]$Manifest.RecoveryScope.Identity, [string]$scope.Identity, [StringComparison]::OrdinalIgnoreCase)
        if ([string]$Manifest.RecoveryScope.SchemaVersion -ne '1.0.0' -or -not $scopeMatches -or -not $identityMatches) {
            throw 'The current recovery manifest is bound to a different ownership-history scope.'
        }
    }
    $runs = New-Object 'System.Collections.Generic.List[object]'
    $effects = New-Object 'System.Collections.Generic.List[object]'
    $diagnostics = New-Object 'System.Collections.Generic.List[object]'
    $ambiguous = $false
    $incomplete = $false
    $scopePath = [string]$scope.Path
    foreach ($directory in @(Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $scopePath -Directory -Force -ErrorAction Stop | Sort-Object Name)) {
        if (Test-LocalGpoOwnershipHistoryPathEqual -Left $directory.FullName -Right $currentRunPath) { continue }
        $candidateManifestPath = Join-Path $directory.FullName 'run-manifest.json'
        if (-not (Test-Path -LiteralPath $candidateManifestPath -PathType Leaf)) {
            $incomplete = $true
            $diagnostics.Add([pscustomobject]@{ Code = 'MissingManifest'; RunRelativePath = [string]$directory.Name; Message = 'A recovery-scope directory has no run-manifest.json and cannot provide predecessor evidence.' })
            continue
        }
        try {
            $candidate = Get-LocalGpoOwnershipHistoryCandidate -ManifestPath $candidateManifestPath `
                -RecoveryScopePath $scopePath -ExpectedMachineIdentity $Manifest.MachineIdentity
            if ($candidate.Status -eq 'Incomplete') {
                $incomplete = $true
                $diagnostics.Add($candidate.Diagnostic)
                continue
            }
            $runs.Add($candidate.Run)
            foreach ($effect in @($candidate.Effects)) {
                $effects.Add([pscustomobject]@{
                    SourceRunRelativePath = [string]$effect.SourceRunRelativePath
                    SourceRunId = [string]$effect.SourceRunId
                    SourceManifestRelativePath = [string]$effect.SourceManifestRelativePath
                    SourceSessionId = [string]$effect.SourceSessionId
                    MutationId = [string]$effect.MutationId
                    IntentSequence = [int]$effect.IntentSequence
                    TerminalSequence = $effect.TerminalSequence
                    EntryId = [string]$effect.EntryId
                    ResourceIdentity = [string]$effect.ResourceIdentity
                    ForwardEvent = $effect.ForwardEvent
                    IntentSHA256 = [string]$effect.IntentSHA256
                    TerminalSHA256 = $effect.TerminalSHA256
                })
            }
            foreach ($diagnostic in @($candidate.Diagnostics)) {
                $ambiguous = $true
                $diagnostics.Add($diagnostic)
            }
        } catch {
            $ambiguous = $true
            $diagnostics.Add([pscustomobject]@{ Code = 'InvalidHistoryCandidate'; RunRelativePath = [string]$directory.Name; Message = $_.Exception.Message })
        }
    }
    $runKeys = @($runs | ForEach-Object { '{0}/{1}' -f $_.SourceRunId, $_.SourceSessionId })
    if (@($runKeys | Sort-Object -Unique).Count -ne $runKeys.Count) {
        $ambiguous = $true
        $diagnostics.Add([pscustomobject]@{ Code = 'DuplicateSessionIdentity'; RunRelativePath = ''; Message = 'More than one predecessor manifest claims the same run/session identity.' })
    }
    $status = if ($ambiguous) { 'Ambiguous' } elseif ($incomplete) { 'Incomplete' } elseif ($runs.Count -eq 0) { 'NoHistory' } else { 'Complete' }
    $history = [pscustomobject]@{
        SchemaVersion = '1.1.0'
        ScopeIdentity = [string]$scope.Identity
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Status = $status
        Runs = $runs.ToArray()
        Effects = $effects.ToArray()
        Diagnostics = $diagnostics.ToArray()
        SHA256 = $null
    }
    $history.SHA256 = Get-LocalGpoOwnershipHistoryDocumentHash -History $history
    return $history
}

function Get-LocalGpoValidatedOwnershipHistory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ManifestPath)

    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw "The recovery manifest is missing: '$ManifestPath'." }
    try { $manifest = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The recovery manifest could not be parsed: $($_.Exception.Message)" }
    if ($null -eq $manifest.PSObject.Properties['OwnershipHistory']) {
        return [pscustomobject]@{ Status = 'Missing'; Effects = @(); Diagnostics = @([pscustomobject]@{ Code = 'LegacyManifest'; Message = 'This manifest predates ownership-history links; no predecessor history is asserted.' }) }
    }

    $history = $manifest.OwnershipHistory
    $historySchemaVersion = [string]$history.SchemaVersion
    $computedHistoryHash = if ($historySchemaVersion -eq '1.0.0') {
        Get-LocalGpoLegacyOwnershipHistoryDocumentHash -History $history
    } else {
        Get-LocalGpoOwnershipHistoryDocumentHash -History $history
    }
    if ($historySchemaVersion -notin @('1.0.0', '1.1.0') -or
        [string]$history.Status -notin @('NoHistory', 'Complete', 'Incomplete', 'Ambiguous') -or
        [string]$history.ScopeIdentity -notmatch '^[0-9A-Fa-f]{64}$' -or
        [string]$history.SHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
        -not [string]::Equals([string]$history.SHA256, $computedHistoryHash, [StringComparison]::OrdinalIgnoreCase)) {
        throw ("The ownership-history link document failed schema or SHA-256 validation (schema='{0}', status='{1}', scope='{2}', declared SHA-256='{3}', computed SHA-256='{4}')." -f `
            $historySchemaVersion, [string]$history.Status, [string]$history.ScopeIdentity, [string]$history.SHA256, $computedHistoryHash)
    }
    $scope = Get-LocalGpoRecoveryScopeIdentity -BackupPath ([string]$manifest.BackupPath)
    if (-not (Test-LocalGpoOwnershipHistoryPathEqual -Left ([string]$manifest.BackupPath) -Right (Split-Path -Parent ([IO.Path]::GetFullPath($ManifestPath)))) -or
        -not [string]::Equals([string]$history.ScopeIdentity, [string]$scope.Identity, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The ownership-history links belong to a different recovery scope.'
    }

    $expectedRunProperties = @('SourceRunRelativePath', 'SourceRunId', 'SourceManifestRelativePath', 'SourceSessionId', 'SourceManifestSchemaVersion', 'SourceOwnershipStatus', 'SourceScopeBinding')
    if ($historySchemaVersion -eq '1.1.0') { $expectedRunProperties += 'SourceManifestSHA256' }
    $runMap = @{}
    $validatedDiagnostics = New-Object 'System.Collections.Generic.List[object]'
    $diagnosticKeys = @{}
    foreach ($diagnostic in @($history.Diagnostics)) {
        $diagnosticKey = '{0}|{1}|{2}' -f [string]$diagnostic.Code, [string]$diagnostic.RunRelativePath, [string]$diagnostic.Message
        if (-not $diagnosticKeys.ContainsKey($diagnosticKey)) {
            $diagnosticKeys[$diagnosticKey] = $true
            $validatedDiagnostics.Add($diagnostic)
        }
    }
    $resolvedHistoryStatus = [string]$history.Status
    foreach ($run in @($history.Runs)) {
        if ($null -eq $run -or ((@($run.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($expectedRunProperties | Sort-Object)) -join '|')) {
            throw 'The ownership-history document contains an invalid predecessor run link.'
        }
        $relative = [string]$run.SourceRunRelativePath
        if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or
            [string]$run.SourceManifestRelativePath -cne (Join-Path $relative 'run-manifest.json') -or
            [string]$run.SourceRunId -cne [IO.Path]::GetFileName($relative) -or
            [string]$run.SourceOwnershipStatus -notin @('Active', 'Closed', 'Uncertain') -or
            [string]$run.SourceScopeBinding -notin @('RecordedScope', 'LegacyPhysicalScope') -or
            ($historySchemaVersion -eq '1.1.0' -and [string]$run.SourceManifestSHA256 -notmatch '^[0-9A-Fa-f]{64}$')) {
            throw 'The ownership-history document contains an out-of-scope or malformed predecessor run identity.'
        }
        $sessionGuid = [guid]::Empty
        if (-not [guid]::TryParse([string]$run.SourceSessionId, [ref]$sessionGuid)) { throw 'The ownership-history document contains an invalid predecessor session identifier.' }
        $runKey = '{0}/{1}' -f [string]$run.SourceRunId, [string]$run.SourceSessionId
        if ($runMap.ContainsKey($runKey)) { throw 'The ownership-history document repeats a predecessor run/session link.' }
        $sourceManifestPath = Join-Path $scope.Path ([string]$run.SourceManifestRelativePath)
        $candidate = Get-LocalGpoOwnershipHistoryCandidate -ManifestPath $sourceManifestPath `
            -RecoveryScopePath ([string]$scope.Path) -ExpectedMachineIdentity $manifest.MachineIdentity
        if ($candidate.Status -ne 'Validated' -or
            [string]$candidate.Run.SourceRunId -cne [string]$run.SourceRunId -or
            [string]$candidate.Run.SourceSessionId -cne [string]$run.SourceSessionId -or
            [string]$candidate.Run.SourceManifestSchemaVersion -cne [string]$run.SourceManifestSchemaVersion -or
            [string]$candidate.Run.SourceOwnershipStatus -cne [string]$run.SourceOwnershipStatus -or
            [string]$candidate.Run.SourceScopeBinding -cne [string]$run.SourceScopeBinding -or
            ($historySchemaVersion -eq '1.1.0' -and
                -not [string]::Equals([string]$candidate.Run.SourceManifestSHA256, [string]$run.SourceManifestSHA256, [StringComparison]::OrdinalIgnoreCase))) {
            throw "Predecessor run link '$runKey' no longer matches its validated manifest and journal identities."
        }
        if ([string]$candidate.ResolutionStatus -eq 'Ambiguous') {
            $resolvedHistoryStatus = 'Ambiguous'
            foreach ($diagnostic in @($candidate.Diagnostics)) {
                $diagnosticKey = '{0}|{1}|{2}' -f [string]$diagnostic.Code, [string]$diagnostic.RunRelativePath, [string]$diagnostic.Message
                if (-not $diagnosticKeys.ContainsKey($diagnosticKey)) {
                    $diagnosticKeys[$diagnosticKey] = $true
                    $validatedDiagnostics.Add([pscustomobject]@{
                        Code = [string]$diagnostic.Code
                        RunRelativePath = [string]$diagnostic.RunRelativePath
                        Message = [string]$diagnostic.Message
                    })
                }
            }
        }
        $runMap[$runKey] = $candidate
    }

    $runCount = @($history.Runs).Count
    $diagnosticCount = @($history.Diagnostics).Count
    switch ([string]$history.Status) {
        'NoHistory' {
            if ($runCount -ne 0 -or @($history.Effects).Count -ne 0 -or $diagnosticCount -ne 0) {
                throw 'The ownership-history document claims NoHistory while containing links or diagnostics.'
            }
        }
        'Complete' {
            if ($runCount -eq 0 -or $diagnosticCount -ne 0) {
                throw 'The ownership-history document claims Complete without validated predecessor runs or with unresolved diagnostics.'
            }
        }
        { $_ -in @('Incomplete', 'Ambiguous') } {
            if ($diagnosticCount -eq 0) { throw "The ownership-history document claims $($history.Status) without a diagnostic explaining the limitation." }
        }
    }

    $effectProperties = @('SourceRunRelativePath', 'SourceRunId', 'SourceManifestRelativePath', 'SourceSessionId', 'MutationId', 'IntentSequence', 'TerminalSequence', 'EntryId', 'ResourceIdentity', 'ForwardEvent', 'IntentSHA256', 'TerminalSHA256')
    $seenEffects = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $validatedEffects = New-Object 'System.Collections.Generic.List[object]'
    foreach ($link in @($history.Effects)) {
        if ($null -eq $link -or ((@($link.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($effectProperties | Sort-Object)) -join '|')) {
            throw 'The ownership-history document contains an invalid predecessor effect link.'
        }
        $runKey = '{0}/{1}' -f [string]$link.SourceRunId, [string]$link.SourceSessionId
        if (-not $runMap.ContainsKey($runKey) -or
            [string]$link.SourceRunRelativePath -cne [string]$runMap[$runKey].RunRelativePath -or
            [string]$link.SourceManifestRelativePath -cne [string]$runMap[$runKey].Run.SourceManifestRelativePath -or
            [string]$link.IntentSHA256 -notmatch '^[0-9A-Fa-f]{64}$' -or
            ($null -ne $link.TerminalSHA256 -and [string]$link.TerminalSHA256 -notmatch '^[0-9A-Fa-f]{64}$')) {
            throw 'The ownership-history effect link is not bound to a validated predecessor session.'
        }
        $effectKey = '{0}/{1}/{2}' -f $runKey, [string]$link.MutationId, [string]$link.IntentSequence
        if (-not $seenEffects.Add($effectKey)) { throw 'The ownership-history document repeats a predecessor mutation link.' }
        $sourceEffects = @($runMap[$runKey].Effects | Where-Object {
            [string]$_.MutationId -ceq [string]$link.MutationId -and [int]$_.IntentSequence -eq [int]$link.IntentSequence
        })
        if ($sourceEffects.Count -ne 1) { throw "Predecessor effect '$effectKey' no longer exists in its validated journal." }
        $sourceEffect = $sourceEffects[0]
        foreach ($propertyName in @('SourceRunId', 'SourceRunRelativePath', 'SourceManifestRelativePath', 'SourceSessionId', 'EntryId', 'ResourceIdentity', 'ForwardEvent', 'IntentSHA256', 'TerminalSHA256')) {
            if ([string]$link.$propertyName -cne [string]$sourceEffect.$propertyName) {
                throw "Predecessor effect '$effectKey' has a tampered '$propertyName' ownership-history link."
            }
        }
        $linkTerminalSequence = if ($null -eq $link.TerminalSequence) { $null } else { [int]$link.TerminalSequence }
        if ($linkTerminalSequence -ne $sourceEffect.TerminalSequence) { throw "Predecessor effect '$effectKey' has a tampered terminal sequence link." }
        $validatedEffects.Add($sourceEffect)
    }
    if (@($validatedDiagnostics | Where-Object { $null -eq $_.Code -or $null -eq $_.Message }).Count -gt 0) {
        throw 'The ownership-history document has a malformed diagnostic record.'
    }
    return [pscustomobject]@{
        Status = $resolvedHistoryStatus
        ScopeIdentity = [string]$history.ScopeIdentity
        Effects = $validatedEffects.ToArray()
        Runs = @($history.Runs)
        Diagnostics = $validatedDiagnostics.ToArray()
    }
}

function Get-LocalGpoRecoveryOrderingAssessment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$OwnershipState,
        [AllowEmptyCollection()][string[]]$CurrentMutationIds
    )

    $currentManifestPath = [IO.Path]::GetFullPath($ManifestPath)
    $currentRunPath = [IO.Path]::GetFullPath([string]$Manifest.BackupPath)
    $currentStart = ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp -Value $Manifest.StartedAtUtc
    if ($null -eq $currentStart) {
        throw 'Recovery ordering cannot be established because the selected run has no valid UTC start time.'
    }
    $scope = Get-LocalGpoRecoveryScopeIdentity -BackupPath $currentRunPath
    $capturedHistory = Get-LocalGpoValidatedOwnershipHistory -ManifestPath $currentManifestPath
    $hasCapturedHistory = $null -ne $Manifest.PSObject.Properties['OwnershipHistory']
    $knownPredecessors = @{}
    foreach ($run in @($capturedHistory.Runs)) {
        $knownPredecessors[[string]$run.SourceRunId] = [string]$run.SourceSessionId
    }
    $capturedDiagnosticPaths = @{}
    foreach ($diagnostic in @($capturedHistory.Diagnostics)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$diagnostic.RunRelativePath)) {
            $capturedDiagnosticPaths[[string]$diagnostic.RunRelativePath] = $true
        }
    }

    $selectedIds = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    if ($PSBoundParameters.ContainsKey('CurrentMutationIds')) {
        foreach ($mutationId in @($CurrentMutationIds)) {
            if ([string]::IsNullOrWhiteSpace([string]$mutationId) -or -not $selectedIds.Add([string]$mutationId)) {
                throw 'Recovery ordering received an empty or duplicate current mutation identifier.'
            }
        }
    } else {
        foreach ($mutationId in @($OwnershipState.Mutations.Keys)) { $null = $selectedIds.Add([string]$mutationId) }
    }

    $targetResources = @{}
    $targetEntries = @{}
    $blockers = @{}
    $unresolvedReasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($mutationId in @($selectedIds)) {
        if (-not $OwnershipState.Mutations.ContainsKey([string]$mutationId)) { throw "Recovery ordering references unknown current mutation '$mutationId'." }
        $mutation = $OwnershipState.Mutations[[string]$mutationId]
        $terminal = $mutation.Terminal
        if ($null -ne $terminal -and [string]$terminal.Event -eq 'MutationFailed') { continue }
        $targetEntries[[string]$mutationId] = [string]$mutation.Intent.Entry.EntryId
        $resourceIds = @(Get-LocalGpoOwnershipHistoryResourceIdentities -MutationIntent $mutation.Intent)
        if ($resourceIds.Count -eq 0) {
            $unresolvedReasons.Add("Current mutation '$mutationId' has no canonical resource set.")
            continue
        }
        $resourceSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($resourceId in $resourceIds) { $null = $resourceSet.Add([string]$resourceId) }
        $targetResources[[string]$mutationId] = $resourceSet
    }

    $directoryItems = @(Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath ([string]$scope.Path) -Directory -Force -ErrorAction Stop | Sort-Object Name)
    foreach ($directory in $directoryItems) {
        if (Test-LocalGpoOwnershipHistoryPathEqual -Left $directory.FullName -Right $currentRunPath) { continue }
        try { Assert-LocalGpoRecoveryPathNoReparsePoint -Path $directory.FullName -Root ([string]$scope.Path) }
        catch {
            $unresolvedReasons.Add("Recovery-scope directory '$($directory.Name)' could not be safely validated: $($_.Exception.Message)")
            continue
        }
        $candidateManifestPath = Join-Path $directory.FullName 'run-manifest.json'
        if (-not (Test-Path -LiteralPath $candidateManifestPath -PathType Leaf)) {
            if ($capturedDiagnosticPaths.ContainsKey([string]$directory.Name)) { continue }
            $unresolvedReasons.Add("Recovery-scope directory '$($directory.Name)' has no manifest and its owned resources cannot be established.")
            continue
        }

        $candidateManifest = $null
        try { $candidateManifest = Get-Content -LiteralPath $candidateManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
        catch {
            $unresolvedReasons.Add("Recovery-scope run '$($directory.Name)' has an unreadable manifest: $($_.Exception.Message)")
            continue
        }
        $candidateStart = ConvertTo-LocalGpoOwnershipHistoryUtcTimestamp -Value $candidateManifest.StartedAtUtc
        $candidateStartValid = $null -ne $candidateStart
        $candidateIsKnownPredecessor = $knownPredecessors.ContainsKey([string]$directory.Name)
        $candidateMayBeLater = if ($candidateIsKnownPredecessor) { $false }
            elseif ($hasCapturedHistory) { $true }
            elseif ($candidateStartValid) { $candidateStart -ge $currentStart }
            else { $true }

        if ([string]$candidateManifest.Status -eq 'Failed') {
            if ($candidateMayBeLater -and $null -ne $candidateManifest.PSObject.Properties['Ownership']) {
                $unresolvedReasons.Add("Later recovery-scope run '$($directory.Name)' carries ownership metadata but is marked failed, so its effects cannot be safely excluded.")
            }
            continue
        }
        if ([string]$candidateManifest.Status -eq 'Preparing') {
            if ($candidateMayBeLater) { $unresolvedReasons.Add("Recovery-scope run '$($directory.Name)' is still preparing and has no stable ownership boundary.") }
            continue
        }

        $candidate = $null
        try {
            $candidate = Get-LocalGpoOwnershipHistoryCandidate -ManifestPath $candidateManifestPath `
                -RecoveryScopePath ([string]$scope.Path) -ExpectedMachineIdentity $Manifest.MachineIdentity
        } catch {
            if ($candidateMayBeLater) {
                $unresolvedReasons.Add("Later recovery-scope run '$($directory.Name)' failed ownership validation: $($_.Exception.Message)")
            }
            continue
        }
        if (-not $candidateMayBeLater) { continue }
        if ($candidate.Status -ne 'Validated') {
            $unresolvedReasons.Add("Later recovery-scope run '$($directory.Name)' has no validated ownership journal.")
            continue
        }
        if ([string]$candidate.Run.SourceOwnershipStatus -eq 'Active') {
            $unresolvedReasons.Add("Later recovery-scope run '$($directory.Name)' has an active ownership session that may still add effects.")
        }

        foreach ($laterEffect in @($candidate.Effects)) {
            if ([string]$laterEffect.LifecycleStatus -in @('Recovered', 'Failed')) { continue }
            $laterResources = @($laterEffect.ResourceIdentities)
            if ($laterResources.Count -eq 0) {
                $unresolvedReasons.Add("Later run '$($directory.Name)' mutation '$($laterEffect.MutationId)' has no canonical resource set.")
                continue
            }
            $resourceIntersection = New-Object 'System.Collections.Generic.List[string]'
            foreach ($targetMutationId in @($targetResources.Keys)) {
                foreach ($laterResource in $laterResources) {
                    if ($targetResources[$targetMutationId].Contains([string]$laterResource)) {
                        $resourceIntersection.Add([string]$laterResource)
                    }
                }
                if ($resourceIntersection.Count -gt 0) {
                    if (-not $blockers.ContainsKey([string]$targetMutationId)) { $blockers[[string]$targetMutationId] = New-Object 'System.Collections.Generic.List[object]' }
                    foreach ($resourceIdentity in @($resourceIntersection.ToArray() | Sort-Object -Unique)) {
                        $blockers[[string]$targetMutationId].Add([pscustomobject]@{
                            CurrentMutationId = [string]$targetMutationId
                            CurrentEntryId = [string]$targetEntries[$targetMutationId]
                            LaterRunId = [string]$candidate.Run.SourceRunId
                            LaterSessionId = [string]$candidate.Run.SourceSessionId
                            LaterMutationId = [string]$laterEffect.MutationId
                            LaterEntryId = [string]$laterEffect.EntryId
                            LaterLifecycleStatus = [string]$laterEffect.LifecycleStatus
                            ResourceIdentity = [string]$resourceIdentity
                        })
                    }
                    $resourceIntersection.Clear()
                }
            }
        }
    }

    $unresolved = $unresolvedReasons.Count -gt 0
    if ($unresolved) {
        foreach ($mutationId in @($targetEntries.Keys)) {
            if (-not $blockers.ContainsKey([string]$mutationId)) { $blockers[[string]$mutationId] = New-Object 'System.Collections.Generic.List[object]' }
            foreach ($reason in $unresolvedReasons) {
                $blockers[[string]$mutationId].Add([pscustomobject]@{
                    CurrentMutationId = [string]$mutationId; CurrentEntryId = [string]$targetEntries[$mutationId]
                    LaterRunId = ''; LaterSessionId = ''; LaterMutationId = ''; LaterEntryId = ''
                    LaterLifecycleStatus = 'Unresolved'; ResourceIdentity = ''; Reason = [string]$reason
                })
            }
        }
    }
    return [pscustomobject]@{
        Status = if ($unresolved) { 'Unresolved' } elseif ($blockers.Count -gt 0) { 'Blocked' } else { 'Clear' }
        Unresolved = $unresolved
        UnresolvedReasons = $unresolvedReasons.ToArray()
        Blockers = $blockers
        CurrentHistoryStatus = [string]$capturedHistory.Status
        ScopeIdentity = [string]$scope.Identity
    }
}

function Get-LocalGpoPolicyInventory {
    [CmdletBinding()]
    param([bool]$FirewallChangesSelected)

    $executionPolicies = @(Get-ExecutionPolicy -List -ErrorAction Stop | Select-Object Scope, ExecutionPolicy)
    if ($executionPolicies.Count -eq 0) {
        throw 'Get-ExecutionPolicy -List returned no scopes.'
    }
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        ExecutionPolicyScopes = $executionPolicies
        FirewallChangesSelected = $FirewallChangesSelected
    }
}

function Get-LocalGpoRegistryValueState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $match = [regex]::Match($Path, '^(HKLM|HKCU):\\(.*)$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $match.Success) { throw "Unsupported registry path for inventory: '$Path'." }
    $hive = if ($match.Groups[1].Value -ieq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    $subKeyPath = $match.Groups[2].Value -replace '\\', '\'
    $key = $null
    try {
        $key = $hive.OpenSubKey($subKeyPath, $false)
        if ($null -eq $key) {
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        $valueNames = @($key.GetValueNames())
        if ($Name -notin $valueNames) {
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        return [pscustomobject]@{
            Path       = $Path
            Name       = $Name
            KeyPresent = $true
            Present    = $true
            Type       = [string]$key.GetValueKind($Name)
            Value      = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            Status     = 'Captured'
        }
    } finally {
        if ($null -ne $key) { $key.Dispose() }
    }
}

function Get-LocalGpoRegistryInventory {
    [CmdletBinding()]
    param()

    $targets = @(
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB1' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'EnableSecuritySignature' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'; Name = 'ExecutionPolicy' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication' }
    )
    $policyPathTargets = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; Channel = 'RDP' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication'; Channel = 'RDP' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig'; Channel = 'WinRM' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv4Filter'; Channel = 'WinRM' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv6Filter'; Channel = 'WinRM' }
    )
    $values = New-Object 'System.Collections.Generic.List[object]'
    foreach ($target in $targets) {
        $values.Add((Get-LocalGpoRegistryValueState -Path $target.Path -Name $target.Name))
    }
    $policyPathValues = New-Object 'System.Collections.Generic.List[object]'
    foreach ($target in $policyPathTargets) {
        $value = Get-LocalGpoRegistryValueState -Path $target.Path -Name $target.Name
        $policyPathValues.Add([pscustomobject]@{
            Channel = $target.Channel
            Path = $value.Path
            Name = $value.Name
            KeyPresent = $value.KeyPresent
            Present = $value.Present
            Type = $value.Type
            Value = $value.Value
            Status = $value.Status
        })
    }
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Values = $values.ToArray()
        PolicyPathValues = $policyPathValues.ToArray()
    }
}

function ConvertTo-LocalGpoChannelSelections {
    [CmdletBinding()]
    param($ChannelSelections = @{})

    $normalized = [ordered]@{ RDP = 'Unresolved'; WinRM = 'Unresolved' }
    foreach ($channel in @('RDP', 'WinRM')) {
        $hasSelection = $false
        $selectionValue = $null
        if ($null -ne $ChannelSelections -and $ChannelSelections -is [System.Collections.IDictionary]) {
            $hasSelection = $ChannelSelections.Contains($channel)
            if ($hasSelection) { $selectionValue = $ChannelSelections[$channel] }
        } elseif ($null -ne $ChannelSelections -and $null -ne $ChannelSelections.PSObject.Properties[$channel]) {
            $hasSelection = $true
            $selectionValue = $ChannelSelections.$channel
        }
        if ($hasSelection) {
            $selection = [string]$selectionValue
            if ($selection -notin @('Unresolved', 'Preserved', 'TeardownSelected')) {
                throw "Invalid $channel channel selection '$selection'. Use Unresolved, Preserved, or TeardownSelected."
            }
            $normalized[$channel] = $selection
        }
    }
    $selectionKeys = if ($null -eq $ChannelSelections) { @() } elseif ($ChannelSelections -is [System.Collections.IDictionary]) { @($ChannelSelections.Keys) } else { @($ChannelSelections.PSObject.Properties | ForEach-Object Name) }
    foreach ($key in $selectionKeys) {
        if ($key -notin @('RDP', 'WinRM')) {
            throw "Unsupported remote-access channel selection '$key'."
        }
    }
    return [pscustomobject]$normalized
}

function Get-LocalGpoServiceInventory {
    [CmdletBinding()]
    param()

    $serviceNames = @('WinRM', 'RemoteRegistry', 'TermService', 'sshd', 'TlntSvr', 'LanmanServer')
    $services = New-Object 'System.Collections.Generic.List[object]'
    foreach ($serviceName in $serviceNames) {
        $service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $serviceName) -ErrorAction Stop |
            Select-Object -First 1
        if ($null -eq $service) {
            $descriptorState = if ($serviceName -in @('RemoteRegistry', 'WinRM', 'sshd')) {
                [pscustomobject]@{ Status = 'Absent'; SDDL = $null; Reason = 'The service is absent.' }
            } else {
                [pscustomobject]@{ Status = 'NotManaged'; SDDL = $null; Reason = $null }
            }
            $services.Add([pscustomobject]@{ Name = $serviceName; Status = 'Absent'; Configuration = $null; Runtime = $null; SecurityDescriptor = $descriptorState })
            continue
        }
        # Win32_Service has no DelayedAutoStart property. SCM stores the
        # setting as a DWORD in the service's registry key; retain both the
        # raw value, type, and presence so recovery can distinguish delayed,
        # normal, and unusual configurations.
        $delayedAutoStart = Get-LocalGpoRegistryValueState `
            -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\{0}' -f $serviceName) `
            -Name 'DelayedAutoStart'
        $delayedAutoStartValue = $null
        if ($delayedAutoStart.Present) {
            $delayedAutoStartValue = $delayedAutoStart.Value
        }
        $securityDescriptor = if ($serviceName -in @('RemoteRegistry', 'WinRM', 'sshd')) {
            Get-LocalGpoServiceSecurityDescriptor -ServiceName $serviceName
        } else {
            [pscustomobject]@{ Status = 'NotManaged'; SDDL = $null; Reason = $null }
        }
        $services.Add([pscustomobject]@{
            Name = $serviceName
            Status = 'Captured'
            Configuration = [pscustomobject]@{
                DisplayName = [string]$service.DisplayName
                StartMode = [string]$service.StartMode
                StartName = [string]$service.StartName
                PathName = [string]$service.PathName
                ServiceType = [string]$service.ServiceType
                DelayedAutoStart = $delayedAutoStartValue
                DelayedAutoStartKeyPresent = [bool]$delayedAutoStart.KeyPresent
                DelayedAutoStartPresent = [bool]$delayedAutoStart.Present
                DelayedAutoStartType = $delayedAutoStart.Type
                DelayedAutoStartStatus = [string]$delayedAutoStart.Status
            }
            Runtime = [pscustomobject]@{
                State = [string]$service.State
                ProcessId = [uint32]$service.ProcessId
                ExitCode = [uint32]$service.ExitCode
            }
            SecurityDescriptor = $securityDescriptor
        })
    }
    return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Services = $services.ToArray() }
}

function Get-LocalGpoMembershipInventory {
    [CmdletBinding()]
    param($ChannelSelections = @{})

    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $ChannelSelections

    $groups = @(
        @{ Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null },
        @{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP' },
        @{ Name = 'Remote Management Users'; SID = 'S-1-5-32-580'; Channel = 'WinRM' }
    )
    $groupCommandAvailable = $null -ne (Get-Command -Name 'Get-LocalGroup' -ErrorAction SilentlyContinue)
    $memberCommandAvailable = $null -ne (Get-Command -Name 'Get-LocalGroupMember' -ErrorAction SilentlyContinue)
    $existingGroups = @()
    if ($groupCommandAvailable) {
        # Enumerating once yields an empty result for a genuinely absent
        # edition-dependent group while preserving terminating access errors.
        $existingGroups = @(Get-LocalGroup -ErrorAction Stop)
    }
    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($group in $groups) {
        if ($null -ne $group.Channel -and $selections.($group.Channel) -eq 'Preserved') {
            $records.Add([pscustomobject]@{
                Name = $group.Name; SID = $group.SID; Channel = $group.Channel
                Status = 'Preserved'; MemberCount = $null; Members = @()
                Reason = "The $($group.Channel) channel was explicitly preserved; membership discovery was not requested."
            })
            continue
        }
        if (-not $groupCommandAvailable) {
            $records.Add([pscustomobject]@{
                Name = $group.Name; SID = $group.SID; Channel = $group.Channel
                Status = 'Unavailable'; MemberCount = $null; Members = @()
                Reason = 'Get-LocalGroup is unavailable; group existence and membership could not be confirmed.'
            })
            continue
        }

        # A missing built-in group is a supported edition-dependent state.
        # Query it separately so an access/provider error from the member
        # query is never mistaken for confirmed absence.
        $localGroup = @($existingGroups | Where-Object {
            $sid = if ($null -ne $_.SID -and $null -ne $_.SID.PSObject.Properties['Value']) { [string]$_.SID.Value } else { [string]$_.SID }
            $sid -eq $group.SID
        } | Select-Object -First 1)
        if ($localGroup.Count -eq 0) {
            $records.Add([pscustomobject]@{
                Name = $group.Name; SID = $group.SID; Channel = $group.Channel
                Status = 'Absent'; MemberCount = 0; Members = @()
                Reason = 'The local group does not exist on this Windows edition or installation.'
            })
            continue
        }
        if (-not $memberCommandAvailable) {
            $records.Add([pscustomobject]@{
                Name = $group.Name; SID = $group.SID; Channel = $group.Channel
                Status = 'Unavailable'; MemberCount = $null; Members = @()
                Reason = 'Get-LocalGroupMember is unavailable; group membership could not be captured.'
            })
            continue
        }
        $members = @(Get-LocalGroupMember -SID $group.SID -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                SID = if ($null -ne $_.SID) { [string]$_.SID.Value } else { $null }
                ObjectClass = [string]$_.ObjectClass
                PrincipalSource = [string]$_.PrincipalSource
            }
        })
        $records.Add([pscustomobject]@{
            Name = $group.Name
            SID = $group.SID
            Channel = $group.Channel
            Status = 'Captured'
            MemberCount = $members.Count
            Members = $members
            Reason = $null
        })
    }
    return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Groups = $records.ToArray() }
}

function Get-LocalGpoWinRMListenerInventory {
    [CmdletBinding()]
    param(
        [ValidateSet('Unresolved', 'Preserved', 'TeardownSelected')][string]$ChannelSelection = 'Unresolved',
        $ServiceInventory
    )

    if ($ChannelSelection -eq 'Preserved') {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            ChannelSelectionAtCapture = $ChannelSelection
            Status = 'Preserved'
            ListenerCount = $null
            Listeners = @()
            Reason = 'The WinRM channel was explicitly preserved; listener discovery was not requested.'
        }
    }

    if ($null -ne $ServiceInventory) {
        $winrmService = @($ServiceInventory.Services | Where-Object Name -eq 'WinRM' | Select-Object -First 1)
        if ($winrmService.Count -ne 1 -or $winrmService[0].Status -eq 'Absent' -or
            [string]$winrmService[0].Runtime.State -ne 'Running') {
            $serviceState = if ($winrmService.Count -eq 0) { 'not captured' } elseif ($winrmService[0].Status -eq 'Absent') { 'absent' } else { [string]$winrmService[0].Runtime.State }
            return [pscustomobject]@{
                CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
                ChannelSelectionAtCapture = $ChannelSelection
                Status = 'Unavailable'
                ListenerCount = $null
                Listeners = @()
                Reason = "The WinRM service is $serviceState; configured listeners could not be queried without starting the service."
            }
        }
    }

    $state = Get-LocalGpoWinRMListenerState
    return [pscustomobject]@{
        CapturedAtUtc = [string]$state.CapturedAtUtc
        ChannelSelectionAtCapture = $ChannelSelection
        Status = [string]$state.Status
        ListenerCount = $state.ListenerCount
        Listeners = @($state.Listeners)
        Reason = $state.Reason
    }
}

function ConvertTo-LocalGpoOptionalFeatureRestartRequirement {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Value)

    if ($Value -is [bool]) { return $(if ($Value) { 'Required' } else { 'No' }) }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int32] -or $Value -is [int64]) {
        switch ([int]$Value) {
            0 { return 'No' }
            1 { return 'Possible' }
            2 { return 'Required' }
            default { throw "DISM returned an unsupported TelnetClient restart requirement '$Value'." }
        }
    }
    $name = [string]$Value
    if ($Value -is [Enum]) { $name = [string]$Value.ToString() }
    switch -Regex ($name) {
        '^(?i:No|False|DismRestartNo)$' { return 'No' }
        '^(?i:Possible|DismRestartPossible)$' { return 'Possible' }
        '^(?i:Required|True|DismRestartRequired)$' { return 'Required' }
        default { throw "DISM returned an unsupported TelnetClient restart requirement '$name'." }
    }
}

function Test-LocalGpoOptionalFeatureRestartRequirement {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) { return $false }
    try { $null = ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $Value; return $true }
    catch { return $false }
}

function Get-LocalGpoOptionalFeatureInventory {
    [CmdletBinding()]
    param()

    $feature = Get-LocalGpoOptionalFeatureObservation
    if ([string]$feature.Status -eq 'Unavailable') {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Status = 'Captured'
            Features = @([pscustomobject]@{ Name = 'TelnetClient'; Status = 'Unavailable'; State = $null; RestartRequired = $null; Reason = [string]$feature.Reason })
        }
    }
    if ([string]$feature.Status -eq 'Absent') {
        $record = [pscustomobject]@{ Name = 'TelnetClient'; Status = 'Absent'; State = $null; RestartRequired = $null; Reason = [string]$feature.Reason }
    } else {
        $record = [pscustomobject]@{
            Name = 'TelnetClient'
            Status = 'Captured'
            State = [string]$feature.State
            RestartRequired = [string]$feature.RestartRequired
            Reason = $null
        }
    }
    return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Status = 'Captured'; Features = @($record) }
}

function Get-LocalGpoOptionalFeatureObservation {
    [CmdletBinding()]
    param()

    if ('Get-WindowsOptionalFeature' -notin (Get-LocalGpoAvailableCommandNames -Name @('Get-WindowsOptionalFeature'))) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Name = 'TelnetClient'
            Status = 'Unavailable'
            State = $null
            RestartRequired = $null
            Reason = 'Get-WindowsOptionalFeature is unavailable; TelnetClient state cannot be verified.'
        }
    }

    try {
        $features = @(Get-WindowsOptionalFeature -Online -FeatureName 'TelnetClient' -ErrorAction Stop)
    } catch {
        throw "Could not inspect the TelnetClient optional feature: $($_.Exception.Message)"
    }
    if ($features.Count -eq 0) {
        return [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Name = 'TelnetClient'
            Status = 'Absent'
            State = $null
            RestartRequired = $null
            Reason = 'The TelnetClient optional feature was not present in the online image.'
        }
    }
    if ($features.Count -ne 1 -or [string]$features[0].FeatureName -cne 'TelnetClient') {
        throw 'Get-WindowsOptionalFeature did not return exactly one exact TelnetClient feature identity.'
    }
    if ([string]$features[0].State -notin @('Enabled', 'Disabled', 'DisabledWithPayloadRemoved', 'EnablePending', 'DisablePending')) {
        throw "Get-WindowsOptionalFeature returned an unsupported TelnetClient state '$($features[0].State)'."
    }
    $restartRequirement = ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $features[0].RestartRequired
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Name = 'TelnetClient'
        Status = 'Captured'
        State = [string]$features[0].State
        RestartRequired = $restartRequirement
        Reason = $null
    }
}

function Assert-LocalGpoOptionalFeatureStageInventoryContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Inventory,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName
    )

    if ([string]$OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
        [string]$Inventory.SchemaVersion -cne '1.0.0' -or [string]$Inventory.Status -cne 'Captured' -or
        -not [string]::Equals([string]$Inventory.OperationId, $OperationId, [StringComparison]::OrdinalIgnoreCase) -or
        [string]$Inventory.OperationName -cne $OperationName -or $OperationName -cne 'Remove Remote Management' -or
        [string]::IsNullOrWhiteSpace([string]$Inventory.CapturedAtUtc)) {
        throw 'The durable optional-feature stage inventory has an invalid operation identity or schema.'
    }
    $feature = $Inventory.Feature
    if ($null -eq $feature -or [string]$feature.Name -cne 'TelnetClient' -or
        [string]$feature.Status -notin @('Captured', 'Absent')) {
        throw 'The durable optional-feature stage inventory does not contain one exact TelnetClient state.'
    }
    if ([string]$feature.Status -eq 'Absent') {
        if ($null -ne $feature.State -or $null -ne $feature.RestartRequired -or
            [string]$feature.Reason -cne 'The TelnetClient optional feature was not present in the online image.') {
            throw 'The durable optional-feature stage inventory has an inconsistent TelnetClient absence record.'
        }
        return
    }
    if ([string]$feature.State -notin @('Enabled', 'Disabled', 'DisabledWithPayloadRemoved', 'EnablePending', 'DisablePending') -or
        -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $feature.RestartRequired) -or $null -ne $feature.Reason) {
        throw 'The durable optional-feature stage inventory has an incomplete TelnetClient feature state.'
    }
}

function Write-LocalGpoOptionalFeatureStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Feature
    )

    if ([string]$OperationId -notmatch '^[0-9a-fA-F]{32}$') {
        throw 'TelnetClient cleanup has no valid durable operation identifier.'
    }
    if ($null -eq $script:LocalGpoOwnershipSession -or $script:LocalGpoOwnershipSession.Faulted) {
        throw 'No healthy durable ownership session exists; optional-feature stage state cannot be persisted.'
    }
    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $OperationName -AllowPendingOperationId $OperationId
    if ($OperationName -cne 'Remove Remote Management' -or $OperationName -notin @($manifest.Selection.SelectedOperations)) {
        throw "Optional-feature stage state is not selected for operation '$OperationName'."
    }
    $artifactName = 'OptionalFeatureStageInventory:' + $OperationId.ToLowerInvariant()
    if (@($manifest.Artifacts | Where-Object Name -eq $artifactName).Count -gt 0) {
        throw "An optional-feature stage inventory already exists for operation '$OperationId'."
    }
    $inventory = [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Status = 'Captured'
        OperationId = $OperationId.ToLowerInvariant()
        OperationName = $OperationName
        CapturedAtUtc = [string]$Feature.CapturedAtUtc
        Feature = [pscustomobject]@{
            Name = 'TelnetClient'
            Status = [string]$Feature.Status
            State = $Feature.State
            RestartRequired = $Feature.RestartRequired
            Reason = $Feature.Reason
        }
    }
    Assert-LocalGpoOptionalFeatureStageInventoryContent -Inventory $inventory -OperationId $OperationId -OperationName $OperationName

    $inventoryDirectory = Join-Path $manifest.BackupPath 'Inventories/optional-feature-stages'
    New-Item -ItemType Directory -Path $inventoryDirectory -Force -ErrorAction Stop | Out-Null
    $inventoryPath = Join-Path $inventoryDirectory ($OperationId.ToLowerInvariant() + '.json')
    if (Test-Path -LiteralPath $inventoryPath) {
        throw "Optional-feature stage inventory path already exists: '$inventoryPath'."
    }
    $json = ConvertTo-Json -InputObject $inventory -Depth 8
    Write-LocalGpoDurableText -Path $inventoryPath -Text ($json + [Environment]::NewLine)
    $persisted = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'optional-feature stage inventory'
    Assert-LocalGpoOptionalFeatureStageInventoryContent -Inventory $persisted -OperationId $OperationId -OperationName $OperationName
    $metadata = Get-LocalGpoBackupFileMetadata -Path $inventoryPath -BackupRoot $manifest.BackupPath
    Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'Inventory' -Required $true -Status 'Captured' `
        -Path $inventoryPath -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc | Out-Null
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $OperationName -AllowPendingOperationId $OperationId
    return $artifactName
}

function Get-LocalGpoValidatedOptionalFeatureStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ArtifactName,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName
    )

    if ([string]$ArtifactName -cne ('OptionalFeatureStageInventory:' + $OperationId.ToLowerInvariant())) {
        throw 'Optional-feature stage inventory name does not match its durable operation identifier.'
    }
    $source = New-LocalGpoMutationPriorStateSource -ArtifactName $ArtifactName -SourceType OptionalFeatureStageInventory `
        -Collection 'Feature' -Match @{ Name = 'TelnetClient'; OperationId = $OperationId.ToLowerInvariant(); OperationName = $OperationName } `
        -AcceptedStatuses @('Captured')
    $null = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $source
    $artifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq $ArtifactName })
    if ($artifacts.Count -ne 1) { throw "Optional-feature stage artifact '$ArtifactName' is missing or duplicated." }
    $inventoryPath = Join-Path $Manifest.BackupPath ([string]$artifacts[0].RelativePath)
    $inventory = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'optional-feature stage inventory'
    Assert-LocalGpoOptionalFeatureStageInventoryContent -Inventory $inventory -OperationId $OperationId -OperationName $OperationName
    if ($OperationName -notin @($Manifest.Selection.SelectedOperations)) {
        throw 'The optional-feature stage inventory is not associated with a selected operation.'
    }
    return $inventory
}

function Get-LocalGpoFirewallRuleInventory {
    [CmdletBinding()]
    param()

    $stores = New-Object 'System.Collections.Generic.List[object]'
    foreach ($policyStore in @('localhost', 'PersistentStore', 'ActiveStore')) {
        $profiles = @(Get-NetFirewallProfile -PolicyStore $policyStore -ErrorAction Stop)
        $rules = @(Get-NetFirewallRule -PolicyStore $policyStore -ErrorAction Stop)
        $profileRecords = New-Object 'System.Collections.Generic.List[object]'
        foreach ($profile in $profiles) {
            $profileName = [string]$profile.Name
            $profileRecords.Add([pscustomobject]@{
                Identity = "FirewallProfile:${policyStore}:$profileName"
                Profile = ($profile | Select-Object *)
                SourceIdentity = [pscustomobject]@{
                    PolicyStore = $policyStore
                    Name = $profileName
                    PolicyStoreSource = [string]$profile.PolicyStoreSource
                    PolicyStoreSourceType = [string]$profile.PolicyStoreSourceType
                }
            })
        }

        $ruleRecords = New-Object 'System.Collections.Generic.List[object]'
        foreach ($rule in $rules) {
            $ruleName = [string]$rule.Name
            $instanceId = [string]$rule.InstanceID
            $ruleRecords.Add([pscustomobject]@{
                Identity = "FirewallRule:${policyStore}:${ruleName}:$instanceId"
                Rule = ($rule | Select-Object *)
                SourceIdentity = [pscustomobject]@{
                    PolicyStore = $policyStore
                    Name = $ruleName
                    InstanceID = $instanceId
                    PolicyStoreSource = [string]$rule.PolicyStoreSource
                    PolicyStoreSourceType = [string]$rule.PolicyStoreSourceType
                }
                PortFilter = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                AddressFilter = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                ApplicationFilter = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                ServiceFilter = @(Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                InterfaceTypeFilter = @(Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                InterfaceFilter = @(Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
                SecurityFilter = @(Get-NetFirewallSecurityFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop | Select-Object *)
            })
        }
        $profileArray = $profileRecords.ToArray()
        $ruleArray = $ruleRecords.ToArray()
        $stores.Add([pscustomobject]@{
            PolicyStore = $policyStore
            Status = 'Captured'
            Profiles = [pscustomobject]@{
                Status = if ($profileArray.Count -eq 0) { 'Absent' } else { 'Captured' }
                Count = $profileArray.Count
                Items = $profileArray
            }
            Rules = [pscustomobject]@{
                Status = if ($ruleArray.Count -eq 0) { 'Absent' } else { 'Captured' }
                Count = $ruleArray.Count
                Items = $ruleArray
            }
        })
    }
    $storeArray = $stores.ToArray()
    return [pscustomobject]@{
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        SchemaVersion = '1.1.0'
        Stores = $storeArray
    }
}

function Get-LocalGpoRemoteFirewallCleanupTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Inventory)

    $rules = New-Object 'System.Collections.Generic.List[object]'
    foreach ($policyStore in @('localhost', 'PersistentStore')) {
        $store = @($Inventory.Stores | Where-Object {
            [string]::Equals([string]$_.PolicyStore, $policyStore, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($store.Count -ne 1 -or [string]$store[0].Status -cne 'Captured') {
            throw "Remote firewall discovery has no unique captured '$policyStore' store."
        }
        foreach ($ruleRecord in @($store[0].Rules.Items)) {
            $rules.Add([pscustomobject]@{
                PolicyStore = $policyStore
                Name = [string]$ruleRecord.SourceIdentity.Name
                InstanceID = [string]$ruleRecord.SourceIdentity.InstanceID
                Rule = $ruleRecord.Rule
            })
        }
    }

    $localizedRdpRules = @($rules.ToArray() | Where-Object {
        [string]::Equals([string]$_.Rule.Group, '@FirewallAPI.dll,-28752', [StringComparison]::OrdinalIgnoreCase)
    })
    $rdpRules = if ($localizedRdpRules.Count -gt 0) {
        $localizedRdpRules
    } else {
        @($rules.ToArray() | Where-Object { [string]$_.Rule.DisplayName -imatch 'Remote Desktop' })
    }

    $matched = @{}
    foreach ($rule in @($rules.ToArray())) {
        $identity = ([string]$rule.PolicyStore) + "`n" + ([string]$rule.Name) + "`n" + ([string]$rule.InstanceID)
        if ([string]::IsNullOrWhiteSpace([string]$rule.Name) -or [string]::IsNullOrWhiteSpace([string]$rule.InstanceID)) {
            throw "Remote firewall discovery found a rule without stable identity in '$($rule.PolicyStore)'."
        }
        if (-not $matched.ContainsKey($identity)) { $matched[$identity] = [pscustomobject]@{ Rule = $rule; Channels = @() } }
    }
    foreach ($rule in @($rules.ToArray() | Where-Object { [string]$_.Rule.DisplayName -imatch 'WinRM|Windows Remote Management' })) {
        $identity = ([string]$rule.PolicyStore) + "`n" + ([string]$rule.Name) + "`n" + ([string]$rule.InstanceID)
        $matched[$identity].Channels += 'WinRM'
    }
    foreach ($rule in @($rdpRules)) {
        $identity = ([string]$rule.PolicyStore) + "`n" + ([string]$rule.Name) + "`n" + ([string]$rule.InstanceID)
        $matched[$identity].Channels += 'RDP'
    }
    if ([string]$Inventory.SshdService.Status -eq 'Captured') {
        foreach ($rule in @($rules.ToArray() | Where-Object { [string]$_.Rule.DisplayName -imatch 'SSH|OpenSSH' })) {
            $identity = ([string]$rule.PolicyStore) + "`n" + ([string]$rule.Name) + "`n" + ([string]$rule.InstanceID)
            $matched[$identity].Channels += 'SSH'
        }
    }

    $targets = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in @($matched.Values)) {
        $channels = @($item.Channels | Sort-Object -Unique)
        if ($channels.Count -eq 0) { continue }
        $hasPreservedMatch = $false
        foreach ($channel in $channels) {
            if ([string]$Inventory.FirewallChannelSelections.$channel -ne 'TeardownSelected') {
                $hasPreservedMatch = $true
                break
            }
        }
        if ($hasPreservedMatch) { continue }
        $selectedChannel = @(@('WinRM', 'RDP', 'SSH') | Where-Object { $_ -in $channels } | Select-Object -First 1)
        if ($selectedChannel.Count -ne 1) { throw 'A remote firewall target has no unique selected channel.' }
        $targets.Add([pscustomobject]@{
            Channel = [string]$selectedChannel[0]
            PolicyStore = [string]$item.Rule.PolicyStore
            Name = [string]$item.Rule.Name
            InstanceID = [string]$item.Rule.InstanceID
        })
    }
    return @($targets.ToArray() | Sort-Object PolicyStore, Name, InstanceID)
}

function Get-LocalGpoFirewallCleanupStageRuleInventory {
    [CmdletBinding()]
    param()

    $stores = New-Object 'System.Collections.Generic.List[object]'
    foreach ($policyStore in @('localhost', 'PersistentStore')) {
        $ruleRecords = New-Object 'System.Collections.Generic.List[object]'
        foreach ($rule in @(Get-NetFirewallRule -PolicyStore $policyStore -ErrorAction Stop)) {
            $name = [string]$rule.Name
            $instanceId = [string]$rule.InstanceID
            if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) {
                throw "Remote firewall discovery found a rule without stable Name/InstanceID identity in '$policyStore'."
            }
            $observation = Get-LocalGpoFirewallRuleObservation -PolicyStore $policyStore -Name $name -InstanceID $instanceId
            if ([string]$observation.Status -cne 'Captured' -or $null -eq $observation.Observed) {
                throw "Remote firewall rule '$policyStore/$name/$instanceId' changed during stage discovery."
            }
            $ruleRecords.Add([pscustomobject]@{
                Identity = [string]$observation.Observed.Identity
                SourceIdentity = [pscustomobject]@{
                    PolicyStore = $policyStore
                    Name = $name
                    InstanceID = $instanceId
                    PolicyStoreSource = [string]$rule.PolicyStoreSource
                    PolicyStoreSourceType = [string]$rule.PolicyStoreSourceType
                }
                Rule = $observation.Observed.Rule
                PortFilter = @($observation.Observed.PortFilter)
                AddressFilter = @($observation.Observed.AddressFilter)
                ApplicationFilter = @($observation.Observed.ApplicationFilter)
                ServiceFilter = @($observation.Observed.ServiceFilter)
                InterfaceTypeFilter = @($observation.Observed.InterfaceTypeFilter)
                InterfaceFilter = @($observation.Observed.InterfaceFilter)
                SecurityFilter = @($observation.Observed.SecurityFilter)
            })
        }
        $items = $ruleRecords.ToArray()
        $stores.Add([pscustomobject]@{
            PolicyStore = $policyStore
            Status = 'Captured'
            Rules = [pscustomobject]@{
                Status = if ($items.Count -eq 0) { 'Absent' } else { 'Captured' }
                Count = $items.Count
                Items = $items
            }
        })
    }
    return [pscustomobject]@{ CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); SchemaVersion = '1.1.0'; Stores = $stores.ToArray() }
}

function Assert-LocalGpoFirewallCleanupStageInventoryContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Inventory,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$Path
    )

    if ([string]$Inventory.SchemaVersion -notin @('1.0.0', '1.1.0') -or
        [string]$Inventory.OperationId -cne $OperationId.ToLowerInvariant() -or
        [string]$Inventory.OperationName -cne 'Remove Remote Management' -or
        [string]::IsNullOrWhiteSpace([string]$Inventory.CapturedAtUtc) -or
        $OperationId -notmatch '^[0-9a-fA-F]{32}$') {
        throw 'The durable remote firewall stage inventory has invalid operation metadata.'
    }
    $channelSelections = $Inventory.FirewallChannelSelections
    if ($null -eq $channelSelections -or
        [string]$channelSelections.RDP -notin @('Preserved', 'TeardownSelected') -or
        [string]$channelSelections.WinRM -notin @('Preserved', 'TeardownSelected') -or
        [string]$channelSelections.SSH -notin @('Preserved', 'TeardownSelected')) {
        throw 'The durable remote firewall stage inventory has invalid channel-selection evidence.'
    }
    $sshd = $Inventory.SshdService
    if ($null -eq $sshd -or [string]$sshd.Name -cne 'sshd' -or [string]$sshd.Identity -cne 'Service:sshd' -or
        [string]$sshd.Status -notin @('Captured', 'Absent')) {
        throw 'The durable remote firewall stage inventory has no adequate sshd installation observation.'
    }
    if ([string]$sshd.Status -eq 'Absent' -and
        ([string]$sshd.RuntimeState -ne '' -or [string]$sshd.StartMode -ne '')) {
        throw 'The absent sshd stage observation contains fabricated service state.'
    }

    $expectedStores = @('localhost', 'PersistentStore')
    $stores = @($Inventory.Stores)
    if ($stores.Count -ne $expectedStores.Count) { throw 'The remote firewall stage inventory must contain localhost and PersistentStore separately.' }
    foreach ($policyStore in $expectedStores) {
        $matchingStore = @($stores | Where-Object { [string]$_.PolicyStore -ceq $policyStore })
        if ($matchingStore.Count -ne 1 -or [string]$matchingStore[0].Status -cne 'Captured') {
            throw "The remote firewall stage inventory has no unique captured '$policyStore' store."
        }
        $rules = $matchingStore[0].Rules
        $items = @($rules.Items)
        $expectedStatus = if ($items.Count -eq 0) { 'Absent' } else { 'Captured' }
        if ([int]$rules.Count -ne $items.Count -or [string]$rules.Status -cne $expectedStatus) {
            throw "The remote firewall stage inventory has an invalid '$policyStore' rule count or status."
        }
        $identities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($ruleRecord in $items) {
            $sourceIdentity = $ruleRecord.SourceIdentity
            if ($null -eq $sourceIdentity) { throw "The remote firewall stage inventory has a rule without source identity in '$policyStore'." }
            $name = [string]$sourceIdentity.Name
            $instanceId = [string]$sourceIdentity.InstanceID
            $identity = "FirewallRule:${policyStore}:${name}:$instanceId"
            if ($null -eq $ruleRecord.Rule -or
                [string]$sourceIdentity.PolicyStore -cne $policyStore -or
                [string]$ruleRecord.Rule.Name -cne $name -or [string]$ruleRecord.Rule.InstanceID -cne $instanceId -or
                [string]$ruleRecord.Identity -cne $identity -or
                [string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId) -or
                -not $identities.Add($identity)) {
                throw "The remote firewall stage inventory has a missing, duplicate, or invalid rule identity in '$policyStore'."
            }
            foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
                if ($null -eq $ruleRecord.PSObject.Properties[$filterName] -or @($ruleRecord.$filterName).Count -eq 0) {
                    throw "The remote firewall stage record '$identity' is missing '$filterName'."
                }
            }
            foreach ($interfaceFilter in @($ruleRecord.InterfaceFilter)) {
                if ($null -eq $interfaceFilter.PSObject.Properties['InterfaceAlias']) {
                    throw "The remote firewall stage record '$identity' has an interface filter without aliases."
                }
            }
        }
    }
    $expectedTargets = @(Get-LocalGpoRemoteFirewallCleanupTargets -Inventory $Inventory)
    $recordedTargets = @($Inventory.CleanupTargets)
    $expectedJson = ConvertTo-Json -InputObject $expectedTargets -Compress -Depth 8
    $recordedJson = ConvertTo-Json -InputObject $recordedTargets -Compress -Depth 8
    if ($expectedJson -cne $recordedJson) {
        throw 'The durable remote firewall stage target list does not match its rule observations and channel selections.'
    }
}

function Write-LocalGpoFirewallCleanupStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)]$ChannelSelections,
        [Parameter(Mandatory = $true)]$SshdService
    )

    if ($OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
        $null -eq $script:LocalGpoOwnershipSession -or $script:LocalGpoOwnershipSession.Faulted) {
        throw 'Remote firewall cleanup has no valid operation identity or healthy ownership session.'
    }
    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName 'Remove Remote Management'
    if ([string]$manifest.SchemaVersion -ne '1.6.0' -or 'Remove Remote Management' -notin @($manifest.Selection.SelectedOperations)) {
        throw 'Remote firewall stage evidence requires a schema 1.6.0 recovery manifest with the operation selected.'
    }
    $operationId = $OperationId.ToLowerInvariant()
    $artifactName = 'FirewallCleanupStageInventory:' + $operationId
    if (@($manifest.Artifacts | Where-Object Name -ceq $artifactName).Count -gt 0) {
        throw "A remote firewall stage inventory already exists for operation '$operationId'."
    }

    $inventory = Get-LocalGpoFirewallCleanupStageRuleInventory
    $inventory | Add-Member -MemberType NoteProperty -Name OperationId -Value $operationId -Force
    $inventory | Add-Member -MemberType NoteProperty -Name OperationName -Value 'Remove Remote Management' -Force
    $inventory | Add-Member -MemberType NoteProperty -Name FirewallChannelSelections -Value ([pscustomobject]@{
        RDP = [string]$ChannelSelections.RDP
        WinRM = [string]$ChannelSelections.WinRM
        SSH = [string]$ChannelSelections.SSH
    }) -Force
    $inventory | Add-Member -MemberType NoteProperty -Name SshdService -Value $SshdService -Force
    $inventory | Add-Member -MemberType NoteProperty -Name CleanupTargets -Value @() -Force
    $inventory.CleanupTargets = @(Get-LocalGpoRemoteFirewallCleanupTargets -Inventory $inventory)

    $inventoryDirectory = Join-Path $manifest.BackupPath 'Inventories/firewall-cleanup-stages'
    New-Item -ItemType Directory -Path $inventoryDirectory -Force -ErrorAction Stop | Out-Null
    $inventoryPath = Join-Path $inventoryDirectory ($operationId + '.json')
    if (Test-Path -LiteralPath $inventoryPath) { throw "Remote firewall stage inventory path already exists: '$inventoryPath'." }
    Write-LocalGpoDurableText -Path $inventoryPath -Text ((ConvertTo-Json -InputObject $inventory -Depth 20) + [Environment]::NewLine)
    $persisted = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'remote firewall cleanup stage inventory'
    Assert-LocalGpoFirewallCleanupStageInventoryContent -Inventory $persisted -OperationId $operationId -Path $inventoryPath
    $metadata = Get-LocalGpoBackupFileMetadata -Path $inventoryPath -BackupRoot $manifest.BackupPath
    Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'Inventory' -Required $true -Status 'Captured' `
        -Path $inventoryPath -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc | Out-Null
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName 'Remove Remote Management'
    return $artifactName
}

function Get-LocalGpoValidatedFirewallCleanupStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ArtifactName,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)]$OperationOptions
    )

    $expectedName = 'FirewallCleanupStageInventory:' + $OperationId.ToLowerInvariant()
    if ($OperationId -notmatch '^[0-9a-fA-F]{32}$' -or $ArtifactName -cne $expectedName -or
        [string]$Manifest.SchemaVersion -ne '1.6.0' -or
        'Remove Remote Management' -notin @($Manifest.Selection.SelectedOperations)) {
        throw 'Remote firewall cleanup stage reference does not match the selected operation.'
    }
    $source = New-LocalGpoMutationPriorStateSource -ArtifactName $ArtifactName -SourceType FirewallStageInventory `
        -Collection 'Rules' -Match @{ OperationId = $OperationId.ToLowerInvariant(); OperationName = 'Remove Remote Management' } `
        -AcceptedStatuses @('Captured')
    $null = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $source
    $artifact = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq $ArtifactName })
    if ($artifact.Count -ne 1) { throw "Remote firewall cleanup stage artifact '$ArtifactName' is missing or duplicated." }
    $inventoryPath = Join-Path ([string]$Manifest.BackupPath) ([string]$artifact[0].RelativePath)
    $inventory = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'remote firewall cleanup stage inventory'
    Assert-LocalGpoFirewallCleanupStageInventoryContent -Inventory $inventory -OperationId $OperationId -Path $inventoryPath

    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    $expectedSsh = if ([bool]$OperationOptions.SkipSSH) { 'Preserved' } else { 'TeardownSelected' }
    if ([string]$inventory.FirewallChannelSelections.RDP -cne [string]$selections.RDP -or
        [string]$inventory.FirewallChannelSelections.WinRM -cne [string]$selections.WinRM -or
        [string]$inventory.FirewallChannelSelections.SSH -cne $expectedSsh -or
        [bool]$Manifest.Selection.FirewallChangesSelected -eq $false -or
        [bool]$OperationOptions.SkipFirewallRules -or [bool]$OperationOptions.SkipFirewall) {
        throw 'Remote firewall cleanup stage channel or firewall selections do not match the durable operation options.'
    }
    $shouldCapture = $selections.RDP -eq 'TeardownSelected' -or $selections.WinRM -eq 'TeardownSelected' -or $expectedSsh -eq 'TeardownSelected'
    if (-not $shouldCapture) { throw 'Remote firewall cleanup stage evidence exists although all channels were preserved.' }
    $expectedTargets = @(Get-LocalGpoRemoteFirewallCleanupTargets -Inventory $inventory)
    $optionTargets = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $OperationOptions -Name 'FirewallCleanupTargets' |
        Sort-Object PolicyStore, Name, InstanceID)
    if ((ConvertTo-Json -InputObject $expectedTargets -Compress -Depth 8) -cne
        (ConvertTo-Json -InputObject $optionTargets -Compress -Depth 8) -or
        [string]$OperationOptions.FirewallCleanupStageArtifactName -cne $ArtifactName) {
        throw 'Remote firewall cleanup targets do not match their hash-validated stage inventory.'
    }
    return $inventory
}

function Read-LocalGpoInventoryJson {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Description)

    try { return (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
    catch { throw "The durable $Description could not be parsed: $($_.Exception.Message)" }
}

function Assert-LocalGpoOptionalFeatureInventoryContent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Inventory)

    $features = @($Inventory.Features)
    if ([string]$Inventory.Status -cne 'Captured' -or $features.Count -ne 1 -or
        [string]$features[0].Name -cne 'TelnetClient' -or
        [string]$features[0].Status -notin @('Captured', 'Absent', 'Unavailable')) {
        throw 'The durable optional-feature inventory does not contain one valid TelnetClient state record.'
    }
    if ([string]$features[0].Status -eq 'Unavailable' -and [string]::IsNullOrWhiteSpace([string]$features[0].Reason)) {
        throw 'The unavailable TelnetClient inventory record has no reason.'
    }
    if ([string]$features[0].Status -eq 'Captured' -and
        ([string]$features[0].State -notin @('Enabled', 'Disabled', 'DisabledWithPayloadRemoved', 'EnablePending', 'DisablePending') -or
        -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $features[0].RestartRequired) -or $null -ne $features[0].Reason)) {
        throw 'The captured TelnetClient inventory record has an invalid feature state or restart requirement.'
    }
    if ([string]$features[0].Status -eq 'Absent' -and ($null -ne $features[0].State -or $null -ne $features[0].RestartRequired -or
        [string]$features[0].Reason -cne 'The TelnetClient optional feature was not present in the online image.')) {
        throw 'The absent TelnetClient inventory record has a fabricated feature state.'
    }
}

function Assert-LocalGpoChannelInventoryContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ListenerPath,
        [Parameter(Mandatory = $true)][string]$MembershipPath,
        [Parameter(Mandatory = $true)][string]$FeaturePath,
        [Parameter(Mandatory = $true)]$ChannelSelections
    )

    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $ChannelSelections
    $listenerInventory = Read-LocalGpoInventoryJson -Path $ListenerPath -Description 'WinRM listener inventory'
    if ($listenerInventory.Status -notin @('Captured', 'Absent', 'Unavailable', 'Preserved')) {
        throw "The durable WinRM listener inventory has unsupported status '$($listenerInventory.Status)'."
    }
    if ($listenerInventory.Status -eq 'Captured' -and ([int]$listenerInventory.ListenerCount -le 0 -or @($listenerInventory.Listeners).Count -ne [int]$listenerInventory.ListenerCount)) {
        throw 'The durable WinRM listener inventory has an invalid captured listener count.'
    }
    if ($listenerInventory.Status -eq 'Absent' -and ([int]$listenerInventory.ListenerCount -ne 0 -or @($listenerInventory.Listeners).Count -ne 0)) {
        throw 'The durable WinRM listener inventory has an invalid confirmed-absence record.'
    }
    if ($listenerInventory.Status -in @('Unavailable', 'Preserved') -and
        ($null -ne $listenerInventory.ListenerCount -or @($listenerInventory.Listeners).Count -ne 0 -or [string]::IsNullOrWhiteSpace([string]$listenerInventory.Reason))) {
        throw "The durable WinRM listener inventory has an invalid $($listenerInventory.Status) record."
    }
    if ($listenerInventory.ChannelSelectionAtCapture -notin @('Unresolved', 'Preserved', 'TeardownSelected')) {
        throw 'The durable WinRM listener inventory has no valid channel-selection state at capture time.'
    }
    if ($listenerInventory.Status -eq 'Preserved' -and
        ($listenerInventory.ChannelSelectionAtCapture -ne 'Preserved' -or $selections.WinRM -ne 'Preserved')) {
        throw "The durable WinRM listener inventory marks a channel as preserved (capture selection '$($listenerInventory.ChannelSelectionAtCapture)', durable selection '$($selections.WinRM)') without matching preservation selections."
    }
    if ($listenerInventory.Status -in @('Captured', 'Absent')) {
        Assert-LocalGpoWinRMListenerInventoryContent -Inventory $listenerInventory
    }

    $membershipInventory = Read-LocalGpoInventoryJson -Path $MembershipPath -Description 'local-group membership inventory'
    if ($membershipInventory.Status -ne 'Captured') {
        throw 'The durable local-group membership inventory has no captured inventory-document status.'
    }
    $expectedGroups = @(
        [pscustomobject]@{ Name = 'Administrators'; SID = 'S-1-5-32-544'; Channel = $null },
        [pscustomobject]@{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555'; Channel = 'RDP' },
        [pscustomobject]@{ Name = 'Remote Management Users'; SID = 'S-1-5-32-580'; Channel = 'WinRM' }
    )
    $groups = @($membershipInventory.Groups)
    if ($groups.Count -ne $expectedGroups.Count) {
        throw 'The durable local-group membership inventory does not contain exactly the Administrators, Remote Desktop Users, and Remote Management Users groups.'
    }
    foreach ($expectedGroup in $expectedGroups) {
        $matches = @($groups | Where-Object { $_.SID -eq $expectedGroup.SID -and $_.Name -eq $expectedGroup.Name })
        if ($matches.Count -ne 1) { throw "The durable local-group inventory is missing '$($expectedGroup.Name)' ($($expectedGroup.SID))." }
        $group = $matches[0]
        if ([string]$group.Channel -ne [string]$expectedGroup.Channel) {
            throw "The durable local-group inventory has an invalid channel identity for '$($expectedGroup.Name)'."
        }
        if ($group.Status -notin @('Captured', 'Absent', 'Unavailable', 'Preserved')) {
            throw "The durable local-group inventory for '$($expectedGroup.Name)' has unsupported status '$($group.Status)'."
        }
        if ($group.Status -eq 'Captured' -and ([int]$group.MemberCount -lt 0 -or @($group.Members).Count -ne [int]$group.MemberCount)) {
            throw "The durable local-group inventory for '$($expectedGroup.Name)' has an invalid captured member count."
        }
        if ($group.Status -eq 'Absent' -and ([int]$group.MemberCount -ne 0 -or @($group.Members).Count -ne 0)) {
            throw "The durable local-group inventory for '$($expectedGroup.Name)' has an invalid confirmed-absence record."
        }
        if ($group.Status -in @('Unavailable', 'Preserved') -and
            ($null -ne $group.MemberCount -or @($group.Members).Count -ne 0 -or [string]::IsNullOrWhiteSpace([string]$group.Reason))) {
            throw "The durable local-group inventory for '$($expectedGroup.Name)' has an invalid $($group.Status) record."
        }
        if ($group.Status -eq 'Preserved' -and
            ($null -eq $expectedGroup.Channel -or $selections.($expectedGroup.Channel) -ne 'Preserved')) {
            throw "The durable local-group inventory marks '$($expectedGroup.Name)' preserved without a matching durable channel selection."
        }
    }

    $featureInventory = Read-LocalGpoInventoryJson -Path $FeaturePath -Description 'optional-feature inventory'
    Assert-LocalGpoOptionalFeatureInventoryContent -Inventory $featureInventory
}

function Assert-LocalGpoMembershipStageInventoryContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Inventory,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$GroupSid
    )

    $expectedGroup = switch ($OperationName) {
        'Remove Admin Users' { 'S-1-5-32-544'; break }
        'Remove RDP Users' { 'S-1-5-32-555'; break }
        default { throw "Membership stage inventory is not authorized for operation '$OperationName'." }
    }
    if ($GroupSid -ne $expectedGroup -or [string]$Inventory.SchemaVersion -ne '1.0.0' -or
        [string]$Inventory.Status -ne 'Captured' -or
        -not [string]::Equals([string]$Inventory.OperationId, $OperationId, [StringComparison]::OrdinalIgnoreCase) -or
        [string]$Inventory.OperationName -ne $OperationName -or $null -eq $Inventory.Group) {
        throw 'The durable membership stage inventory has an invalid operation or group identity.'
    }

    $group = $Inventory.Group
    if (-not [string]::Equals([string]$group.SID, $GroupSid, [StringComparison]::OrdinalIgnoreCase) -or
        [string]$group.Status -notin @('Captured', 'Absent')) {
        throw "The durable membership stage inventory has an invalid state for group '$GroupSid'."
    }
    $members = @($group.Members)
    if ($group.Status -eq 'Absent') {
        if ([int]$group.MemberCount -ne 0 -or $members.Count -ne 0 -or
            [string]::IsNullOrWhiteSpace([string]$group.Reason)) {
            throw "The durable membership stage inventory has an invalid absence record for '$GroupSid'."
        }
        return
    }
    if ([int]$group.MemberCount -lt 0 -or $members.Count -ne [int]$group.MemberCount) {
        throw "The durable membership stage inventory has an invalid member count for '$GroupSid'."
    }

    $seenSids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($member in $members) {
        if ([string]::IsNullOrWhiteSpace([string]$member.Name) -or
            $null -eq $member.PSObject.Properties['SID']) {
            throw "The durable membership stage inventory has an incomplete member identity for '$GroupSid'."
        }
        $sid = [string]$member.SID
        if (-not [string]::IsNullOrWhiteSpace($sid)) {
            if ($sid -notmatch '^S-\d(?:-\d+)+$') {
                throw "The durable membership stage inventory contains an invalid member SID for '$GroupSid'."
            }
            if (-not $seenSids.Add($sid)) {
                throw "The durable membership stage inventory contains duplicate member SID '$sid' for '$GroupSid'."
            }
        }
    }
}

function Copy-LocalGpoPolicyFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination)

    Copy-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
}

function Get-LocalGpoRegistryPolicySourceState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    try {
        $attributes = [System.IO.File]::GetAttributes($Path)
    } catch [System.IO.FileNotFoundException] {
        return 'Absent'
    } catch [System.IO.DirectoryNotFoundException] {
        return 'Absent'
    } catch {
        throw "Could not inspect local registry policy source '$Path': $($_.Exception.Message)"
    }

    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        throw "Local registry policy source '$Path' exists but is not a file."
    }

    return 'Present'
}

function Write-LocalGpoInventoryArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Inventory
    )

    Add-LocalGpoManifestArtifact -Manifest $Manifest -Name $Name -Kind 'Inventory' -Required $true -Status 'Pending' -Path $Path | Out-Null
    Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $ManifestPath
    $json = ConvertTo-Json -InputObject $Inventory -Depth 12
    Write-LocalGpoDurableText -Path $Path -Text ($json + [Environment]::NewLine)
    $null = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $metadata = Get-LocalGpoBackupFileMetadata -Path $Path -BackupRoot $Manifest.BackupPath
    Set-LocalGpoManifestArtifactStatus -Manifest $Manifest -Name $Name -Status 'Captured' -Path $Path -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc
    Save-LocalGpoBackupManifest -Manifest $Manifest -ManifestPath $ManifestPath
}

function Write-LocalGpoMembershipStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)]$Inventory
    )

    if ([string]$OperationId -notmatch '^[0-9a-fA-F]{32}$') {
        throw 'Membership cleanup has no valid durable operation identifier.'
    }
    if ($null -eq $script:LocalGpoOwnershipSession -or $script:LocalGpoOwnershipSession.Faulted) {
        throw 'No healthy durable ownership session exists; membership stage state cannot be persisted.'
    }

    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $OperationName -AllowPendingOperationId $OperationId
    if ([string]$OperationName -notin @($manifest.Selection.SelectedOperations)) {
        throw "Membership stage state is not selected for operation '$OperationName'."
    }

    $artifactName = 'MembershipStageInventory:' + $OperationId.ToLowerInvariant()
    if (@($manifest.Artifacts | Where-Object Name -eq $artifactName).Count -gt 0) {
        throw "A membership stage inventory already exists for operation '$OperationId'."
    }
    $Inventory | Add-Member -MemberType NoteProperty -Name SchemaVersion -Value '1.0.0' -Force
    $Inventory | Add-Member -MemberType NoteProperty -Name Status -Value 'Captured' -Force
    $Inventory | Add-Member -MemberType NoteProperty -Name OperationId -Value $OperationId.ToLowerInvariant() -Force
    $Inventory | Add-Member -MemberType NoteProperty -Name OperationName -Value $OperationName -Force
    Assert-LocalGpoMembershipStageInventoryContent -Inventory $Inventory -OperationId $OperationId -OperationName $OperationName -GroupSid $GroupSid

    $inventoryDirectory = Join-Path $manifest.BackupPath 'Inventories/membership-stages'
    New-Item -ItemType Directory -Path $inventoryDirectory -Force -ErrorAction Stop | Out-Null
    $inventoryPath = Join-Path $inventoryDirectory ($OperationId.ToLowerInvariant() + '.json')
    if (Test-Path -LiteralPath $inventoryPath) {
        throw "Membership stage inventory path already exists: '$inventoryPath'."
    }
    $json = ConvertTo-Json -InputObject $Inventory -Depth 12
    Write-LocalGpoDurableText -Path $inventoryPath -Text ($json + [Environment]::NewLine)
    $persisted = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'membership stage inventory'
    Assert-LocalGpoMembershipStageInventoryContent -Inventory $persisted -OperationId $OperationId -OperationName $OperationName -GroupSid $GroupSid
    $metadata = Get-LocalGpoBackupFileMetadata -Path $inventoryPath -BackupRoot $manifest.BackupPath

    Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'Inventory' -Required $true -Status 'Captured' `
        -Path $inventoryPath -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc | Out-Null
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $OperationName -AllowPendingOperationId $OperationId
    return $artifactName
}

function Assert-LocalGpoRegistryInventoryContent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    try { $inventory = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The durable registry-value inventory could not be parsed: $($_.Exception.Message)" }

    $expected = @(
        [pscustomobject]@{ Channel = 'RDP'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections' },
        [pscustomobject]@{ Channel = 'RDP'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication' },
        [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig' },
        [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv4Filter' },
        [pscustomobject]@{ Channel = 'WinRM'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'IPv6Filter' }
    )
    $values = @($inventory.PolicyPathValues)
    if ($values.Count -ne $expected.Count) {
        throw 'The durable registry-value inventory does not contain exactly the required live RDP and WinRM policy-path values.'
    }
    foreach ($target in $expected) {
        $matches = @($values | Where-Object {
            [string]::Equals([string]$_.Channel, $target.Channel, [StringComparison]::OrdinalIgnoreCase) -and
            [string]::Equals([string]$_.Path, $target.Path, [StringComparison]::OrdinalIgnoreCase) -and
            [string]::Equals([string]$_.Name, $target.Name, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($matches.Count -ne 1) {
            throw "The durable registry-value inventory is missing policy-path value '$($target.Path)\$($target.Name)'."
        }
        $value = $matches[0]
        if ($value.Status -notin @('Captured', 'Absent') -or [bool]$value.Present -ne ($value.Status -eq 'Captured')) {
            throw "The durable registry-value inventory has an invalid presence record for '$($target.Path)\$($target.Name)'."
        }
        if ($value.Status -eq 'Absent' -and ($null -ne $value.Type -or $null -ne $value.Value)) {
            throw "The absent policy-path value '$($target.Path)\$($target.Name)' has a fabricated type or value."
        }
    }
}

function Assert-LocalGpoFirewallInventoryContent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    try { $inventory = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The durable firewall-store inventory could not be parsed: $($_.Exception.Message)" }
    if ([string]$inventory.SchemaVersion -notin @('1.0.0', '1.1.0')) {
        throw "Unsupported firewall-store inventory schema version '$($inventory.SchemaVersion)'."
    }

    $expectedStores = @('localhost', 'PersistentStore', 'ActiveStore')
    $stores = @($inventory.Stores)
    if ($stores.Count -ne $expectedStores.Count) {
        throw 'The durable firewall inventory does not contain exactly localhost, PersistentStore, and ActiveStore records.'
    }
    foreach ($policyStore in $expectedStores) {
        $storeMatches = @($stores | Where-Object { [string]::Equals([string]$_.PolicyStore, $policyStore, [StringComparison]::OrdinalIgnoreCase) })
        if ($storeMatches.Count -ne 1) {
            throw "The durable firewall inventory is missing exactly one '$policyStore' store record."
        }
        $store = $storeMatches[0]
        if ($store.Status -ne 'Captured') {
            throw "The durable firewall store '$policyStore' has no successful inventory status."
        }
        foreach ($collectionName in @('Profiles', 'Rules')) {
            $collection = $store.$collectionName
            $items = @($collection.Items)
            $count = [int]$collection.Count
            $expectedStatus = if ($count -eq 0) { 'Absent' } else { 'Captured' }
            if ($count -ne $items.Count -or [string]$collection.Status -ne $expectedStatus) {
                throw "The durable firewall store '$policyStore' has an invalid $collectionName count/status record."
            }
        }

        $profileIdentities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($profileRecord in @($store.Profiles.Items)) {
            if ($null -eq $profileRecord.Profile -or $null -eq $profileRecord.SourceIdentity -or
                [string]$profileRecord.SourceIdentity.PolicyStore -ne $policyStore -or
                $null -eq $profileRecord.SourceIdentity.PSObject.Properties['Name'] -or
                $null -eq $profileRecord.SourceIdentity.PSObject.Properties['PolicyStoreSource'] -or
                $null -eq $profileRecord.SourceIdentity.PSObject.Properties['PolicyStoreSourceType']) {
                throw "The durable firewall profile record for '$policyStore' is missing its profile source identity."
            }
            $profileName = [string]$profileRecord.SourceIdentity.Name
            $profileIdentity = "FirewallProfile:${policyStore}:$profileName"
            if ([string]::IsNullOrWhiteSpace($profileName) -or -not $profileIdentities.Add($profileName) -or
                ([string]$inventory.SchemaVersion -eq '1.1.0' -and [string]$profileRecord.Identity -cne $profileIdentity)) {
                throw "The durable firewall profile record for '$policyStore' has a missing, repeated, or invalid concrete identity."
            }
        }
        $ruleIdentities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($ruleRecord in @($store.Rules.Items)) {
            if ($null -eq $ruleRecord.Rule -or $null -eq $ruleRecord.Rule.PSObject.Properties['Enabled'] -or
                $null -eq $ruleRecord.SourceIdentity -or [string]$ruleRecord.SourceIdentity.PolicyStore -ne $policyStore -or
                $null -eq $ruleRecord.SourceIdentity.PSObject.Properties['Name'] -or
                $null -eq $ruleRecord.SourceIdentity.PSObject.Properties['InstanceID'] -or
                $null -eq $ruleRecord.SourceIdentity.PSObject.Properties['PolicyStoreSource'] -or
                $null -eq $ruleRecord.SourceIdentity.PSObject.Properties['PolicyStoreSourceType']) {
                throw "The durable firewall rule record for '$policyStore' is missing its rule or source identity."
            }
            $ruleName = [string]$ruleRecord.SourceIdentity.Name
            $instanceId = [string]$ruleRecord.SourceIdentity.InstanceID
            $ruleIdentity = "FirewallRule:${policyStore}:${ruleName}:$instanceId"
            if ([string]::IsNullOrWhiteSpace($ruleName) -or [string]::IsNullOrWhiteSpace($instanceId) -or
                -not $ruleIdentities.Add($ruleIdentity) -or
                ([string]$inventory.SchemaVersion -eq '1.1.0' -and [string]$ruleRecord.Identity -cne $ruleIdentity)) {
                throw "The durable firewall rule record for '$policyStore' has a missing, repeated, or invalid concrete identity."
            }
            foreach ($filterName in @(
                'PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter',
                'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter'
            )) {
                if ($null -eq $ruleRecord.PSObject.Properties[$filterName] -or @($ruleRecord.$filterName).Count -eq 0) {
                    throw "The durable firewall rule record for '$policyStore' is missing '$filterName'."
                }
            }
            foreach ($interfaceFilter in @($ruleRecord.InterfaceFilter)) {
                if ($null -eq $interfaceFilter.PSObject.Properties['InterfaceAlias']) {
                    throw "The durable firewall rule record for '$policyStore' has an interface filter without its aliases."
                }
            }
        }
    }
}

function Assert-LocalGpoBackupManifestArtifacts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest
    )

    foreach ($artifact in @($Manifest.Artifacts | Where-Object Required)) {
        if ($artifact.Status -ne 'Captured' -or [string]::IsNullOrWhiteSpace($artifact.RelativePath)) {
            throw "Required recovery artifact '$($artifact.Name)' is not captured."
        }
        $path = Join-Path $Manifest.BackupPath $artifact.RelativePath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required recovery artifact '$($artifact.Name)' is missing from '$path'."
        }
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Length -le 0 -or [long]$item.Length -ne [long]$artifact.Length) {
            throw "Required recovery artifact '$($artifact.Name)' has an invalid length."
        }
        $hash = Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop
        if ([string]$hash.Hash -ne [string]$artifact.SHA256) {
            throw "Required recovery artifact '$($artifact.Name)' failed its SHA-256 validation."
        }
    }
}

function Assert-LocalGpoBackupManifestReady {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [switch]$AllowPreparing
    )

    if ($Manifest.SchemaVersion -notin @('1.2.0', '1.3.0', '1.4.0', '1.5.0', '1.6.0')) {
        throw "Unsupported recovery manifest schema version '$($Manifest.SchemaVersion)'."
    }
    if ($null -eq $Manifest.Selection -or $null -eq $Manifest.Selection.ChannelSelections) {
        throw 'The recovery manifest has no durable RDP/WinRM channel-selection record.'
    }
    $null = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    if (-not $AllowPreparing -and $Manifest.Status -ne 'Ready') {
        throw "Recovery manifest status '$($Manifest.Status)' cannot authorize mutation."
    }
    Assert-LocalGpoBackupManifestArtifacts -Manifest $Manifest
    $registryArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'RegistryValuesInventory')
    if ($registryArtifact.Count -eq 1 -and $registryArtifact[0].Status -eq 'Captured') {
        Assert-LocalGpoRegistryInventoryContent -Path (Join-Path $Manifest.BackupPath $registryArtifact[0].RelativePath)
    }
    $networkArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'NetworkProtocolInventory')
    if ($Manifest.SchemaVersion -in @('1.4.0', '1.5.0', '1.6.0')) {
        if ($networkArtifact.Count -ne 1 -or -not $networkArtifact[0].Required -or $networkArtifact[0].Status -ne 'Captured' -or
            ([string]$networkArtifact[0].RelativePath).Replace('\', '/') -ne 'Inventories/network-protocols.json') {
            throw 'The durable network-protocol inventory is missing or has an invalid required/path record.'
        }
        Assert-LocalGpoNetworkProtocolInventoryContent -Inventory (Read-LocalGpoInventoryJson -Path (Join-Path $Manifest.BackupPath $networkArtifact[0].RelativePath) -Description 'network-protocol inventory')
    } elseif ($networkArtifact.Count -gt 0) {
        throw 'A legacy recovery manifest contains an unsupported network-protocol inventory.'
    }
    $storedServicePolicyArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'StoredServicePolicyInventory')
    if ($Manifest.SchemaVersion -in @('1.5.0', '1.6.0')) {
        if ($storedServicePolicyArtifact.Count -ne 1 -or -not $storedServicePolicyArtifact[0].Required -or
            $storedServicePolicyArtifact[0].Status -ne 'Captured' -or
            ([string]$storedServicePolicyArtifact[0].RelativePath).Replace('\', '/') -ne 'Inventories/service-policy.json') {
            throw 'The durable stored service-policy inventory is missing or has an invalid required/path record.'
        }
        $storedServicePolicyInventory = Read-LocalGpoInventoryJson -Path (Join-Path $Manifest.BackupPath $storedServicePolicyArtifact[0].RelativePath) -Description 'stored service-policy inventory'
        Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $storedServicePolicyInventory -Manifest $Manifest
    } elseif ($storedServicePolicyArtifact.Count -gt 0) {
        throw 'A legacy recovery manifest contains an unsupported stored service-policy inventory.'
    }
    $listenerArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'WinRMListenerInventory')
    $membershipArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'MembershipInventory')
    $featureArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'OptionalFeatureInventory')
    if ($listenerArtifact.Count -eq 1 -and $membershipArtifact.Count -eq 1 -and $featureArtifact.Count -eq 1 -and
        $listenerArtifact[0].Status -eq 'Captured' -and $membershipArtifact[0].Status -eq 'Captured' -and $featureArtifact[0].Status -eq 'Captured') {
        Assert-LocalGpoChannelInventoryContent `
            -ListenerPath (Join-Path $Manifest.BackupPath $listenerArtifact[0].RelativePath) `
            -MembershipPath (Join-Path $Manifest.BackupPath $membershipArtifact[0].RelativePath) `
            -FeaturePath (Join-Path $Manifest.BackupPath $featureArtifact[0].RelativePath) `
            -ChannelSelections $Manifest.Selection.ChannelSelections
    }
    $stageArtifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -like 'MembershipStageInventory:*' })
    if ($Manifest.SchemaVersion -eq '1.2.0' -and $stageArtifacts.Count -gt 0) {
        throw 'The durable membership stage inventory requires recovery manifest schema 1.3.0 or later.'
    }
    foreach ($stageArtifact in $stageArtifacts) {
        $stageName = [string]$stageArtifact.Name
        if ($stageName -notmatch '^MembershipStageInventory:([0-9a-fA-F]{32})$' -or
            $stageArtifact.Kind -ne 'Inventory' -or -not [bool]$stageArtifact.Required -or $stageArtifact.Status -ne 'Captured') {
            throw "The durable membership stage inventory artifact '$stageName' has an invalid manifest record."
        }
        $operationId = [string]$Matches[1]
        $expectedRelativePath = 'Inventories/membership-stages/' + $operationId.ToLowerInvariant() + '.json'
        if (([string]$stageArtifact.RelativePath).Replace('\', '/') -ne $expectedRelativePath) {
            throw "The durable membership stage inventory artifact '$stageName' has an invalid path."
        }
        $stagePath = Join-Path $Manifest.BackupPath $stageArtifact.RelativePath
        $stageInventory = Read-LocalGpoInventoryJson -Path $stagePath -Description 'membership stage inventory'
        $operationName = [string]$stageInventory.OperationName
        if ($operationName -notin @($Manifest.Selection.SelectedOperations)) {
            throw "The durable membership stage inventory '$stageName' is not associated with a selected operation."
        }
        $groupSid = switch ($operationName) {
            'Remove Admin Users' { 'S-1-5-32-544'; break }
            'Remove RDP Users' { 'S-1-5-32-555'; break }
            default { throw "The durable membership stage inventory '$stageName' has an unsupported operation." }
        }
        Assert-LocalGpoMembershipStageInventoryContent -Inventory $stageInventory -OperationId $operationId -OperationName $operationName -GroupSid $groupSid
    }
    $networkStageArtifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -like 'NetworkProtocolStageInventory:*' })
    if ($Manifest.SchemaVersion -notin @('1.4.0', '1.5.0', '1.6.0') -and $networkStageArtifacts.Count -gt 0) {
        throw 'The durable network-protocol stage inventory requires recovery manifest schema 1.4.0 or later.'
    }
    foreach ($stageArtifact in $networkStageArtifacts) {
        $stageName = [string]$stageArtifact.Name
        if ($stageName -notmatch '^NetworkProtocolStageInventory:([0-9a-fA-F]{32})$' -or
            $stageArtifact.Kind -ne 'Inventory' -or -not [bool]$stageArtifact.Required -or $stageArtifact.Status -ne 'Captured' -or
            ([string]$stageArtifact.RelativePath).Replace('\', '/') -ne ('Inventories/network-protocol-stages/' + $Matches[1].ToLowerInvariant() + '.json')) {
            throw "The durable network-protocol stage inventory artifact '$stageName' has an invalid manifest record."
        }
        $operationId = [string]$Matches[1]
        $stagePath = Join-Path $Manifest.BackupPath $stageArtifact.RelativePath
        $stageInventory = Read-LocalGpoInventoryJson -Path $stagePath -Description 'network-protocol stage inventory'
        if ([string]$stageInventory.OperationName -ne 'Disable Unused Network Protocols' -or
            'Disable Unused Network Protocols' -notin @($Manifest.Selection.SelectedOperations)) {
            throw "The durable network-protocol stage inventory '$stageName' is not associated with a selected operation."
        }
        Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $stageInventory -OperationId $operationId -OperationName 'Disable Unused Network Protocols'
    }
    $optionalFeatureStageArtifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -like 'OptionalFeatureStageInventory:*' })
    if ($Manifest.SchemaVersion -notin @('1.5.0', '1.6.0') -and $optionalFeatureStageArtifacts.Count -gt 0) {
        throw 'The durable optional-feature stage inventory requires recovery manifest schema 1.5.0 or later.'
    }
    foreach ($stageArtifact in $optionalFeatureStageArtifacts) {
        $stageName = [string]$stageArtifact.Name
        if ($stageName -notmatch '^OptionalFeatureStageInventory:([0-9a-fA-F]{32})$' -or
            $stageArtifact.Kind -ne 'Inventory' -or -not [bool]$stageArtifact.Required -or $stageArtifact.Status -ne 'Captured' -or
            ([string]$stageArtifact.RelativePath).Replace('\', '/') -ne ('Inventories/optional-feature-stages/' + $Matches[1].ToLowerInvariant() + '.json')) {
            throw "The durable optional-feature stage inventory artifact '$stageName' has an invalid manifest record."
        }
        $operationId = [string]$Matches[1]
        $stagePath = Join-Path $Manifest.BackupPath $stageArtifact.RelativePath
        $stageInventory = Read-LocalGpoInventoryJson -Path $stagePath -Description 'optional-feature stage inventory'
        if ([string]$stageInventory.OperationName -cne 'Remove Remote Management' -or
            'Remove Remote Management' -notin @($Manifest.Selection.SelectedOperations)) {
            throw "The durable optional-feature stage inventory '$stageName' is not associated with Remove Remote Management."
        }
        Assert-LocalGpoOptionalFeatureStageInventoryContent -Inventory $stageInventory -OperationId $operationId -OperationName 'Remove Remote Management'
    }
    $firewallCleanupStageArtifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -like 'FirewallCleanupStageInventory:*' })
    if ($Manifest.SchemaVersion -ne '1.6.0' -and $firewallCleanupStageArtifacts.Count -gt 0) {
        throw 'The durable remote firewall cleanup stage inventory requires recovery manifest schema 1.6.0 or later.'
    }
    foreach ($stageArtifact in $firewallCleanupStageArtifacts) {
        $stageName = [string]$stageArtifact.Name
        if ($stageName -notmatch '^FirewallCleanupStageInventory:([0-9a-fA-F]{32})$' -or
            $stageArtifact.Kind -ne 'Inventory' -or -not [bool]$stageArtifact.Required -or $stageArtifact.Status -ne 'Captured' -or
            ([string]$stageArtifact.RelativePath).Replace('\', '/') -ne ('Inventories/firewall-cleanup-stages/' + $Matches[1].ToLowerInvariant() + '.json')) {
            throw "The durable remote firewall cleanup stage artifact '$stageName' has an invalid manifest record."
        }
        $operationId = [string]$Matches[1]
        $stagePath = Join-Path $Manifest.BackupPath $stageArtifact.RelativePath
        $stageInventory = Read-LocalGpoInventoryJson -Path $stagePath -Description 'remote firewall cleanup stage inventory'
        if ([string]$stageInventory.OperationName -cne 'Remove Remote Management' -or
            'Remove Remote Management' -notin @($Manifest.Selection.SelectedOperations)) {
            throw "The durable remote firewall cleanup stage artifact '$stageName' is not associated with Remove Remote Management."
        }
        Assert-LocalGpoFirewallCleanupStageInventoryContent -Inventory $stageInventory -OperationId $operationId -Path $stagePath
    }
    $firewallArtifacts = @($Manifest.Artifacts | Where-Object Name -eq 'FirewallRulesInventory')
    if ([bool]$Manifest.Selection.FirewallChangesSelected) {
        if ($firewallArtifacts.Count -ne 1 -or -not $firewallArtifacts[0].Required -or $firewallArtifacts[0].Status -ne 'Captured' -or
            ([string]$firewallArtifacts[0].RelativePath).Replace('\', '/') -ne 'Inventories/firewall-rules.json') {
            throw 'The durable firewall-store inventory is missing or has an invalid required/path record.'
        }
        Assert-LocalGpoFirewallInventoryContent -Path (Join-Path $Manifest.BackupPath $firewallArtifacts[0].RelativePath)
    } elseif ($firewallArtifacts.Count -ne 1 -or $firewallArtifacts[0].Required -or
        $firewallArtifacts[0].Status -ne 'Skipped' -or -not [string]::IsNullOrWhiteSpace([string]$firewallArtifacts[0].RelativePath)) {
        throw 'The durable firewall-store inventory has an invalid -SkipFirewall selection record.'
    }
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw 'The recovery manifest is missing.'
    }
}

function Get-LocalGpoBackupPathLimit {
    [CmdletBinding()]
    param()

    if ($null -ne $script:BackupPathLimitOverride) { return [int]$script:BackupPathLimitOverride }
    # Win32 MAX_PATH is 260 including the terminating NUL, so 259 usable characters.
    $legacyLimit = 259
    $longPathLimit = 32000
    if ($PSVersionTable.PSVersion.Major -ge 6) { return $longPathLimit }
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -ErrorAction Stop).LongPathsEnabled
        if ([int]$value -eq 1) { return $longPathLimit }
    } catch {
        Write-Verbose "LongPathsEnabled is not readable; using the legacy path limit: $($_.Exception.Message)"
    }
    return $legacyLimit
}

function Get-LocalGpoBackupLongestRelativeArtifactPath {
    [CmdletBinding()]
    param()

    $operationId = 'f' * 32   # operation IDs are Guid 'N' strings
    $stamp = 'f' * 32         # temporary/previous suffix GUIDs
    $candidates = @(
        "Inventories/firewall-cleanup-stages/$operationId.json",
        "Inventories/network-protocol-stages/$operationId.json",
        "Inventories/optional-feature-stages/$operationId.json",
        "Inventories/membership-stages/$operationId.json",
        'Inventories/winrm-listeners.json',
        'Inventories/group-memberships.json',
        "run-manifest.json.$stamp.previous",
        "ownership-journal.jsonl.$stamp.tmp",
        'registry-policy-recovery.jsonl',
        'owned-state-recovery.json',
        'RegistryPolicy/Machine-Registry.pol',
        # LGPO /b writes LGPO\{GUID}\DomainSysvol\GPO\... beneath the run folder.
        ('LGPO/{' + ('f' * 8) + '-ffff-ffff-ffff-' + ('f' * 12) + '}/DomainSysvol/GPO/Machine/microsoft/windows nt/Audit/audit.csv')
    )
    return @($candidates | Sort-Object -Property Length -Descending)[0]
}

function Assert-LocalGpoBackupPathWithinLimit {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$BackupPath)

    $limit = Get-LocalGpoBackupPathLimit
    $longestRelative = Get-LocalGpoBackupLongestRelativeArtifactPath
    $computed = $BackupPath.TrimEnd('\', '/').Length + 1 + $longestRelative.Length
    if ($computed -gt $limit) {
        $root = Split-Path -Parent $BackupPath
        throw ("Backup root '{0}' is too long: the longest recovery artifact path under run folder '{1}' would be {2} characters ('{3}'), exceeding the {4}-character limit on this host (PowerShell {5}). Choose a shorter -RecoveryDirectory / LogPath so no mutation or LGPO /b starts with a path that cannot be written." -f $root, $BackupPath, $computed, $longestRelative, $limit, $PSVersionTable.PSVersion)
    }
    return $computed
}

function Prepare-LocalGpoBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$LGPOPath,
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string[]]$SelectedOperations = @(),
        $ChannelSelections = @{},
        [switch]$SkipFirewall
    )

    $resolvedChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $ChannelSelections
    $resolvedBackupPath = [IO.Path]::GetFullPath($BackupPath)
    $null = Assert-LocalGpoBackupPathWithinLimit -BackupPath $resolvedBackupPath
    if (Test-Path -LiteralPath $resolvedBackupPath) {
        throw "Recovery run directory already exists; refusing to overwrite an earlier run: '$resolvedBackupPath'."
    }
    $recoveryParent = Split-Path -Parent $resolvedBackupPath
    New-Item -ItemType Directory -Path $recoveryParent -Force -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path $resolvedBackupPath -ErrorAction Stop | Out-Null
    $permissionState = Set-LocalGpoRecoveryDirectoryPermissions -Path $resolvedBackupPath
    $recoveryScope = Get-LocalGpoRecoveryScopeIdentity -BackupPath $resolvedBackupPath

    $lgpoBackupPath = Join-Path $resolvedBackupPath 'LGPO'
    $registryBackupDirectory = Join-Path $resolvedBackupPath 'RegistryPolicy'
    $inventoryDirectory = Join-Path $resolvedBackupPath 'Inventories'
    $seceditPath = Join-Path $resolvedBackupPath 'security-policy.inf'
    $auditpolPath = Join-Path $resolvedBackupPath 'audit-policy.csv'
    $firewallPath = Join-Path $resolvedBackupPath 'firewall.wfw'
    $manifestPath = Join-Path $resolvedBackupPath 'run-manifest.json'
    New-Item -ItemType Directory -Path $lgpoBackupPath -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path $registryBackupDirectory -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path $inventoryDirectory -ErrorAction Stop | Out-Null

    $manifest = [pscustomobject]@{
        SchemaVersion = '1.6.0'
        RunId = [IO.Path]::GetFileName($resolvedBackupPath)
        BackupPath = $resolvedBackupPath
        RecoveryScope = $recoveryScope
        Status = 'Preparing'
        StartedAtUtc = [DateTime]::UtcNow.ToString('o')
        UpdatedAtUtc = $null
        CompletedAtUtc = $null
        MachineIdentity = $null
        Selection = [pscustomobject]@{
            FirewallChangesSelected = (-not $SkipFirewall.IsPresent)
            SelectedOperations = @($SelectedOperations | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique)
            ChannelSelections = $resolvedChannelSelections
        }
        PermissionProtection = $permissionState
        Artifacts = @()
        PreparationErrors = @()
        Commands = @('LGPO /b', 'secedit /export', 'auditpol /backup', 'registry.pol/gpt.ini copy', 'netsh advfirewall export')
    }
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

    try {
        $manifest.MachineIdentity = Get-LocalGpoMachineIdentity
        if ($null -eq $manifest.MachineIdentity -or
            [string]::IsNullOrWhiteSpace([string]$manifest.MachineIdentity.ComputerName) -or
            [string]::IsNullOrWhiteSpace([string]$manifest.MachineIdentity.MachineGuid)) {
            throw 'Machine identity inventory is incomplete.'
        }
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        $lgpoPendingName = 'LGPOBackup'
        Add-LocalGpoManifestArtifact -Manifest $manifest -Name $lgpoPendingName -Kind 'DirectoryBackup' -Required $false -Status 'Pending' -Path $lgpoBackupPath | Out-Null
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        $lgpoResult = Invoke-LGPONativeCommand -ExecutablePath $LGPOPath -ArgumentList @('/b', $lgpoBackupPath)
        if ($lgpoResult.ExitCode -ne 0) {
            throw "LGPO /b failed with exit code $($lgpoResult.ExitCode). Output: $($lgpoResult.Output)"
        }
        $lgpoMetadata = @(Get-ChildItem -LiteralPath $lgpoBackupPath -Filter 'Backup.xml' -File -Recurse -ErrorAction Stop)
        if ($lgpoMetadata.Count -eq 0) {
            throw "LGPO /b returned success but created no Backup.xml metadata under '$lgpoBackupPath'. Output: $($lgpoResult.Output)"
        }
        foreach ($metadataFile in $lgpoMetadata) {
            Assert-LocalGpoBackupArtifactContent -Path $metadataFile.FullName -Kind 'LGPOXml'
        }
        $lgpoFiles = @(Get-ChildItem -LiteralPath $lgpoBackupPath -File -Recurse -ErrorAction Stop)
        if ($lgpoFiles.Count -eq 0) { throw "LGPO /b produced no backup files under '$lgpoBackupPath'." }
        $lgpoTotalLength = [long]0
        foreach ($file in $lgpoFiles) {
            $metadata = Get-LocalGpoBackupFileMetadata -Path $file.FullName -BackupRoot $resolvedBackupPath
            $artifactName = 'LGPOFile:' + $metadata.RelativePath
            Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'LGPOBackupFile' -Required $true -Status 'Captured' -Path $file.FullName -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc | Out-Null
            $lgpoTotalLength += $metadata.Length
        }
        Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name $lgpoPendingName -Status 'Captured' -Path $lgpoMetadata[0].DirectoryName -Length $lgpoTotalLength -Reason ("Validated {0} LGPO backup files." -f $lgpoFiles.Count)
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        $storedServicePolicyInventory = Get-LocalGpoStoredServicePolicyInventory -LGPOBackupPath $lgpoBackupPath `
            -LGPOFileArtifacts @($manifest.Artifacts | Where-Object { [string]$_.Name -like 'LGPOFile:*' })
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'StoredServicePolicyInventory' `
            -Path (Join-Path $inventoryDirectory 'service-policy.json') -Inventory $storedServicePolicyInventory

        Add-LocalGpoManifestArtifact -Manifest $manifest -Name 'SecurityPolicy' -Kind 'SecurityTemplate' -Required $true -Status 'Pending' -Path $seceditPath | Out-Null
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        $null = Invoke-LocalGpoBackupNativeCommand -ExecutablePath 'secedit.exe' -ArgumentList @(
            '/export', '/cfg', $seceditPath, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', 'REGKEYS', 'SERVICES'
        )
        Assert-LocalGpoBackupArtifactContent -Path $seceditPath -Kind 'SecurityTemplate'
        $seceditMetadata = Get-LocalGpoBackupFileMetadata -Path $seceditPath -BackupRoot $resolvedBackupPath
        Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name 'SecurityPolicy' -Status 'Captured' -Path $seceditPath -Length $seceditMetadata.Length -SHA256 $seceditMetadata.SHA256 -LastWriteUtc $seceditMetadata.LastWriteUtc
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        Add-LocalGpoManifestArtifact -Manifest $manifest -Name 'AuditPolicy' -Kind 'AuditPolicyCsv' -Required $true -Status 'Pending' -Path $auditpolPath | Out-Null
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        $null = Invoke-LocalGpoBackupNativeCommand -ExecutablePath 'auditpol.exe' -ArgumentList @('/backup', ('/file:' + $auditpolPath))
        Assert-LocalGpoBackupArtifactContent -Path $auditpolPath -Kind 'AuditPolicyCsv'
        $auditpolMetadata = Get-LocalGpoBackupFileMetadata -Path $auditpolPath -BackupRoot $resolvedBackupPath
        Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name 'AuditPolicy' -Status 'Captured' -Path $auditpolPath -Length $auditpolMetadata.Length -SHA256 $auditpolMetadata.SHA256 -LastWriteUtc $auditpolMetadata.LastWriteUtc
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        $groupPolicyRoot = Join-Path $env:windir 'System32/GroupPolicy'
        $registryPolicySources = @(
            [pscustomobject]@{ Name = 'gpt.ini'; Source = (Join-Path $groupPolicyRoot 'gpt.ini'); Kind = 'GptIni' },
            [pscustomobject]@{ Name = 'Machine-Registry.pol'; Source = (Join-Path $groupPolicyRoot 'Machine/Registry.pol'); Kind = 'RegistryPol' },
            [pscustomobject]@{ Name = 'User-Registry.pol'; Source = (Join-Path $groupPolicyRoot 'User/Registry.pol'); Kind = 'RegistryPol' }
        )
        $registryPolicyRecords = New-Object 'System.Collections.Generic.List[object]'
        foreach ($policyFile in $registryPolicySources) {
            $destinationPath = Join-Path $registryBackupDirectory $policyFile.Name
            $artifactName = 'RegistryPolicy:' + $policyFile.Name
            $sourceState = Get-LocalGpoRegistryPolicySourceState -Path $policyFile.Source
            if ($sourceState -notin @('Present', 'Absent')) {
                throw "Registry policy source '$($policyFile.Source)' returned an invalid inspection state '$sourceState'."
            }
            $exists = $sourceState -eq 'Present'
            Add-LocalGpoManifestArtifact -Manifest $manifest -Name $artifactName -Kind 'RegistryPolicyFile' -Required ([bool]$exists) -Status 'Pending' -Path $destinationPath -SourcePath $policyFile.Source | Out-Null
            Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
            if ($exists) {
                Copy-LocalGpoPolicyFile -Source $policyFile.Source -Destination $destinationPath
                Assert-LocalGpoBackupArtifactContent -Path $destinationPath -Kind $policyFile.Kind
                $metadata = Get-LocalGpoBackupFileMetadata -Path $destinationPath -BackupRoot $resolvedBackupPath
                Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name $artifactName -Status 'Captured' -Path $destinationPath -Length $metadata.Length -SHA256 $metadata.SHA256 -LastWriteUtc $metadata.LastWriteUtc
            } else {
                Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name $artifactName -Status 'Absent' -Path $null -Reason 'The source local policy file did not exist before preparation.'
            }
            $registryPolicyRecords.Add([pscustomobject]@{
                Name = $policyFile.Name
                SourcePath = $policyFile.Source
                Present = [bool]$exists
                Status = if ($exists) { 'Captured' } else { 'Absent' }
                BackupPath = if ($exists) { Get-LocalGpoRelativePath -Root $resolvedBackupPath -Path $destinationPath } else { $null }
            })
            Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        }
        $registryManifestPath = Join-Path $registryBackupDirectory 'files.json'
        $registryJson = ConvertTo-Json -InputObject $registryPolicyRecords.ToArray() -Depth 5
        Write-LocalGpoDurableText -Path $registryManifestPath -Text ($registryJson + [Environment]::NewLine)
        $null = Get-Content -LiteralPath $registryManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $registryManifestMetadata = Get-LocalGpoBackupFileMetadata -Path $registryManifestPath -BackupRoot $resolvedBackupPath
        Add-LocalGpoManifestArtifact -Manifest $manifest -Name 'RegistryPolicyManifest' -Kind 'Inventory' -Required $true -Status 'Captured' -Path $registryManifestPath -Length $registryManifestMetadata.Length -SHA256 $registryManifestMetadata.SHA256 -LastWriteUtc $registryManifestMetadata.LastWriteUtc | Out-Null
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        Add-LocalGpoManifestArtifact -Manifest $manifest -Name 'FirewallPolicy' -Kind 'FirewallExport' -Required $true -Status 'Pending' -Path $firewallPath | Out-Null
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        $null = Invoke-LocalGpoBackupNativeCommand -ExecutablePath 'netsh.exe' -ArgumentList @('advfirewall', 'export', $firewallPath)
        Assert-LocalGpoBackupArtifactContent -Path $firewallPath -Kind 'FirewallExport'
        $firewallMetadata = Get-LocalGpoBackupFileMetadata -Path $firewallPath -BackupRoot $resolvedBackupPath
        Set-LocalGpoManifestArtifactStatus -Manifest $manifest -Name 'FirewallPolicy' -Status 'Captured' -Path $firewallPath -Length $firewallMetadata.Length -SHA256 $firewallMetadata.SHA256 -LastWriteUtc $firewallMetadata.LastWriteUtc
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath

        $priorPolicyInventory = Get-LocalGpoPolicyInventory -FirewallChangesSelected:(-not $SkipFirewall.IsPresent)
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'PriorPolicyInventory' -Path (Join-Path $inventoryDirectory 'prior-policy.json') -Inventory $priorPolicyInventory

        $registryInventory = Get-LocalGpoRegistryInventory
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'RegistryValuesInventory' -Path (Join-Path $inventoryDirectory 'registry-values.json') -Inventory $registryInventory

        $serviceInventory = Get-LocalGpoServiceInventory
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'ServiceInventory' -Path (Join-Path $inventoryDirectory 'services.json') -Inventory $serviceInventory

        $membershipInventory = Get-LocalGpoMembershipInventory -ChannelSelections $resolvedChannelSelections
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'MembershipInventory' -Path (Join-Path $inventoryDirectory 'group-memberships.json') -Inventory $membershipInventory

        $listenerInventory = Get-LocalGpoWinRMListenerInventory -ChannelSelection $resolvedChannelSelections.WinRM -ServiceInventory $serviceInventory
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'WinRMListenerInventory' -Path (Join-Path $inventoryDirectory 'winrm-listeners.json') -Inventory $listenerInventory

        $featureInventory = Get-LocalGpoOptionalFeatureInventory
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'OptionalFeatureInventory' -Path (Join-Path $inventoryDirectory 'optional-features.json') -Inventory $featureInventory

        $networkProtocolInventory = Get-LocalGpoNetworkProtocolInventory
        Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $networkProtocolInventory
        Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'NetworkProtocolInventory' -Path (Join-Path $inventoryDirectory 'network-protocols.json') -Inventory $networkProtocolInventory
        if (-not $SkipFirewall) {
            $firewallInventory = Get-LocalGpoFirewallRuleInventory
            Write-LocalGpoInventoryArtifact -Manifest $manifest -ManifestPath $manifestPath -Name 'FirewallRulesInventory' -Path (Join-Path $inventoryDirectory 'firewall-rules.json') -Inventory $firewallInventory
        } else {
            Add-LocalGpoManifestArtifact -Manifest $manifest -Name 'FirewallRulesInventory' -Kind 'Inventory' -Required $false -Status 'Skipped' -Reason 'Firewall changes were suppressed by -SkipFirewall.' | Out-Null
            Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        }

        Assert-LocalGpoBackupManifestReady -Manifest $manifest -ManifestPath $manifestPath -AllowPreparing
        $manifest.Status = 'Ready'
        $manifest.CompletedAtUtc = [DateTime]::UtcNow.ToString('o')
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
        $validatedManifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($validatedManifest.Status -ne 'Ready' -or $validatedManifest.SchemaVersion -ne '1.6.0') {
            throw 'The durable recovery manifest failed its final status or schema validation.'
        }
        Assert-LocalGpoBackupManifestReady -Manifest $validatedManifest -ManifestPath $manifestPath

        return [pscustomobject]@{
            Status = [string]$validatedManifest.Status
            ManifestPath = $manifestPath
            BackupPath = $resolvedBackupPath
            LGPOBackupPath = $lgpoBackupPath
            SecurityPolicyPath = $seceditPath
            AuditPolicyPath = $auditpolPath
            RegistryPolicyPath = $registryBackupDirectory
            RegistryManifest = $registryManifestPath
            FirewallPolicyPath = $firewallPath
            InventoriesPath = $inventoryDirectory
            CompletedAt = [DateTime]::Parse($validatedManifest.CompletedAtUtc).ToLocalTime()
            Commands = $validatedManifest.Commands
        }
    } catch {
        $failureMessage = $_.Exception.Message
        $manifest.Status = 'Failed'
        $manifest.CompletedAtUtc = [DateTime]::UtcNow.ToString('o')
        $manifest.PreparationErrors = @($manifest.PreparationErrors) + @([pscustomobject]@{ AtUtc = [DateTime]::UtcNow.ToString('o'); Message = $failureMessage })
        foreach ($artifact in @($manifest.Artifacts | Where-Object Status -eq 'Pending')) {
            $artifact.Status = 'Failed'
            if ([string]::IsNullOrWhiteSpace($artifact.Reason)) { $artifact.Reason = $failureMessage }
        }
        try { Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath }
        catch { $failureMessage += " Manifest could not be updated after failure: $($_.Exception.Message)" }
        throw "Pre-hardening recovery preparation failed: $failureMessage"
    }
}

function Get-LocalGpoEpicMutationDefinitions {
    [CmdletBinding()]
    param()

    return @{
        'Change Administrator Password' = 'Step 1/13'
        'Remove Admin Users' = 'Step 2/13'
        'Zulu Passwords' = 'Step 3/13'
        'Create VSS Snapshot' = 'Pre-hardening VSS snapshot'
        'Configure Firewall' = 'Step 4/13'
        'Add Firewall Ports' = 'Step 4/13'
        'Mitigate ZeroLogon' = 'Step 5/13'
        'Mitigate EternalBlue' = 'Step 6/13'
        'Remove RDP Users' = 'Step 7/13'
        'Patch Mimikatz' = 'Step 8/13'
        'Remove Remote Management' = 'Step 9/13'
        'Disable Unused Network Protocols' = 'Step 10/13'
        'Configure Splunk' = 'Step 11/13'
        'Add Competition Users' = 'Step 12/13'
        'Set Execution Policy' = 'Step 13/13'
        'Add RDP Users' = 'Step 7/13'
    }
}

function New-LocalGpoMutationPriorStateSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ArtifactName,
        [Parameter(Mandatory = $true)][ValidateSet('RegistryValue', 'Service', 'ServicePolicy', 'Membership', 'OptionalFeature', 'OptionalFeatureStageInventory', 'WinRMListeners', 'FirewallStore', 'FirewallStageInventory', 'RegistryPolicyFile', 'NetworkProtocolInventory', 'NetworkProtocolStageInventory', 'NonRestorableAction', 'Unsupported')][string]$SourceType,
        [string]$Collection,
        [hashtable]$Match = @{},
        [string]$PolicyStore,
        [string[]]$AcceptedStatuses = @('Captured', 'Absent')
    )

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        ArtifactName = $ArtifactName
        SourceType = $SourceType
        Collection = $Collection
        Match = $Match
        PolicyStore = $PolicyStore
        AcceptedStatuses = @($AcceptedStatuses)
    }
}

function New-LocalGpoMutationDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$Identity,
        [Parameter(Mandatory = $true)][ValidateSet('MachineRegistryPolValue', 'MachineRegistryValue', 'LocalGroupMembership', 'LocalAccountCreation', 'Service', 'DirectServiceConfiguration', 'SystemServicePolicy', 'WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService', 'OptionalFeature', 'FirewallProfile', 'FirewallRule', 'FirewallRpcTransformation', 'NetworkAdapterBinding', 'AccountPassword', 'VolumeShadowCopy', 'Software', 'Configuration')][string]$Type,
        [Parameter(Mandatory = $true)][string]$Store,
        [object[]]$PriorStateSources = @(),
        [string]$Channel,
        [AllowEmptyString()][string]$ResourceName,
        [AllowEmptyString()][string]$ResourceInstanceId,
        [switch]$FirewallControlled,
        [switch]$DirectMutation
    )

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        EntryId = $EntryId
        Identity = $Identity
        Type = $Type
        Store = $Store
        PriorStateSources = @($PriorStateSources)
        Channel = $Channel
        ResourceName = $ResourceName
        ResourceInstanceId = $ResourceInstanceId
        FirewallControlled = [bool]$FirewallControlled
        DirectMutation = [bool]$DirectMutation
    }
}

function ConvertTo-LocalGpoFirewallEntrySegment {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Value)

    $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-LocalGpoFirewallInventoryStore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore', 'ActiveStore')][string]$PolicyStore
    )

    $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'FirewallRulesInventory'
    $inventoryPath = Join-Path ([string]$Manifest.BackupPath) ([string](@($Manifest.Artifacts | Where-Object Name -eq 'FirewallRulesInventory')[0].RelativePath))
    Assert-LocalGpoFirewallInventoryContent -Path $inventoryPath
    $matches = @($inventory.Stores | Where-Object { [string]::Equals([string]$_.PolicyStore, $PolicyStore, [StringComparison]::OrdinalIgnoreCase) })
    if ($matches.Count -ne 1 -or [string]$matches[0].Status -ne 'Captured') {
        throw "The validated firewall inventory has no unique captured '$PolicyStore' store."
    }
    return $matches[0]
}

function Get-LocalGpoFirewallBaselineTargets {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)

    $targets = New-Object 'System.Collections.Generic.List[object]'
    foreach ($policyStore in @('localhost', 'PersistentStore')) {
        $store = Get-LocalGpoFirewallInventoryStore -Manifest $Manifest -PolicyStore $policyStore
        foreach ($ruleRecord in @($store.Rules.Items)) {
            $targets.Add([pscustomobject]@{
                PolicyStore = $policyStore
                Name = [string]$ruleRecord.SourceIdentity.Name
                InstanceID = [string]$ruleRecord.SourceIdentity.InstanceID
            })
        }
    }
    return $targets.ToArray()
}

function Get-LocalGpoFirewallOperationOptionArray {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationOptions,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($OperationOptions -is [System.Collections.IDictionary]) {
        if (-not $OperationOptions.Contains($Name)) { return @() }
        return @($OperationOptions[$Name] | Where-Object { $null -ne $_ })
    }
    if ($null -eq $OperationOptions.PSObject.Properties[$Name]) { return @() }
    return @($OperationOptions.$Name | Where-Object { $null -ne $_ })
}

function Get-LocalGpoFirewallRpcTargetArray {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationOptions, [Parameter(Mandatory = $true)][string]$Name)

    return @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $OperationOptions -Name $Name)
}

function Get-LocalGpoFirewallRpcBaselineRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Target,
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore', 'ActiveStore')][string]$PolicyStore
    )

    $store = Get-LocalGpoFirewallInventoryStore -Manifest $Manifest -PolicyStore $PolicyStore
    $matches = @($store.Rules.Items | Where-Object {
        [string]::Equals([string]$_.SourceIdentity.Name, [string]$Target.Name, [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([string]$_.SourceIdentity.InstanceID, [string]$Target.InstanceID, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -ne 1) {
        throw "RPC firewall target '$PolicyStore/$($Target.Name)/$($Target.InstanceID)' is not uniquely present in the hash-validated backup inventory."
    }
    $record = $matches[0]
    if ([string]$record.SourceIdentity.PolicyStore -cne $PolicyStore -or
        [string]$record.Identity -cne "FirewallRule:${PolicyStore}:$([string]$Target.Name):$([string]$Target.InstanceID)") {
        throw "RPC firewall target '$PolicyStore/$($Target.Name)/$($Target.InstanceID)' has an invalid stored identity."
    }
    if (-not (Test-LocalGpoFirewallRpcRuleObservation -Observation ([pscustomobject]@{ Observed = [pscustomobject]@{
        Rule = $record.Rule; PortFilter = $record.PortFilter; AddressFilter = $record.AddressFilter
        ApplicationFilter = $record.ApplicationFilter; ServiceFilter = $record.ServiceFilter
        InterfaceTypeFilter = $record.InterfaceTypeFilter; InterfaceFilter = $record.InterfaceFilter; SecurityFilter = $record.SecurityFilter
    } }))) {
        throw "RPC firewall target '$PolicyStore/$($Target.Name)/$($Target.InstanceID)' is not an inbound Allow RPC rule in the validated backup inventory."
    }
    return $record
}

function Get-LocalGpoFirewallRpcTransformNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('localhost', 'PersistentStore')][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID
    )

    $identity = $PolicyStore + "`n" + $Name + "`n" + $InstanceID
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($identity)
        $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant().Substring(0, 24)
    } finally { $sha.Dispose() }
    return [pscustomobject]@{
        RpcRuleName = "LocalGpoHardening-ZeroLogon-RPC-$digest"
        ResidualRuleName = "LocalGpoHardening-ZeroLogon-Residual-$digest"
    }
}

function Assert-LocalGpoFirewallRpcTargetSelection {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)]$OperationOptions)

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($target in @(Get-LocalGpoFirewallRpcTargetArray -OperationOptions $OperationOptions -Name 'RpcTransformTargets')) {
        $store = [string]$target.PolicyStore
        $name = [string]$target.Name
        $instanceId = [string]$target.InstanceID
        $hash = [string]$target.ObservationSHA256
        if ($store -notin @('localhost', 'PersistentStore') -or [string]::IsNullOrWhiteSpace($name) -or
            [string]::IsNullOrWhiteSpace($instanceId) -or $hash -notmatch '^[A-Fa-f0-9]{64}$') {
            throw 'The RPC transformation selection contains an invalid writable-store rule identity or discovery hash.'
        }
        $key = "${store}:$name`:$instanceId"
        if (-not $seen.Add($key)) { throw "The RPC transformation selection repeats target '$key'." }
        $null = Get-LocalGpoFirewallRpcBaselineRule -Manifest $Manifest -Target $target -PolicyStore $store
        $names = Get-LocalGpoFirewallRpcTransformNames -PolicyStore $store -Name $name -InstanceID $instanceId
        if ([string]$target.RpcRuleName -cne [string]$names.RpcRuleName -or
            [string]$target.ResidualRuleName -cne [string]$names.ResidualRuleName) {
            throw "RPC firewall target '$key' has unstable generated rule names."
        }
    }

    $domainSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($target in @(Get-LocalGpoFirewallRpcTargetArray -OperationOptions $OperationOptions -Name 'RpcDomainConflicts')) {
        $name = [string]$target.Name
        $instanceId = [string]$target.InstanceID
        if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) {
            throw 'The RPC domain-conflict selection contains an invalid ActiveStore identity.'
        }
        $key = "ActiveStore:${name}:$instanceId"
        if (-not $domainSeen.Add($key)) { throw "The RPC domain-conflict selection repeats target '$key'." }
        $stored = Get-LocalGpoFirewallRpcBaselineRule -Manifest $Manifest -Target $target -PolicyStore 'ActiveStore'
        if ([string]$stored.SourceIdentity.PolicyStoreSourceType -notmatch '(?i)GroupPolicy|GPO' -and
            [string]$stored.SourceIdentity.PolicyStoreSource -in @('localhost', 'PersistentStore')) {
            throw "RPC conflict '$key' does not identify a domain-owned ActiveStore rule."
        }
    }
}

function Get-LocalGpoFirewallRequestedRuleSet {
    [CmdletBinding()]
    param($OperationOptions)

    $requestedRules = @()
    if ($null -ne $OperationOptions) {
        if ($OperationOptions -is [System.Collections.IDictionary] -and $OperationOptions.Contains('RequestedRules')) {
            $requestedRules = @($OperationOptions['RequestedRules'])
        } elseif ($null -ne $OperationOptions.PSObject.Properties['RequestedRules']) {
            $requestedRules = @($OperationOptions.RequestedRules)
        }
    }
    $normalized = New-Object 'System.Collections.Generic.List[object]'
    $identities = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($requestedRule in $requestedRules) {
        $port = 0
        if (-not [int]::TryParse([string]$requestedRule.Port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
            [string]$requestedRule.Protocol -notin @('TCP', 'UDP')) {
            throw 'The durable firewall requested-rule selection contains an invalid protocol or port.'
        }
        $expectedName = "LocalGpoHardening-Allow-$($requestedRule.Protocol)-$port"
        if ([string]$requestedRule.Name -cne $expectedName -or -not $identities.Add($expectedName)) {
            throw 'The durable firewall requested-rule selection contains a duplicate or unstable rule name.'
        }
        $normalized.Add([pscustomobject]@{ Name = $expectedName; Port = $port; Protocol = [string]$requestedRule.Protocol })
    }
    return $normalized.ToArray()
}

function Assert-LocalGpoFirewallImmediatePriorState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$ImmediatePriorState
    )

    if ([string]$Definition.Type -eq 'FirewallRpcTransformation') {
        $names = Get-LocalGpoFirewallRpcTransformNames -PolicyStore ([string]$Definition.Store) `
            -Name ([string]$Definition.ResourceName) -InstanceID ([string]$Definition.ResourceInstanceId)
        if ([string]$ImmediatePriorState.ResourceType -cne 'FirewallRpcTransformation' -or
            [string]$ImmediatePriorState.PolicyStore -cne [string]$Definition.Store -or
            [string]$ImmediatePriorState.Name -cne [string]$Definition.ResourceName -or
            [string]$ImmediatePriorState.InstanceID -cne [string]$Definition.ResourceInstanceId -or
            [string]::IsNullOrWhiteSpace([string]$ImmediatePriorState.ObservedAtUtc) -or
            [string]$ImmediatePriorState.Status -cne 'Captured' -or $null -eq $ImmediatePriorState.Observed) {
            throw "RPC transformation '$($Definition.EntryId)' has no exact immediate prior-state observation."
        }
        $original = $ImmediatePriorState.Observed.Original
        if ([string]$original.ResourceType -cne 'FirewallRule' -or
            [string]$original.PolicyStore -cne [string]$Definition.Store -or
            [string]$original.Name -cne [string]$Definition.ResourceName -or
            [string]$original.InstanceID -cne [string]$Definition.ResourceInstanceId -or
            [string]$original.Status -cne 'Captured' -or $null -eq $original.Observed) {
            throw "RPC transformation '$($Definition.EntryId)' has no captured original firewall rule."
        }
        foreach ($generated in @(
            [pscustomobject]@{ Name = [string]$names.RpcRuleName; Observation = $ImmediatePriorState.Observed.RpcRule },
            [pscustomobject]@{ Name = [string]$names.ResidualRuleName; Observation = $ImmediatePriorState.Observed.ResidualRule }
        )) {
            if ([string]$generated.Observation.ResourceType -cne 'FirewallRule' -or
                [string]$generated.Observation.PolicyStore -cne 'localhost' -or
                [string]$generated.Observation.Name -cne [string]$generated.Name -or
                [string]$generated.Observation.Status -notin @('Captured', 'Absent') -or
                ([string]$generated.Observation.Status -eq 'Captured' -and $null -eq $generated.Observation.Observed)) {
                throw "RPC transformation '$($Definition.EntryId)' has an invalid prior state for generated rule '$($generated.Name)'."
            }
        }
        Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'ImmediatePriorState'
        return
    }

    $requiredResourceType = if ([string]$Definition.Type -eq 'FirewallProfile') { 'FirewallProfile' } else { 'FirewallRule' }
    if ([string]$ImmediatePriorState.ResourceType -cne $requiredResourceType -or
        [string]$ImmediatePriorState.PolicyStore -cne [string]$Definition.Store -or
        [string]$ImmediatePriorState.Name -cne [string]$Definition.ResourceName -or
        (-not [string]::IsNullOrWhiteSpace([string]$Definition.ResourceInstanceId) -and
            [string]$ImmediatePriorState.InstanceID -cne [string]$Definition.ResourceInstanceId) -or
        [string]::IsNullOrWhiteSpace([string]$ImmediatePriorState.ObservedAtUtc) -or
        [string]$ImmediatePriorState.Status -notin @('Captured', 'Absent')) {
        throw "Firewall mutation '$($Definition.EntryId)' has no exact immediate prior-state observation."
    }
    if ([string]$Definition.Type -eq 'FirewallProfile' -and
        ([string]$ImmediatePriorState.Status -ne 'Captured' -or $null -eq $ImmediatePriorState.Observed)) {
        throw "Firewall profile mutation '$($Definition.EntryId)' has no captured profile observation."
    }
    if ([string]$Definition.Type -eq 'FirewallRule' -and
        ([string]$ImmediatePriorState.Status -eq 'Captured' -and $null -eq $ImmediatePriorState.Observed)) {
        throw "Firewall rule mutation '$($Definition.EntryId)' has no captured rule observation."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'ImmediatePriorState'
}

function ConvertTo-LocalGpoFirewallStageRuleObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)]$StoredRule
    )

    return [pscustomobject]@{
        ResourceType = 'FirewallRule'
        PolicyStore = $PolicyStore
        Name = [string]$StoredRule.SourceIdentity.Name
        InstanceID = [string]$StoredRule.SourceIdentity.InstanceID
        Status = 'Captured'
        ObservedAtUtc = ''
        Observed = [pscustomobject]@{
            Identity = [string]$StoredRule.Identity
            Rule = $StoredRule.Rule
            PortFilter = @($StoredRule.PortFilter)
            AddressFilter = @($StoredRule.AddressFilter)
            ApplicationFilter = @($StoredRule.ApplicationFilter)
            ServiceFilter = @($StoredRule.ServiceFilter)
            InterfaceTypeFilter = @($StoredRule.InterfaceTypeFilter)
            InterfaceFilter = @($StoredRule.InterfaceFilter)
            SecurityFilter = @($StoredRule.SecurityFilter)
        }
    }
}

function Assert-LocalGpoRemoteFirewallRuleCapture {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Capture,
        [Parameter(Mandatory = $true)][string]$PolicyStore,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstanceID,
        [Parameter(Mandatory = $true)][string]$Description
    )

    if ($null -eq $Capture -or
        [string]$Capture.Identity -cne "FirewallRule:${PolicyStore}:${Name}:${InstanceID}" -or
        $null -eq $Capture.Rule -or
        [string]$Capture.Rule.Name -cne $Name -or
        [string]$Capture.Rule.InstanceID -cne $InstanceID) {
        throw "$Description does not contain the exact selected firewall rule instance."
    }
    foreach ($filterName in @('PortFilter', 'AddressFilter', 'ApplicationFilter', 'ServiceFilter', 'InterfaceTypeFilter', 'InterfaceFilter', 'SecurityFilter')) {
        if ($null -eq $Capture.PSObject.Properties[$filterName] -or @($Capture.$filterName).Count -eq 0) {
            throw "$Description is missing the '$filterName' filter set."
        }
    }
}

function Assert-LocalGpoRemoteFirewallCleanupIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)][object[]]$PriorStateReferences
    )

    $channel = [string]$Definition.Channel
    $store = [string]$Definition.Store
    $name = [string]$Definition.ResourceName
    $instanceId = [string]$Definition.ResourceInstanceId
    if ($OperationName -cne 'Remove Remote Management' -or [string]$Definition.Type -cne 'FirewallRule' -or
        -not [bool]$Definition.DirectMutation -or -not [bool]$Definition.FirewallControlled -or
        $channel -notin @('RDP', 'WinRM', 'SSH') -or $store -notin @('localhost', 'PersistentStore') -or
        [string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($instanceId)) {
        throw 'Remote firewall removal is restricted to exact selected channel/store/rule entries.'
    }
    $segment = ConvertTo-LocalGpoFirewallEntrySegment ("${store}|${channel}|${name}|${instanceId}")
    $expectedEntryId = "Firewall.RemoteManagement.${channel}.${store}.${segment}"
    if ([string]$Definition.EntryId -cne $expectedEntryId -or
        [string]$Definition.Identity -cne "FirewallRule:${store}:${name}:$instanceId") {
        throw 'Remote firewall mutation entry does not encode its exact store, channel, Name, and InstanceID.'
    }
    $expectedProperties = @('Action', 'Channel', 'PolicyStore', 'Name', 'InstanceID')
    if ([string]$IntendedState.Action -cne 'Remove' -or
        [string]$IntendedState.Channel -cne $channel -or
        [string]$IntendedState.PolicyStore -cne $store -or
        [string]$IntendedState.Name -cne $name -or
        [string]$IntendedState.InstanceID -cne $instanceId -or
        ((@($IntendedState.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($expectedProperties | Sort-Object)) -join '|')) {
        throw "Remote firewall mutation '$($Definition.EntryId)' has invalid exact-removal intent."
    }
    if (@($PriorStateReferences).Count -ne 2) { throw 'Remote firewall removal requires preparation and operation-stage prior-state references.' }
    $baseline = @($PriorStateReferences | Where-Object { [string]$_.SelectorType -ceq 'FirewallStore' })
    $stage = @($PriorStateReferences | Where-Object { [string]$_.SelectorType -ceq 'FirewallStageInventory' })
    if ($baseline.Count -ne 1 -or $stage.Count -ne 1 -or
        [string]$baseline[0].PolicyStore -cne $store -or [string]$baseline[0].Collection -cne 'Rules' -or
        [string]$baseline[0].Match.Name -cne $name -or [string]$baseline[0].Match.InstanceID -cne $instanceId -or
        [string]$baseline[0].StateStatus -notin @('Captured', 'Absent') -or
        [string]$stage[0].PolicyStore -cne $store -or [string]$stage[0].Collection -cne 'Rules' -or
        [string]$stage[0].Match.Channel -cne $channel -or [string]$stage[0].Match.Name -cne $name -or
        [string]$stage[0].Match.InstanceID -cne $instanceId -or [string]$stage[0].StateStatus -cne 'Captured' -or
        $null -eq $stage[0].StoredRule) {
        throw "Remote firewall mutation '$($Definition.EntryId)' has invalid hash-validated preparation or stage evidence."
    }
    if ([string]$ImmediatePriorState.ResourceType -cne 'FirewallRule' -or
        [string]$ImmediatePriorState.PolicyStore -cne $store -or
        [string]$ImmediatePriorState.Name -cne $name -or
        [string]$ImmediatePriorState.InstanceID -cne $instanceId -or
        [string]$ImmediatePriorState.Status -cne 'Captured') {
        throw "Remote firewall mutation '$($Definition.EntryId)' has an invalid immediate prior-state identity."
    }
    Assert-LocalGpoRemoteFirewallRuleCapture -Capture $ImmediatePriorState.Observed -PolicyStore $store -Name $name `
        -InstanceID $instanceId -Description "Remote firewall mutation '$($Definition.EntryId)' immediate prior state"
    $stageObservation = ConvertTo-LocalGpoFirewallStageRuleObservation -PolicyStore $store -StoredRule $stage[0].StoredRule
    if ([string]$stageObservation.Name -cne $name -or [string]$stageObservation.InstanceID -cne $instanceId -or
        [string](Get-LocalGpoFirewallObservationHash -Observation $stageObservation) -cne
            [string](Get-LocalGpoFirewallObservationHash -Observation $ImmediatePriorState)) {
        throw "Remote firewall rule '$store/$name/$instanceId' changed after its durable step-stage observation."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'IntendedState'
}

function Assert-LocalGpoRemoteFirewallCleanupObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    $expectedProperties = @('ResourceType', 'PolicyStore', 'Name', 'InstanceID', 'Status', 'ObservedAtUtc', 'Observed', 'Outcome')
    if (((@($ObservedState.PSObject.Properties.Name | Sort-Object)) -join '|') -cne ((@($expectedProperties | Sort-Object)) -join '|') -or
        [string]$ObservedState.ResourceType -cne 'FirewallRule' -or
        [string]$ObservedState.PolicyStore -cne [string]$IntendedState.PolicyStore -or
        [string]$ObservedState.Name -cne [string]$IntendedState.Name -or
        [string]$ObservedState.InstanceID -cne [string]$IntendedState.InstanceID -or
        [string]$ObservedState.Status -notin @('Captured', 'Absent') -or
        [string]::IsNullOrWhiteSpace([string]$ObservedState.ObservedAtUtc)) {
        throw "Remote firewall mutation '$($Definition.EntryId)' has an invalid exact rule observation."
    }
    if ([string]$ObservedState.Status -eq 'Absent') {
        if ($null -ne $ObservedState.Observed -or [string]$ObservedState.Outcome -cne 'Removed') {
            throw "Remote firewall mutation '$($Definition.EntryId)' has an inconsistent absent-rule outcome."
        }
    } else {
        Assert-LocalGpoRemoteFirewallRuleCapture -Capture $ObservedState.Observed `
            -PolicyStore ([string]$IntendedState.PolicyStore) -Name ([string]$IntendedState.Name) `
            -InstanceID ([string]$IntendedState.InstanceID) -Description "Remote firewall mutation '$($Definition.EntryId)' observation"
        $expectedOutcome = if ([string](Get-LocalGpoFirewallObservationHash -Observation $ObservedState) -ceq
            [string](Get-LocalGpoFirewallObservationHash -Observation $ImmediatePriorState)) { 'StillPresent' } else { 'Changed' }
        if ([string]$ObservedState.Outcome -cne $expectedOutcome) {
            throw "Remote firewall mutation '$($Definition.EntryId)' has an outcome that does not match its observed rule state."
        }
    }
    if ($RequireSuccess -and ([string]$ObservedState.Status -cne 'Absent' -or [string]$ObservedState.Outcome -cne 'Removed')) {
        throw "Remote firewall mutation '$($Definition.EntryId)' did not verify exact-instance removal."
    }
}

function Assert-LocalGpoRemoteFirewallCleanupOperationIntentRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Record,
        [Parameter(Mandatory = $true)][string]$OperationId
    )

    $options = @{}
    foreach ($property in @($Record.OperationOptions.PSObject.Properties)) {
        $options[[string]$property.Name] = $property.Value
    }
    $stageArtifactName = [string]$options.FirewallCleanupStageArtifactName
    $targets = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $options -Name 'FirewallCleanupTargets')
    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    $sshSelection = if ([bool]$options.SkipSSH) { 'Preserved' } else { 'TeardownSelected' }
    $firewallAllowed = [bool]$Manifest.Selection.FirewallChangesSelected -and
        -not [bool]$options.SkipFirewallRules -and -not [bool]$options.SkipFirewall
    $anyChannelSelected = $selections.RDP -eq 'TeardownSelected' -or
        $selections.WinRM -eq 'TeardownSelected' -or $sshSelection -eq 'TeardownSelected'
    $stageRequired = $firewallAllowed -and $anyChannelSelected

    if (-not $stageRequired) {
        if (-not [string]::IsNullOrWhiteSpace($stageArtifactName) -or $targets.Count -ne 0) {
            throw 'Remote firewall cleanup intent contains stage evidence despite preserved firewall/channel selections.'
        }
        return
    }
    if ($stageArtifactName -cne ('FirewallCleanupStageInventory:' + $OperationId.ToLowerInvariant())) {
        throw 'Remote firewall cleanup intent has no operation-bound stage inventory name.'
    }

    $stageInventory = Get-LocalGpoValidatedFirewallCleanupStageInventory -Manifest $Manifest `
        -ArtifactName $stageArtifactName -OperationId $OperationId -OperationOptions $options
    $artifact = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq $stageArtifactName -and [string]$_.Status -ceq 'Captured' })
    $priorArtifact = @($Record.PriorState.Artifacts | Where-Object { [string]$_.Name -ceq $stageArtifactName })
    if ($artifact.Count -ne 1 -or $priorArtifact.Count -ne 1 -or
        [string]$priorArtifact[0].RelativePath -cne [string]$artifact[0].RelativePath -or
        [string]$priorArtifact[0].SHA256 -cne [string]$artifact[0].SHA256 -or
        [string]::IsNullOrWhiteSpace([string]$artifact[0].SHA256)) {
        throw 'Remote firewall cleanup intent does not retain the exact durable stage artifact reference.'
    }
    $expectedTargets = @(Get-LocalGpoRemoteFirewallCleanupTargets -Inventory $stageInventory | Sort-Object PolicyStore, Name, InstanceID)
    $recordedTargets = @($targets | Sort-Object PolicyStore, Name, InstanceID)
    if ((ConvertTo-Json -InputObject $expectedTargets -Compress -Depth 8) -cne
        (ConvertTo-Json -InputObject $recordedTargets -Compress -Depth 8)) {
        throw 'Remote firewall cleanup intent targets do not match its durable operation-stage inventory.'
    }
}

function Assert-LocalGpoFirewallRpcTransformationIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState
    )

    if ($OperationName -cne 'Mitigate ZeroLogon' -or [string]$Definition.Type -cne 'FirewallRpcTransformation' -or
        [string]$Definition.EntryId -notmatch '^Firewall\.ZeroLogon\.Rule\.[A-Za-z0-9_-]+$') {
        throw 'The RPC firewall transformation contract is restricted to Mitigate ZeroLogon concrete rule entries.'
    }
    $names = Get-LocalGpoFirewallRpcTransformNames -PolicyStore ([string]$Definition.Store) `
        -Name ([string]$Definition.ResourceName) -InstanceID ([string]$Definition.ResourceInstanceId)
    $expected = [ordered]@{
        Action = 'TransformRpc'
        PolicyStore = [string]$Definition.Store
        Name = [string]$Definition.ResourceName
        InstanceID = [string]$Definition.ResourceInstanceId
        RpcRuleName = [string]$names.RpcRuleName
        ResidualRuleName = [string]$names.ResidualRuleName
        Protocol = 'TCP'
        LocalPort = 'RPC'
        RemoteAddress = @('LocalSubnet')
    }
    if ([string]$IntendedState.Action -cne $expected.Action -or
        [string]$IntendedState.PolicyStore -cne $expected.PolicyStore -or
        [string]$IntendedState.Name -cne $expected.Name -or
        [string]$IntendedState.InstanceID -cne $expected.InstanceID -or
        [string]$IntendedState.RpcRuleName -cne $expected.RpcRuleName -or
        [string]$IntendedState.ResidualRuleName -cne $expected.ResidualRuleName -or
        [string]$IntendedState.Protocol -cne $expected.Protocol -or
        [string]$IntendedState.LocalPort -cne $expected.LocalPort -or
        (@($IntendedState.RemoteAddress) -join '|') -cne 'LocalSubnet') {
        throw "RPC transformation '$($Definition.EntryId)' has an invalid intended state."
    }
    $actualProperties = @($IntendedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    $expectedProperties = @($expected.Keys | Sort-Object)
    if (($actualProperties -join '|') -ne ($expectedProperties -join '|')) {
        throw "RPC transformation '$($Definition.EntryId)' contains unrecognized or missing intent fields."
    }
}

function Get-LocalGpoOperationMutationDefinitions {
    [CmdletBinding()]
    param(
        [string]$OperationName,
        $NetworkProtocolStageInventory,
        $Manifest,
        $OperationOptions = @{}
    )

    $definitions = New-Object 'System.Collections.Generic.List[object]'
    $registry = 'RegistryValuesInventory'
    $machinePol = 'RegistryPolicy:Machine-Registry.pol'
    $add = {
        param($Operation, $Entry)
        if ([string]::IsNullOrWhiteSpace($OperationName) -or $OperationName -eq $Operation) {
            $definitions.Add($Entry)
        }
    }
    $registryValue = {
        param($Path, $Name, $Collection)
        New-LocalGpoMutationPriorStateSource -ArtifactName $registry -SourceType RegistryValue -Collection $Collection -Match @{ Path = $Path; Name = $Name }
    }
    $service = {
        param($Name)
        New-LocalGpoMutationPriorStateSource -ArtifactName 'ServiceInventory' -SourceType Service -Collection 'Services' -Match @{ Name = $Name }
    }
    $servicePolicy = {
        param($Name)
        New-LocalGpoMutationPriorStateSource -ArtifactName 'StoredServicePolicyInventory' -SourceType ServicePolicy -Collection 'Definitions' -Match @{ ServiceName = $Name }
    }
    $membership = {
        param($Sid)
        New-LocalGpoMutationPriorStateSource -ArtifactName 'MembershipInventory' -SourceType Membership -Collection 'Groups' -Match @{ SID = $Sid }
    }
    $firewallStore = {
        param($Store)
        New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Stores' -PolicyStore $Store
    }
    $registryPolicyValue = {
        param($Path, $Name, $Channel)
        New-LocalGpoMutationPriorStateSource -ArtifactName $registry -SourceType RegistryValue -Collection 'PolicyPathValues' -Match @{ Path = $Path; Name = $Name; Channel = $Channel }
    }
    $machinePolicyDefinition = {
        param($Path, $Name)
        New-LocalGpoMutationPriorStateSource -ArtifactName $machinePol -SourceType RegistryPolicyFile -Collection 'Machine' -Match @{ Path = $Path; Name = $Name }
    }

    $null = & $add 'Change Administrator Password' (New-LocalGpoMutationDefinition -EntryId 'Administrator.Password' -Identity 'LocalAccount:Administrator:Password' -Type AccountPassword -Store 'SAM' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName '' -SourceType Unsupported -AcceptedStatuses @())))
    $null = & $add 'Remove Admin Users' (New-LocalGpoMutationDefinition -EntryId 'Administrators.Membership' -Identity 'LocalGroup:S-1-5-32-544:Members' -Type LocalGroupMembership -Store 'LocalSAM' -PriorStateSources @((& $membership 'S-1-5-32-544')))
    $null = & $add 'Zulu Passwords' (New-LocalGpoMutationDefinition -EntryId 'EligibleAccounts.Passwords' -Identity 'LocalAccount:ExistingEligibleUsers:Passwords' -Type AccountPassword -Store 'SAM' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName '' -SourceType Unsupported -AcceptedStatuses @())))
    $null = & $add 'Create VSS Snapshot' (New-LocalGpoMutationDefinition -EntryId 'FixedVolumes.Snapshots' -Identity 'VolumeShadowCopy:FixedVolumes:NewSnapshots' -Type VolumeShadowCopy -Store 'VolumeShadowCopyService' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName '' -SourceType Unsupported -AcceptedStatuses @())))

    $store = 'localhost'
    if ($OperationName -in @('Configure Firewall', 'Add Firewall Ports')) {
        if ($null -eq $Manifest) {
            if ([string]::IsNullOrWhiteSpace($OperationName)) {
                # A whole-catalog query is used only for operation-name discovery;
                # concrete firewall resources are supplied by each durable run.
                $firewallCatalogStore = $null
            } else {
                throw "A validated backup manifest is required to build the concrete '$OperationName' firewall catalog."
            }
        } else {
            $firewallCatalogStore = Get-LocalGpoFirewallInventoryStore -Manifest $Manifest -PolicyStore 'localhost'
            if ($OperationName -eq 'Configure Firewall') {
                $profileNames = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $OperationOptions -Name 'FirewallProfiles')
                if ($profileNames.Count -eq 0) { $profileNames = @($firewallCatalogStore.Profiles.Items | ForEach-Object { [string]$_.SourceIdentity.Name }) }
                foreach ($profileName in @($profileNames | Sort-Object -Unique)) {
                    $source = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                        -Collection 'Profiles' -PolicyStore $store -Match @{ Name = [string]$profileName }
                    $null = & $add 'Configure Firewall' (New-LocalGpoMutationDefinition `
                        -EntryId ('Firewall.Profile.' + (ConvertTo-LocalGpoFirewallEntrySegment $profileName)) `
                        -Identity ("FirewallProfile:${store}:$profileName") -Type FirewallProfile -Store $store `
                        -PriorStateSources @($source) -ResourceName $profileName -FirewallControlled)
                }

                $cleanupTargets = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $OperationOptions -Name 'FirewallCleanupTargets')
                if ($cleanupTargets.Count -eq 0) { $cleanupTargets = @(Get-LocalGpoFirewallBaselineTargets -Manifest $Manifest) }
                foreach ($target in @($cleanupTargets | Sort-Object PolicyStore, Name, InstanceID -Unique)) {
                    $targetStore = [string]$target.PolicyStore
                    $ruleName = [string]$target.Name
                    $instanceId = [string]$target.InstanceID
                    if ($targetStore -notin @('localhost', 'PersistentStore') -or
                        [string]::IsNullOrWhiteSpace($ruleName) -or [string]::IsNullOrWhiteSpace($instanceId)) {
                        throw 'The firewall cleanup target selection contains an invalid store or rule identity.'
                    }
                    $source = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                        -Collection 'Rules' -PolicyStore $targetStore -Match @{ Name = $ruleName; InstanceID = $instanceId; AllowAbsent = $true }
                    $entrySegment = ConvertTo-LocalGpoFirewallEntrySegment ($ruleName + '|' + $instanceId)
                    $null = & $add 'Configure Firewall' (New-LocalGpoMutationDefinition `
                        -EntryId ("Firewall.Cleanup.${targetStore}.$entrySegment") `
                        -Identity ("FirewallRule:${targetStore}:${ruleName}:$instanceId") -Type FirewallRule -Store $targetStore `
                        -PriorStateSources @($source) -ResourceName $ruleName -ResourceInstanceId $instanceId -FirewallControlled)
                }
            }

            foreach ($requestedRule in @(Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $OperationOptions)) {
                $source = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                    -Collection 'Rules' -PolicyStore $store -Match @{ Name = [string]$requestedRule.Name; AllowAbsent = $true }
                $null = & $add $OperationName (New-LocalGpoMutationDefinition `
                    -EntryId ('Firewall.RequestedRule.' + (ConvertTo-LocalGpoFirewallEntrySegment $requestedRule.Name)) `
                    -Identity ("FirewallRule:${store}:$($requestedRule.Name)") -Type FirewallRule -Store $store `
                    -PriorStateSources @($source) -ResourceName ([string]$requestedRule.Name) -FirewallControlled)
            }

            $staleTargets = @(Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @(Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $OperationOptions) -OperationOptions $OperationOptions)
            foreach ($staleTarget in @($staleTargets | Sort-Object PolicyStore, Name, InstanceID)) {
                $staleStore = [string]$staleTarget.PolicyStore
                $staleName = [string]$staleTarget.Name
                $staleInstanceId = [string]$staleTarget.InstanceID
                if ($staleStore -ne 'localhost') { continue }
                $source = New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                    -Collection 'Rules' -PolicyStore $staleStore -Match @{ Name = $staleName; InstanceID = $staleInstanceId; AllowAbsent = $true }
                $staleSegment = ConvertTo-LocalGpoFirewallEntrySegment ($staleName + '|' + $staleInstanceId)
                $null = & $add 'Configure Firewall' (New-LocalGpoMutationDefinition `
                    -EntryId ("Firewall.StaleRule.${staleStore}.$staleSegment") `
                    -Identity ("FirewallRule:${staleStore}:${staleName}:$staleInstanceId") -Type FirewallRule -Store $staleStore `
                    -PriorStateSources @($source) -ResourceName $staleName -ResourceInstanceId $staleInstanceId -FirewallControlled)
            }
        }
    }
    $null = & $add 'Mitigate ZeroLogon' (New-LocalGpoMutationDefinition -EntryId 'Firewall.ZeroLogon.Discovery' `
        -Identity 'FirewallRpcTransformation:InboundAllowRpc:Discovery' -Type Configuration -Store 'FirewallPolicy' -FirewallControlled)
    if ($OperationName -eq 'Mitigate ZeroLogon' -and $null -ne $Manifest) {
        Assert-LocalGpoFirewallRpcTargetSelection -Manifest $Manifest -OperationOptions $OperationOptions
        foreach ($target in @(Get-LocalGpoFirewallRpcTargetArray -OperationOptions $OperationOptions -Name 'RpcTransformTargets' | Sort-Object PolicyStore, Name, InstanceID)) {
            $targetStore = [string]$target.PolicyStore
            $targetName = [string]$target.Name
            $targetInstance = [string]$target.InstanceID
            $generatedNames = Get-LocalGpoFirewallRpcTransformNames -PolicyStore $targetStore -Name $targetName -InstanceID $targetInstance
            $priorSources = @(
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' `
                    -PolicyStore $targetStore -Match @{ Name = $targetName; InstanceID = $targetInstance }),
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' `
                    -PolicyStore 'localhost' -Match @{ Name = [string]$generatedNames.RpcRuleName; AllowAbsent = $true }),
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore -Collection 'Rules' `
                    -PolicyStore 'localhost' -Match @{ Name = [string]$generatedNames.ResidualRuleName; AllowAbsent = $true })
            )
            $identitySegment = ConvertTo-LocalGpoFirewallEntrySegment ("${targetStore}|${targetName}|${targetInstance}")
            $null = & $add 'Mitigate ZeroLogon' (New-LocalGpoMutationDefinition `
                -EntryId ("Firewall.ZeroLogon.Rule." + $identitySegment) `
                -Identity ("FirewallRpcTransformation:${targetStore}:${targetName}:$targetInstance") `
                -Type FirewallRpcTransformation -Store $targetStore -PriorStateSources $priorSources `
                -ResourceName $targetName -ResourceInstanceId $targetInstance -FirewallControlled)
        }
    }

    $smbValues = @(
        @{ Name = 'SMB1'; Value = 0 },
        @{ Name = 'SMB2'; Value = 1 },
        @{ Name = 'EnableSecuritySignature'; Value = 1 },
        @{ Name = 'RequireSecuritySignature'; Value = 1 }
    )
    foreach ($value in $smbValues) {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $sources = @((& $registryValue $path $value.Name 'Values'), (& $machinePolicyDefinition $path $value.Name))
        $null = & $add 'Mitigate EternalBlue' (New-LocalGpoMutationDefinition -EntryId ("SMB.$($value.Name)") -Identity ("MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\$($value.Name)") -Type MachineRegistryPolValue -Store 'Machine\Registry.pol' -PriorStateSources $sources)
    }
    $null = & $add 'Remove RDP Users' (New-LocalGpoMutationDefinition -EntryId 'RemoteDesktopUsers.Membership' -Identity 'LocalGroup:S-1-5-32-555:Members' -Type LocalGroupMembership -Store 'LocalSAM' -PriorStateSources @((& $membership 'S-1-5-32-555')) -Channel 'RDP')
    $wdigestPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $null = & $add 'Patch Mimikatz' (New-LocalGpoMutationDefinition -EntryId 'WDigest.UseLogonCredential' -Identity 'MachineRegistryPol:HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential' -Type MachineRegistryPolValue -Store 'Machine\Registry.pol' -PriorStateSources @((& $registryValue $wdigestPath 'UseLogonCredential' 'Values'), (& $machinePolicyDefinition $wdigestPath 'UseLogonCredential')))

    $remoteServices = @(
        @{ Name = 'RemoteRegistry'; Channel = $null },
        @{ Name = 'WinRM'; Channel = 'WinRM' },
        @{ Name = 'TermService'; Channel = 'RDP' },
        @{ Name = 'sshd'; Channel = 'SSH' },
        @{ Name = 'TlntSvr'; Channel = $null }
    )
    foreach ($serviceRecord in $remoteServices) {
        $serviceName = [string]$serviceRecord.Name
        $channel = [string]$serviceRecord.Channel
        $serviceType = if ($serviceName -eq 'WinRM') { 'WinRMService' }
            elseif ($serviceName -in @('RemoteRegistry', 'sshd')) { 'DirectServiceConfiguration' }
            else { 'Service' }
        $servicePriorSources = @((& $service $serviceName))
        if ($serviceType -eq 'DirectServiceConfiguration' -and ($null -eq $Manifest -or [string]$Manifest.SchemaVersion -in @('1.5.0', '1.6.0'))) {
            $servicePriorSources += (& $servicePolicy $serviceName)
        }
        $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId ("Service.$serviceName") -Identity ("Service:$serviceName") -Type $serviceType -Store 'ServiceControlManager' -PriorStateSources $servicePriorSources -Channel $channel -DirectMutation)
    }
    if ($null -eq $Manifest -or [string]$Manifest.SchemaVersion -in @('1.5.0', '1.6.0')) {
        foreach ($serviceName in @('RemoteRegistry', 'WinRM', 'sshd')) {
            $servicePolicyChannel = switch ($serviceName) { 'WinRM' { 'WinRM' } 'sshd' { 'SSH' } default { $null } }
            $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId ("ServicePolicy.$serviceName") `
                -Identity ("SystemServicePolicy:$serviceName") -Type SystemServicePolicy `
                -Store 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' `
                -PriorStateSources @((& $servicePolicy $serviceName), (& $service $serviceName)) -Channel $servicePolicyChannel)
        }
    }
    $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId 'WinRM.PSRemoting' -Identity 'WinRM:PowerShellSessionConfigurations' -Type WinRMPowerShellRemoting -Store 'WSMan:\localhost\Plugin' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName '' -SourceType NonRestorableAction -AcceptedStatuses @('NonRestorable'))) -Channel 'WinRM' -FirewallControlled -DirectMutation)
    $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId 'WinRM.Listeners' -Identity 'WinRM:Listeners' -Type WinRMListener -Store 'WSMan:\localhost\Listener' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName 'WinRMListenerInventory' -SourceType WinRMListeners)) -Channel 'WinRM' -DirectMutation)
    $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId 'TelnetClient.Feature' -Identity 'WindowsOptionalFeature:TelnetClient' -Type OptionalFeature -Store 'WindowsOptionalFeature' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName 'OptionalFeatureInventory' -SourceType OptionalFeature -Collection 'Features' -Match @{ Name = 'TelnetClient' })) -DirectMutation)

    $rdpPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    foreach ($name in @('fDenyTSConnections', 'UserAuthentication')) {
        $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId ("RDP.Policy.$name") -Identity ("MachineRegistryPol:HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\$name") -Type MachineRegistryPolValue -Store 'Machine\Registry.pol' -PriorStateSources @((& $registryPolicyValue $rdpPolicy $name 'RDP'), (& $machinePolicyDefinition $rdpPolicy $name)) -Channel 'RDP')
    }
    $rdpDirectValues = @(
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; Name = 'fDenyTSConnections' },
        @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication' }
    )
    foreach ($value in $rdpDirectValues) {
        $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId ("RDP.Direct.$($value.Name)") -Identity ("RegistryValue:$($value.Path):$($value.Name)") -Type MachineRegistryValue -Store 'LocalRegistry' -PriorStateSources @((& $registryValue $value.Path $value.Name 'Values')) -Channel 'RDP' -DirectMutation)
    }
    $winrmPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    foreach ($name in @('AllowAutoConfig')) {
        $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition -EntryId ("WinRM.Policy.$name") -Identity ("MachineRegistryPol:HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\$name") -Type MachineRegistryPolValue -Store 'Machine\Registry.pol' -PriorStateSources @((& $registryPolicyValue $winrmPolicy $name 'WinRM'), (& $machinePolicyDefinition $winrmPolicy $name)) -Channel 'WinRM')
    }
    if ($OperationName -eq 'Remove Remote Management' -and $null -ne $Manifest) {
        $stageArtifactName = [string]$OperationOptions.FirewallCleanupStageArtifactName
        $cleanupTargets = @(Get-LocalGpoFirewallOperationOptionArray -OperationOptions $OperationOptions -Name 'FirewallCleanupTargets')
        if ($cleanupTargets.Count -gt 0 -and [string]::IsNullOrWhiteSpace($stageArtifactName)) {
            throw 'Remote firewall targets have no operation-bound cleanup-stage inventory.'
        }
        if (-not [string]::IsNullOrWhiteSpace($stageArtifactName)) {
            if ($stageArtifactName -notmatch '^FirewallCleanupStageInventory:([0-9a-fA-F]{32})$') {
                throw 'The remote firewall cleanup-stage artifact name is invalid.'
            }
            $stageOperationId = [string]$Matches[1]
            $stageInventory = Get-LocalGpoValidatedFirewallCleanupStageInventory -Manifest $Manifest `
                -ArtifactName $stageArtifactName -OperationId $stageOperationId -OperationOptions $OperationOptions
            foreach ($target in @($cleanupTargets | Sort-Object PolicyStore, Name, InstanceID)) {
                $channel = [string]$target.Channel
                $targetStore = [string]$target.PolicyStore
                $ruleName = [string]$target.Name
                $instanceId = [string]$target.InstanceID
                if ($channel -notin @('RDP', 'WinRM', 'SSH') -or $targetStore -notin @('localhost', 'PersistentStore') -or
                    [string]::IsNullOrWhiteSpace($ruleName) -or [string]::IsNullOrWhiteSpace($instanceId)) {
                    throw 'The remote firewall target selection contains an invalid channel, store, or exact rule identity.'
                }
                $priorSources = @(
                    (New-LocalGpoMutationPriorStateSource -ArtifactName 'FirewallRulesInventory' -SourceType FirewallStore `
                        -Collection 'Rules' -PolicyStore $targetStore -Match @{ Name = $ruleName; InstanceID = $instanceId; AllowAbsent = $true }),
                    (New-LocalGpoMutationPriorStateSource -ArtifactName $stageArtifactName -SourceType FirewallStageInventory `
                        -Collection 'Rules' -PolicyStore $targetStore -Match @{
                            OperationId = $stageOperationId.ToLowerInvariant()
                            OperationName = 'Remove Remote Management'
                            Channel = $channel
                            Name = $ruleName
                            InstanceID = $instanceId
                        } -AcceptedStatuses @('Captured'))
                )
                $entrySegment = ConvertTo-LocalGpoFirewallEntrySegment ("${targetStore}|${channel}|${ruleName}|${instanceId}")
                $null = & $add 'Remove Remote Management' (New-LocalGpoMutationDefinition `
                    -EntryId ("Firewall.RemoteManagement.${channel}.${targetStore}.${entrySegment}") `
                    -Identity ("FirewallRule:${targetStore}:${ruleName}:$instanceId") -Type FirewallRule -Store $targetStore `
                    -PriorStateSources $priorSources -Channel $channel -ResourceName $ruleName -ResourceInstanceId $instanceId `
                    -FirewallControlled -DirectMutation)
            }
        } elseif ($cleanupTargets.Count -gt 0) {
            throw 'Remote firewall target selection is not backed by durable stage evidence.'
        }
    }

    if ($OperationName -eq 'Disable Unused Network Protocols' -and $null -ne $NetworkProtocolStageInventory) {
        $operationId = [string]$NetworkProtocolStageInventory.OperationId
        if ($operationId -notmatch '^[0-9a-fA-F]{32}$') {
            throw 'The network-protocol mutation catalog requires its durable stage operation identifier.'
        }
        $stageArtifactName = 'NetworkProtocolStageInventory:' + $operationId.ToLowerInvariant()
        foreach ($adapter in @($NetworkProtocolStageInventory.Adapters | Where-Object {
            [string]$_.Status -eq 'Up' -and [string]$_.IPv6Binding.Status -eq 'Captured' -and [bool]$_.IPv6Binding.Enabled
        })) {
            $identity = [string]$adapter.AdapterIdentity
            $match = @{ AdapterIdentity = $identity; Setting = 'IPv6Binding' }
            $sources = @(
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'NetworkProtocolInventory' -SourceType NetworkProtocolInventory -Collection 'Adapters' -Match $match),
                (New-LocalGpoMutationPriorStateSource -ArtifactName $stageArtifactName -SourceType NetworkProtocolStageInventory -Collection 'Adapters' -Match $match)
            )
            $null = & $add 'Disable Unused Network Protocols' (New-LocalGpoMutationDefinition `
                -EntryId ('NetworkAdapter.IPv6.' + $identity) `
                -Identity ('NetworkAdapter:' + $identity + ':Binding:ms_tcpip6') `
                -Type NetworkAdapterBinding -Store 'NetAdapterBinding:ms_tcpip6' -PriorStateSources $sources -DirectMutation)
        }
        foreach ($configuration in @($NetworkProtocolStageInventory.NetbiosConfigurations | Where-Object {
            [string]$_.Status -eq 'Captured' -and [bool]$_.IPEnabled -and [int]$_.TcpipNetbiosOptions -ne 2
        })) {
            $identity = [string]$configuration.AdapterIdentity
            $match = @{ AdapterIdentity = $identity; Setting = 'NetBIOS' }
            $sources = @(
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'NetworkProtocolInventory' -SourceType NetworkProtocolInventory -Collection 'NetbiosConfigurations' -Match $match),
                (New-LocalGpoMutationPriorStateSource -ArtifactName $stageArtifactName -SourceType NetworkProtocolStageInventory -Collection 'NetbiosConfigurations' -Match $match)
            )
            $null = & $add 'Disable Unused Network Protocols' (New-LocalGpoMutationDefinition `
                -EntryId ('NetworkAdapter.NetBIOS.' + $identity) `
                -Identity ('NetworkAdapter:' + $identity + ':NetBIOS:TcpipNetbiosOptions') `
                -Type Configuration -Store 'Win32_NetworkAdapterConfiguration' -PriorStateSources $sources -DirectMutation)
        }
    }
    $null = & $add 'Configure Splunk' (New-LocalGpoMutationDefinition -EntryId 'Splunk.Forwarder' -Identity 'Software:SplunkUniversalForwarder' -Type Software -Store 'FileSystem' -PriorStateSources @((New-LocalGpoMutationPriorStateSource -ArtifactName '' -SourceType NonRestorableAction -AcceptedStatuses @('NonRestorable'))))
    foreach ($accountName in @('ccdcuser1', 'ccdcuser2')) {
        $accountPrefix = 'CCDC.' + $accountName
        $null = & $add 'Add Competition Users' (New-LocalGpoMutationDefinition -EntryId ($accountPrefix + '.Ensure') -Identity ("LocalAccount:${accountName}:EnsurePresent") -Type LocalAccountCreation -Store 'LocalSAM')
        $null = & $add 'Add Competition Users' (New-LocalGpoMutationDefinition -EntryId ($accountPrefix + '.Password') -Identity ("LocalAccount:${accountName}:Password") -Type AccountPassword -Store 'SAM')
    }
    $null = & $add 'Add Competition Users' (New-LocalGpoMutationDefinition -EntryId 'CCDC.ccdcuser1.Administrators' -Identity 'LocalGroup:S-1-5-32-544:ccdcuser1' -Type LocalGroupMembership -Store 'LocalSAM' -PriorStateSources @((& $membership 'S-1-5-32-544')))
    $executionPath = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
    $null = & $add 'Set Execution Policy' (New-LocalGpoMutationDefinition -EntryId 'PowerShell.ExecutionPolicy' -Identity 'MachineRegistryPol:HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell\ExecutionPolicy' -Type MachineRegistryPolValue -Store 'Machine\Registry.pol' -PriorStateSources @((& $registryValue $executionPath 'ExecutionPolicy' 'Values'), (& $machinePolicyDefinition $executionPath 'ExecutionPolicy')))
    $null = & $add 'Add RDP Users' (New-LocalGpoMutationDefinition -EntryId 'RemoteDesktopUsers.AddMembers' -Identity 'LocalGroup:S-1-5-32-555:AddedMembers' -Type LocalGroupMembership -Store 'LocalSAM' -PriorStateSources @((& $membership 'S-1-5-32-555')) -Channel 'RDP')

    if (-not [string]::IsNullOrWhiteSpace($OperationName) -and $OperationName -notin (Get-LocalGpoEpicMutationDefinitions).Keys) {
        throw "No concrete mutation catalog is defined for operation '$OperationName'."
    }
    if (-not [string]::IsNullOrWhiteSpace($OperationName)) { return @($definitions.ToArray()) }
    return $definitions.ToArray()
}

function Get-LocalGpoFullRunSelectedOperations {
    [CmdletBinding()]
    param(
        [switch]$SkipFirewall,
        [switch]$SkipPasswordChange,
        [switch]$SkipRDP,
        [switch]$SkipSplunk
    )

    $operations = New-Object 'System.Collections.Generic.List[string]'
    if (-not $SkipPasswordChange) { $operations.Add('Change Administrator Password') }
    $operations.Add('Remove Admin Users')
    if (-not $SkipPasswordChange) { $operations.Add('Zulu Passwords') }
    $operations.Add('Create VSS Snapshot')
    if (-not $SkipFirewall) {
        $operations.Add('Configure Firewall')
        $operations.Add('Add Firewall Ports')
        $operations.Add('Mitigate ZeroLogon')
    }
    $operations.Add('Mitigate EternalBlue')
    if (-not $SkipRDP) { $operations.Add('Remove RDP Users') }
    $operations.Add('Patch Mimikatz')
    $operations.Add('Remove Remote Management')
    $operations.Add('Disable Unused Network Protocols')
    if (-not $SkipSplunk) { $operations.Add('Configure Splunk') }
    if (-not $SkipPasswordChange) { $operations.Add('Add Competition Users') }
    $operations.Add('Set Execution Policy')
    return $operations.ToArray()
}

function Get-LocalGpoOperationOwnedEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        $NetworkProtocolStageInventory,
        $Manifest,
        $OperationOptions = @{}
    )

    $definitionParameters = @{ OperationName = $OperationName }
    if ($null -ne $NetworkProtocolStageInventory) { $definitionParameters.NetworkProtocolStageInventory = $NetworkProtocolStageInventory }
    if ($null -ne $Manifest) { $definitionParameters.Manifest = $Manifest }
    $definitionParameters.OperationOptions = $OperationOptions
    $entries = @(Get-LocalGpoOperationMutationDefinitions @definitionParameters)
    if ($entries.Count -eq 0 -and $OperationName -notin @('Disable Unused Network Protocols', 'Mitigate ZeroLogon')) { throw "No owned-entry catalog is defined for operation '$OperationName'." }
    return @($entries | ForEach-Object { [string]$_.Identity })
}

function Get-LocalGpoStableVolumeIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DeviceId)

    $candidate = $DeviceId.Trim()
    $match = [regex]::Match($candidate, '^\\\\\?\\Volume\{(?<Guid>[0-9A-Fa-f-]{36})\}\\?$')
    $volumeGuid = [guid]::Empty
    if (-not $match.Success -or -not [guid]::TryParse($match.Groups['Guid'].Value, [ref]$volumeGuid)) {
        throw "VSS volume identity '$DeviceId' is not a stable Win32_Volume GUID path."
    }
    return ('\\?\Volume{' + $volumeGuid.ToString('D').ToUpperInvariant() + '}\')
}

function New-LocalGpoVssSnapshotActionIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [AllowEmptyCollection()][object[]]$Volumes = @(),
        [Parameter(Mandatory = $true)][ValidateSet('Succeeded', 'Failed')][string]$DiscoveryStatus,
        [AllowEmptyString()][string]$DiscoveryError
    )

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'No active durable ownership session exists for a VSS snapshot action.' }
    if ([string]$OperationContext.OperationName -ne 'Create VSS Snapshot') {
        throw 'The VSS snapshot-action contract is restricted to Create VSS Snapshot.'
    }
    $activeContext = @($script:LocalGpoOperationIntentStack | Where-Object {
        [string]$_.OperationId -eq [string]$OperationContext.OperationId -and [string]$_.OperationName -eq 'Create VSS Snapshot'
    })
    if ($activeContext.Count -ne 1) { throw 'The VSS snapshot action is not inside its explicitly integrated operation.' }

    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath `
        -OperationName 'Create VSS Snapshot' -AllowPendingOperationId ([string]$OperationContext.OperationId)
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    if (-not $journalState.Operations.ContainsKey([string]$OperationContext.OperationId) -or
        $null -ne $journalState.Operations[[string]$OperationContext.OperationId].Terminal) {
        throw 'The VSS snapshot action has no open durable operation intent.'
    }

    if ($DiscoveryStatus -eq 'Failed') {
        if ([string]::IsNullOrWhiteSpace($DiscoveryError) -or $Volumes.Count -ne 0) {
            throw 'A failed VSS volume discovery must include an error and no volume intents.'
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($DiscoveryError)) {
        throw 'A successful VSS volume discovery cannot include an error.'
    }

    $volumeIntents = New-Object 'System.Collections.Generic.List[object]'
    $identities = @{}
    foreach ($volume in @($Volumes)) {
        if ($null -eq $volume -or [string]::IsNullOrWhiteSpace([string]$volume.DeviceID)) {
            throw 'A discovered VSS volume has no stable DeviceID.'
        }
        $identity = Get-LocalGpoStableVolumeIdentity -DeviceId ([string]$volume.DeviceID)
        $identityKey = $identity.ToUpperInvariant()
        if ($identities.ContainsKey($identityKey)) { throw "VSS volume identity '$identity' was discovered more than once." }
        $identities[$identityKey] = $true
        $fileSystem = [string]$volume.FileSystem
        $creationRequested = $fileSystem -in @('NTFS', 'ReFS')
        $volumeIntents.Add([pscustomobject]@{
            VolumeIdentity = $identity
            Volume = [string]$volume.DeviceID
            DriveLetter = [string]$volume.DriveLetter
            FileSystem = $fileSystem
            CreationRequested = [bool]$creationRequested
            CreationContext = if ($creationRequested) { 'ClientAccessible' } else { $null }
            ExclusionReason = if ($creationRequested) { $null } else { 'UnsupportedFileSystem' }
        })
    }

    $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Create VSS Snapshot' |
        Where-Object { $_.EntryId -eq 'FixedVolumes.Snapshots' })
    if ($definition.Count -ne 1 -or $definition[0].Type -ne 'VolumeShadowCopy' -or
        $definition[0].Identity -ne 'VolumeShadowCopy:FixedVolumes:NewSnapshots' -or
        $definition[0].Store -ne 'VolumeShadowCopyService') {
        throw 'The package VSS snapshot-action catalog is invalid.'
    }

    $actionId = [guid]::NewGuid().ToString('N')
    $record = [pscustomobject]@{
        Event = 'SnapshotActionIntent'
        SnapshotActionSchemaVersion = '1.0.0'
        SnapshotActionId = $actionId
        OperationId = [string]$OperationContext.OperationId
        OperationName = 'Create VSS Snapshot'
        StepLabel = [string]$OperationContext.StepLabel
        Entry = [pscustomobject]@{
            SchemaVersion = [string]$definition[0].SchemaVersion
            EntryId = [string]$definition[0].EntryId
            Identity = [string]$definition[0].Identity
            Type = [string]$definition[0].Type
            Store = [string]$definition[0].Store
        }
        IntendedState = [pscustomobject]@{
            Context = 'ClientAccessible'
            DiscoveryStatus = $DiscoveryStatus
            DiscoveryError = if ($DiscoveryStatus -eq 'Failed') { $DiscoveryError } else { $null }
            VolumeCount = $volumeIntents.Count
            Volumes = $volumeIntents.ToArray()
        }
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $record.IntendedState -Path 'SnapshotAction.IntendedState'
    try {
        Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record $record
    } catch {
        $writeError = $_.Exception.Message
        try {
            $persistedManifest = Get-Content -LiteralPath $script:LocalGpoOwnershipSession.ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $persisted = @(Get-LocalGpoOwnershipJournalRecords -Manifest $persistedManifest | Where-Object {
                $_.Event -eq 'SnapshotActionIntent' -and [string]$_.SnapshotActionId -eq $actionId
            })
            if ($persisted.Count -eq 1) {
                return [pscustomobject]@{ SnapshotActionId = $actionId; OperationId = [string]$OperationContext.OperationId; Record = $persisted[0] }
            }
        } catch { }
        throw "VSS snapshot intent could not be durably recorded; no snapshot creation was attempted. $writeError"
    }
    return [pscustomobject]@{ SnapshotActionId = $actionId; OperationId = [string]$OperationContext.OperationId; Record = $record }
}

function Complete-LocalGpoVssSnapshotAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Action,
        [AllowEmptyCollection()][object[]]$Results = @()
    )

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'The ownership session ended before the VSS snapshot outcome was recorded.' }
    $manifest = Get-Content -LiteralPath $script:LocalGpoOwnershipSession.ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    $actionId = [string]$Action.SnapshotActionId
    if (-not $journalState.SnapshotActions.ContainsKey($actionId) -or $null -ne $journalState.SnapshotActions[$actionId].Terminal) {
        throw "VSS snapshot action '$actionId' is not open and cannot receive an outcome."
    }
    $actionIntent = $journalState.SnapshotActions[$actionId].Intent
    if ([string]$actionIntent.OperationId -ne [string]$Action.OperationId) {
        throw "VSS snapshot action '$actionId' does not match its operation context."
    }

    $requestedVolumes = @($actionIntent.IntendedState.Volumes)
    if ([string]$actionIntent.IntendedState.DiscoveryStatus -eq 'Failed' -and @($Results).Count -gt 0) {
        throw 'A failed VSS volume discovery cannot have per-volume outcomes.'
    }
    $expectedVolumes = @{}
    foreach ($volumeIntent in $requestedVolumes) { $expectedVolumes[[string]$volumeIntent.VolumeIdentity] = $volumeIntent }
    $outcomes = New-Object 'System.Collections.Generic.List[object]'
    $seenVolumes = @{}
    foreach ($result in @($Results)) {
        $identity = Get-LocalGpoStableVolumeIdentity -DeviceId ([string]$result.Volume)
        if (-not $expectedVolumes.ContainsKey($identity) -or $seenVolumes.ContainsKey($identity)) {
            throw "VSS outcome contains an unselected or repeated volume identity '$identity'."
        }
        $intentVolume = $expectedVolumes[$identity]
        $status = [string]$result.Status
        if (-not [bool]$intentVolume.CreationRequested) {
            if ($status -ne 'Skipped' -or $null -ne $result.SnapshotId -or $null -ne $result.ReturnValue) {
                throw "Unsupported volume '$identity' has an invalid VSS outcome."
            }
        } elseif ($status -eq 'Created') {
            $snapshotGuid = [guid]::Empty
            if ($null -eq $result.ReturnValue -or [int]$result.ReturnValue -ne 0 -or
                -not [guid]::TryParse([string]$result.SnapshotId, [ref]$snapshotGuid)) {
                throw "Created VSS snapshot for '$identity' has no valid snapshot identifier or success return code."
            }
        } elseif ($status -eq 'Failed') {
            if ($null -ne $result.SnapshotId) { throw "Failed VSS outcome for '$identity' contains a snapshot identifier." }
        } else {
            throw "Eligible VSS volume '$identity' has unsupported outcome '$status'."
        }
        $seenVolumes[$identity] = $true
        $outcomes.Add([pscustomobject]@{
            VolumeIdentity = $identity
            Volume = [string]$result.Volume
            Status = $status
            SnapshotId = if ($null -eq $result.SnapshotId) { $null } else { [string]$result.SnapshotId }
            ReturnValue = if ($null -eq $result.ReturnValue) { $null } else { [int]$result.ReturnValue }
            Error = if ($null -eq $result.PSObject.Properties['Error']) { $null } else { [string]$result.Error }
        })
    }
    if ([string]$actionIntent.IntendedState.DiscoveryStatus -eq 'Succeeded' -and $outcomes.Count -ne $requestedVolumes.Count) {
        throw 'The VSS snapshot outcome is missing one or more discovered volume results.'
    }

    $failedCount = @($outcomes | Where-Object Status -eq 'Failed').Count
    $createdCount = @($outcomes | Where-Object Status -eq 'Created').Count
    $actionStatus = if ([string]$actionIntent.IntendedState.DiscoveryStatus -eq 'Failed') {
        'Failed'
    } elseif ($failedCount -eq 0) {
        'Completed'
    } elseif ($createdCount -gt 0) {
        'Partial'
    } else {
        'Failed'
    }
    $eventName = switch ($actionStatus) {
        'Completed' { 'SnapshotActionCompleted' }
        'Partial' { 'SnapshotActionPartial' }
        default { 'SnapshotActionFailed' }
    }
    $outcome = if ($actionIntent.IntendedState.DiscoveryStatus -eq 'Failed') {
        'VolumeEnumerationFailed'
    } elseif ($requestedVolumes.Count -eq 0) {
        'NoFixedVolumes'
    } elseif ($failedCount -gt 0 -and $createdCount -gt 0) {
        'SomeSnapshotsFailed'
    } elseif ($failedCount -gt 0) {
        'AllRequestedSnapshotsFailed'
    } elseif ($createdCount -eq 0) {
        'NoSupportedVolumes'
    } else {
        'SnapshotsCreated'
    }
    $terminal = [pscustomobject]@{
        Event = $eventName
        SnapshotActionSchemaVersion = '1.0.0'
        SnapshotActionId = $actionId
        OperationId = [string]$actionIntent.OperationId
        OperationName = [string]$actionIntent.OperationName
        StepLabel = [string]$actionIntent.StepLabel
        ActionStatus = $actionStatus
        Outcome = $outcome
        Outcomes = $outcomes.ToArray()
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $terminal.Outcomes -Path 'SnapshotAction.Outcomes'
    try {
        Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record $terminal
    } catch {
        $terminalWriteError = $_.Exception.Message
        try {
            $persistedManifest = Get-Content -LiteralPath $script:LocalGpoOwnershipSession.ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $persistedState = Assert-LocalGpoOwnershipJournalState -Manifest $persistedManifest -AllowPending
            if ($persistedState.SnapshotActions.ContainsKey($actionId) -and
                $null -ne $persistedState.SnapshotActions[$actionId].Terminal) {
                $persistedTerminal = $persistedState.SnapshotActions[$actionId].Terminal
                return [pscustomobject]@{
                    SnapshotActionId = $actionId
                    Status = [string]$persistedTerminal.ActionStatus
                    Outcome = [string]$persistedTerminal.Outcome
                    Outcomes = @($persistedTerminal.Outcomes)
                }
            }
        } catch { }

        $uncertainRecord = [pscustomobject]@{
            Event = 'SnapshotActionUncertain'
            SnapshotActionSchemaVersion = '1.0.0'
            SnapshotActionId = $actionId
            OperationId = [string]$actionIntent.OperationId
            OperationName = [string]$actionIntent.OperationName
            StepLabel = [string]$actionIntent.StepLabel
            ActionStatus = 'Uncertain'
            Outcome = 'SnapshotOutcomeWriteFailed'
            JournalError = $terminalWriteError
            Outcomes = $outcomes.ToArray()
        }
        try {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record $uncertainRecord
            return [pscustomobject]@{
                SnapshotActionId = $actionId
                Status = 'Uncertain'
                Outcome = 'SnapshotOutcomeWriteFailed'
                Outcomes = $outcomes.ToArray()
            }
        } catch {
            $script:LocalGpoOwnershipSession.Faulted = $true
            throw "VSS snapshot outcomes and their uncertainty record could not be durably recorded after creation attempts; the action remains uncertain. Primary write: $terminalWriteError; fallback write: $($_.Exception.Message)"
        }
    }
    return [pscustomobject]@{ SnapshotActionId = $actionId; Status = $actionStatus; Outcome = $outcome; Outcomes = $outcomes.ToArray() }
}

function Assert-LocalGpoMutationJournalValueSafe {
    [CmdletBinding()]
    param([AllowNull()]$Value, [string]$Path = 'value')

    if ($null -eq $Value) { return }
    if ($Value -is [System.Security.SecureString] -or $Value -is [System.Management.Automation.PSCredential]) {
        throw "Mutation journal field '$Path' contains credential material and cannot be recorded."
    }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            if ([string]$key -match '(?i)(password|credential|secret|token|private.?key|salt)') {
                throw "Mutation journal field '$Path.$key' is credential-like and cannot be recorded."
            }
            Assert-LocalGpoMutationJournalValueSafe -Value $Value[$key] -Path ("$Path.$key")
        }
        return
    }
    if ($Value -is [System.Array] -or $Value -is [System.Collections.IList]) {
        $index = 0
        foreach ($item in $Value) {
            Assert-LocalGpoMutationJournalValueSafe -Value $item -Path ("$Path[$index]")
            $index++
        }
        return
    }
    if ($Value -is [pscustomobject]) {
        foreach ($property in $Value.PSObject.Properties) {
            if ($property.Name -match '(?i)(password|credential|secret|token|private.?key|salt)') {
                throw "Mutation journal field '$Path.$($property.Name)' is credential-like and cannot be recorded."
            }
            Assert-LocalGpoMutationJournalValueSafe -Value $property.Value -Path ("$Path.$($property.Name)")
        }
    }
}

function Assert-LocalGpoSplunkInstallationIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState
    )

    if ($OperationName -cne 'Configure Splunk' -or $EntryId -cne 'Splunk.Forwarder') {
        throw 'The nonrestorable installation-action contract is restricted to Configure Splunk / Splunk.Forwarder.'
    }
    $expectedProperties = @('Action', 'Product', 'IndexerHost', 'ForwardingPort', 'WindowsVersion', 'RecoveryMode', 'RecoveryLimitation')
    $actualProperties = @($IntendedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    if (($actualProperties -join '|') -cne (@($expectedProperties | Sort-Object) -join '|')) {
        throw 'Splunk installation intent must contain exactly the package-owned action fields.'
    }
    $forwardingPort = 0
    if (-not [int]::TryParse([string]$IntendedState.ForwardingPort, [ref]$forwardingPort) -or
        [string]$IntendedState.Action -cne 'Install' -or
        [string]$IntendedState.Product -cne 'SplunkUniversalForwarder' -or
        $forwardingPort -ne 9997 -or
        [string]$IntendedState.RecoveryMode -cne 'NotRestorable' -or
        [string]$IntendedState.RecoveryLimitation -cne 'Splunk installation can change files, services, registry, firewall, and system state; automatic rollback is unsupported.') {
        throw 'Splunk installation intent does not match the package nonrestorable action contract.'
    }
    if (-not (Test-HostAddress -Address ([string]$IntendedState.IndexerHost))) {
        throw 'Splunk installation intent has an invalid normalized indexer host.'
    }
    $version = $IntendedState.WindowsVersion
    if ($null -ne $version -and [string]$version -notmatch '^Windows .+$') {
        throw 'Splunk installation intent has an unsupported normalized Windows version.'
    }
}

function Assert-LocalGpoSplunkInstallationObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    $expectedProperties = @('Action', 'Product', 'RecoveryMode', 'Phase', 'Downloaded', 'ChildInvoked', 'ExitCode', 'FailureType')
    $actualProperties = @($ObservedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    if (($actualProperties -join '|') -cne (@($expectedProperties | Sort-Object) -join '|') -or
        [string]$ObservedState.Action -cne 'Install' -or
        [string]$ObservedState.Product -cne [string]$IntendedState.Product -or
        [string]$ObservedState.RecoveryMode -cne 'NotRestorable' -or
        [string]$ObservedState.Phase -notin @('Prepared', 'Downloading', 'DownloadFailed', 'Downloaded', 'InstallerRunning', 'InstallerFailed', 'ChildFailed', 'Installed') -or
        $ObservedState.Downloaded -isnot [bool] -or $ObservedState.ChildInvoked -isnot [bool]) {
        throw 'Splunk installation outcome does not match the package nonrestorable action contract.'
    }
    if ($null -ne $ObservedState.ExitCode) {
        $parsedExitCode = 0
        if (-not [int]::TryParse([string]$ObservedState.ExitCode, [ref]$parsedExitCode) -or $parsedExitCode -lt 0 -or $parsedExitCode -gt 255) {
            throw 'Splunk installation outcome contains an invalid installer exit code.'
        }
    }
    if ($null -ne $ObservedState.FailureType -and [string]$ObservedState.FailureType -notmatch '^[A-Za-z0-9_.+`]+$') {
        throw 'Splunk installation outcome contains an invalid failure type.'
    }
    if ($ObservedState.ChildInvoked -and -not $ObservedState.Downloaded) {
        throw 'Splunk installation outcome records a child invocation without a downloaded script.'
    }
    $phase = [string]$ObservedState.Phase
    if ($phase -in @('Downloaded', 'InstallerRunning', 'InstallerFailed', 'ChildFailed', 'Installed') -and -not $ObservedState.Downloaded) {
        throw 'Splunk installation outcome records a post-download phase without a downloaded script.'
    }
    if ($phase -in @('Prepared', 'Downloading', 'DownloadFailed') -and $ObservedState.Downloaded) {
        throw 'Splunk installation outcome records a download before reaching a post-download phase.'
    }
    if ($phase -in @('InstallerRunning', 'InstallerFailed', 'ChildFailed', 'Installed') -and -not $ObservedState.ChildInvoked) {
        throw 'Splunk installation outcome records an installer phase without invoking the child script.'
    }
    if ($phase -eq 'InstallerFailed' -and ($null -eq $ObservedState.ExitCode -or [int]$ObservedState.ExitCode -eq 0)) {
        throw 'Splunk installation outcome records a failed installer without a nonzero exit code.'
    }
    if ([string]$ObservedState.Phase -eq 'Installed' -and
        (-not $ObservedState.Downloaded -or -not $ObservedState.ChildInvoked -or $null -eq $ObservedState.ExitCode -or [int]$ObservedState.ExitCode -ne 0)) {
        throw 'Splunk installation outcome claims success without a downloaded script and zero installer exit code.'
    }
    if ($RequireSuccess -and [string]$ObservedState.Phase -cne 'Installed') {
        throw 'Splunk installation cannot be completed unless the child installer reported exit code zero.'
    }
}

function Get-LocalGpoMutationArtifactReference {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Source
    )

    $artifacts = @($Manifest.Artifacts | Where-Object { [string]$_.Name -eq [string]$Source.ArtifactName })
    if ($artifacts.Count -ne 1) {
        throw "Mutation prior-state artifact '$($Source.ArtifactName)' is missing or duplicated."
    }
    $artifact = $artifacts[0]
    if ([string]$artifact.Status -notin @($Source.AcceptedStatuses)) {
        $selector = if ($Source.Match -and $Source.Match.Count -gt 0) { ConvertTo-Json -InputObject $Source.Match -Compress } else { [string]$Source.PolicyStore }
        throw "Mutation prior-state discovery for '$($Source.ArtifactName)' is $($artifact.Status) for selector '$selector'."
    }

    $relativePath = [string]$artifact.RelativePath
    $hash = [string]$artifact.SHA256
    if ([string]$artifact.Status -eq 'Captured') {
        if ([string]::IsNullOrWhiteSpace($relativePath) -or [string]::IsNullOrWhiteSpace($hash)) {
            throw "Captured mutation prior-state artifact '$($Source.ArtifactName)' has no durable path or hash."
        }
        $path = Join-Path ([string]$Manifest.BackupPath) $relativePath
        $null = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Mutation prior-state artifact '$($Source.ArtifactName)' is missing from the recovery directory."
        }
        $actualHash = [string](Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
        if (-not [string]::Equals($actualHash, $hash, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Mutation prior-state artifact '$($Source.ArtifactName)' failed SHA-256 validation."
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($relativePath) -or -not [string]::IsNullOrWhiteSpace($hash)) {
        throw "Absent mutation prior-state artifact '$($Source.ArtifactName)' contains a fabricated path or hash."
    }

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        ArtifactName = [string]$Source.ArtifactName
        RelativePath = $relativePath
        SHA256 = $hash
        ArtifactStatus = [string]$artifact.Status
        SelectorType = [string]$Source.SourceType
        Collection = [string]$Source.Collection
        Match = $Source.Match
        PolicyStore = [string]$Source.PolicyStore
    }
}

function Get-LocalGpoTelnetRecoveryLimitation {
    return 'TelnetClient state is recorded for evidence, but automatic feature re-enablement and optional-feature payload restoration are unsupported.'
}

function Assert-LocalGpoTelnetDisableIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)][object[]]$PriorStateReferences,
        [Parameter(Mandatory = $true)][string]$OperationId
    )

    $expectedIntentProperties = @('Action', 'FeatureName', 'DesiredState', 'RestartPolicy', 'StageInventoryArtifactName', 'CapturedState', 'RecoveryMode', 'RecoveryLimitation')
    $intentProperties = @($IntendedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    if ($OperationName -cne 'Remove Remote Management' -or
        [string]$Definition.EntryId -cne 'TelnetClient.Feature' -or
        [string]$Definition.Identity -cne 'WindowsOptionalFeature:TelnetClient' -or
        [string]$Definition.Type -cne 'OptionalFeature' -or
        [string]$Definition.Store -cne 'WindowsOptionalFeature' -or
        -not [bool]$Definition.DirectMutation -or [bool]$Definition.FirewallControlled -or
        ($intentProperties -join '|') -cne (@($expectedIntentProperties | Sort-Object) -join '|') -or
        [string]$IntendedState.Action -cne 'Disable' -or
        [string]$IntendedState.FeatureName -cne 'TelnetClient' -or
        [string]$IntendedState.DesiredState -cne 'Disabled' -or
        [string]$IntendedState.RestartPolicy -cne 'NoRestart' -or
        [string]$IntendedState.RecoveryMode -cne 'NotRestorable' -or
        [string]$IntendedState.RecoveryLimitation -cne (Get-LocalGpoTelnetRecoveryLimitation)) {
        throw 'TelnetClient mutation intent does not match the package-owned fixed disable contract.'
    }

    $references = @($PriorStateReferences)
    if ($references.Count -ne 1) { throw 'TelnetClient mutation has no unique captured prior-state reference.' }
    $reference = $references[0]
    $stageArtifactName = [string]$IntendedState.StageInventoryArtifactName
    if ([string]::IsNullOrWhiteSpace($stageArtifactName)) {
        $expectedArtifactName = 'OptionalFeatureInventory'
        $expectedSelector = 'OptionalFeature'
        $expectedCollection = 'Features'
        $expectedMatch = @{ Name = 'TelnetClient' }
    } else {
        if ($OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
            $stageArtifactName -cne ('OptionalFeatureStageInventory:' + $OperationId.ToLowerInvariant())) {
            throw 'TelnetClient intent references a stage inventory for another operation.'
        }
        $expectedArtifactName = $stageArtifactName
        $expectedSelector = 'OptionalFeatureStageInventory'
        $expectedCollection = 'Feature'
        $expectedMatch = @{ Name = 'TelnetClient'; OperationId = ([string]$OperationId).ToLowerInvariant(); OperationName = 'Remove Remote Management' }
    }
    if ([string]$reference.ArtifactName -cne $expectedArtifactName -or
        [string]$reference.SelectorType -cne $expectedSelector -or
        [string]$reference.Collection -cne $expectedCollection -or
        (ConvertTo-Json -InputObject $reference.Match -Compress -Depth 6) -ne (ConvertTo-Json -InputObject $expectedMatch -Compress -Depth 6) -or
        [string]$reference.ArtifactStatus -cne 'Captured' -or [string]$reference.StateStatus -cne 'Captured' -or
        [string]$reference.RecoveryMode -cne 'NotRestorable' -or
        [string]$reference.RecoveryLimitation -cne (Get-LocalGpoTelnetRecoveryLimitation)) {
        throw 'TelnetClient mutation prior-state reference does not match its selected hash-validated inventory.'
    }
    $stored = $reference.StoredOptionalFeature
    if ($null -eq $stored -or [string]$stored.Name -cne 'TelnetClient' -or
        [string]$stored.Status -cne 'Captured' -or [string]$stored.State -cne 'Enabled' -or
        -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $stored.RestartRequired) -or $null -ne $stored.Reason) {
        throw 'TelnetClient mutation prior-state reference does not contain a captured enabled feature state.'
    }
    $capturedProperties = @($IntendedState.CapturedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object)
    if (($capturedProperties -join '|') -cne 'Name|RestartRequired|State|Status' -or
        [string]$IntendedState.CapturedState.Name -cne 'TelnetClient' -or
        [string]$IntendedState.CapturedState.Status -cne 'Captured' -or
        [string]$IntendedState.CapturedState.State -cne [string]$stored.State -or
        -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $IntendedState.CapturedState.RestartRequired) -or
        (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $IntendedState.CapturedState.RestartRequired) -cne
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $stored.RestartRequired)) {
        throw 'TelnetClient mutation intent does not preserve the captured feature state.'
    }

    $expectedImmediateProperties = 'CapturedAtUtc|FeatureName|RestartRequired|State|Status'
    $immediateProperties = @($ImmediatePriorState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object) -join '|'
    $capturedAt = [DateTime]::MinValue
    if ($immediateProperties -cne $expectedImmediateProperties -or
        [string]$ImmediatePriorState.FeatureName -cne 'TelnetClient' -or
        [string]$ImmediatePriorState.Status -cne 'Captured' -or
        [string]$ImmediatePriorState.State -cne 'Enabled' -or
        -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $ImmediatePriorState.RestartRequired) -or
        [string]$ImmediatePriorState.State -cne [string]$stored.State -or
        (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $ImmediatePriorState.RestartRequired) -cne
            (ConvertTo-LocalGpoOptionalFeatureRestartRequirement -Value $stored.RestartRequired) -or
        -not [DateTime]::TryParse([string]$ImmediatePriorState.CapturedAtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$capturedAt)) {
        throw 'TelnetClient mutation has no exact immediate prior state matching the captured enabled feature.'
    }
}

function Assert-LocalGpoTelnetDisableObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    $expectedProperties = @('Action', 'DesiredState', 'DisableStatus', 'FeatureName', 'FeatureStatus', 'ObservedAtUtc', 'Outcome', 'RecoveryLimitation', 'RecoveryMode', 'RestartInitiated', 'RestartPolicy', 'RestartRequired', 'State', 'ObservedFeatureRestartRequired') | Sort-Object
    $properties = @($ObservedState.PSObject.Properties | ForEach-Object { [string]$_.Name } | Sort-Object) -join '|'
    $observedAt = [DateTime]::MinValue
    if ($properties -cne ($expectedProperties -join '|') -or
        [string]$ObservedState.Action -cne 'Disable' -or
        [string]$ObservedState.FeatureName -cne 'TelnetClient' -or
        [string]$ObservedState.DesiredState -cne 'Disabled' -or
        [string]$ObservedState.RestartPolicy -cne 'NoRestart' -or
        [bool]$ObservedState.RestartInitiated -or
        [string]$ObservedState.RecoveryMode -cne 'NotRestorable' -or
        [string]$ObservedState.RecoveryLimitation -cne (Get-LocalGpoTelnetRecoveryLimitation) -or
        [string]$ObservedState.DisableStatus -notin @('NotAttempted', 'Requested', 'Succeeded', 'Failed') -or
        [string]$ObservedState.FeatureStatus -notin @('Captured', 'Absent') -or
        [string]$ObservedState.Outcome -notin @('Disabled', 'DisablePending', 'Failed', 'Partial') -or
        [string]$ObservedState.FeatureStatus -eq 'Captured' -and [string]$ObservedState.State -notin @('Enabled', 'Disabled', 'DisabledWithPayloadRemoved', 'EnablePending', 'DisablePending') -or
        [string]$ObservedState.FeatureStatus -eq 'Absent' -and $null -ne $ObservedState.State -or
        ($null -ne $ObservedState.RestartRequired -and $ObservedState.RestartRequired -isnot [bool]) -or
        ([string]$ObservedState.FeatureStatus -eq 'Captured' -and -not (Test-LocalGpoOptionalFeatureRestartRequirement -Value $ObservedState.ObservedFeatureRestartRequired)) -or
        ([string]$ObservedState.FeatureStatus -eq 'Absent' -and $null -ne $ObservedState.ObservedFeatureRestartRequired) -or
        -not [DateTime]::TryParse([string]$ObservedState.ObservedAtUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$observedAt)) {
        throw 'TelnetClient mutation observation has an invalid feature identity, state, restart record, or recovery limitation.'
    }
    if ([string]$ObservedState.FeatureStatus -eq 'Captured' -and [string]$ImmediatePriorState.FeatureName -cne 'TelnetClient') {
        throw 'TelnetClient mutation observation does not match its immediate prior feature identity.'
    }
    if ($RequireSuccess) {
        $expectedOutcome = if ([string]$ObservedState.State -eq 'DisablePending') { 'DisablePending' } else { 'Disabled' }
        if ([string]$IntendedState.FeatureName -cne 'TelnetClient' -or
            [string]$ObservedState.FeatureStatus -cne 'Captured' -or
            [string]$ObservedState.State -notin @('Disabled', 'DisablePending') -or
            [string]$ObservedState.DisableStatus -cne 'Succeeded' -or
            [string]$ObservedState.Outcome -cne $expectedOutcome -or
            ($ObservedState.RestartRequired -isnot [bool] -and [string]$ObservedState.ObservedFeatureRestartRequired -cne 'Possible') -or
            ([string]$ObservedState.State -eq 'DisablePending' -and -not [bool]$ObservedState.RestartRequired)) {
            throw 'TelnetClient disable did not reach Disabled or a verified DisablePending state without restarting Windows.'
        }
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $ObservedState -Path 'TelnetClient.ObservedState'
}

function Get-LocalGpoMutationPriorStateReferences {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Definition,
        [string]$MembershipStageArtifactName,
        [string]$OperationId,
        [string]$OperationName,
        [string]$GroupSid,
        [string]$OptionalFeatureStageArtifactName,
        [string]$NetworkProtocolOperationId,
        [hashtable]$OperationOptions = @{},
        [switch]$IncludeLiveRegistryState
    )

    $sources = @($Definition.PriorStateSources)
    if ($sources.Count -eq 0) {
        throw "Mutation '$($Definition.EntryId)' has no configured prior-state source and is not authorized to run."
    }
    $references = New-Object 'System.Collections.Generic.List[object]'
    foreach ($source in $sources) {
        if ([string]$source.SchemaVersion -ne '1.0.0') {
            throw "Mutation '$($Definition.EntryId)' has an unsupported prior-state selector schema."
        }
        if ($source.SourceType -eq 'Unsupported') {
            throw "Mutation '$($Definition.EntryId)' has no adequate prior-state inventory and is not authorized to run."
        }
        if ($source.SourceType -eq 'NonRestorableAction') {
            $isSplunkAction = $OperationName -ceq 'Configure Splunk' -and
                [string]$Definition.EntryId -ceq 'Splunk.Forwarder' -and
                [string]$Definition.Identity -ceq 'Software:SplunkUniversalForwarder' -and
                [string]$Definition.Type -ceq 'Software' -and [string]$Definition.Store -ceq 'FileSystem'
            $isWinRMRemotingAction = $OperationName -ceq 'Remove Remote Management' -and
                [string]$Definition.EntryId -ceq 'WinRM.PSRemoting' -and
                [string]$Definition.Identity -ceq 'WinRM:PowerShellSessionConfigurations' -and
                [string]$Definition.Type -ceq 'WinRMPowerShellRemoting' -and
                [string]$Definition.Store -ceq 'WSMan:\localhost\Plugin'
            if ($sources.Count -ne 1 -or (-not $isSplunkAction -and -not $isWinRMRemotingAction) -or
                [string]$source.ArtifactName -cne '' -or [string]$source.Collection -cne '' -or
                $source.Match.Count -ne 0 -or [string]$source.PolicyStore -cne '' -or
                (@($source.AcceptedStatuses) -join ',') -cne 'NonRestorable') {
                throw "Nonrestorable prior-state contracts are not valid for mutation '$($Definition.EntryId)'."
            }
            $references.Add([pscustomobject]@{
                SchemaVersion = '1.0.0'
                ArtifactName = ''
                RelativePath = ''
                SHA256 = ''
                ArtifactStatus = 'NonRestorable'
                SelectorType = 'NonRestorableAction'
                Collection = ''
                Match = @{}
                PolicyStore = ''
                StateStatus = 'NonRestorable'
                RecoveryMode = 'NotRestorable'
                RecoveryLimitation = if ($isWinRMRemotingAction) {
                    'Disable-PSRemoting changes registered PowerShell endpoint access; automatic endpoint re-enablement and access-control restoration are unsupported.'
                } else {
                    'Splunk installation can change files, services, registry, firewall, and system state; automatic rollback is unsupported.'
                }
            })
            continue
        }
        $reference = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $source
        if ($source.SourceType -eq 'RegistryPolicyFile') {
            if ([string]$reference.ArtifactStatus -notin @('Captured', 'Absent')) {
                throw "The prior machine Registry.pol state for '$($Definition.Identity)' is unavailable."
            }
            if ($null -ne $source.Match -and $source.Match.ContainsKey('Path') -and $source.Match.ContainsKey('Name')) {
                if ([string]$reference.ArtifactStatus -eq 'Absent') {
                    $storedDefinition = [pscustomobject]@{
                        Path = [string]$source.Match.Path
                        Name = [string]$source.Match.Name
                        Present = $false
                        Type = $null
                        Value = $null
                        Status = 'Absent'
                    }
                } else {
                    $policyPath = Join-Path ([string]$Manifest.BackupPath) ([string]$reference.RelativePath)
                    $storedDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath ([string]$source.Match.Path) -ValueName ([string]$source.Match.Name) -RegistryPolicyPath $policyPath -LGPOPath $script:ConfiguredLGPOPath
                }
                $reference | Add-Member -NotePropertyName StoredDefinition -NotePropertyValue $storedDefinition -Force
            }
            $references.Add($reference)
            continue
        }

        if ($source.SourceType -eq 'ServicePolicy') {
            $serviceName = [string]$source.Match.ServiceName
            $isServicePolicyMutation = [string]$Definition.Type -ceq 'SystemServicePolicy' -and
                [string]$Definition.EntryId -ceq ('ServicePolicy.' + $serviceName) -and
                [string]$Definition.Identity -ceq ('SystemServicePolicy:' + $serviceName) -and
                [string]$Definition.Store -ceq 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            $isDirectServiceMutation = [string]$Definition.Type -ceq 'DirectServiceConfiguration' -and
                [string]$Definition.EntryId -ceq ('Service.' + $serviceName) -and
                [string]$Definition.Identity -ceq ('Service:' + $serviceName) -and
                [string]$Definition.Store -ceq 'ServiceControlManager'
            if ($source.ArtifactName -cne 'StoredServicePolicyInventory' -or $source.Collection -cne 'Definitions' -or
                $serviceName -notin @('RemoteRegistry', 'WinRM', 'sshd') -or
                -not ($isServicePolicyMutation -or ($serviceName -in @('RemoteRegistry', 'sshd') -and $isDirectServiceMutation))) {
                throw "Mutation '$($Definition.EntryId)' has an invalid stored System Services policy selector."
            }
            $storedPolicy = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'StoredServicePolicyInventory'
            Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $storedPolicy -Manifest $Manifest
            $matches = @($storedPolicy.Definitions | Where-Object { [string]::Equals([string]$_.ServiceName, $serviceName, [StringComparison]::OrdinalIgnoreCase) })
            if ($matches.Count -ne 1 -or [string]$matches[0].Status -notin @('Captured', 'Absent')) {
                throw "Stored service-policy prior definition for '$serviceName' was not captured or confirmed absent."
            }
            $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$matches[0].Status) -Force
            $reference | Add-Member -MemberType NoteProperty -Name StoredServicePolicyDefinition -Value $matches[0] -Force
            $references.Add($reference)
            continue
        }

        if ($source.SourceType -in @('NetworkProtocolInventory', 'NetworkProtocolStageInventory')) {
            if ([string]$source.Collection -notin @('Adapters', 'NetbiosConfigurations') -or
                $null -eq $source.Match -or [string]::IsNullOrWhiteSpace([string]$source.Match.AdapterIdentity) -or
                [string]$source.Match.Setting -notin @('IPv6Binding', 'NetBIOS')) {
                throw "Mutation '$($Definition.EntryId)' has an invalid stable network-adapter selector."
            }
            $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name ([string]$source.ArtifactName)
            if ($source.SourceType -eq 'NetworkProtocolInventory') {
                if ([string]$source.ArtifactName -cne 'NetworkProtocolInventory') {
                    throw "Mutation '$($Definition.EntryId)' does not reference the package's baseline network-protocol inventory."
                }
                Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $inventory
            } else {
                if ([string]::IsNullOrWhiteSpace($NetworkProtocolOperationId) -or
                    [string]$source.ArtifactName -cne ('NetworkProtocolStageInventory:' + $NetworkProtocolOperationId.ToLowerInvariant())) {
                    throw "Mutation '$($Definition.EntryId)' has no matching operation-bound network-protocol inventory."
                }
                $inventory = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $Manifest -OperationId $NetworkProtocolOperationId
            }
            $expectedCollection = if ([string]$source.Match.Setting -eq 'IPv6Binding') { 'Adapters' } else { 'NetbiosConfigurations' }
            if ([string]$source.Collection -cne $expectedCollection) {
                throw "Mutation '$($Definition.EntryId)' selects the wrong network-protocol state collection."
            }
            $matches = @($inventory.($source.Collection) | Where-Object {
                [string]::Equals([string]$_.AdapterIdentity, [string]$source.Match.AdapterIdentity, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($matches.Count -ne 1) {
                throw "Mutation prior state for network adapter '$($source.Match.AdapterIdentity)' and setting '$($source.Match.Setting)' was not uniquely captured."
            }
            if ([string]$source.Match.Setting -eq 'IPv6Binding') {
                if ([string]$matches[0].IPv6Binding.Status -ne 'Captured' -or $null -eq $matches[0].IPv6Binding.Enabled) {
                    throw "Mutation prior IPv6 binding state for adapter '$($source.Match.AdapterIdentity)' was not captured."
                }
                $storedSetting = [pscustomobject]@{
                    AdapterIdentity = [string]$matches[0].AdapterIdentity
                    Name = [string]$matches[0].Name
                    Status = [string]$matches[0].Status
                    Setting = 'IPv6Binding'
                    ComponentID = [string]$matches[0].IPv6Binding.ComponentID
                    Enabled = [bool]$matches[0].IPv6Binding.Enabled
                    StateStatus = [string]$matches[0].IPv6Binding.Status
                }
                if ($source.SourceType -eq 'NetworkProtocolStageInventory' -and [string]$matches[0].Status -ne 'Up') {
                    throw "Mutation prior IPv6 binding state for adapter '$($source.Match.AdapterIdentity)' was not captured while Up."
                }
            } else {
                if ([string]$matches[0].Status -ne 'Captured' -or -not [bool]$matches[0].IPEnabled -or
                    $null -eq $matches[0].TcpipNetbiosOptions) {
                    throw "Mutation prior NetBIOS configuration for adapter '$($source.Match.AdapterIdentity)' was not captured while IP-enabled."
                }
                $storedSetting = [pscustomobject]@{
                    AdapterIdentity = [string]$matches[0].AdapterIdentity
                    SettingID = [string]$matches[0].SettingID
                    Description = [string]$matches[0].Description
                    IPEnabled = [bool]$matches[0].IPEnabled
                    Setting = 'NetBIOS'
                    TcpipNetbiosOptions = [int]$matches[0].TcpipNetbiosOptions
                    StateStatus = [string]$matches[0].Status
                }
            }
            $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
            $reference | Add-Member -MemberType NoteProperty -Name StoredSetting -Value $storedSetting -Force
            $references.Add($reference)
            continue
        }

        $sourceType = [string]$source.SourceType
        if ($sourceType -eq 'FirewallStageInventory') {
            $targetStore = [string]$source.PolicyStore
            $targetName = [string]$source.Match.Name
            $targetInstance = [string]$source.Match.InstanceID
            $targetChannel = [string]$source.Match.Channel
            $stageOperationId = [string]$source.Match.OperationId
            if ($OperationName -cne 'Remove Remote Management' -or
                [string]$Definition.Type -cne 'FirewallRule' -or
                [string]$source.Collection -cne 'Rules' -or
                $targetStore -notin @('localhost', 'PersistentStore') -or
                [string]::IsNullOrWhiteSpace($targetName) -or [string]::IsNullOrWhiteSpace($targetInstance) -or
                $targetChannel -notin @('RDP', 'WinRM', 'SSH') -or
                $stageOperationId -notmatch '^[0-9a-fA-F]{32}$' -or
                [string]$source.Match.OperationName -cne 'Remove Remote Management' -or
                [string]$Definition.EntryId -notlike ('Firewall.RemoteManagement.' + $targetChannel + '.' + $targetStore + '.*') -or
                [string]$Definition.Channel -cne $targetChannel -or
                [string]$Definition.Store -cne $targetStore -or
                [string]$Definition.ResourceName -cne $targetName -or
                [string]$Definition.ResourceInstanceId -cne $targetInstance) {
                throw "Mutation '$($Definition.EntryId)' has an invalid remote firewall stage selector."
            }
            $inventory = Get-LocalGpoValidatedFirewallCleanupStageInventory -Manifest $Manifest `
                -ArtifactName ([string]$source.ArtifactName) -OperationId $stageOperationId -OperationOptions $OperationOptions
            $selectedTarget = @($inventory.CleanupTargets | Where-Object {
                [string]$_.Channel -ceq $targetChannel -and
                [string]$_.PolicyStore -ceq $targetStore -and
                [string]$_.Name -ceq $targetName -and
                [string]$_.InstanceID -ceq $targetInstance
            })
            if ($selectedTarget.Count -ne 1) { throw "Mutation '$($Definition.EntryId)' is not selected by its validated firewall stage inventory." }
            $sourceType = 'FirewallStore'
        }
        if ($sourceType -eq 'FirewallStore') {
            if ($source.ArtifactName -ceq 'FirewallRulesInventory') {
                $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name ([string]$source.ArtifactName)
            }
        } else {
            $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name ([string]$source.ArtifactName)
        }
        switch ($sourceType) {
            'RegistryValue' {
                $collection = @($inventory.($source.Collection))
                $matches = @($collection | Where-Object {
                    $candidate = $_
                    $allMatch = $true
                    foreach ($propertyName in $source.Match.Keys) {
                        if (-not [string]::Equals([string]$candidate.$propertyName, [string]$source.Match[$propertyName], [StringComparison]::OrdinalIgnoreCase)) {
                            $allMatch = $false
                            break
                        }
                    }
                    $allMatch
                })
                if ($matches.Count -ne 1 -or [string]$matches[0].Status -notin @('Captured', 'Absent')) {
                    $matchSummary = if ($matches.Count -gt 0) { ($matches | ForEach-Object { "$($_.Path)|$($_.Name)|$($_.Status)" }) -join '; ' } else { 'no matches' }
                    throw "Mutation prior state for registry value '$($source.Match.Path)\$($source.Match.Name)' was not captured or confirmed absent ($matchSummary)."
                }
                if ($matches[0].Status -eq 'Absent' -and ([bool]$matches[0].Present -or $null -ne $matches[0].Type -or $null -ne $matches[0].Value)) {
                    throw "Mutation prior state for absent registry value '$($source.Match.Path)\$($source.Match.Name)' is inconsistent."
                }
                $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$matches[0].Status) -Force
                if ($IncludeLiveRegistryState -and $source.Match.ContainsKey('Path') -and $source.Match.ContainsKey('Name')) {
                    $reference | Add-Member -MemberType NoteProperty -Name StoredValue -Value $matches[0] -Force
                }
            }
            'Service' {
                $matches = @($inventory.($source.Collection) | Where-Object { [string]::Equals([string]$_.Name, [string]$source.Match.Name, [StringComparison]::OrdinalIgnoreCase) })
                if ($matches.Count -ne 1 -or [string]$matches[0].Status -notin @('Captured', 'Absent')) {
                    throw "Mutation prior state for service '$($source.Match.Name)' was not captured or confirmed absent."
                }
                if ([string]$Definition.Type -eq 'SystemServicePolicy') {
                    $serviceName = [string]$source.Match.Name
                    if ($source.ArtifactName -cne 'ServiceInventory' -or $source.Collection -cne 'Services' -or
                        $serviceName -notin @('RemoteRegistry', 'WinRM', 'sshd') -or
                        [string]$Definition.EntryId -cne ('ServicePolicy.' + $serviceName) -or
                        [string]$Definition.Identity -cne ('SystemServicePolicy:' + $serviceName) -or
                        [string]$Definition.Store -cne 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf') {
                        throw "Mutation '$($Definition.EntryId)' has an invalid current service descriptor selector."
                    }
                    $serviceRecord = $matches[0]
                    if ([string]$serviceRecord.Status -ne 'Captured' -or $null -eq $serviceRecord.SecurityDescriptor -or
                        [string]$serviceRecord.SecurityDescriptor.Status -ne 'Captured' -or
                        -not (Test-LocalGpoServiceSecurityDescriptor -SDDL ([string]$serviceRecord.SecurityDescriptor.SDDL))) {
                        throw "The current security descriptor for installed service '$serviceName' was not captured; refusing to apply its startup policy."
                    }
                } elseif ([string]$Definition.Type -eq 'WinRMService') {
                    if ($source.ArtifactName -cne 'ServiceInventory' -or $source.Collection -cne 'Services' -or
                        [string]$source.Match.Name -cne 'WinRM' -or [string]$Definition.EntryId -cne 'Service.WinRM' -or
                        [string]$Definition.Identity -cne 'Service:WinRM' -or [string]$Definition.Store -cne 'ServiceControlManager' -or
                        [string]$Definition.Channel -cne 'WinRM') {
                        throw "Mutation '$($Definition.EntryId)' has an invalid WinRM service selector."
                    }
                } elseif ([string]$Definition.Type -eq 'DirectServiceConfiguration') {
                    $serviceName = [string]$source.Match.Name
                    $expectedChannel = if ($serviceName -ceq 'sshd') { 'SSH' } else { $null }
                    if ($OperationName -cne 'Remove Remote Management' -or
                        $source.ArtifactName -cne 'ServiceInventory' -or $source.Collection -cne 'Services' -or
                        $serviceName -notin @('RemoteRegistry', 'sshd') -or
                        [string]$Definition.EntryId -cne ('Service.' + $serviceName) -or
                        [string]$Definition.Identity -cne ('Service:' + $serviceName) -or
                        [string]$Definition.Store -cne 'ServiceControlManager' -or
                        -not [bool]$Definition.DirectMutation -or [bool]$Definition.FirewallControlled -or
                        [string]$Definition.Channel -cne [string]$expectedChannel -or
                        [string]$matches[0].Name -cne $serviceName) {
                        throw "Mutation '$($Definition.EntryId)' has an invalid direct service-configuration selector."
                    }
                }
                $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$matches[0].Status) -Force
                $reference | Add-Member -MemberType NoteProperty -Name StoredService -Value ([pscustomobject]@{
                    Name = [string]$matches[0].Name
                    Status = [string]$matches[0].Status
                    Configuration = $matches[0].Configuration
                    Runtime = $matches[0].Runtime
                    SecurityDescriptor = $matches[0].SecurityDescriptor
                }) -Force
            }
            'Membership' {
                $matches = @($inventory.($source.Collection) | Where-Object { [string]::Equals([string]$_.SID, [string]$source.Match.SID, [StringComparison]::OrdinalIgnoreCase) })
                if ($matches.Count -ne 1 -or [string]$matches[0].Status -notin @('Captured', 'Absent')) {
                    throw "Mutation prior state for local group '$($source.Match.SID)' was not captured or confirmed absent."
                }
                $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$matches[0].Status) -Force
                $reference | Add-Member -MemberType NoteProperty -Name StoredGroup -Value ([pscustomobject]@{
                    Name = [string]$matches[0].Name
                    SID = [string]$matches[0].SID
                    Channel = [string]$matches[0].Channel
                    Status = [string]$matches[0].Status
                    MemberCount = $matches[0].MemberCount
                    Members = @($matches[0].Members)
                    Reason = [string]$matches[0].Reason
                }) -Force
            }
            'OptionalFeature' {
                if ($OperationName -cne 'Remove Remote Management' -or
                    [string]$Definition.EntryId -cne 'TelnetClient.Feature' -or
                    [string]$Definition.Identity -cne 'WindowsOptionalFeature:TelnetClient' -or
                    [string]$Definition.Type -cne 'OptionalFeature' -or
                    [string]$Definition.Store -cne 'WindowsOptionalFeature' -or
                    $source.ArtifactName -cne 'OptionalFeatureInventory' -or
                    $source.Collection -cne 'Features' -or
                    $source.Match.Count -ne 1 -or [string]$source.Match.Name -cne 'TelnetClient') {
                    throw "Mutation '$($Definition.EntryId)' has an invalid optional-feature state selector."
                }
                $feature = $null
                if ([string]::IsNullOrWhiteSpace($OptionalFeatureStageArtifactName)) {
                    $matches = @($inventory.Features | Where-Object { [string]$_.Name -ceq 'TelnetClient' })
                    if ($matches.Count -ne 1 -or [string]$matches[0].Status -notin @('Captured', 'Absent')) {
                        throw "Prior state for optional feature 'TelnetClient' is unavailable."
                    }
                    $feature = $matches[0]
                } else {
                    if ($OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
                        $OptionalFeatureStageArtifactName -cne ('OptionalFeatureStageInventory:' + $OperationId.ToLowerInvariant()) -or
                        $OperationName -cne 'Remove Remote Management') {
                        throw 'TelnetClient cleanup has no matching durable optional-feature stage inventory.'
                    }
                    $stageInventory = Get-LocalGpoValidatedOptionalFeatureStageInventory -Manifest $Manifest `
                        -ArtifactName $OptionalFeatureStageArtifactName -OperationId $OperationId -OperationName $OperationName
                    $stageSource = New-LocalGpoMutationPriorStateSource -ArtifactName $OptionalFeatureStageArtifactName `
                        -SourceType OptionalFeatureStageInventory -Collection 'Feature' `
                        -Match @{ Name = 'TelnetClient'; OperationId = $OperationId.ToLowerInvariant(); OperationName = $OperationName } `
                        -AcceptedStatuses @('Captured')
                    $reference = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $stageSource
                    $feature = $stageInventory.Feature
                }
                if ($null -eq $feature -or [string]$feature.Name -cne 'TelnetClient' -or
                    [string]$feature.Status -notin @('Captured', 'Absent')) {
                    throw "Prior state for optional feature 'TelnetClient' is unavailable."
                }
                $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$feature.Status) -Force
                $reference | Add-Member -MemberType NoteProperty -Name StoredOptionalFeature -Value ([pscustomobject]@{
                    Name = 'TelnetClient'
                    Status = [string]$feature.Status
                    State = $feature.State
                    RestartRequired = $feature.RestartRequired
                    Reason = $feature.Reason
                }) -Force
                $reference | Add-Member -MemberType NoteProperty -Name RecoveryMode -Value 'NotRestorable' -Force
                $reference | Add-Member -MemberType NoteProperty -Name RecoveryLimitation -Value (Get-LocalGpoTelnetRecoveryLimitation) -Force
            }
            'WinRMListeners' {
                if ($source.ArtifactName -cne 'WinRMListenerInventory' -or [string]$source.Collection -cne '' -or
                    [string]$Definition.Type -cne 'WinRMListener' -or [string]$Definition.EntryId -cne 'WinRM.Listeners' -or
                    [string]$Definition.Identity -cne 'WinRM:Listeners' -or [string]$Definition.Store -cne 'WSMan:\localhost\Listener') {
                    throw "Mutation '$($Definition.EntryId)' has an invalid WinRM listener selector."
                }
                if ([string]$inventory.Status -notin @('Captured', 'Absent')) {
                    throw "WinRM listener mutation is prohibited because listener discovery is $($inventory.Status)."
                }
                Assert-LocalGpoWinRMListenerInventoryContent -Inventory $inventory
                $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value ([string]$inventory.Status) -Force
                $reference | Add-Member -MemberType NoteProperty -Name StoredListenerCount -Value ([int]$inventory.ListenerCount) -Force
                $reference | Add-Member -MemberType NoteProperty -Name StoredListeners -Value @($inventory.Listeners) -Force
                $reference | Add-Member -MemberType NoteProperty -Name ChannelSelectionAtCapture -Value ([string]$inventory.ChannelSelectionAtCapture) -Force
            }
            'FirewallStore' {
                $matches = @($inventory.Stores | Where-Object { [string]::Equals([string]$_.PolicyStore, [string]$source.PolicyStore, [StringComparison]::OrdinalIgnoreCase) })
                if ($matches.Count -ne 1 -or [string]$matches[0].Status -ne 'Captured') {
                    throw "Firewall mutation is prohibited because prior store '$($source.PolicyStore)' state was not captured."
                }
                if ($source.PolicyStore -notin @('localhost', 'PersistentStore', 'ActiveStore') -or
                    [string]$source.Collection -notin @('Stores', 'Profiles', 'Rules')) {
                    throw "Firewall mutation '$($Definition.EntryId)' has an invalid concrete profile or rule selector."
                }
                $storeRecord = $matches[0]
                if ([string]$source.Collection -eq 'Stores') {
                    $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
                } elseif ($null -eq $source.Match) {
                    throw "Firewall mutation '$($Definition.EntryId)' has no concrete profile or rule selector."
                } elseif ([string]$source.Collection -eq 'Profiles') {
                    $profileName = [string]$source.Match.Name
                    if ([string]$Definition.Type -ne 'FirewallProfile' -or [string]::IsNullOrWhiteSpace($profileName) -or
                        [string]$source.PolicyStore -ne 'localhost') {
                        throw "Firewall profile mutation '$($Definition.EntryId)' has an invalid target identity."
                    }
                    $selectedProfiles = @($storeRecord.Profiles.Items | Where-Object {
                        [string]::Equals([string]$_.SourceIdentity.Name, $profileName, [StringComparison]::OrdinalIgnoreCase)
                    })
                    if ($selectedProfiles.Count -ne 1) {
                        throw "Firewall profile prior state for '$($source.PolicyStore):$profileName' was not uniquely captured."
                    }
                    if ([string]$selectedProfiles[0].Identity -cne "FirewallProfile:$($source.PolicyStore):$profileName" -and
                        [string]$inventory.SchemaVersion -eq '1.1.0') {
                        throw "Firewall profile prior state for '$($source.PolicyStore):$profileName' has an invalid concrete identity."
                    }
                    $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
                    $reference | Add-Member -MemberType NoteProperty -Name StoredProfile -Value $selectedProfiles[0] -Force
                } else {
                    if ([string]$Definition.Type -notin @('FirewallRule', 'FirewallRpcTransformation')) {
                        throw "Firewall rule selector '$($Definition.EntryId)' is attached to an incompatible mutation type."
                    }
                    $ruleName = [string]$source.Match.Name
                    $instanceId = [string]$source.Match.InstanceID
                    if ([string]::IsNullOrWhiteSpace($ruleName)) {
                        throw "Firewall rule mutation '$($Definition.EntryId)' has no stable rule name."
                    }
                    $storedRule = $null
                    $selectedRules = @($storeRecord.Rules.Items | Where-Object {
                        [string]::Equals([string]$_.SourceIdentity.Name, $ruleName, [StringComparison]::OrdinalIgnoreCase) -and
                        ([string]::IsNullOrWhiteSpace($instanceId) -or [string]::Equals([string]$_.SourceIdentity.InstanceID, $instanceId, [StringComparison]::OrdinalIgnoreCase))
                    })
                    if ($selectedRules.Count -eq 0 -and [bool]$source.Match.AllowAbsent) {
                        $storedRule = [pscustomobject]@{
                            Identity = "FirewallRule:$($source.PolicyStore):${ruleName}:${instanceId}"
                            Status = 'Absent'
                            Rule = $null
                            SourceIdentity = $null
                            PortFilter = @()
                            AddressFilter = @()
                            ApplicationFilter = @()
                            ServiceFilter = @()
                            InterfaceTypeFilter = @()
                            InterfaceFilter = @()
                            SecurityFilter = @()
                        }
                        $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Absent' -Force
                    } elseif ($selectedRules.Count -gt 1 -and [bool]$source.Match.AllowAbsent -and
                        [string]::IsNullOrWhiteSpace($instanceId)) {
                        foreach ($storedRuleInstance in $selectedRules) {
                            $expectedIdentity = "FirewallRule:$($source.PolicyStore):$([string]$storedRuleInstance.SourceIdentity.Name):$([string]$storedRuleInstance.SourceIdentity.InstanceID)"
                            if ([string]$storedRuleInstance.Identity -cne $expectedIdentity -and [string]$inventory.SchemaVersion -eq '1.1.0') {
                                throw "Firewall rule prior state for '$($source.PolicyStore):$ruleName' has an invalid concrete identity."
                            }
                        }
                        $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
                        $reference | Add-Member -MemberType NoteProperty -Name StoredRules -Value @($selectedRules) -Force
                    } elseif ($selectedRules.Count -eq 1) {
                        $storedRule = $selectedRules[0]
                        $expectedIdentity = "FirewallRule:$($source.PolicyStore):$([string]$storedRule.SourceIdentity.Name):$([string]$storedRule.SourceIdentity.InstanceID)"
                        if ([string]$storedRule.Identity -cne $expectedIdentity -and [string]$inventory.SchemaVersion -eq '1.1.0') {
                            throw "Firewall rule prior state for '$($source.PolicyStore):$ruleName' has an invalid concrete identity."
                        }
                        $reference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
                    } else {
                        throw "Firewall rule prior state for '$($source.PolicyStore):$ruleName' was not uniquely captured or confirmed absent."
                    }
                    if ($null -ne $storedRule) {
                        $reference | Add-Member -MemberType NoteProperty -Name StoredRule -Value $storedRule -Force
                    }
                }
            }
            default { throw "Unsupported prior-state source type '$($source.SourceType)' for '$($Definition.EntryId)'." }
        }
        $references.Add($reference)
    }

    if (-not [string]::IsNullOrWhiteSpace($MembershipStageArtifactName)) {
        if ($Definition.Type -ne 'LocalGroupMembership' -or
            [string]$MembershipStageArtifactName -cne ('MembershipStageInventory:' + $OperationId.ToLowerInvariant())) {
            throw "Mutation '$($Definition.EntryId)' has an invalid membership stage inventory reference."
        }
        $stageInventory = Get-LocalGpoValidatedMembershipStageInventory -Manifest $Manifest `
            -ArtifactName $MembershipStageArtifactName -OperationId $OperationId -OperationName $OperationName -GroupSid $GroupSid
        $stageSource = [pscustomobject]@{
            SchemaVersion = '1.0.0'
            ArtifactName = $MembershipStageArtifactName
            SourceType = 'MembershipStage'
            Collection = 'Group'
            Match = [ordered]@{ GroupSid = $GroupSid; OperationId = $OperationId.ToLowerInvariant(); OperationName = $OperationName }
            PolicyStore = $null
            AcceptedStatuses = @('Captured')
        }
        $stageReference = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $stageSource
        $stageReference | Add-Member -MemberType NoteProperty -Name StateStatus -Value 'Captured' -Force
        $stageReference | Add-Member -MemberType NoteProperty -Name StoredGroup -Value ([pscustomobject]@{
            Name = [string]$stageInventory.Group.Name
            SID = [string]$stageInventory.Group.SID
            Status = [string]$stageInventory.Group.Status
            MemberCount = $stageInventory.Group.MemberCount
            Members = @($stageInventory.Group.Members)
            Reason = [string]$stageInventory.Group.Reason
        }) -Force
        $references.Add($stageReference)
    } elseif ($Definition.Type -eq 'LocalGroupMembership' -and
        (-not [string]::IsNullOrWhiteSpace($OperationId) -or -not [string]::IsNullOrWhiteSpace($OperationName) -or -not [string]::IsNullOrWhiteSpace($GroupSid))) {
        throw "Membership mutation '$($Definition.EntryId)' has no durable cleanup-stage inventory reference."
    }
    return $references.ToArray()
}

function Get-LocalGpoValidatedMembershipStageInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$ArtifactName,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$GroupSid
    )

    if ([string]$ArtifactName -cne ('MembershipStageInventory:' + $OperationId.ToLowerInvariant())) {
        throw 'Membership stage inventory name does not match its durable operation identifier.'
    }
    $source = [pscustomobject]@{
        ArtifactName = $ArtifactName
        AcceptedStatuses = @('Captured')
        Match = [ordered]@{ GroupSid = $GroupSid; OperationId = $OperationId.ToLowerInvariant(); OperationName = $OperationName }
        PolicyStore = $null
        SourceType = 'MembershipStage'
        Collection = 'Group'
    }
    $null = Get-LocalGpoMutationArtifactReference -Manifest $Manifest -Source $source
    $artifact = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq $ArtifactName })
    if ($artifact.Count -ne 1) {
        throw "Membership stage artifact '$ArtifactName' is missing or duplicated."
    }
    $inventoryPath = Join-Path $Manifest.BackupPath ([string]$artifact[0].RelativePath)
    $inventory = Read-LocalGpoInventoryJson -Path $inventoryPath -Description 'membership stage inventory'
    Assert-LocalGpoMembershipStageInventoryContent -Inventory $inventory -OperationId $OperationId -OperationName $OperationName -GroupSid $GroupSid
    return $inventory
}

function Get-LocalGpoSelectedMutationChannels {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Definition,
        [hashtable]$OperationOptions = @{}
    )

    $selection = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    return [pscustomobject]@{
        RDP = [string]$selection.RDP
        WinRM = [string]$selection.WinRM
        SSH = if ($Definition.Channel -eq 'SSH') { if ([bool]$OperationOptions.SkipSSH) { 'Preserved' } else { 'TeardownSelected' } } else { 'NotApplicable' }
        Firewall = if ($Definition.FirewallControlled) {
            if ([bool]$Manifest.Selection.FirewallChangesSelected -and -not [bool]$OperationOptions.SkipFirewallRules -and -not [bool]$OperationOptions.SkipFirewall) { 'ChangesAllowed' } else { 'Preserved' }
        } else { 'NotApplicable' }
    }
}

function New-LocalGpoAccountPasswordIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][string]$AccountName
    )

    if ($OperationName -eq 'Change Administrator Password') {
        if ($EntryId -ne 'Administrator.Password' -or
            -not [string]::Equals($AccountName, 'Administrator', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The Administrator password action must target the built-in Administrator account by its resolved SID.'
        }
    } elseif ($OperationName -eq 'Zulu Passwords') {
        if ($EntryId -ne 'EligibleAccounts.Passwords') {
            throw "The Zulu password action cannot use mutation entry '$EntryId'."
        }
        if ($AccountName -in @('Administrator', 'ccdcuser1', 'ccdcuser2', 'ccdcuser3')) {
            throw "Zulu password rotation cannot target excluded account '$AccountName'."
        }
    } elseif ($OperationName -eq 'Add Competition Users') {
        $expectedEntry = switch -Regex ($AccountName) {
            '(?i)^ccdcuser1$' { 'CCDC.ccdcuser1.Password'; break }
            '(?i)^ccdcuser2$' { 'CCDC.ccdcuser2.Password'; break }
            default { $null }
        }
        if ([string]::IsNullOrWhiteSpace($expectedEntry) -or $EntryId -ne $expectedEntry) {
            throw "The CCDC password action cannot target account '$AccountName' through mutation entry '$EntryId'."
        }
    } else {
        throw "Operation '$OperationName' is not authorized for nonreversible account-password actions."
    }

    if ($AccountSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
        throw 'A nonreversible account-password action requires a stable account SID.'
    }
    if ([string]::IsNullOrWhiteSpace($AccountName) -or $AccountName.Length -gt 256 -or $AccountName -match '[\x00-\x1f]') {
        throw 'A nonreversible account-password action requires a valid account name.'
    }

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Action = 'SetPassword'
        AccountSid = $AccountSid.ToUpperInvariant()
        AccountName = $AccountName
        Reversible = $false
        RecoveryLimit = 'The previous account password is not captured and cannot be restored automatically.'
    }
}

function Assert-LocalGpoAccountPasswordIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState
    )

    $expected = New-LocalGpoAccountPasswordIntent -OperationName $OperationName -EntryId $EntryId `
        -AccountSid ([string]$IntendedState.AccountSid) -AccountName ([string]$IntendedState.AccountName)
    $expectedJson = ConvertTo-Json -InputObject $expected -Compress -Depth 4
    $actualJson = ConvertTo-Json -InputObject $IntendedState -Compress -Depth 4
    if ($actualJson -ne $expectedJson) {
        throw "Account-password mutation '$EntryId' does not match the package's nonreversible-action contract."
    }
}

function New-LocalGpoAccountCreationIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][bool]$AccountPresentBefore,
        [AllowNull()][string]$AccountSidBefore
    )

    $expectedEntry = switch -Regex ($AccountName) {
        '(?i)^ccdcuser1$' { 'CCDC.ccdcuser1.Ensure'; break }
        '(?i)^ccdcuser2$' { 'CCDC.ccdcuser2.Ensure'; break }
        default { $null }
    }
    if ($OperationName -ne 'Add Competition Users' -or [string]::IsNullOrWhiteSpace($expectedEntry) -or $EntryId -ne $expectedEntry) {
        throw "Local account creation is not authorized for '$OperationName' entry '$EntryId' and account '$AccountName'."
    }
    if ([string]::IsNullOrWhiteSpace($AccountName) -or $AccountName.Length -gt 256 -or $AccountName -match '[\x00-\x1f]') {
        throw 'A local account action requires a valid account name.'
    }
    if ($AccountPresentBefore) {
        if ($AccountSidBefore -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
            throw 'An existing local account action requires its stable pre-action SID.'
        }
        $AccountSidBefore = $AccountSidBefore.ToUpperInvariant()
    } elseif (-not [string]::IsNullOrWhiteSpace($AccountSidBefore)) {
        throw 'An absent local account cannot have a pre-action SID.'
    } else {
        $AccountSidBefore = $null
    }

    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Action = 'EnsureAccount'
        AccountName = $AccountName.ToLowerInvariant()
        AccountPresentBefore = $AccountPresentBefore
        AccountSidBefore = $AccountSidBefore
        AccountPresentAfter = $true
        Reversible = $false
        RecoveryLimit = 'A local account created by this action is not removed automatically.'
    }
}

function Assert-LocalGpoAccountCreationIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState
    )

    $expected = New-LocalGpoAccountCreationIntent -OperationName $OperationName -EntryId $EntryId `
        -AccountName ([string]$IntendedState.AccountName) `
        -AccountPresentBefore ([bool]$IntendedState.AccountPresentBefore) `
        -AccountSidBefore ([string]$IntendedState.AccountSidBefore)
    $expectedJson = ConvertTo-Json -InputObject $expected -Compress -Depth 4
    $actualJson = ConvertTo-Json -InputObject $IntendedState -Compress -Depth 4
    if ($actualJson -ne $expectedJson) {
        throw "Local account mutation '$EntryId' does not match the package's account-existence contract."
    }
}

function Invoke-LocalGpoOwnedAccountCreation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][ValidateSet('CCDC.ccdcuser1.Ensure', 'CCDC.ccdcuser2.Ensure')][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][bool]$AccountPresentBefore,
        [AllowNull()][string]$AccountSidBefore,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe
    )

    $intendedState = New-LocalGpoAccountCreationIntent -OperationName $OperationName -EntryId $EntryId `
        -AccountName $AccountName -AccountPresentBefore:$AccountPresentBefore -AccountSidBefore $AccountSidBefore
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId $EntryId `
        -IntendedState $intendedState -Mutation $Mutation -Observe $Observe
}

function Assert-LocalGpoCCDCAccountReady {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$MutationStates,
        [switch]$RequirePassword
    )

    $canonicalName = if ([string]::Equals($AccountName, 'ccdcuser1', [StringComparison]::OrdinalIgnoreCase)) { 'ccdcuser1' } `
        elseif ([string]::Equals($AccountName, 'ccdcuser2', [StringComparison]::OrdinalIgnoreCase)) { 'ccdcuser2' } else { $null }
    if ($null -eq $canonicalName -or $AccountSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
        throw 'A CCDC account action requires ccdcuser1 or ccdcuser2 and its stable account SID.'
    }
    $ensureEntryId = 'CCDC.' + $canonicalName + '.Ensure'
    $ensure = @($MutationStates.Values | Where-Object {
        [string]$_.Intent.OperationId -eq $OperationId -and [string]$_.Intent.Entry.EntryId -eq $ensureEntryId
    })
    if ($ensure.Count -ne 1 -or $null -eq $ensure[0].Terminal -or [string]$ensure[0].Terminal.Event -ne 'MutationCompleted' -or
        -not [bool]$ensure[0].Terminal.ObservedState.AccountPresent -or
        -not [string]::Equals([string]$ensure[0].Terminal.ObservedState.AccountSid, $AccountSid, [StringComparison]::OrdinalIgnoreCase)) {
        throw "CCDC account '$canonicalName' has no completed, SID-matched account-existence record."
    }
    if ($RequirePassword) {
        $passwordEntryId = 'CCDC.' + $canonicalName + '.Password'
        $password = @($MutationStates.Values | Where-Object {
            [string]$_.Intent.OperationId -eq $OperationId -and [string]$_.Intent.Entry.EntryId -eq $passwordEntryId
        })
        if ($password.Count -ne 1 -or $null -eq $password[0].Terminal -or [string]$password[0].Terminal.Event -ne 'MutationCompleted' -or
            -not [string]::Equals([string]$password[0].Intent.IntendedState.AccountSid, $AccountSid, [StringComparison]::OrdinalIgnoreCase)) {
            throw "CCDC account '$canonicalName' has no completed, SID-matched password-action record."
        }
    }
}

function Invoke-LocalGpoAccountPasswordMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][ValidateSet('Administrator.Password', 'EligibleAccounts.Passwords', 'CCDC.ccdcuser1.Password', 'CCDC.ccdcuser2.Password')][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe
    )

    $intendedState = New-LocalGpoAccountPasswordIntent -OperationName $OperationName -EntryId $EntryId `
        -AccountSid $AccountSid -AccountName $AccountName
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId $EntryId `
        -IntendedState $intendedState -Mutation $Mutation -Observe $Observe
}

function Get-LocalGpoPrincipalSid {
    [CmdletBinding()]
    param([AllowNull()]$Principal)

    if ($null -eq $Principal) { return $null }
    $sidProperty = $Principal.PSObject.Properties['SID']
    if ($null -eq $sidProperty -or $null -eq $sidProperty.Value) { return $null }
    $sidValueProperty = $sidProperty.Value.PSObject.Properties['Value']
    $sid = if ($null -ne $sidValueProperty) { [string]$sidValueProperty.Value } else { [string]$sidProperty.Value }
    if ([string]::IsNullOrWhiteSpace($sid)) { return $null }
    return $sid
}

function Assert-LocalGpoMembershipRemovalIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$OperationId
    )

    $expected = switch ($OperationName) {
        'Remove Admin Users' { [pscustomobject]@{ EntryId = 'Administrators.Membership'; GroupSid = 'S-1-5-32-544' }; break }
        'Remove RDP Users' { [pscustomobject]@{ EntryId = 'RemoteDesktopUsers.Membership'; GroupSid = 'S-1-5-32-555' }; break }
        default { throw "Local-group membership removal is not authorized for operation '$OperationName'." }
    }
    if ($EntryId -ne $expected.EntryId -or [string]$IntendedState.GroupSid -ne $expected.GroupSid) {
        throw "Membership mutation '$EntryId' does not match the approved group for '$OperationName'."
    }

    $principalSid = [string]$IntendedState.PrincipalSid
    if ($principalSid -notmatch '^S-\d(?:-\d+)+$') {
        throw "Membership mutation '$EntryId' has no valid principal SID."
    }
    $immediatePrior = $IntendedState.ImmediatePriorMembership
    if ($null -eq $immediatePrior -or [string]$immediatePrior.GroupSid -ne $expected.GroupSid -or
        [string]$immediatePrior.PrincipalSid -ne $principalSid -or -not [bool]$immediatePrior.Present -or
        [string]::IsNullOrWhiteSpace([string]$immediatePrior.Name) -or
        [string]::IsNullOrWhiteSpace([string]$immediatePrior.ObservedAtUtc)) {
        throw "Membership mutation '$EntryId' does not contain an immediate prior-membership observation for its principal."
    }
    $intendedRemoval = $IntendedState.IntendedRemoval
    if ($null -eq $intendedRemoval -or [string]$intendedRemoval.GroupSid -ne $expected.GroupSid -or
        [string]$intendedRemoval.PrincipalSid -ne $principalSid -or [bool]$intendedRemoval.Present) {
        throw "Membership mutation '$EntryId' does not specify removal of the observed principal."
    }

    $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'MembershipInventory'
    $groups = @($inventory.Groups | Where-Object { [string]::Equals([string]$_.SID, $expected.GroupSid, [StringComparison]::OrdinalIgnoreCase) })
    if ($groups.Count -ne 1 -or [string]$groups[0].Status -notin @('Captured', 'Absent')) {
        throw "Membership mutation '$EntryId' has no adequate prepared group state."
    }
    $priorMembers = @($groups[0].Members | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $principalSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($priorMembers.Count -gt 1) {
        throw "Membership mutation '$EntryId' is ambiguous in the prepared group inventory."
    }

    $stageArtifactName = [string]$IntendedState.StageInventoryArtifactName
    if ([string]::IsNullOrWhiteSpace($stageArtifactName)) {
        if ($priorMembers.Count -ne 1) {
            throw "Membership mutation '$EntryId' has no cleanup-stage evidence and was not captured in the prepared group inventory."
        }
        return
    }
    $stageInventory = Get-LocalGpoValidatedMembershipStageInventory -Manifest $Manifest `
        -ArtifactName $stageArtifactName -OperationId $OperationId -OperationName $OperationName -GroupSid $expected.GroupSid
    $stageMembers = @($stageInventory.Group.Members | Where-Object {
        [string]::Equals([string]$_.SID, $principalSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($stageMembers.Count -ne 1) {
        throw "Membership mutation '$EntryId' is not limited to exactly one principal captured at cleanup entry."
    }
}

function Assert-LocalGpoMembershipAdditionIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$MutationStates
    )

    if ($OperationName -ne 'Add Competition Users' -or $EntryId -ne 'CCDC.ccdcuser1.Administrators' -or
        [string]$IntendedState.Action -ne 'Add' -or [string]$IntendedState.AccountName -cne 'ccdcuser1' -or
        [string]$IntendedState.GroupSid -ne 'S-1-5-32-544') {
        throw "Local-group membership addition '$EntryId' is not authorized for '$OperationName'."
    }
    $principalSid = [string]$IntendedState.PrincipalSid
    if ($principalSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
        throw "Membership addition '$EntryId' has no valid account SID."
    }
    $immediatePrior = $IntendedState.ImmediatePriorMembership
    if ($null -eq $immediatePrior -or [string]$immediatePrior.GroupSid -ne 'S-1-5-32-544' -or
        [string]$immediatePrior.PrincipalSid -ne $principalSid -or
        $null -eq $immediatePrior.PSObject.Properties['Present'] -or
        [string]::IsNullOrWhiteSpace([string]$immediatePrior.Name) -or
        [string]::IsNullOrWhiteSpace([string]$immediatePrior.ObservedAtUtc)) {
        throw "Membership addition '$EntryId' has no valid immediate prior-membership observation."
    }
    $intendedAddition = $IntendedState.IntendedAddition
    if ($null -eq $intendedAddition -or [string]$intendedAddition.GroupSid -ne 'S-1-5-32-544' -or
        [string]$intendedAddition.PrincipalSid -ne $principalSid -or -not [bool]$intendedAddition.Present) {
        throw "Membership addition '$EntryId' does not specify presence of the authorized principal."
    }

    $inventory = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'MembershipInventory'
    $groups = @($inventory.Groups | Where-Object { [string]::Equals([string]$_.SID, 'S-1-5-32-544', [StringComparison]::OrdinalIgnoreCase) })
    if ($groups.Count -ne 1 -or [string]$groups[0].Status -notin @('Captured', 'Absent')) {
        throw "Membership addition '$EntryId' has no adequate prepared Administrators-group state."
    }
    $priorMatches = @($groups[0].Members | Where-Object {
        [string]::Equals((Get-LocalGpoPrincipalSid -Principal $_), $principalSid, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($priorMatches.Count -gt 1) {
        throw "Membership addition '$EntryId' is ambiguous in the prepared Administrators-group inventory."
    }
    Assert-LocalGpoCCDCAccountReady -OperationId $OperationId -AccountName 'ccdcuser1' -AccountSid $principalSid `
        -MutationStates $MutationStates -RequirePassword
}

function Invoke-LocalGpoOwnedMembershipRemoval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][ValidateSet('Administrators.Membership', 'RemoteDesktopUsers.Membership')][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$PrincipalSid,
        [Parameter(Mandatory = $true)][string]$OperationId,
        [Parameter(Mandatory = $true)][string]$StageInventoryArtifactName,
        [Parameter(Mandatory = $true)]$ImmediatePriorMembership,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe
    )

    if ([string]$OperationId -notmatch '^[0-9a-fA-F]{32}$' -or
        [string]$StageInventoryArtifactName -cne ('MembershipStageInventory:' + $OperationId.ToLowerInvariant())) {
        throw 'The membership removal does not reference the stage inventory for its operation.'
    }

    $intendedState = [pscustomobject]@{
        GroupSid = $GroupSid
        PrincipalSid = $PrincipalSid
        StageInventoryArtifactName = $StageInventoryArtifactName
        ImmediatePriorMembership = $ImmediatePriorMembership
        IntendedRemoval = [pscustomobject]@{
            GroupSid = $GroupSid
            PrincipalSid = $PrincipalSid
            Present = $false
        }
    }
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId $EntryId `
        -IntendedState $intendedState -Mutation $Mutation -Observe $Observe
}

function Invoke-LocalGpoOwnedMembershipAddition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][ValidateSet('CCDC.ccdcuser1.Administrators')][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$AccountName,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$PrincipalSid,
        [Parameter(Mandatory = $true)]$ImmediatePriorMembership,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe
    )

    $intendedState = [pscustomobject]@{
        Action = 'Add'
        AccountName = $AccountName
        GroupSid = $GroupSid
        PrincipalSid = $PrincipalSid
        ImmediatePriorMembership = $ImmediatePriorMembership
        IntendedAddition = [pscustomobject]@{
            GroupSid = $GroupSid
            PrincipalSid = $PrincipalSid
            Present = $true
        }
    }
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId $EntryId `
        -IntendedState $intendedState -Mutation $Mutation -Observe $Observe
}

function Get-LocalGpoRDPDirectRegistryTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$EntryId)

    switch -CaseSensitive ($EntryId) {
        'RDP.Direct.fDenyTSConnections' {
            return [pscustomobject]@{
                EntryId = $EntryId
                Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
                Name = 'fDenyTSConnections'
            }
        }
        'RDP.Direct.UserAuthentication' {
            return [pscustomobject]@{
                EntryId = $EntryId
                Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
                Name = 'UserAuthentication'
            }
        }
        default { return $null }
    }
}

function Assert-LocalGpoRDPDirectRegistryValueState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$State,
        [Parameter(Mandatory = $true)]$Target,
        [Parameter(Mandatory = $true)][string]$Description
    )

    foreach ($propertyName in @('Path', 'Name', 'KeyPresent', 'Present', 'Type', 'Value', 'Status')) {
        if ($null -eq $State.PSObject.Properties[$propertyName]) {
            throw "$Description for '$($Target.Path)\$($Target.Name)' is missing '$propertyName'."
        }
    }
    if (-not [string]::Equals([string]$State.Path, [string]$Target.Path, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$State.Name, [string]$Target.Name, [StringComparison]::OrdinalIgnoreCase) -or
        $State.KeyPresent -isnot [bool] -or $State.Present -isnot [bool] -or
        [string]$State.Status -notin @('Captured', 'Absent') -or
        [bool]$State.Present -ne ([string]$State.Status -eq 'Captured')) {
        throw "$Description for '$($Target.Path)\$($Target.Name)' has an invalid identity or presence state."
    }
    if ([string]$State.Status -eq 'Absent') {
        if ($null -ne $State.Type -or $null -ne $State.Value) {
            throw "$Description for absent '$($Target.Path)\$($Target.Name)' contains a fabricated type or value."
        }
    } elseif ([string]$State.Type -notin @('None', 'String', 'ExpandString', 'Binary', 'DWord', 'MultiString', 'QWord')) {
        throw "$Description for '$($Target.Path)\$($Target.Name)' has unsupported registry type '$($State.Type)'."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $State -Path $Description
}

function Test-LocalGpoRDPRegistryValueStateEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    foreach ($propertyName in @('Path', 'Name', 'KeyPresent', 'Present', 'Type', 'Status')) {
        if ([string]$Left.$propertyName -cne [string]$Right.$propertyName) { return $false }
    }
    return ((ConvertTo-Json -InputObject $Left.Value -Compress -Depth 8) -ceq
        (ConvertTo-Json -InputObject $Right.Value -Compress -Depth 8))
}

function Assert-LocalGpoRDPActionIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        $ImmediatePriorState,
        [object[]]$PriorStateReferences = @()
    )

    if ($OperationName -cne 'Remove Remote Management' -or [string]$Definition.Channel -cne 'RDP') {
        throw 'Direct RDP teardown is restricted to the Remove Remote Management RDP channel.'
    }
    if ([string]$Definition.Type -eq 'MachineRegistryValue') {
        $target = Get-LocalGpoRDPDirectRegistryTarget -EntryId ([string]$Definition.EntryId)
        if ($null -eq $target -or
            [string]$Definition.Identity -cne ('RegistryValue:' + [string]$target.Path + ':' + [string]$target.Name) -or
            [string]$Definition.Store -cne 'LocalRegistry' -or -not [bool]$Definition.DirectMutation -or
            [bool]$Definition.FirewallControlled) {
            throw "MachineRegistryValue '$($Definition.EntryId)' is not one of the exact direct RDP registry identities."
        }
        $expectedProperties = @('Action', 'Path', 'Name', 'ValueType', 'Value')
        if ([string]$IntendedState.Action -cne 'Set' -or
            -not [string]::Equals([string]$IntendedState.Path, [string]$target.Path, [StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::Equals([string]$IntendedState.Name, [string]$target.Name, [StringComparison]::OrdinalIgnoreCase) -or
            [string]$IntendedState.ValueType -cne 'DWord' -or $IntendedState.Value -is [bool] -or
            [int]$IntendedState.Value -ne 1 -or
            (@($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedProperties | Sort-Object) -join '|')) {
            throw "Direct RDP registry intent '$($Definition.EntryId)' does not match the package DWORD=1 contract."
        }
        if ($null -eq $ImmediatePriorState) {
            throw "Direct RDP registry mutation '$($Definition.EntryId)' has no immediate prior value observation."
        }
        Assert-LocalGpoRDPDirectRegistryValueState -State $ImmediatePriorState -Target $target -Description 'Immediate prior registry value'
        $storedReferences = @($PriorStateReferences | Where-Object {
            [string]$_.SelectorType -ceq 'RegistryValue' -and [string]$_.ArtifactName -ceq 'RegistryValuesInventory' -and
            [string]$_.Collection -ceq 'Values' -and
            [string]$_.Match.Path -ieq [string]$target.Path -and [string]$_.Match.Name -ieq [string]$target.Name
        })
        if (@($PriorStateReferences).Count -ne 1 -or $storedReferences.Count -ne 1 -or
            [string]$storedReferences[0].StateStatus -notin @('Captured', 'Absent') -or
            $null -eq $storedReferences[0].PSObject.Properties['StoredValue']) {
            throw "Direct RDP registry mutation '$($Definition.EntryId)' has no hash-validated captured value, type, or absence."
        }
        Assert-LocalGpoRDPDirectRegistryValueState -State $storedReferences[0].StoredValue -Target $target -Description 'Hash-validated prior registry value'
        if (-not (Test-LocalGpoRDPRegistryValueStateEqual -Left $ImmediatePriorState -Right $storedReferences[0].StoredValue)) {
            throw "Direct RDP registry value '$($target.Path)\$($target.Name)' changed after backup; refusing the mutation."
        }
        Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'RDP.IntendedState'
        Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'RDP.ImmediatePriorState'
        return
    }

    if ([string]$Definition.EntryId -cne 'Service.TermService' -or
        [string]$Definition.Identity -cne 'Service:TermService' -or [string]$Definition.Type -cne 'Service' -or
        [string]$Definition.Store -cne 'ServiceControlManager' -or -not [bool]$Definition.DirectMutation -or
        [bool]$Definition.FirewallControlled) {
        throw "Service mutation '$($Definition.EntryId)' is not the package-owned TermService stop action."
    }
    $expectedServiceProperties = @('Action', 'ServiceName', 'StopTimeoutSeconds')
    if ([string]$IntendedState.Action -cne 'Stop' -or [string]$IntendedState.ServiceName -cne 'TermService' -or
        [int]$IntendedState.StopTimeoutSeconds -ne 30 -or
        (@($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedServiceProperties | Sort-Object) -join '|') -or
        $null -eq $ImmediatePriorState -or [string]$ImmediatePriorState.Name -cne 'TermService' -or
        [string]$ImmediatePriorState.Status -cne 'Captured' -or [string]$ImmediatePriorState.RuntimeState -cne 'Running' -or
        [string]$ImmediatePriorState.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw 'TermService intent does not match the package bounded stop-only contract.'
    }
    $serviceReferences = @($PriorStateReferences | Where-Object {
        [string]$_.SelectorType -ceq 'Service' -and [string]$_.ArtifactName -ceq 'ServiceInventory' -and
        [string]$_.Collection -ceq 'Services' -and [string]$_.Match.Name -ceq 'TermService' -and
        [string]$_.StoredService.Name -ceq 'TermService'
    })
    if (@($PriorStateReferences).Count -ne 1 -or $serviceReferences.Count -ne 1 -or
        [string]$serviceReferences[0].StateStatus -cne 'Captured' -or
        [string]$serviceReferences[0].StoredService.Status -cne 'Captured' -or
        $null -eq $serviceReferences[0].StoredService.Configuration -or
        [string]$serviceReferences[0].StoredService.Configuration.StartMode -cne [string]$ImmediatePriorState.StartMode) {
        throw 'TermService stop has no matching hash-validated service configuration and startup state.'
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'RDP.TermService.IntendedState'
    Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'RDP.TermService.ImmediatePriorState'
}

function Assert-LocalGpoRDPActionObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        $ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    if ([string]$Definition.Type -eq 'MachineRegistryValue') {
        $target = Get-LocalGpoRDPDirectRegistryTarget -EntryId ([string]$Definition.EntryId)
        $expectedProperties = @('Action', 'Path', 'Name', 'ValueType', 'Value', 'WriteStatus', 'Outcome', 'State', 'ObservedAtUtc')
        if ($null -eq $target -or
            (@($ObservedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedProperties | Sort-Object) -join '|') -or
            [string]$ObservedState.Action -cne 'Set' -or
            -not [string]::Equals([string]$ObservedState.Path, [string]$target.Path, [StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::Equals([string]$ObservedState.Name, [string]$target.Name, [StringComparison]::OrdinalIgnoreCase) -or
            [string]$ObservedState.ValueType -cne 'DWord' -or $ObservedState.Value -is [bool] -or [int]$ObservedState.Value -ne 1 -or
            [string]$ObservedState.WriteStatus -notin @('Succeeded', 'Failed', 'NotAttempted', 'Unknown') -or
            [string]$ObservedState.Outcome -notin @('Set', 'Failed', 'Partial')) {
            throw "Direct RDP registry observation '$($Definition.EntryId)' is malformed."
        }
        Assert-LocalGpoRDPDirectRegistryValueState -State $ObservedState.State -Target $target -Description 'Observed registry value'
        if ($RequireSuccess -and ([string]$ObservedState.WriteStatus -ne 'Succeeded' -or [string]$ObservedState.Outcome -ne 'Set' -or
            [string]$ObservedState.State.Status -ne 'Captured' -or [string]$ObservedState.State.Type -cne 'DWord' -or
            [int]$ObservedState.State.Value -ne 1)) {
            throw "Direct RDP registry value '$($target.Path)\$($target.Name)' did not reach DWORD=1."
        }
        Assert-LocalGpoMutationJournalValueSafe -Value $ObservedState -Path 'RDP.ObservedState'
        return
    }

    $expectedServiceProperties = @('Action', 'Name', 'Status', 'StopStatus', 'Outcome', 'RuntimeState', 'StartMode', 'ObservedAtUtc')
    if ([string]$Definition.EntryId -cne 'Service.TermService' -or
        (@($ObservedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedServiceProperties | Sort-Object) -join '|') -or
        [string]$ObservedState.Action -cne 'Stop' -or [string]$ObservedState.Name -cne 'TermService' -or
        [string]$ObservedState.Status -notin @('Captured', 'Absent') -or
        [string]$ObservedState.StopStatus -notin @('NotAttempted', 'Requested', 'Stopped', 'TimedOut', 'Failed', 'Unknown') -or
        [string]$ObservedState.Outcome -notin @('Stopped', 'TimedOut', 'Failed', 'Partial', 'Absent')) {
        throw 'TermService stop observation is malformed.'
    }
    if ([string]$ObservedState.Status -eq 'Absent') {
        if ([string]$ObservedState.RuntimeState -ne '' -or [string]$ObservedState.StartMode -ne '' -or [string]$ObservedState.Outcome -cne 'Absent') {
            throw 'Absent TermService has a fabricated runtime/startup state.'
        }
    } else {
        if ([string]$ObservedState.RuntimeState -notin @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
            [string]$ObservedState.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled') -or
            [string]$ObservedState.StartMode -cne [string]$ImmediatePriorState.StartMode) {
            throw 'TermService stop changed or lost the captured startup configuration.'
        }
    }
    if ($RequireSuccess -and ([string]$ObservedState.Status -ne 'Captured' -or [string]$ObservedState.StopStatus -ne 'Stopped' -or
        [string]$ObservedState.Outcome -cne 'Stopped' -or [string]$ObservedState.RuntimeState -cne 'Stopped' -or
        [string]$ObservedState.StartMode -cne [string]$ImmediatePriorState.StartMode)) {
        throw 'TermService stop cannot complete unless the service is stopped and its startup mode is unchanged.'
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $ObservedState -Path 'RDP.TermService.ObservedState'
}

function Get-LocalGpoDirectServiceConfigurationTarget {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition
    )

    $serviceName = switch ([string]$Definition.EntryId) {
        'Service.RemoteRegistry' { 'RemoteRegistry' }
        'Service.sshd' { 'sshd' }
        default { throw "Direct service-configuration entry '$($Definition.EntryId)' is not package-owned." }
    }
    $expectedChannel = if ($serviceName -ceq 'sshd') { 'SSH' } else { $null }
    $expectedIdentity = 'Service:' + $serviceName
    if ($OperationName -cne 'Remove Remote Management' -or
        [string]$Definition.Identity -cne $expectedIdentity -or
        [string]$Definition.Type -cne 'DirectServiceConfiguration' -or
        [string]$Definition.Store -cne 'ServiceControlManager' -or
        [string]$Definition.Channel -cne [string]$expectedChannel -or
        -not [bool]$Definition.DirectMutation -or [bool]$Definition.FirewallControlled) {
        throw "Direct service-configuration entry '$($Definition.EntryId)' does not match the fixed Service Control Manager target."
    }
    return [pscustomobject]@{
        Name = $serviceName
        Identity = $expectedIdentity
        ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $serviceName
    }
}

function Assert-LocalGpoDirectServiceDelayedAutoStartState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$State,
        [Parameter(Mandatory = $true)]$Target,
        [Parameter(Mandatory = $true)][string]$Description
    )

    $expectedPath = [string]$Target.ConfigurationPath
    if ($null -eq $State -or
        [string]$State.Path -cne ($expectedPath) -or
        [string]$State.Name -cne 'DelayedAutoStart' -or
        $State.KeyPresent -isnot [bool] -or $State.Present -isnot [bool] -or
        [string]$State.Status -notin @('Captured', 'Absent')) {
        throw "$Description has an invalid DelayedAutoStart registry identity or status."
    }
    if ([string]$State.Status -eq 'Absent') {
        if ([bool]$State.Present -or $null -ne $State.Type -or $null -ne $State.Value) {
            throw "$Description has an inconsistent absent DelayedAutoStart value."
        }
        return
    }
    if (-not [bool]$State.Present -or [string]$State.Type -cne 'DWord' -or
        $State.Value -is [bool] -or [uint64]$State.Value -gt 1) {
        throw "$Description has an invalid DelayedAutoStart DWORD."
    }
}

function Test-LocalGpoDirectServiceDelayedAutoStartEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    return ([string]$Left.Path -ceq [string]$Right.Path -and
        [string]$Left.Name -ceq [string]$Right.Name -and
        [bool]$Left.KeyPresent -eq [bool]$Right.KeyPresent -and
        [bool]$Left.Present -eq [bool]$Right.Present -and
        [string]$Left.Status -ceq [string]$Right.Status -and
        [string]$Left.Type -ceq [string]$Right.Type -and
        ((-not [bool]$Left.Present) -or [string]$Left.Value -ceq [string]$Right.Value))
}

function Test-LocalGpoEarlierOwnedPolicyRefresh {
    [CmdletBinding()]
    param([object[]]$MutationStates = @())

    foreach ($mutationState in $MutationStates) {
        $intent = $mutationState.Intent
        $terminal = $mutationState.Terminal
        if ($null -eq $intent -or $null -eq $terminal -or [string]$terminal.Event -cne 'MutationCompleted') { continue }
        $refreshStatus = $null
        switch ([string]$intent.Entry.Type) {
            'MachineRegistryPolValue' { $refreshStatus = [string]$terminal.ObservedState.Refresh.RefreshStatus }
            'SystemServicePolicy' { $refreshStatus = [string]$terminal.ObservedState.Import.RefreshStatus }
        }
        if ($refreshStatus -ceq 'Succeeded') { return $true }
    }
    return $false
}

function Get-LocalGpoEarlierOwnedServicePolicyStartupModes {
    [CmdletBinding()]
    param([object[]]$MutationStates = @(), [Parameter(Mandatory = $true)][string]$ServiceName)

    $modes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($mutationState in $MutationStates) {
        $intent = $mutationState.Intent
        $terminal = $mutationState.Terminal
        if ($null -eq $intent -or $null -eq $terminal -or
            [string]$intent.Entry.Type -cne 'SystemServicePolicy' -or
            [string]$intent.Entry.EntryId -cne ('ServicePolicy.' + $ServiceName) -or
            [string]$intent.IntendedState.ServiceName -cne $ServiceName -or
            [string]$terminal.Event -cne 'MutationCompleted' -or
            $null -eq $terminal.ObservedState -or $null -eq $terminal.ObservedState.Definition -or
            [string]$terminal.ObservedState.Import.Status -cne 'Succeeded' -or
            [string]$terminal.ObservedState.Import.RefreshStatus -cne 'Succeeded') { continue }
        $definition = $terminal.ObservedState.Definition
        if ([string]$definition.ServiceName -cne $ServiceName -or -not [bool]$definition.Present -or
            [int]$definition.StartupValue -lt 0 -or [int]$definition.StartupValue -gt 4) { continue }
        $startupType = ConvertTo-LocalGpoServiceStartupType -StartupValue ([int]$definition.StartupValue)
        if (-not $modes.Contains($startupType)) { $modes.Add($startupType) }
    }
    return $modes.ToArray()
}

function Assert-LocalGpoDirectServiceActionIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [object[]]$PriorStateReferences = @(),
        [object[]]$EarlierOwnedPolicyMutations = @()
    )

    $target = Get-LocalGpoDirectServiceConfigurationTarget -OperationName $OperationName -Definition $Definition
    $expectedIntendedProperties = @(
        'Action', 'ConfigurationPath', 'DelayedAutoStartAction', 'DesiredRuntimeState',
        'DesiredStartupType', 'ServiceIdentity', 'ServiceName', 'StopTimeoutSeconds'
    )
    if ((@($IntendedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedIntendedProperties | Sort-Object) -join '|') -or
        [string]$IntendedState.Action -cne 'StopAndDisable' -or
        [string]$IntendedState.ServiceName -cne [string]$target.Name -or
        [string]$IntendedState.ServiceIdentity -cne [string]$target.Identity -or
        [string]$IntendedState.ConfigurationPath -cne [string]$target.ConfigurationPath -or
        [string]$IntendedState.DesiredRuntimeState -cne 'Stopped' -or
        [string]$IntendedState.DesiredStartupType -cne 'Disabled' -or
        [string]$IntendedState.DelayedAutoStartAction -cne 'Preserve' -or
        [int]$IntendedState.StopTimeoutSeconds -ne 30) {
        throw "Direct service intent '$($Definition.EntryId)' does not match the fixed stop-and-disable contract."
    }

    $expectedPriorProperties = @('CapturedAtUtc', 'ConfigurationPath', 'DelayedAutoStart', 'Identity', 'Name', 'RuntimeState', 'StartMode', 'Status')
    if ((@($ImmediatePriorState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedPriorProperties | Sort-Object) -join '|') -or
        [string]$ImmediatePriorState.Name -cne [string]$target.Name -or
        [string]$ImmediatePriorState.Identity -cne [string]$target.Identity -or
        [string]$ImmediatePriorState.ConfigurationPath -cne [string]$target.ConfigurationPath -or
        [string]$ImmediatePriorState.Status -cne 'Captured' -or
        [string]$ImmediatePriorState.RuntimeState -notin @('Running', 'Stopped') -or
        [string]$ImmediatePriorState.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled') -or
        [string]::IsNullOrWhiteSpace([string]$ImmediatePriorState.CapturedAtUtc)) {
        throw "Direct service intent '$($Definition.EntryId)' has an invalid immediate service observation."
    }
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $ImmediatePriorState.DelayedAutoStart -Target $target -Description 'Immediate prior service observation'

    $references = @($PriorStateReferences | Where-Object {
        [string]$_.SelectorType -ceq 'Service' -and [string]$_.ArtifactName -ceq 'ServiceInventory' -and
        [string]$_.Collection -ceq 'Services' -and [string]$_.Match.Name -ceq [string]$target.Name -and
        [string]$_.StoredService.Name -ceq [string]$target.Name
    })
    $policyReferences = @($PriorStateReferences | Where-Object {
        [string]$_.SelectorType -ceq 'ServicePolicy' -and [string]$_.ArtifactName -ceq 'StoredServicePolicyInventory' -and
        [string]$_.Collection -ceq 'Definitions' -and [string]$_.Match.ServiceName -ceq [string]$target.Name -and
        [string]$_.StoredServicePolicyDefinition.ServiceName -ceq [string]$target.Name
    })
    if (@($PriorStateReferences).Count -ne 2 -or $references.Count -ne 1 -or $policyReferences.Count -ne 1 -or
        [string]$references[0].StateStatus -cne 'Captured' -or
        [string]$references[0].StoredService.Status -cne 'Captured' -or
        $null -eq $references[0].StoredService.Configuration -or $null -eq $references[0].StoredService.Runtime) {
        throw "Direct service mutation '$($Definition.EntryId)' has no complete hash-validated service inventory."
    }

    $stored = $references[0].StoredService
    $storedPolicyDefinition = $policyReferences[0].StoredServicePolicyDefinition
    Assert-LocalGpoServicePolicyDefinitionIdentity -ServiceName ([string]$target.Name) -Definition $storedPolicyDefinition
    $configuration = $stored.Configuration
    $runtime = $stored.Runtime
    $storedDelayedAutoStartKeyPresent = $true
    if ($null -ne $configuration.PSObject.Properties['DelayedAutoStartKeyPresent']) {
        if ($configuration.DelayedAutoStartKeyPresent -isnot [bool]) {
            throw "The hash-validated DelayedAutoStart key-presence state for '$($target.Name)' is malformed."
        }
        $storedDelayedAutoStartKeyPresent = [bool]$configuration.DelayedAutoStartKeyPresent
    }
    $storedRuntimeStates = @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending')
    if ([string]$stored.Name -cne [string]$target.Name -or
        [string]$runtime.State -notin $storedRuntimeStates -or
        [string]$configuration.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled') -or
        [string]$configuration.DelayedAutoStartStatus -notin @('Captured', 'Absent') -or
        $configuration.DelayedAutoStartPresent -isnot [bool]) {
        throw "The hash-validated prior service inventory for '$($target.Name)' is incomplete or malformed."
    }
    if ([string]$configuration.DelayedAutoStartStatus -eq 'Captured') {
        if (-not [bool]$configuration.DelayedAutoStartPresent -or [string]$configuration.DelayedAutoStartType -cne 'DWord' -or
            $configuration.DelayedAutoStart -is [bool] -or [uint64]$configuration.DelayedAutoStart -gt 1) {
            throw "The hash-validated DelayedAutoStart state for '$($target.Name)' is malformed."
        }
    } elseif ([bool]$configuration.DelayedAutoStartPresent -or
        $null -ne $configuration.DelayedAutoStartType -or $null -ne $configuration.DelayedAutoStart) {
        throw "The hash-validated absent DelayedAutoStart state for '$($target.Name)' is inconsistent."
    }
    $storedDelay = [pscustomobject]@{
        Path = [string]$target.ConfigurationPath
        Name = 'DelayedAutoStart'
        KeyPresent = $storedDelayedAutoStartKeyPresent
        Present = [bool]$configuration.DelayedAutoStartPresent
        Type = $configuration.DelayedAutoStartType
        Value = $configuration.DelayedAutoStart
        Status = [string]$configuration.DelayedAutoStartStatus
    }
    $startupMatchesBackup = [string]$configuration.StartMode -ceq [string]$ImmediatePriorState.StartMode
    $hasEarlierOwnedRefresh = Test-LocalGpoEarlierOwnedPolicyRefresh -MutationStates $EarlierOwnedPolicyMutations
    $startupMatchesStoredPolicy = $hasEarlierOwnedRefresh -and [bool]$storedPolicyDefinition.Present -and
        [string]$storedPolicyDefinition.StartupType -ceq [string]$ImmediatePriorState.StartMode
    $earlierPolicyStartupModes = @(Get-LocalGpoEarlierOwnedServicePolicyStartupModes -MutationStates $EarlierOwnedPolicyMutations -ServiceName $target.Name)
    $startupMatchesEarlierOwnedPolicy = $hasEarlierOwnedRefresh -and $earlierPolicyStartupModes -contains [string]$ImmediatePriorState.StartMode
    if ([string]$runtime.State -cne [string]$ImmediatePriorState.RuntimeState -or
        (-not $startupMatchesBackup -and -not $startupMatchesStoredPolicy -and -not $startupMatchesEarlierOwnedPolicy) -or
        -not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $storedDelay -Right $ImmediatePriorState.DelayedAutoStart)) {
        throw "Direct service '$($target.Name)' changed after backup or outside an earlier journaled policy refresh; refusing to stop or disable it."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'DirectService.IntendedState'
    Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'DirectService.ImmediatePriorState'
}

function Assert-LocalGpoDirectServiceActionObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ImmediatePriorState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [switch]$RequireSuccess
    )

    $target = Get-LocalGpoDirectServiceConfigurationTarget -OperationName $OperationName -Definition $Definition
    $expectedProperties = @(
        'Action', 'ConfigurationPath', 'DelayedAutoStart', 'DisableStatus', 'Identity', 'Name',
        'ObservedAtUtc', 'Outcome', 'RuntimeState', 'StartMode', 'Status', 'StopStatus'
    )
    if ((@($ObservedState.PSObject.Properties.Name | Sort-Object) -join '|') -cne (@($expectedProperties | Sort-Object) -join '|') -or
        [string]$ObservedState.Action -cne 'StopAndDisable' -or
        [string]$ObservedState.Name -cne [string]$target.Name -or
        [string]$ObservedState.Identity -cne [string]$target.Identity -or
        [string]$ObservedState.ConfigurationPath -cne [string]$target.ConfigurationPath -or
        [string]$ObservedState.Status -notin @('Captured', 'Absent') -or
        [string]$ObservedState.StopStatus -notin @('NotAttempted', 'NotNeeded', 'Stopped', 'TimedOut', 'Failed', 'Unknown') -or
        [string]$ObservedState.DisableStatus -notin @('NotAttempted', 'Succeeded', 'Failed', 'Unknown') -or
        [string]$ObservedState.Outcome -notin @('Absent', 'Disabled', 'TimedOut', 'Failed', 'Partial') -or
        [string]::IsNullOrWhiteSpace([string]$ObservedState.ObservedAtUtc)) {
        throw "Direct service observation '$($Definition.EntryId)' is malformed."
    }
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $ObservedState.DelayedAutoStart -Target $target -Description 'Observed service state'
    if ([string]$ObservedState.Status -eq 'Absent') {
        if ([string]$ObservedState.RuntimeState -ne '' -or [string]$ObservedState.StartMode -ne '' -or
            [string]$ObservedState.Outcome -cne 'Absent') {
            throw "Absent service '$($target.Name)' has fabricated runtime or startup state."
        }
    } elseif ([string]$ObservedState.RuntimeState -notin @('Stopped', 'Running', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
        [string]$ObservedState.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw "Observed service '$($target.Name)' has an invalid runtime or startup state."
    }
    if ([string]$ImmediatePriorState.RuntimeState -eq 'Running' -and [string]$ObservedState.StopStatus -eq 'NotNeeded') {
        throw "Running service '$($target.Name)' has no recorded stop attempt."
    }
    if ([string]$ImmediatePriorState.RuntimeState -eq 'Stopped' -and [string]$ObservedState.StopStatus -notin @('NotNeeded', 'Unknown')) {
        throw "Stopped service '$($target.Name)' has an inconsistent stop result."
    }
    if ($RequireSuccess -and ([string]$ObservedState.Status -ne 'Captured' -or
        [string]$ObservedState.Outcome -cne 'Disabled' -or
        [string]$ObservedState.StopStatus -notin @('NotNeeded', 'Stopped') -or
        [string]$ObservedState.DisableStatus -cne 'Succeeded' -or
        [string]$ObservedState.RuntimeState -cne 'Stopped' -or
        [string]$ObservedState.StartMode -cne 'Disabled' -or
        -not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $ImmediatePriorState.DelayedAutoStart -Right $ObservedState.DelayedAutoStart))) {
        throw "Direct service '$($target.Name)' did not reach its stopped and disabled state while preserving DelayedAutoStart."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $ObservedState -Path 'DirectService.ObservedState'
}

function Invoke-LocalGpoOwnedMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)][scriptblock]$Mutation,
        [Parameter(Mandatory = $true)][scriptblock]$Observe,
        $ImmediatePriorState
    )

    if ($null -eq $script:LocalGpoOwnershipSession -or $script:LocalGpoOwnershipSession.Faulted) {
        throw 'No healthy durable ownership session exists; no mutation is authorized.'
    }
    $operationIntent = $null
    for ($index = $script:LocalGpoOperationIntentStack.Count - 1; $index -ge 0; $index--) {
        if ([string]$script:LocalGpoOperationIntentStack[$index].OperationName -eq $OperationName) {
            $operationIntent = $script:LocalGpoOperationIntentStack[$index]
            break
        }
    }
    if ($null -eq $operationIntent) {
        throw "Mutation '$EntryId' is not inside an explicitly integrated '$OperationName' operation."
    }

    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath -OperationName $OperationName -AllowPendingOperationId ([string]$operationIntent.OperationId)
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    if (-not $journalState.Operations.ContainsKey([string]$operationIntent.OperationId) -or
        $null -ne $journalState.Operations[[string]$operationIntent.OperationId].Terminal) {
        throw "Mutation '$EntryId' has no open operation journal intent."
    }
    $operationRecord = $journalState.Operations[[string]$operationIntent.OperationId].Intent
    $entry = @($operationRecord.MutationDefinitions | Where-Object { [string]$_.EntryId -eq $EntryId })
    if ($entry.Count -ne 1) {
        throw "Mutation entry '$EntryId' is not selected in the durable '$OperationName' catalog."
    }
    $operationOptions = @{}
    if ($null -ne $operationIntent.OperationOptions) {
        if ($operationIntent.OperationOptions -is [System.Collections.IDictionary]) {
            foreach ($key in $operationIntent.OperationOptions.Keys) { $operationOptions[[string]$key] = $operationIntent.OperationOptions[$key] }
        } else {
            foreach ($property in $operationIntent.OperationOptions.PSObject.Properties) { $operationOptions[$property.Name] = $property.Value }
        }
    }
    $definitionParameters = @{ OperationName = $OperationName; Manifest = $manifest; OperationOptions = $operationOptions }
    if ($OperationName -eq 'Disable Unused Network Protocols') {
        $networkStage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $manifest -OperationId ([string]$operationIntent.OperationId)
        $definitionParameters.NetworkProtocolStageInventory = $networkStage
    }
    $definition = @(Get-LocalGpoOperationMutationDefinitions @definitionParameters | Where-Object { $_.EntryId -eq $EntryId })
    if ($definition.Count -ne 1 -or [string]$entry[0].Identity -ne [string]$definition[0].Identity -or
        [string]$entry[0].Type -ne [string]$definition[0].Type -or [string]$entry[0].Store -ne [string]$definition[0].Store -or
        [string]$entry[0].ResourceName -cne [string]$definition[0].ResourceName -or
        [string]$entry[0].ResourceInstanceId -cne [string]$definition[0].ResourceInstanceId) {
        throw "Mutation entry '$EntryId' does not match the package's versioned ownership catalog."
    }
    $definition = $definition[0]
    if ($definition.Type -eq 'VolumeShadowCopy') {
        throw "VSS entry '$EntryId' requires the dedicated snapshot-action contract and cannot use generic owned-mutation or account-password handling."
    }

    $channels = Get-LocalGpoSelectedMutationChannels -Manifest $manifest -Definition $definition -OperationOptions $operationOptions
    if ($definition.FirewallControlled -and [string]$channels.Firewall -ne 'ChangesAllowed') {
        throw "Mutation '$EntryId' is prohibited because firewall changes were suppressed."
    }
    if ($definition.Channel -in @('RDP', 'WinRM')) {
        $channelSelection = [string]$channels.($definition.Channel)
        if ($channelSelection -ne 'TeardownSelected') {
            throw "Mutation '$EntryId' is prohibited because the $($definition.Channel) channel is '$channelSelection'."
        }
    } elseif ($definition.Channel -eq 'SSH' -and [string]$channels.SSH -ne 'TeardownSelected') {
        throw "Mutation '$EntryId' is prohibited because SSH was selected for preservation."
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $IntendedState -Path 'IntendedState'
    if ($definition.Type -eq 'FirewallRpcTransformation') {
        Assert-LocalGpoFirewallRpcTransformationIntent -OperationName $OperationName -Definition $definition -IntendedState $IntendedState
    }
    if ($definition.Type -eq 'SystemServicePolicy') {
        Assert-LocalGpoServicePolicyIntent -OperationName $OperationName -Definition $definition -IntendedState $IntendedState
    }
    if ($definition.Type -in @('FirewallProfile', 'FirewallRule', 'FirewallRpcTransformation')) {
        Assert-LocalGpoFirewallImmediatePriorState -Definition $definition -ImmediatePriorState $ImmediatePriorState
    } elseif ($null -ne $ImmediatePriorState) {
        Assert-LocalGpoMutationJournalValueSafe -Value $ImmediatePriorState -Path 'ImmediatePriorState'
    }
    if ($definition.Type -eq 'AccountPassword') {
        Assert-LocalGpoAccountPasswordIntent -OperationName $OperationName -EntryId $EntryId -IntendedState $IntendedState
        if ($OperationName -eq 'Add Competition Users') {
            Assert-LocalGpoCCDCAccountReady -OperationId ([string]$operationIntent.OperationId) `
                -AccountName ([string]$IntendedState.AccountName) -AccountSid ([string]$IntendedState.AccountSid) `
                -MutationStates $journalState.Mutations
        }
        $priorReferences = @()
    } elseif ($definition.Type -eq 'LocalAccountCreation') {
        Assert-LocalGpoAccountCreationIntent -OperationName $OperationName -EntryId $EntryId -IntendedState $IntendedState
        $priorReferences = @()
    } else {
        if ($definition.Type -eq 'Software') {
            Assert-LocalGpoSplunkInstallationIntent -OperationName $OperationName -EntryId $EntryId -IntendedState $IntendedState
        }
        if ($definition.Type -eq 'LocalGroupMembership') {
            if ([string]$IntendedState.Action -eq 'Add') {
                Assert-LocalGpoMembershipAdditionIntent -OperationName $OperationName -EntryId $EntryId -IntendedState $IntendedState `
                    -Manifest $manifest -OperationId ([string]$operationIntent.OperationId) -MutationStates $journalState.Mutations
            } else {
                Assert-LocalGpoMembershipRemovalIntent -OperationName $OperationName -EntryId $EntryId -IntendedState $IntendedState -Manifest $manifest -OperationId ([string]$operationIntent.OperationId)
            }
        }
        $priorStateParameters = @{
            Manifest = $manifest
            Definition = $definition
            IncludeLiveRegistryState = ($definition.Type -in @('MachineRegistryPolValue', 'MachineRegistryValue'))
        }
        if ($definition.Type -in @('Software', 'WinRMPowerShellRemoting', 'DirectServiceConfiguration', 'OptionalFeature', 'FirewallRule')) { $priorStateParameters.OperationName = $OperationName }
        if ($definition.Type -eq 'FirewallRule' -and $OperationName -eq 'Remove Remote Management') {
            $priorStateParameters.OperationId = [string]$operationIntent.OperationId
            $priorStateParameters.OperationOptions = $operationOptions
        }
        if ($definition.Type -eq 'OptionalFeature') {
            $priorStateParameters.OperationId = [string]$operationIntent.OperationId
            if (-not [string]::IsNullOrWhiteSpace([string]$IntendedState.StageInventoryArtifactName)) {
                $priorStateParameters.OptionalFeatureStageArtifactName = [string]$IntendedState.StageInventoryArtifactName
            }
        }
        if ($definition.Type -eq 'LocalGroupMembership') {
            if (-not [string]::IsNullOrWhiteSpace([string]$IntendedState.StageInventoryArtifactName)) {
                $priorStateParameters.MembershipStageArtifactName = [string]$IntendedState.StageInventoryArtifactName
                $priorStateParameters.OperationId = [string]$operationIntent.OperationId
                $priorStateParameters.OperationName = $OperationName
                $priorStateParameters.GroupSid = [string]$IntendedState.GroupSid
            }
        }
        if ($definition.Type -in @('NetworkAdapterBinding', 'Configuration')) {
            $priorStateParameters.NetworkProtocolOperationId = [string]$operationIntent.OperationId
        }
        $priorReferences = @(Get-LocalGpoMutationPriorStateReferences @priorStateParameters)
    }
    if ($definition.Type -eq 'OptionalFeature') {
        Assert-LocalGpoTelnetDisableIntent -OperationName $OperationName -Definition $definition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -PriorStateReferences $priorReferences `
            -OperationId ([string]$operationIntent.OperationId)
    }
    if ($definition.Type -in @('WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService')) {
        Assert-LocalGpoWinRMActionIntent -OperationName $OperationName -Definition $definition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -PriorStateReferences $priorReferences
    }
    if ($definition.Type -eq 'DirectServiceConfiguration') {
        Assert-LocalGpoDirectServiceActionIntent -OperationName $OperationName -Definition $definition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -PriorStateReferences $priorReferences `
            -EarlierOwnedPolicyMutations @($journalState.Mutations.Values)
    }
    if ($definition.Type -eq 'MachineRegistryValue' -or $EntryId -ceq 'Service.TermService') {
        Assert-LocalGpoRDPActionIntent -OperationName $OperationName -Definition $definition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -PriorStateReferences $priorReferences
    }
    if ($definition.Type -eq 'FirewallRule' -and $OperationName -eq 'Remove Remote Management') {
        Assert-LocalGpoRemoteFirewallCleanupIntent -OperationName $OperationName -Definition $definition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -PriorStateReferences $priorReferences
    }
    $expectedServiceSecurityDescriptor = if ($definition.Type -eq 'SystemServicePolicy') {
        Get-LocalGpoServicePolicyExpectedSecurityDescriptor -PriorStateReferences $priorReferences -ServiceName ([string]$IntendedState.ServiceName)
    } else { $null }
    $mutationId = [guid]::NewGuid().ToString('N')
    $mutationSchemaVersion = if ($definition.Type -eq 'MachineRegistryPolValue') { '1.1.0' } else { '1.0.0' }
    $mutationIntent = [pscustomobject]@{
        Event = 'MutationIntent'
        MutationSchemaVersion = $mutationSchemaVersion
        MutationId = $mutationId
        OperationId = [string]$operationIntent.OperationId
        OperationName = $OperationName
        StepLabel = [string]$operationIntent.StepLabel
        Entry = [pscustomobject]@{
            SchemaVersion = [string]$definition.SchemaVersion
            EntryId = [string]$definition.EntryId
            Identity = [string]$definition.Identity
            Type = [string]$definition.Type
            Store = [string]$definition.Store
            ResourceName = [string]$definition.ResourceName
            ResourceInstanceId = [string]$definition.ResourceInstanceId
        }
        PriorStateReferences = $priorReferences
        IntendedState = $IntendedState
        ImmediatePriorState = $ImmediatePriorState
        SelectedChannels = $channels
        Channels = @($definition.Channel | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        Outcome = $null
    }
    try {
        Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record $mutationIntent
    } catch {
        $script:LocalGpoOwnershipSession.Faulted = $true
        throw "Mutation '$EntryId' has no durable intent record; no mutation was run and the ownership session is faulted. $($_.Exception.Message)"
    }

    try {
        $null = & $Mutation
    } catch {
        $mutationError = $_.Exception.GetType().FullName
        if ($definition.Type -eq 'DirectServiceConfiguration') {
            $mutationError += ': ' + [string]$_.Exception.Message
        }
        $observedState = $null
        $observationStatus = 'Unknown'
        try {
            $observedState = & $Observe
            Assert-LocalGpoMutationJournalValueSafe -Value $observedState -Path 'ObservedState'
            if ($definition.Type -eq 'SystemServicePolicy') {
                Assert-LocalGpoServicePolicyObservation -Definition $definition -IntendedState $IntendedState `
                    -ObservedState $observedState -ExpectedSecurityDescriptor $expectedServiceSecurityDescriptor
            }
            if ($definition.Type -in @('WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService')) {
                Assert-LocalGpoWinRMActionObservation -Definition $definition -IntendedState $IntendedState `
                    -ImmediatePriorState $ImmediatePriorState -ObservedState $observedState
            }
            if ($definition.Type -eq 'DirectServiceConfiguration') {
                Assert-LocalGpoDirectServiceActionObservation -OperationName $OperationName -Definition $definition `
                    -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -ObservedState $observedState
            }
            if ($definition.Type -eq 'OptionalFeature') {
                Assert-LocalGpoTelnetDisableObservation -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -ObservedState $observedState
            }
            if ($definition.Type -eq 'FirewallRule' -and $OperationName -eq 'Remove Remote Management') {
                Assert-LocalGpoRemoteFirewallCleanupObservation -Definition $definition -IntendedState $IntendedState `
                    -ImmediatePriorState $ImmediatePriorState -ObservedState $observedState
            }
            if ($definition.Type -eq 'MachineRegistryValue' -or $EntryId -ceq 'Service.TermService') {
                Assert-LocalGpoRDPActionObservation -Definition $definition -IntendedState $IntendedState `
                    -ImmediatePriorState $ImmediatePriorState -ObservedState $observedState
            }
            $observationStatus = 'CapturedAfterFailure'
        } catch {
            $observationError = $_.Exception.GetType().FullName
            if ($definition.Type -eq 'DirectServiceConfiguration') {
                $observationError += ': ' + [string]$_.Exception.Message
            }
            $mutationError += "; observation failed ($observationError)"
        }
        try {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'MutationPartial'
                MutationSchemaVersion = $mutationSchemaVersion
                MutationId = $mutationId
                OperationId = [string]$operationIntent.OperationId
                OperationName = $OperationName
                StepLabel = [string]$operationIntent.StepLabel
                EntryId = [string]$definition.EntryId
                Outcome = 'MutationThrewAfterIntent'
                ObservationStatus = $observationStatus
                ObservedState = $observedState
                Error = $mutationError
            })
        } catch {
            $script:LocalGpoOwnershipSession.Faulted = $true
            throw "Mutation '$EntryId' failed and its partial outcome could not be durably recorded; the session is faulted. $($_.Exception.Message)"
        }
        throw "Mutation '$EntryId' partially executed; callback failure type: $mutationError."
    }

    $observed = $null
    try {
        $observed = & $Observe
        Assert-LocalGpoMutationJournalValueSafe -Value $observed -Path 'ObservedState'
        if ($definition.Type -eq 'SystemServicePolicy') {
            Assert-LocalGpoServicePolicyObservation -Definition $definition -IntendedState $IntendedState `
                -ObservedState $observed -ExpectedSecurityDescriptor $expectedServiceSecurityDescriptor -RequireSuccess
        }
        if ($definition.Type -in @('WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService')) {
            Assert-LocalGpoWinRMActionObservation -Definition $definition -IntendedState $IntendedState `
                -ImmediatePriorState $ImmediatePriorState -ObservedState $observed -RequireSuccess
        }
        if ($definition.Type -eq 'DirectServiceConfiguration') {
            Assert-LocalGpoDirectServiceActionObservation -OperationName $OperationName -Definition $definition `
                -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -ObservedState $observed
        }
        if ($definition.Type -eq 'OptionalFeature') {
            Assert-LocalGpoTelnetDisableObservation -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -ObservedState $observed
        }
        if ($definition.Type -eq 'FirewallRule' -and $OperationName -eq 'Remove Remote Management') {
            Assert-LocalGpoRemoteFirewallCleanupObservation -Definition $definition -IntendedState $IntendedState `
                -ImmediatePriorState $ImmediatePriorState -ObservedState $observed -RequireSuccess
        }
        if ($definition.Type -eq 'MachineRegistryValue' -or $EntryId -ceq 'Service.TermService') {
            Assert-LocalGpoRDPActionObservation -Definition $definition -IntendedState $IntendedState `
                -ImmediatePriorState $ImmediatePriorState -ObservedState $observed -RequireSuccess
        }
    } catch {
        $observationError = $_.Exception.GetType().FullName
        try {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'MutationUncertain'
                MutationSchemaVersion = $mutationSchemaVersion
                MutationId = $mutationId
                OperationId = [string]$operationIntent.OperationId
                OperationName = $OperationName
                StepLabel = [string]$operationIntent.StepLabel
                EntryId = [string]$definition.EntryId
                Outcome = 'MutationAppliedButObservationFailed'
                ObservationStatus = 'Unknown'
                ObservedState = $null
                Error = "Observation failed ($observationError)."
            })
        } catch {
            $script:LocalGpoOwnershipSession.Faulted = $true
            throw "Mutation '$EntryId' ran but its outcome could not be durably recorded; the session is faulted. $($_.Exception.Message)"
        }
        throw "Mutation '$EntryId' ran, but its outcome could not be verified; observation failure type: $observationError."
    }

    $membershipPostconditionFailed = $false
    if ($definition.Type -eq 'LocalGroupMembership') {
        if ([string]$IntendedState.Action -eq 'Add') {
            $membershipPostconditionFailed = (-not [bool]$observed.MembershipPresent -or [string]$observed.Outcome -notin @('Added', 'AlreadyPresent'))
        } else {
            $membershipPostconditionFailed = ([bool]$observed.MembershipPresent -or [string]$observed.Outcome -ne 'Removed')
        }
    }
    $accountCreationPostconditionFailed = $false
    if ($definition.Type -eq 'LocalAccountCreation') {
        $accountCreationPostconditionFailed = -not [bool]$observed.AccountPresent -or
            [string]::IsNullOrWhiteSpace([string]$observed.AccountSid) -or
            ([bool]$IntendedState.AccountPresentBefore -and
                ([string]$observed.AccountSid -ne [string]$IntendedState.AccountSidBefore -or [string]$observed.Outcome -ne 'AlreadyPresent')) -or
            (-not [bool]$IntendedState.AccountPresentBefore -and [string]$observed.Outcome -ne 'Created')
    }
    $networkProtocolPostconditionFailed = $false
    if ($definition.Type -in @('NetworkAdapterBinding', 'Configuration')) {
        $networkProtocolPostconditionFailed = [string]$observed.Status -ne 'Captured' -or
            [string]$observed.AdapterIdentity -cne [string]$IntendedState.AdapterIdentity -or
            [string]$observed.Setting -cne [string]$IntendedState.Setting -or
            $null -eq $observed.PSObject.Properties['Value'] -or
            [string]$observed.Value -ne [string]$IntendedState.Value
        if ($definition.Type -eq 'NetworkAdapterBinding') {
            $networkProtocolPostconditionFailed = $networkProtocolPostconditionFailed -or [string]$observed.AdapterStatus -ne 'Up'
        } else {
            $networkProtocolPostconditionFailed = $networkProtocolPostconditionFailed -or -not [bool]$observed.IPEnabled -or
                $null -eq $observed.ReturnValue -or [int]$observed.ReturnValue -notin @(0, 1)
        }
    }
    $firewallPostconditionFailed = $false
    if ($definition.Type -eq 'FirewallProfile') {
        $observedProfile = if ($null -ne $observed -and $null -ne $observed.Observed) { $observed.Observed.Profile } else { $null }
        $firewallPostconditionFailed = [string]$observed.Status -ne 'Captured' -or $null -eq $observedProfile -or
            -not [bool]$observedProfile.Enabled -or
            [string]$observedProfile.DefaultInboundAction -ne 'Block' -or
            [string]$observedProfile.DefaultOutboundAction -ne 'Allow'
    } elseif ($definition.Type -eq 'FirewallRule') {
        $observedRule = if ($null -ne $observed -and $null -ne $observed.Observed) { $observed.Observed.Rule } else { $null }
        if ([string]$IntendedState.Action -eq 'Remove') {
            $firewallPostconditionFailed = [string]$observed.Status -ne 'Absent' -or [string]$observed.Outcome -ne 'Removed'
        } elseif ([string]$IntendedState.Action -eq 'Disable') {
            $firewallPostconditionFailed = [string]$observed.Status -ne 'Captured' -or $null -eq $observedRule -or [bool]$observedRule.Enabled
        } elseif ([string]$IntendedState.Action -eq 'Allow') {
            $portFilters = if ($null -ne $observed -and $null -ne $observed.Observed) { @($observed.Observed.PortFilter) } else { @() }
            $portFilterMatches = @($portFilters | Where-Object {
                [string]$_.Protocol -eq [string]$IntendedState.Protocol -and
                @($_.LocalPort | ForEach-Object { [string]$_ }).Contains([string]$IntendedState.Port)
            }).Count -gt 0
            $firewallPostconditionFailed = [string]$observed.Status -ne 'Captured' -or $null -eq $observedRule -or
                -not [bool]$observedRule.Enabled -or [string]$observedRule.Direction -ne 'Inbound' -or
                [string]$observedRule.Action -ne 'Allow' -or -not $portFilterMatches
        }
    } elseif ($definition.Type -eq 'FirewallRpcTransformation') {
        $firewallPostconditionFailed = -not (Test-LocalGpoFirewallRpcTransformationPostcondition `
            -IntendedState $IntendedState -ImmediatePriorState $ImmediatePriorState -ObservedState $observed)
    }
    $directServicePostconditionFailed = $false
    if ($definition.Type -eq 'DirectServiceConfiguration') {
        $directServicePostconditionFailed = [string]$observed.Status -ne 'Captured' -or
            [string]$observed.Outcome -cne 'Disabled' -or
            [string]$observed.StopStatus -notin @('NotNeeded', 'Stopped') -or
            [string]$observed.DisableStatus -cne 'Succeeded' -or
            [string]$observed.RuntimeState -cne 'Stopped' -or
            [string]$observed.StartMode -cne 'Disabled' -or
            -not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $ImmediatePriorState.DelayedAutoStart -Right $observed.DelayedAutoStart)
    }
    $optionalFeaturePostconditionFailed = $false
    if ($definition.Type -eq 'OptionalFeature') {
        $expectedFeatureOutcome = if ([string]$observed.State -eq 'DisablePending') { 'DisablePending' } else { 'Disabled' }
        $optionalFeaturePostconditionFailed = [string]$observed.FeatureStatus -cne 'Captured' -or
            [string]$observed.State -notin @('Disabled', 'DisablePending') -or
            [string]$observed.DisableStatus -cne 'Succeeded' -or
            [string]$observed.Outcome -cne $expectedFeatureOutcome -or
            ($observed.RestartRequired -isnot [bool] -and [string]$observed.ObservedFeatureRestartRequired -cne 'Possible') -or
            ([string]$observed.State -eq 'DisablePending' -and -not [bool]$observed.RestartRequired) -or
            [bool]$observed.RestartInitiated
    }
    if ($membershipPostconditionFailed -or $accountCreationPostconditionFailed -or $networkProtocolPostconditionFailed -or $firewallPostconditionFailed -or $directServicePostconditionFailed -or $optionalFeaturePostconditionFailed) {
        $postcondition = if ($membershipPostconditionFailed) {
            if ([string]$IntendedState.Action -eq 'Add') { 'AdditionPostconditionFailed' } else { 'RemovalPostconditionFailed' }
        } elseif ($networkProtocolPostconditionFailed) {
            'NetworkProtocolPostconditionFailed'
        } elseif ($firewallPostconditionFailed) {
            'FirewallPostconditionFailed'
        } elseif ($optionalFeaturePostconditionFailed) {
            'OptionalFeaturePostconditionFailed'
        } elseif ($directServicePostconditionFailed) {
            'DirectServicePostconditionFailed'
        } else { 'AccountExistencePostconditionFailed' }
        $errorText = if ($membershipPostconditionFailed -and [string]$IntendedState.Action -eq 'Add') {
            'The membership addition callback returned but the principal is not in the Administrators group.'
        } elseif ($membershipPostconditionFailed) {
            'The membership removal callback returned but the principal remains in the group.'
        } elseif ($networkProtocolPostconditionFailed) {
            "The network-protocol callback returned but '$($IntendedState.Setting)' for adapter '$($IntendedState.AdapterIdentity)' did not reach the intended state."
        } elseif ($firewallPostconditionFailed) {
            "Firewall mutation '$EntryId' returned but its exact profile or rule state did not match the requested settings."
        } elseif ($optionalFeaturePostconditionFailed) {
            'The TelnetClient disable callback returned but the exact feature state or no-restart postcondition was not verified.'
        } elseif ($directServicePostconditionFailed) {
            "Direct service mutation '$EntryId' returned but the exact service did not reach Stopped/Disabled with DelayedAutoStart preserved."
        } else {
            'The account-existence callback returned but the intended local account and SID were not verified.'
        }
        try {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'MutationPartial'
                MutationSchemaVersion = $mutationSchemaVersion
                MutationId = $mutationId
                OperationId = [string]$operationIntent.OperationId
                OperationName = $OperationName
                StepLabel = [string]$operationIntent.StepLabel
                EntryId = [string]$definition.EntryId
                Outcome = $postcondition
                ObservationStatus = 'Captured'
                ObservedState = $observed
                Error = $errorText
            })
        } catch {
            $script:LocalGpoOwnershipSession.Faulted = $true
            throw "Mutation '$EntryId' did not verify and its observed outcome could not be durably recorded; the session is faulted. $($_.Exception.Message)"
        }
        throw "Mutation '$EntryId' ran, but its intended postcondition was not verified."
    }
    if ($definition.Type -eq 'Software') {
        try {
            Assert-LocalGpoSplunkInstallationObservation -IntendedState $IntendedState -ObservedState $observed -RequireSuccess
        } catch {
            try {
                Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = 'MutationPartial'
                    MutationSchemaVersion = $mutationSchemaVersion
                    MutationId = $mutationId
                    OperationId = [string]$operationIntent.OperationId
                    OperationName = $OperationName
                    StepLabel = [string]$operationIntent.StepLabel
                    EntryId = [string]$definition.EntryId
                    Outcome = 'InstallationPostconditionFailed'
                    ObservationStatus = 'Captured'
                    ObservedState = $observed
                    Error = 'The child installer did not report a verified successful outcome.'
                })
            } catch {
                $script:LocalGpoOwnershipSession.Faulted = $true
                throw "Mutation '$EntryId' installation outcome could not be durably recorded; the session is faulted. $($_.Exception.Message)"
            }
            throw "Mutation '$EntryId' ran, but the installer did not report successful completion."
        }
    }

    try {
        Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
            Event = 'MutationCompleted'
            MutationSchemaVersion = $mutationSchemaVersion
            MutationId = $mutationId
            OperationId = [string]$operationIntent.OperationId
            OperationName = $OperationName
            StepLabel = [string]$operationIntent.StepLabel
            EntryId = [string]$definition.EntryId
            Outcome = 'MutationObserved'
            ObservationStatus = 'Captured'
            ObservedState = $observed
            Error = $null
        })
    } catch {
        $script:LocalGpoOwnershipSession.Faulted = $true
        throw "Mutation '$EntryId' ran, but its durable outcome record could not be confirmed; the session is faulted."
    }
    return [pscustomobject]@{ MutationId = $mutationId; EntryId = $EntryId; ObservedState = $observed; Status = 'Completed' }
}

function Get-LocalGpoOwnershipJournalPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)

    if ($null -eq $Manifest.Ownership -or [string]::IsNullOrWhiteSpace([string]$Manifest.Ownership.JournalRelativePath)) {
        throw 'The recovery manifest has no ownership-journal path.'
    }
    $path = Join-Path ([string]$Manifest.BackupPath) ([string]$Manifest.Ownership.JournalRelativePath)
    $null = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $path
    return $path
}

function Get-LocalGpoOwnershipJournalRecords {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [switch]$AllowMissing
    )

    $path = Get-LocalGpoOwnershipJournalPath -Manifest $Manifest
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        if ($AllowMissing) { return @() }
        throw "The durable ownership journal is missing: '$path'."
    }

    $records = New-Object 'System.Collections.Generic.List[object]'
    $lines = @(Get-Content -LiteralPath $path -ErrorAction Stop)
    $expectedSequence = 1
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $record = $line | ConvertFrom-Json -ErrorAction Stop }
        catch { throw "The ownership journal contains an invalid record at sequence ${expectedSequence}: $($_.Exception.Message)" }
        if ([string]$record.SchemaVersion -ne '2.0.0') {
            throw "The ownership journal contains an unsupported schema at sequence $expectedSequence."
        }
        if ([int]$record.Sequence -ne $expectedSequence) {
            throw "The ownership journal sequence is invalid at record $expectedSequence."
        }
        if ([string]$record.RunId -ne [string]$Manifest.RunId) {
            throw "The ownership journal contains a record for a different recovery run at sequence $expectedSequence."
        }
        if ($null -ne $Manifest.Ownership -and [string]$record.SessionId -ne [string]$Manifest.Ownership.SessionId) {
            throw "The ownership journal contains a record for a different ownership session at sequence $expectedSequence."
        }
        if ([string]::IsNullOrWhiteSpace([string]$record.Event)) {
            throw "The ownership journal record at sequence $expectedSequence has no event."
        }
        $records.Add($record)
        $expectedSequence++
    }
    if ($records.Count -eq 0 -and -not $AllowMissing) {
        throw 'The durable ownership journal is empty.'
    }
    return $records.ToArray()
}

function Write-LocalGpoOwnershipJournalRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Record
    )

    $path = Get-LocalGpoOwnershipJournalPath -Manifest $Manifest
    $existing = @(Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest -AllowMissing)
    $recordData = [ordered]@{
        SchemaVersion = '2.0.0'
        Sequence = $existing.Count + 1
        RunId = [string]$Manifest.RunId
        SessionId = [string]$Manifest.Ownership.SessionId
        AtUtc = [DateTime]::UtcNow.ToString('o')
    }
    foreach ($property in $Record.PSObject.Properties) {
        if (-not $recordData.Contains($property.Name)) { $recordData[$property.Name] = $property.Value }
    }
    $json = ConvertTo-Json -InputObject $recordData -Depth 12 -Compress
    $journalLines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($existingRecord in $existing) {
        $journalLines.Add((ConvertTo-Json -InputObject $existingRecord -Depth 20 -Compress))
    }
    $journalLines.Add($json)
    $journalText = ($journalLines -join [Environment]::NewLine) + [Environment]::NewLine
    $temporaryPath = '{0}.{1}.tmp' -f $path, [guid]::NewGuid().ToString('N')
    $previousPath = '{0}.{1}.previous' -f $path, [guid]::NewGuid().ToString('N')
    try {
        Write-LocalGpoDurableText -Path $temporaryPath -Text $journalText
        $temporaryLines = @(Get-Content -LiteralPath $temporaryPath -ErrorAction Stop)
        if ($temporaryLines.Count -ne $existing.Count + 1) {
            throw 'The pending ownership-journal snapshot does not preserve the complete existing record history.'
        }
        $temporaryTail = $temporaryLines[$temporaryLines.Count - 1] | ConvertFrom-Json -ErrorAction Stop
        if ([int]$temporaryTail.Sequence -ne [int]$recordData.Sequence -or
            [string]$temporaryTail.Event -ne [string]$recordData.Event -or
            [string]$temporaryTail.RunId -ne [string]$Manifest.RunId) {
            throw 'The pending ownership-journal snapshot failed tail validation.'
        }
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            [IO.File]::Replace($temporaryPath, $path, $previousPath)
        } else {
            [IO.File]::Move($temporaryPath, $path)
        }
        Sync-LocalGpoBackupFile -Path $path
        $verifiedRecords = @(Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest)
        $lastRecord = $verifiedRecords[$verifiedRecords.Count - 1]
        if ($verifiedRecords.Count -ne $existing.Count + 1 -or
            [int]$lastRecord.Sequence -ne [int]$recordData.Sequence -or
            [string]$lastRecord.Event -ne [string]$recordData.Event -or
            [string]$lastRecord.RunId -ne [string]$Manifest.RunId) {
            throw 'The ownership-journal replacement failed full-history verification.'
        }
        if (Test-Path -LiteralPath $previousPath -PathType Leaf) {
            Remove-Item -LiteralPath $previousPath -Force -ErrorAction Stop
        }
    } catch {
        if ((Test-Path -LiteralPath $previousPath -PathType Leaf) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            $failedPath = '{0}.{1}.failed' -f $path, [guid]::NewGuid().ToString('N')
            try {
                [IO.File]::Replace($previousPath, $path, $failedPath)
                Remove-Item -LiteralPath $failedPath -Force -ErrorAction SilentlyContinue
            } catch {
                throw "Could not durably append ownership record '$($Record.Event)' or restore the prior journal: $($_.Exception.Message)"
            }
        }
        Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        throw "Could not durably append ownership record '$($Record.Event)' to '$path': $($_.Exception.Message)"
    }
}

function Assert-LocalGpoVssSnapshotActionIntentRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Record,
        [Parameter(Mandatory = $true)]$OperationIntent
    )

    if ([string]$Record.SnapshotActionSchemaVersion -ne '1.0.0' -or
        [string]::IsNullOrWhiteSpace([string]$Record.SnapshotActionId) -or
        [string]$Record.OperationName -ne 'Create VSS Snapshot' -or
        [string]$OperationIntent.OperationName -ne 'Create VSS Snapshot' -or
        [string]$Record.OperationId -ne [string]$OperationIntent.OperationId -or
        [string]$Record.StepLabel -ne [string]$OperationIntent.StepLabel) {
        throw 'The ownership journal contains an invalid VSS snapshot-action intent identity.'
    }
    $definition = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Create VSS Snapshot' |
        Where-Object { $_.EntryId -eq 'FixedVolumes.Snapshots' })
    if ($definition.Count -ne 1 -or [string]$Record.Entry.SchemaVersion -ne [string]$definition[0].SchemaVersion -or
        [string]$Record.Entry.EntryId -ne [string]$definition[0].EntryId -or
        [string]$Record.Entry.Identity -ne [string]$definition[0].Identity -or
        [string]$Record.Entry.Type -ne 'VolumeShadowCopy' -or
        [string]$Record.Entry.Store -ne 'VolumeShadowCopyService') {
        throw 'The VSS snapshot-action intent does not match the package ownership catalog.'
    }
    $intendedState = $Record.IntendedState
    if ($null -eq $intendedState -or [string]$intendedState.Context -ne 'ClientAccessible' -or
        [string]$intendedState.DiscoveryStatus -notin @('Succeeded', 'Failed')) {
        throw 'The VSS snapshot-action intent has invalid creation context or volume-discovery status.'
    }
    $volumes = @($intendedState.Volumes)
    if ([int]$intendedState.VolumeCount -ne $volumes.Count) {
        throw 'The VSS snapshot-action intent volume count does not match its volume list.'
    }
    if ([string]$intendedState.DiscoveryStatus -eq 'Failed') {
        if ([string]::IsNullOrWhiteSpace([string]$intendedState.DiscoveryError) -or $volumes.Count -ne 0) {
            throw 'A failed VSS volume-discovery intent must retain its error and contain no volume identities.'
        }
    } elseif (-not [string]::IsNullOrWhiteSpace([string]$intendedState.DiscoveryError)) {
        throw 'A successful VSS volume-discovery intent cannot contain an enumeration error.'
    }

    $identities = @{}
    foreach ($volume in $volumes) {
        $stableIdentity = Get-LocalGpoStableVolumeIdentity -DeviceId ([string]$volume.Volume)
        $identity = [string]$volume.VolumeIdentity
        $identityKey = $identity.ToUpperInvariant()
        if ($identity -cne $stableIdentity -or $identities.ContainsKey($identityKey)) {
            throw 'The VSS snapshot-action intent contains an unstable or repeated volume identity.'
        }
        $identities[$identityKey] = $true
        $eligible = [string]$volume.FileSystem -in @('NTFS', 'ReFS')
        if ([bool]$volume.CreationRequested -ne $eligible -or
            ($eligible -and [string]$volume.CreationContext -ne 'ClientAccessible') -or
            (-not $eligible -and ($null -ne $volume.CreationContext -or [string]$volume.ExclusionReason -ne 'UnsupportedFileSystem'))) {
            throw "VSS snapshot-action intent for volume '$identity' does not match fixed NTFS/ReFS selection."
        }
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $intendedState -Path 'SnapshotAction.IntendedState'
}

function Assert-LocalGpoVssSnapshotActionTerminalRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Record,
        [Parameter(Mandatory = $true)]$ActionIntent
    )

    if ([string]$Record.SnapshotActionSchemaVersion -ne '1.0.0' -or
        [string]$Record.SnapshotActionId -ne [string]$ActionIntent.SnapshotActionId -or
        [string]$Record.OperationId -ne [string]$ActionIntent.OperationId -or
        [string]$Record.OperationName -ne [string]$ActionIntent.OperationName -or
        [string]$Record.StepLabel -ne [string]$ActionIntent.StepLabel) {
        throw "VSS snapshot-action terminal record does not match action '$($ActionIntent.SnapshotActionId)'."
    }
    $volumes = @($ActionIntent.IntendedState.Volumes)
    $outcomes = @($Record.Outcomes)
    if ([string]$Record.Event -eq 'SnapshotActionUncertain') {
        if ([string]$Record.ActionStatus -ne 'Uncertain' -or $outcomes.Count -ne $volumes.Count) {
            throw 'The uncertain VSS snapshot-action result has an invalid status or incomplete volume list.'
        }
        if ([string]$Record.Outcome -eq 'SnapshotOutcomeWriteFailed' -and [string]::IsNullOrWhiteSpace([string]$Record.JournalError)) {
            throw 'The uncertain VSS snapshot-action result does not preserve its terminal journal-write error.'
        }
        for ($index = 0; $index -lt $volumes.Count; $index++) {
            $volume = $volumes[$index]
            $outcome = $outcomes[$index]
            if ([string]$outcome.VolumeIdentity -cne [string]$volume.VolumeIdentity -or
                [string]$outcome.Volume -cne [string]$volume.Volume) {
                throw 'The uncertain VSS snapshot-action result does not preserve the unresolved volume identities.'
            }
            if (-not [bool]$volume.CreationRequested) {
                if ([string]$outcome.Status -ne 'Skipped' -or $null -ne $outcome.SnapshotId -or $null -ne $outcome.ReturnValue) {
                    throw 'The uncertain VSS snapshot-action result has an invalid excluded-volume outcome.'
                }
            } elseif ([string]$outcome.Status -eq 'Created') {
                $snapshotGuid = [guid]::Empty
                if ($null -eq $outcome.ReturnValue -or [int]$outcome.ReturnValue -ne 0 -or
                    -not [guid]::TryParse([string]$outcome.SnapshotId, [ref]$snapshotGuid)) {
                    throw "The uncertain VSS result for created volume '$($volume.VolumeIdentity)' has no valid snapshot ID."
                }
            } elseif ([string]$outcome.Status -eq 'Failed') {
                if ($null -ne $outcome.SnapshotId) { throw 'The uncertain VSS result for a failed volume contains a snapshot ID.' }
            } elseif ([string]$outcome.Status -eq 'Unknown') {
                if ($null -ne $outcome.SnapshotId -or $null -ne $outcome.ReturnValue) {
                    throw 'The uncertain VSS result for an unresolved volume contains a snapshot ID or return code.'
                }
            } else {
                throw "The uncertain VSS result for eligible volume '$($volume.VolumeIdentity)' has an invalid status."
            }
        }
        Assert-LocalGpoMutationJournalValueSafe -Value $outcomes -Path 'SnapshotAction.Outcomes'
        return
    }

    if ([string]$ActionIntent.IntendedState.DiscoveryStatus -eq 'Failed') {
        if ([string]$Record.Event -ne 'SnapshotActionFailed' -or [string]$Record.ActionStatus -ne 'Failed' -or $outcomes.Count -ne 0) {
            throw 'A failed VSS volume enumeration has an invalid terminal record.'
        }
        return
    }
    if ($outcomes.Count -ne $volumes.Count) { throw 'The VSS snapshot-action result is missing per-volume outcomes.' }

    $failedCount = 0
    $createdCount = 0
    for ($index = 0; $index -lt $volumes.Count; $index++) {
        $volume = $volumes[$index]
        $outcome = $outcomes[$index]
        if ([string]$outcome.VolumeIdentity -cne [string]$volume.VolumeIdentity -or
            [string]$outcome.Volume -cne [string]$volume.Volume) {
            throw 'The VSS snapshot-action outcome volume identities do not match the intent order.'
        }
        if (-not [bool]$volume.CreationRequested) {
            if ([string]$outcome.Status -ne 'Skipped' -or $null -ne $outcome.SnapshotId -or $null -ne $outcome.ReturnValue) {
                throw "Unsupported volume '$($volume.VolumeIdentity)' has a snapshot creation outcome."
            }
        } elseif ([string]$outcome.Status -eq 'Created') {
            $snapshotGuid = [guid]::Empty
            if ($null -eq $outcome.ReturnValue -or [int]$outcome.ReturnValue -ne 0 -or
                -not [guid]::TryParse([string]$outcome.SnapshotId, [ref]$snapshotGuid)) {
                throw "Created VSS volume '$($volume.VolumeIdentity)' has no valid snapshot identifier."
            }
            $createdCount++
        } elseif ([string]$outcome.Status -eq 'Failed') {
            if ($null -ne $outcome.SnapshotId) { throw "Failed VSS volume '$($volume.VolumeIdentity)' contains a snapshot identifier." }
            $failedCount++
        } else {
            throw "Eligible VSS volume '$($volume.VolumeIdentity)' has an invalid terminal outcome."
        }
    }
    $expectedStatus = if ($failedCount -eq 0) { 'Completed' } elseif ($createdCount -gt 0) { 'Partial' } else { 'Failed' }
    $expectedEvent = switch ($expectedStatus) {
        'Completed' { 'SnapshotActionCompleted' }
        'Partial' { 'SnapshotActionPartial' }
        default { 'SnapshotActionFailed' }
    }
    if ([string]$Record.ActionStatus -ne $expectedStatus -or [string]$Record.Event -ne $expectedEvent) {
        throw 'The VSS snapshot-action status does not match its per-volume outcomes.'
    }
    Assert-LocalGpoMutationJournalValueSafe -Value $outcomes -Path 'SnapshotAction.Outcomes'
}

function Assert-LocalGpoOwnershipJournalState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [switch]$AllowPending
    )

    $records = @(Get-LocalGpoOwnershipJournalRecords -Manifest $Manifest)
    if ($records[0].Event -ne 'SessionStarted' -or [int]$records[0].Sequence -ne 1) {
        throw 'The ownership journal does not begin with a session-start record.'
    }
    if ([string]$records[0].SessionId -ne [string]$Manifest.Ownership.SessionId) {
        throw 'The ownership journal session identifier does not match the durable recovery manifest.'
    }
    if ($null -eq $records[0].ChannelSelections) {
        throw 'The ownership journal session-start record has no channel-selection state.'
    }
    $journalChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $records[0].ChannelSelections
    $manifestSelection = @($Manifest.Selection.SelectedOperations | Sort-Object -Unique)
    $journalSelection = @($records[0].SelectedOperations | Sort-Object -Unique)
    if (($manifestSelection -join "`n") -ne ($journalSelection -join "`n") -or
        [bool]$records[0].FirewallChangesSelected -ne [bool]$Manifest.Selection.FirewallChangesSelected) {
        throw 'The durable ownership journal selection does not match the recovery manifest.'
    }
    $operations = @{}
    $mutations = @{}
    $snapshotActions = @{}
    $snapshotOperations = @{}
    foreach ($record in @($records | Select-Object -Skip 1)) {
        if ($record.Event -eq 'ChannelSelectionResolved') {
            $channel = [string]$record.Channel
            $fromSelection = [string]$record.FromSelection
            $toSelection = [string]$record.ToSelection
            if ($channel -notin @('RDP', 'WinRM') -or $toSelection -notin @('Preserved', 'TeardownSelected') -or
                [string]$journalChannelSelections.$channel -ne $fromSelection -or
                $fromSelection -notin @('Unresolved', 'Preserved', 'TeardownSelected') -or $fromSelection -eq $toSelection) {
                throw 'The ownership journal contains an invalid channel-selection transition.'
            }
            $journalChannelSelections.$channel = $toSelection
            continue
        }
        $operationId = [string]$record.OperationId
        if ([string]::IsNullOrWhiteSpace($operationId)) {
            throw "Ownership journal event '$($record.Event)' has no operation identifier."
        }
        if ($record.Event -eq 'SnapshotActionIntent') {
            $actionId = [string]$record.SnapshotActionId
            if ([string]::IsNullOrWhiteSpace($actionId) -or $snapshotActions.ContainsKey($actionId) -or
                $snapshotOperations.ContainsKey($operationId)) {
                throw 'The ownership journal contains a missing or repeated VSS snapshot-action identity.'
            }
            if (-not $operations.ContainsKey($operationId) -or $null -ne $operations[$operationId].Terminal) {
                throw "VSS snapshot action '$actionId' has no open operation intent."
            }
            $operationIntent = $operations[$operationId].Intent
            Assert-LocalGpoVssSnapshotActionIntentRecord -Record $record -OperationIntent $operationIntent
            $snapshotActions[$actionId] = [pscustomobject]@{ Intent = $record; Terminal = $null }
            $snapshotOperations[$operationId] = $actionId
            continue
        }
        if ($record.Event -in @('SnapshotActionCompleted', 'SnapshotActionPartial', 'SnapshotActionFailed', 'SnapshotActionUncertain')) {
            $actionId = [string]$record.SnapshotActionId
            if (-not $snapshotActions.ContainsKey($actionId) -or $null -ne $snapshotActions[$actionId].Terminal) {
                throw "Ownership journal event '$($record.Event)' has no matching open VSS snapshot action."
            }
            $actionState = $snapshotActions[$actionId]
            if ([string]$record.OperationId -ne [string]$actionState.Intent.OperationId) {
                throw "Ownership journal event '$($record.Event)' does not match VSS snapshot action '$actionId'."
            }
            Assert-LocalGpoVssSnapshotActionTerminalRecord -Record $record -ActionIntent $actionState.Intent
            $actionState.Terminal = $record
            continue
        }
        if ($record.Event -eq 'Intent') {
            if ($operations.ContainsKey($operationId)) {
                throw "The ownership journal repeats operation intent '$operationId'."
            }
            if ([string]$record.OperationName -notin @($Manifest.Selection.SelectedOperations)) {
                throw "Ownership journal operation '$($record.OperationName)' was not selected in the durable manifest."
            }
            if ($null -eq $record.PriorState -or $record.PriorState.Status -ne 'Captured' -or @($record.PriorState.Artifacts).Count -eq 0) {
                throw "Ownership journal operation '$($record.OperationName)' has no durable prior-state references."
            }
            $ownedEntries = @($record.OwnedEntries | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            if (($ownedEntries.Count -eq 0 -and [string]$record.OperationName -ne 'Disable Unused Network Protocols') -or
                @($ownedEntries | Sort-Object -Unique).Count -ne $ownedEntries.Count) {
                throw "Ownership journal operation '$($record.OperationName)' has no valid owned-entry catalog."
            }
            $networkProtocolStage = $null
            if ([string]$record.OperationName -eq 'Disable Unused Network Protocols') {
                $stagePriorReferences = @($record.PriorState.Artifacts | Where-Object { [string]$_.Name -match '^NetworkProtocolStageInventory:([0-9a-fA-F]{32})$' })
                if ($stagePriorReferences.Count -ne 1) {
                    throw 'Network-protocol operation intent has no unique durable stage inventory reference.'
                }
                $stageOperationId = [string]$stagePriorReferences[0].Name.Substring('NetworkProtocolStageInventory:'.Length)
                $networkProtocolStage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $Manifest -OperationId $stageOperationId
            }
            $operationOptions = @{}
            foreach ($property in @($record.OperationOptions.PSObject.Properties)) {
                $operationOptions[[string]$property.Name] = $property.Value
            }
            $ownedParameters = @{
                OperationName = [string]$record.OperationName
                Manifest = $Manifest
                OperationOptions = $operationOptions
            }
            if ($null -ne $networkProtocolStage) { $ownedParameters.NetworkProtocolStageInventory = $networkProtocolStage }
            $expectedOwnedEntries = @(Get-LocalGpoOperationOwnedEntries @ownedParameters | Sort-Object -Unique)
            if ((@($ownedEntries | Sort-Object -Unique) -join '|') -ne (@($expectedOwnedEntries) -join '|')) {
                throw "Ownership journal operation '$($record.OperationName)' has an owned-entry list that does not match the package catalog."
            }
            if ($null -eq $record.OperationOptions) {
                throw "Ownership journal operation '$($record.OperationName)' has no recorded selection options."
            }
            Assert-LocalGpoMutationJournalValueSafe -Value $record.OperationOptions -Path 'OperationOptions'
            if ([string]$record.OperationName -ceq 'Remove Remote Management') {
                Assert-LocalGpoRemoteFirewallCleanupOperationIntentRecord -Manifest $Manifest -Record $record -OperationId $operationId
            }
            $definitionParameters = @{
                OperationName = [string]$record.OperationName
                Manifest = $Manifest
                OperationOptions = $operationOptions
            }
            if ($null -ne $networkProtocolStage) { $definitionParameters.NetworkProtocolStageInventory = $networkProtocolStage }
            $expectedDefinitions = @(Get-LocalGpoOperationMutationDefinitions @definitionParameters)
            $recordDefinitions = @($record.MutationDefinitions)
            if ($recordDefinitions.Count -ne $expectedDefinitions.Count) {
                throw "Ownership journal operation '$($record.OperationName)' has an incomplete concrete mutation catalog."
            }
            foreach ($expectedDefinition in $expectedDefinitions) {
                $matchingDefinition = @($recordDefinitions | Where-Object { [string]$_.EntryId -eq [string]$expectedDefinition.EntryId })
                if ($matchingDefinition.Count -ne 1 -or [string]$matchingDefinition[0].SchemaVersion -ne '1.0.0' -or
                    [string]$matchingDefinition[0].Identity -ne [string]$expectedDefinition.Identity -or
                    [string]$matchingDefinition[0].Type -ne [string]$expectedDefinition.Type -or
                    [string]$matchingDefinition[0].Store -ne [string]$expectedDefinition.Store -or
                    [string]$matchingDefinition[0].ResourceName -cne [string]$expectedDefinition.ResourceName -or
                    [string]$matchingDefinition[0].ResourceInstanceId -cne [string]$expectedDefinition.ResourceInstanceId -or
                    [string]$matchingDefinition[0].Channel -ne [string]$expectedDefinition.Channel -or
                    [bool]$matchingDefinition[0].FirewallControlled -ne [bool]$expectedDefinition.FirewallControlled -or
                    [bool]$matchingDefinition[0].DirectMutation -ne [bool]$expectedDefinition.DirectMutation) {
                    throw "Ownership journal concrete entry '$($expectedDefinition.EntryId)' does not match the package catalog."
                }
            }
            foreach ($priorArtifact in @($record.PriorState.Artifacts)) {
                $matchingArtifact = @($Manifest.Artifacts | Where-Object {
                    $_.Name -eq $priorArtifact.Name -and $_.RelativePath -eq $priorArtifact.RelativePath -and $_.SHA256 -eq $priorArtifact.SHA256 -and $_.Status -eq 'Captured'
                })
                if ($matchingArtifact.Count -ne 1) {
                    throw "Ownership journal prior-state reference '$($priorArtifact.Name)' does not match the durable artifact catalog."
                }
            }
            $operations[$operationId] = [pscustomobject]@{ Intent = $record; Terminal = $null }
            continue
        }
        if ($record.Event -eq 'MutationIntent') {
            $mutationId = [string]$record.MutationId
            if ([string]$record.MutationSchemaVersion -notin @('1.0.0', '1.1.0') -or [string]::IsNullOrWhiteSpace($mutationId) -or $mutations.ContainsKey($mutationId)) {
                throw 'The ownership journal contains an invalid or repeated concrete mutation identity.'
            }
            if (-not $operations.ContainsKey($operationId) -or $null -ne $operations[$operationId].Terminal) {
                throw "Concrete mutation '$mutationId' has no open operation intent."
            }
            $operationIntent = $operations[$operationId].Intent
            $operationOptions = @{}
            foreach ($property in @($operationIntent.OperationOptions.PSObject.Properties)) {
                $operationOptions[[string]$property.Name] = $property.Value
            }
            if ([string]$record.OperationName -ne [string]$operationIntent.OperationName -or
                [string]$record.StepLabel -ne [string]$operationIntent.StepLabel) {
                throw "Concrete mutation '$mutationId' does not match its owning operation."
            }
            $entryId = [string]$record.Entry.EntryId
            $entryDefinition = @($operationIntent.MutationDefinitions | Where-Object { [string]$_.EntryId -eq $entryId })
            if ($entryDefinition.Count -ne 1 -or [string]$record.Entry.SchemaVersion -ne '1.0.0' -or
                [string]$record.Entry.Identity -ne [string]$entryDefinition[0].Identity -or
                [string]$record.Entry.Type -ne [string]$entryDefinition[0].Type -or
                [string]$record.Entry.Store -ne [string]$entryDefinition[0].Store -or
                [string]$record.Entry.ResourceName -cne [string]$entryDefinition[0].ResourceName -or
                [string]$record.Entry.ResourceInstanceId -cne [string]$entryDefinition[0].ResourceInstanceId) {
                throw "Concrete mutation '$mutationId' has an unselected or invalid entry identity."
            }
            Assert-LocalGpoMutationJournalValueSafe -Value $record.IntendedState -Path 'IntendedState'
            if ([string]$entryDefinition[0].Type -eq 'SystemServicePolicy') {
                $replayDefinition = [pscustomobject]@{
                    EntryId = [string]$entryDefinition[0].EntryId
                    Identity = [string]$entryDefinition[0].Identity
                    Type = [string]$entryDefinition[0].Type
                    Store = [string]$entryDefinition[0].Store
                }
                Assert-LocalGpoServicePolicyIntent -OperationName ([string]$record.OperationName) -Definition $replayDefinition -IntendedState $record.IntendedState
            }
            if ([string]$entryDefinition[0].Type -in @('FirewallProfile', 'FirewallRule', 'FirewallRpcTransformation')) {
                Assert-LocalGpoFirewallImmediatePriorState -Definition $entryDefinition[0] -ImmediatePriorState $record.ImmediatePriorState
            } elseif ($null -ne $record.ImmediatePriorState) {
                Assert-LocalGpoMutationJournalValueSafe -Value $record.ImmediatePriorState -Path 'ImmediatePriorState'
            }
            if ([string]$entryDefinition[0].Type -eq 'LocalGroupMembership') {
                if ([string]$record.IntendedState.Action -eq 'Add') {
                    Assert-LocalGpoMembershipAdditionIntent -OperationName ([string]$record.OperationName) -EntryId $entryId `
                        -IntendedState $record.IntendedState -Manifest $Manifest -OperationId $operationId -MutationStates $mutations
                } else {
                    Assert-LocalGpoMembershipRemovalIntent -OperationName ([string]$record.OperationName) -EntryId $entryId -IntendedState $record.IntendedState -Manifest $Manifest -OperationId $operationId
                }
            }
            $mutationDefinitionParameters = @{
                OperationName = [string]$record.OperationName
                Manifest = $Manifest
                OperationOptions = $operationOptions
            }
            if ([string]$record.OperationName -eq 'Disable Unused Network Protocols') {
                $mutationStage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $Manifest -OperationId $operationId
                $mutationDefinitionParameters.NetworkProtocolStageInventory = $mutationStage
            }
            $mutationDefinition = @(Get-LocalGpoOperationMutationDefinitions @mutationDefinitionParameters | Where-Object { [string]$_.EntryId -eq $entryId })[0]
            if ($mutationDefinition.Type -eq 'FirewallRpcTransformation') {
                Assert-LocalGpoFirewallRpcTransformationIntent -OperationName ([string]$record.OperationName) `
                    -Definition $mutationDefinition -IntendedState $record.IntendedState
            }
            $expectedMutationSchema = if ($mutationDefinition.Type -eq 'MachineRegistryPolValue') { '1.1.0' } else { '1.0.0' }
            if (($mutationDefinition.Type -eq 'MachineRegistryPolValue' -and [string]$record.MutationSchemaVersion -notin @('1.0.0', '1.1.0')) -or
                ($mutationDefinition.Type -ne 'MachineRegistryPolValue' -and [string]$record.MutationSchemaVersion -ne $expectedMutationSchema)) {
                throw "Concrete mutation '$mutationId' has an incompatible observation schema for '$entryId'."
            }
            if ($mutationDefinition.Type -eq 'AccountPassword') {
                if ([string]$record.MutationSchemaVersion -ne '1.0.0' -or @($record.PriorStateReferences).Count -ne 0) {
                    throw "Account-password mutation '$mutationId' has prior-state data or an incompatible nonreversible-action schema."
                }
                Assert-LocalGpoAccountPasswordIntent -OperationName ([string]$record.OperationName) -EntryId $entryId -IntendedState $record.IntendedState
                if ([string]$record.OperationName -eq 'Add Competition Users') {
                    Assert-LocalGpoCCDCAccountReady -OperationId $operationId `
                        -AccountName ([string]$record.IntendedState.AccountName) -AccountSid ([string]$record.IntendedState.AccountSid) `
                        -MutationStates $mutations
                }
                $expectedReferences = @()
            } elseif ($mutationDefinition.Type -eq 'LocalAccountCreation') {
                if ([string]$record.MutationSchemaVersion -ne '1.0.0' -or @($record.PriorStateReferences).Count -ne 0) {
                    throw "Local-account mutation '$mutationId' has prior-state references or an incompatible account-action schema."
                }
                Assert-LocalGpoAccountCreationIntent -OperationName ([string]$record.OperationName) -EntryId $entryId -IntendedState $record.IntendedState
                $expectedReferences = @()
            } elseif ($mutationDefinition.Type -in @('Software', 'WinRMPowerShellRemoting', 'DirectServiceConfiguration')) {
                if ([string]$record.MutationSchemaVersion -ne '1.0.0') {
                    throw "Nonrestorable mutation '$mutationId' has an incompatible nonrestorable-action schema."
                }
                if ($mutationDefinition.Type -eq 'Software') {
                    Assert-LocalGpoSplunkInstallationIntent -OperationName ([string]$record.OperationName) -EntryId $entryId -IntendedState $record.IntendedState
                }
                $priorStateParameters = @{
                    Manifest = $Manifest
                    Definition = $mutationDefinition
                    OperationName = [string]$record.OperationName
                }
                $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences @priorStateParameters)
            } else {
                $priorStateParameters = @{
                    Manifest = $Manifest
                    Definition = $mutationDefinition
                    IncludeLiveRegistryState = ([string]$record.MutationSchemaVersion -eq '1.1.0' -or
                        [string]$mutationDefinition.Type -eq 'MachineRegistryValue')
                }
                if ([string]$mutationDefinition.Type -eq 'FirewallRule' -and [string]$record.OperationName -eq 'Remove Remote Management') {
                    $priorStateParameters.OperationName = [string]$record.OperationName
                    $priorStateParameters.OperationId = $operationId
                    $priorStateParameters.OperationOptions = $operationOptions
                }
                if ($mutationDefinition.Type -eq 'LocalGroupMembership') {
                    if (-not [string]::IsNullOrWhiteSpace([string]$record.IntendedState.StageInventoryArtifactName)) {
                        $priorStateParameters.MembershipStageArtifactName = [string]$record.IntendedState.StageInventoryArtifactName
                        $priorStateParameters.OperationId = $operationId
                        $priorStateParameters.OperationName = [string]$record.OperationName
                        $priorStateParameters.GroupSid = [string]$record.IntendedState.GroupSid
                    }
                }
                if ($mutationDefinition.Type -in @('NetworkAdapterBinding', 'Configuration')) {
                    $priorStateParameters.NetworkProtocolOperationId = $operationId
                }
                if ($mutationDefinition.Type -eq 'OptionalFeature') {
                    $priorStateParameters.OperationName = [string]$record.OperationName
                    $priorStateParameters.OperationId = $operationId
                    if (-not [string]::IsNullOrWhiteSpace([string]$record.IntendedState.StageInventoryArtifactName)) {
                        $priorStateParameters.OptionalFeatureStageArtifactName = [string]$record.IntendedState.StageInventoryArtifactName
                    }
                }
                $expectedReferences = @(Get-LocalGpoMutationPriorStateReferences @priorStateParameters)
            }
            $recordedReferences = @($record.PriorStateReferences)
            if ($recordedReferences.Count -ne $expectedReferences.Count) {
                throw "Concrete mutation '$mutationId' has an incomplete prior-state reference list."
            }
            for ($referenceIndex = 0; $referenceIndex -lt $expectedReferences.Count; $referenceIndex++) {
                $expectedReference = $expectedReferences[$referenceIndex]
                $recordedReference = $recordedReferences[$referenceIndex]
                foreach ($propertyName in @('SchemaVersion', 'ArtifactName', 'RelativePath', 'SHA256', 'ArtifactStatus', 'SelectorType', 'Collection', 'PolicyStore', 'StateStatus', 'RecoveryMode', 'RecoveryLimitation')) {
                    if ([string]$recordedReference.$propertyName -ne [string]$expectedReference.$propertyName) {
                        throw "Concrete mutation '$mutationId' has a prior-state reference that does not match artifact '$($expectedReference.ArtifactName)'."
                    }
                }
                if ((ConvertTo-Json -InputObject $recordedReference.Match -Compress -Depth 6) -ne (ConvertTo-Json -InputObject $expectedReference.Match -Compress -Depth 6)) {
                    throw "Concrete mutation '$mutationId' has a prior-state selector that does not match the package catalog."
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredDefinition']) {
                    if ($null -eq $recordedReference.StoredDefinition -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredDefinition -Compress -Depth 6) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredDefinition -Compress -Depth 6)) {
                        $recordedStoredDefinition = if ($null -eq $recordedReference.StoredDefinition) { '<missing>' } else { ConvertTo-Json -InputObject $recordedReference.StoredDefinition -Compress -Depth 6 }
                        $expectedStoredDefinition = ConvertTo-Json -InputObject $expectedReference.StoredDefinition -Compress -Depth 6
                        throw "Concrete mutation '$mutationId' has a stored machine Registry.pol definition that does not match its hash-validated prior policy file (recorded $recordedStoredDefinition; expected $expectedStoredDefinition)."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredServicePolicyDefinition']) {
                    if ($null -eq $recordedReference.StoredServicePolicyDefinition -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredServicePolicyDefinition -Compress -Depth 8) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredServicePolicyDefinition -Compress -Depth 8)) {
                        throw "Concrete mutation '$mutationId' has a stored System Services policy definition that does not match its hash-validated prior artifact."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredService']) {
                    if ($null -eq $recordedReference.StoredService -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredService -Compress -Depth 12) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredService -Compress -Depth 12)) {
                        throw "Concrete mutation '$mutationId' has current service state or security-descriptor evidence that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredValue']) {
                    if ($null -eq $recordedReference.StoredValue -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredValue -Compress -Depth 8) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredValue -Compress -Depth 8)) {
                        throw "Concrete mutation '$mutationId' has a stored live registry value that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredGroup']) {
                    if ($null -eq $recordedReference.StoredGroup -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredGroup -Compress -Depth 12) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredGroup -Compress -Depth 12)) {
                        throw "Concrete mutation '$mutationId' has a stored group membership state that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredOptionalFeature']) {
                    if ($null -eq $recordedReference.StoredOptionalFeature -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredOptionalFeature -Compress -Depth 8) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredOptionalFeature -Compress -Depth 8)) {
                        throw "Concrete mutation '$mutationId' has a stored TelnetClient state that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredSetting']) {
                    if ($null -eq $recordedReference.StoredSetting -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredSetting -Compress -Depth 8) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredSetting -Compress -Depth 8)) {
                        throw "Concrete mutation '$mutationId' has a stored network-adapter setting that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredProfile']) {
                    if ($null -eq $recordedReference.StoredProfile -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredProfile -Compress -Depth 12) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredProfile -Compress -Depth 12)) {
                        throw "Concrete mutation '$mutationId' has a stored firewall profile that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredRule']) {
                    if ($null -eq $recordedReference.StoredRule -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredRule -Compress -Depth 16) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredRule -Compress -Depth 16)) {
                        throw "Concrete mutation '$mutationId' has a stored firewall rule that does not match its hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredRules']) {
                    if ($null -eq $recordedReference.StoredRules -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredRules -Compress -Depth 16) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredRules -Compress -Depth 16)) {
                        throw "Concrete mutation '$mutationId' has stored firewall rule instances that do not match their hash-validated prior inventory."
                    }
                }
                if ($null -ne $expectedReference.PSObject.Properties['StoredListeners']) {
                    if ($null -eq $recordedReference.StoredListeners -or
                        [int]$recordedReference.StoredListenerCount -ne [int]$expectedReference.StoredListenerCount -or
                        [string]$recordedReference.ChannelSelectionAtCapture -cne [string]$expectedReference.ChannelSelectionAtCapture -or
                        (ConvertTo-Json -InputObject $recordedReference.StoredListeners -Compress -Depth 24) -ne
                        (ConvertTo-Json -InputObject $expectedReference.StoredListeners -Compress -Depth 24)) {
                        throw "Concrete mutation '$mutationId' has stored WinRM listener identities or observations that do not match their hash-validated prior inventory."
                    }
                }
            }
            if ($mutationDefinition.Type -eq 'FirewallRule' -and [string]$record.OperationName -eq 'Remove Remote Management') {
                Assert-LocalGpoRemoteFirewallCleanupIntent -OperationName ([string]$record.OperationName) `
                    -Definition $mutationDefinition -IntendedState $record.IntendedState `
                    -ImmediatePriorState $record.ImmediatePriorState -PriorStateReferences $expectedReferences
            }
            if ($mutationDefinition.Type -in @('WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService')) {
                Assert-LocalGpoWinRMActionIntent -OperationName ([string]$record.OperationName) -Definition $mutationDefinition `
                    -IntendedState $record.IntendedState -ImmediatePriorState $record.ImmediatePriorState `
                    -PriorStateReferences $expectedReferences
            }
            if ($mutationDefinition.Type -eq 'MachineRegistryValue' -or [string]$mutationDefinition.EntryId -ceq 'Service.TermService') {
                Assert-LocalGpoRDPActionIntent -OperationName ([string]$record.OperationName) -Definition $mutationDefinition `
                    -IntendedState $record.IntendedState -ImmediatePriorState $record.ImmediatePriorState `
                    -PriorStateReferences $expectedReferences
            }
            if ($mutationDefinition.Type -eq 'DirectServiceConfiguration') {
                Assert-LocalGpoDirectServiceActionIntent -OperationName ([string]$record.OperationName) -Definition $mutationDefinition `
                    -IntendedState $record.IntendedState -ImmediatePriorState $record.ImmediatePriorState `
                    -PriorStateReferences $expectedReferences -EarlierOwnedPolicyMutations @($mutations.Values)
            }
            if ($mutationDefinition.Type -eq 'OptionalFeature') {
                Assert-LocalGpoTelnetDisableIntent -OperationName ([string]$record.OperationName) -Definition $mutationDefinition `
                    -IntendedState $record.IntendedState -ImmediatePriorState $record.ImmediatePriorState `
                    -PriorStateReferences $expectedReferences -OperationId $operationId
            }
            if ($null -eq $record.SelectedChannels) {
                throw "Concrete mutation '$mutationId' has no selected-channel evidence."
            }
            $expectedEntryChannels = @($mutationDefinition.Channel | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            if ((@($expectedEntryChannels) -join ',') -ne (@($record.Channels) -join ',')) {
                throw "Concrete mutation '$mutationId' has an invalid selected-channel list."
            }
            $selectedChannels = [pscustomobject]@{
                RDP = [string]$record.SelectedChannels.RDP
                WinRM = [string]$record.SelectedChannels.WinRM
            }
            if ($selectedChannels.RDP -ne $journalChannelSelections.RDP -or $selectedChannels.WinRM -ne $journalChannelSelections.WinRM) {
                throw "Concrete mutation '$mutationId' has inconsistent selected-channel evidence."
            }
            $operationOptions = @{}
            foreach ($property in $operationIntent.OperationOptions.PSObject.Properties) {
                $operationOptions[$property.Name] = $property.Value
            }
            $expectedMutationChannels = Get-LocalGpoSelectedMutationChannels -Manifest $Manifest -Definition $mutationDefinition -OperationOptions $operationOptions
            if ([string]$record.SelectedChannels.SSH -ne [string]$expectedMutationChannels.SSH -or
                [string]$record.SelectedChannels.Firewall -ne [string]$expectedMutationChannels.Firewall) {
                throw "Concrete mutation '$mutationId' has selected-channel state that does not match its operation options."
            }
            if (($mutationDefinition.Channel -in @('RDP', 'WinRM') -and [string]$record.SelectedChannels.($mutationDefinition.Channel) -ne 'TeardownSelected') -or
                ($mutationDefinition.Channel -eq 'SSH' -and [string]$record.SelectedChannels.SSH -ne 'TeardownSelected') -or
                ($mutationDefinition.FirewallControlled -and [string]$record.SelectedChannels.Firewall -ne 'ChangesAllowed')) {
                throw "Concrete mutation '$mutationId' was recorded without its required channel or firewall selection."
            }
            $mutations[$mutationId] = [pscustomobject]@{ Intent = $record; Terminal = $null }
            continue
        }
        if ($record.Event -in @('MutationCompleted', 'MutationPartial', 'MutationFailed', 'MutationUncertain')) {
            $mutationId = [string]$record.MutationId
            if (-not $mutations.ContainsKey($mutationId) -or $null -ne $mutations[$mutationId].Terminal) {
                throw "Ownership journal event '$($record.Event)' has no matching open concrete mutation."
            }
            $mutationIntent = $mutations[$mutationId].Intent
            if ([string]$record.MutationSchemaVersion -ne [string]$mutationIntent.MutationSchemaVersion -or
                [string]$record.OperationId -ne [string]$mutationIntent.OperationId -or
                [string]$record.OperationName -ne [string]$mutationIntent.OperationName -or
                [string]$record.StepLabel -ne [string]$mutationIntent.StepLabel -or
                [string]$record.EntryId -ne [string]$mutationIntent.Entry.EntryId) {
                throw "Ownership journal event '$($record.Event)' does not match concrete mutation '$mutationId'."
            }
            if ($record.Event -in @('MutationCompleted', 'MutationPartial') -and [string]$record.ObservationStatus -notin @('Captured', 'CapturedAfterFailure', 'Unknown')) {
                throw "Ownership journal event '$($record.Event)' has an invalid observation status."
            }
            if ($record.Event -eq 'MutationCompleted' -and ($record.ObservationStatus -ne 'Captured' -or $null -eq $record.ObservedState)) {
                throw "Concrete mutation '$mutationId' cannot be completed without an observed state."
            }
            if ($record.Event -eq 'MutationUncertain' -and ($record.ObservationStatus -ne 'Unknown' -or $null -ne $record.ObservedState)) {
                throw "Concrete mutation '$mutationId' has an invalid uncertainty record."
            }
            if ($null -ne $record.ObservedState) {
                Assert-LocalGpoMutationJournalValueSafe -Value $record.ObservedState -Path 'ObservedState'
                if ([string]$mutationIntent.Entry.Type -eq 'MachineRegistryValue' -or
                    [string]$mutationIntent.Entry.EntryId -ceq 'Service.TermService') {
                    $rdpReplayDefinition = [pscustomobject]@{
                        EntryId = [string]$mutationIntent.Entry.EntryId
                        Identity = [string]$mutationIntent.Entry.Identity
                        Type = [string]$mutationIntent.Entry.Type
                        Store = [string]$mutationIntent.Entry.Store
                        Channel = 'RDP'
                        DirectMutation = $true
                        FirewallControlled = $false
                    }
                    Assert-LocalGpoRDPActionObservation -Definition $rdpReplayDefinition `
                        -IntendedState $mutationIntent.IntendedState -ImmediatePriorState $mutationIntent.ImmediatePriorState `
                        -ObservedState $record.ObservedState -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ([string]$mutationIntent.Entry.Type -eq 'DirectServiceConfiguration') {
                    $directServiceReplayDefinition = [pscustomobject]@{
                        EntryId = [string]$mutationIntent.Entry.EntryId
                        Identity = [string]$mutationIntent.Entry.Identity
                        Type = [string]$mutationIntent.Entry.Type
                        Store = [string]$mutationIntent.Entry.Store
                        Channel = if ([string]$mutationIntent.Entry.EntryId -ceq 'Service.sshd') { 'SSH' } else { $null }
                        DirectMutation = $true
                        FirewallControlled = $false
                    }
                    Assert-LocalGpoDirectServiceActionObservation -OperationName ([string]$mutationIntent.OperationName) `
                        -Definition $directServiceReplayDefinition -IntendedState $mutationIntent.IntendedState `
                        -ImmediatePriorState $mutationIntent.ImmediatePriorState -ObservedState $record.ObservedState `
                        -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ([string]$mutationIntent.Entry.Type -eq 'OptionalFeature') {
                    Assert-LocalGpoTelnetDisableObservation -IntendedState $mutationIntent.IntendedState `
                        -ImmediatePriorState $mutationIntent.ImmediatePriorState -ObservedState $record.ObservedState `
                        -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ([string]$mutationIntent.Entry.Type -eq 'FirewallRule' -and
                    [string]$mutationIntent.OperationName -eq 'Remove Remote Management') {
                    $remoteFirewallReplayDefinition = [pscustomobject]@{
                        EntryId = [string]$mutationIntent.Entry.EntryId
                        Identity = [string]$mutationIntent.Entry.Identity
                        Type = [string]$mutationIntent.Entry.Type
                        Store = [string]$mutationIntent.Entry.Store
                        ResourceName = [string]$mutationIntent.Entry.ResourceName
                        ResourceInstanceId = [string]$mutationIntent.Entry.ResourceInstanceId
                        Channel = [string]$mutationIntent.IntendedState.Channel
                        DirectMutation = $true
                        FirewallControlled = $true
                    }
                    Assert-LocalGpoRemoteFirewallCleanupObservation -Definition $remoteFirewallReplayDefinition `
                        -IntendedState $mutationIntent.IntendedState -ImmediatePriorState $mutationIntent.ImmediatePriorState `
                        -ObservedState $record.ObservedState -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ($mutationIntent.Entry.Type -in @('WinRMListener', 'WinRMPowerShellRemoting', 'WinRMService')) {
                    $winRMReplayDefinition = [pscustomobject]@{
                        EntryId = [string]$mutationIntent.Entry.EntryId
                        Identity = [string]$mutationIntent.Entry.Identity
                        Type = [string]$mutationIntent.Entry.Type
                        Store = [string]$mutationIntent.Entry.Store
                        Channel = 'WinRM'
                    }
                    Assert-LocalGpoWinRMActionObservation -Definition $winRMReplayDefinition `
                        -IntendedState $mutationIntent.IntendedState -ImmediatePriorState $mutationIntent.ImmediatePriorState `
                        -ObservedState $record.ObservedState -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ($mutationIntent.Entry.Type -eq 'SystemServicePolicy') {
                    $servicePolicyDefinition = [pscustomobject]@{
                        EntryId = [string]$mutationIntent.Entry.EntryId
                        Identity = [string]$mutationIntent.Entry.Identity
                        Type = [string]$mutationIntent.Entry.Type
                        Store = [string]$mutationIntent.Entry.Store
                    }
                    $expectedSecurityDescriptor = Get-LocalGpoServicePolicyExpectedSecurityDescriptor `
                        -PriorStateReferences @($mutationIntent.PriorStateReferences) `
                        -ServiceName ([string]$mutationIntent.IntendedState.ServiceName)
                    Assert-LocalGpoServicePolicyObservation -Definition $servicePolicyDefinition -IntendedState $mutationIntent.IntendedState `
                        -ObservedState $record.ObservedState -ExpectedSecurityDescriptor $expectedSecurityDescriptor `
                        -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ($mutationDefinition.Type -eq 'FirewallRpcTransformation') {
                    Assert-LocalGpoFirewallRpcTransformationObservation -IntendedState $mutationIntent.IntendedState `
                        -ImmediatePriorState $mutationIntent.ImmediatePriorState -ObservedState $record.ObservedState `
                        -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ($mutationIntent.Entry.Type -eq 'LocalGroupMembership') {
                    $expectedGroupSid = [string]$mutationIntent.IntendedState.GroupSid
                    $expectedPrincipalSid = [string]$mutationIntent.IntendedState.PrincipalSid
                    $isAddition = [string]$mutationIntent.IntendedState.Action -eq 'Add'
                    if ([string]$record.ObservedState.GroupSid -ne $expectedGroupSid -or
                        [string]$record.ObservedState.PrincipalSid -ne $expectedPrincipalSid -or
                        $null -eq $record.ObservedState.PSObject.Properties['MembershipPresent'] -or
                        ([bool]$isAddition -and [string]$record.ObservedState.Outcome -notin @('Added', 'AlreadyPresent', 'StillAbsent')) -or
                        (-not [bool]$isAddition -and [string]$record.ObservedState.Outcome -notin @('Removed', 'StillPresent', 'NoLongerPresent'))) {
                        throw "Membership mutation '$mutationId' has an invalid group/principal observation."
                    }
                    if ($record.Event -eq 'MutationCompleted' -and $isAddition -and
                        (-not [bool]$record.ObservedState.MembershipPresent -or [string]$record.ObservedState.Outcome -notin @('Added', 'AlreadyPresent'))) {
                        throw "Membership mutation '$mutationId' completed without verifying that the intended principal was added."
                    }
                    if ($record.Event -eq 'MutationCompleted' -and -not $isAddition -and
                        ([bool]$record.ObservedState.MembershipPresent -or [string]$record.ObservedState.Outcome -ne 'Removed')) {
                        throw "Membership mutation '$mutationId' completed without verifying that the intended principal was removed."
                    }
                }
                if ($mutationIntent.Entry.Type -eq 'LocalAccountCreation') {
                    foreach ($propertyName in @('AccountName', 'AccountPresent', 'AccountSid', 'Outcome')) {
                        if ($null -eq $record.ObservedState.PSObject.Properties[$propertyName]) {
                            throw "Local-account mutation '$mutationId' has no '$propertyName' observation."
                        }
                    }
                    $intendedState = $mutationIntent.IntendedState
                    if (-not [string]::Equals([string]$record.ObservedState.AccountName, [string]$intendedState.AccountName, [StringComparison]::OrdinalIgnoreCase)) {
                        throw "Local-account mutation '$mutationId' observation identifies another account."
                    }
                    if ([bool]$record.ObservedState.AccountPresent) {
                        if ([string]$record.ObservedState.AccountSid -notmatch '^S-1-\d+(?:-\d+){1,14}$') {
                            throw "Local-account mutation '$mutationId' observation for '$($record.ObservedState.AccountName)' has no stable account SID ('$($record.ObservedState.AccountSid)')."
                        }
                        if ([bool]$intendedState.AccountPresentBefore -and
                            ([string]$record.ObservedState.AccountSid -ne [string]$intendedState.AccountSidBefore -or [string]$record.ObservedState.Outcome -ne 'AlreadyPresent')) {
                            throw "Local-account mutation '$mutationId' changed the identity of a pre-existing account."
                        }
                        if (-not [bool]$intendedState.AccountPresentBefore -and [string]$record.ObservedState.Outcome -notin @('Created', 'PresentAfterFailure')) {
                            throw "Local-account mutation '$mutationId' has an invalid creation observation."
                        }
                    } elseif ($record.Event -eq 'MutationCompleted' -or [string]$record.ObservedState.Outcome -ne 'Absent') {
                        throw "Local-account mutation '$mutationId' completed without verifying the intended account."
                    }
                }
                if ($mutationIntent.Entry.Type -eq 'AccountPassword') {
                    $observedProperties = @('AccountSid', 'AccountName', 'AccountPresent', 'Enabled', 'LastSetUtc')
                    foreach ($propertyName in $observedProperties) {
                        if ($null -eq $record.ObservedState.PSObject.Properties[$propertyName]) {
                            throw "Account-password mutation '$mutationId' has no '$propertyName' observation."
                        }
                    }
                    if ([string]$record.ObservedState.AccountSid -ne [string]$mutationIntent.IntendedState.AccountSid -or
                        -not [bool]$record.ObservedState.AccountPresent) {
                        throw "Account-password mutation '$mutationId' observation does not identify the intended account."
                    }
                }
                if ($mutationIntent.Entry.Type -eq 'Software') {
                    Assert-LocalGpoSplunkInstallationObservation -IntendedState $mutationIntent.IntendedState `
                        -ObservedState $record.ObservedState -RequireSuccess:($record.Event -eq 'MutationCompleted')
                }
                if ([string]$mutationIntent.MutationSchemaVersion -eq '1.1.0') {
                    foreach ($observationProperty in @('Definition', 'LiveValue', 'Refresh')) {
                        if ($null -eq $record.ObservedState.PSObject.Properties[$observationProperty]) {
                            throw "Registry-policy mutation '$mutationId' has no '$observationProperty' observation."
                        }
                    }
                    if ($null -eq $record.ObservedState.Definition -or $null -eq $record.ObservedState.LiveValue -or $null -eq $record.ObservedState.Refresh -or
                        [string]$record.ObservedState.Refresh.ImportStatus -notin @('NotStarted', 'Started', 'Succeeded', 'Failed') -or
                        [string]$record.ObservedState.Refresh.RefreshStatus -notin @('NotStarted', 'Started', 'Succeeded', 'Failed')) {
                        throw "Registry-policy mutation '$mutationId' has malformed live-value or refresh observations."
                    }
                }
            }
            $mutations[$mutationId].Terminal = $record
            continue
        }
        if ($record.Event -notin @('Completed', 'Failed', 'Uncertain')) {
            throw "Ownership journal contains unsupported event '$($record.Event)'."
        }
        if (-not $operations.ContainsKey($operationId) -or $null -ne $operations[$operationId].Terminal) {
            throw "Ownership journal event '$($record.Event)' has no matching open intent."
        }
        if ([string]$record.OperationName -ne [string]$operations[$operationId].Intent.OperationName -or
            [string]$record.StepLabel -ne [string]$operations[$operationId].Intent.StepLabel) {
            throw "Ownership journal event '$($record.Event)' does not match its operation intent."
        }
        $openMutations = @($mutations.Values | Where-Object { [string]$_.Intent.OperationId -eq $operationId -and $null -eq $_.Terminal })
        if ($openMutations.Count -gt 0) {
            throw "Operation '$($record.OperationName)' cannot close while a concrete mutation result is unresolved."
        }
        $openSnapshotActions = @($snapshotActions.Values | Where-Object { [string]$_.Intent.OperationId -eq $operationId -and $null -eq $_.Terminal })
        if ($openSnapshotActions.Count -gt 0) {
            throw "Operation '$($record.OperationName)' cannot close while a VSS snapshot-action result is unresolved."
        }
        $operations[$operationId].Terminal = $record
    }
    $pending = @($operations.Values | Where-Object { $null -eq $_.Terminal })
    $pendingMutations = @($mutations.Values | Where-Object { $null -eq $_.Terminal })
    $pendingSnapshotActions = @($snapshotActions.Values | Where-Object { $null -eq $_.Terminal })
    $manifestChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    if ($journalChannelSelections.RDP -ne $manifestChannelSelections.RDP -or
        $journalChannelSelections.WinRM -ne $manifestChannelSelections.WinRM) {
        throw 'The durable ownership journal channel selections do not match the recovery manifest.'
    }
    if (-not $AllowPending -and $pending.Count -gt 0) {
        throw "Ownership operation '$($pending[0].Intent.OperationName)' has an unresolved durable intent; its result is uncertain and no further mutation is authorized."
    }
    if (-not $AllowPending -and $pendingMutations.Count -gt 0) {
        throw "Concrete mutation '$($pendingMutations[0].Intent.Entry.EntryId)' has an unresolved durable intent; its result is uncertain and no further mutation is authorized."
    }
    if (-not $AllowPending -and $pendingSnapshotActions.Count -gt 0) {
        throw "VSS snapshot action '$($pendingSnapshotActions[0].Intent.SnapshotActionId)' has an unresolved durable intent; its result is uncertain and no further mutation is authorized."
    }
    return [pscustomobject]@{
        Records = $records
        Operations = $operations
        Pending = $pending
        Mutations = $mutations
        PendingMutations = $pendingMutations
        SnapshotActions = $snapshotActions
        PendingSnapshotActions = $pendingSnapshotActions
    }
}

function Assert-LocalGpoDurableOwnershipSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [string]$AllowPendingOperationId
    )

    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw "The durable recovery manifest is missing: '$ManifestPath'."
    }
    try { $manifest = Get-Content -LiteralPath $ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "The durable recovery manifest could not be parsed: $($_.Exception.Message)" }

    if ([string]$manifest.SchemaVersion -notin @('1.2.0', '1.3.0', '1.4.0', '1.5.0', '1.6.0') -or [string]$manifest.Status -ne 'Ready') {
        throw "The durable recovery manifest is not ready (schema '$($manifest.SchemaVersion)', status '$($manifest.Status)')."
    }
    $backupPath = [IO.Path]::GetFullPath([string]$manifest.BackupPath)
    $expectedManifestPath = [IO.Path]::GetFullPath((Join-Path $backupPath 'run-manifest.json'))
    if (-not [string]::Equals([IO.Path]::GetFullPath($ManifestPath), $expectedManifestPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The durable recovery manifest path does not match its recorded backup directory.'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [string]$manifest.PermissionProtection.Status -ne 'Protected') {
        throw 'The durable recovery folder does not record verified SYSTEM/Administrators-only access protection.'
    }
    Assert-LocalGpoBackupManifestReady -Manifest $manifest -ManifestPath $ManifestPath

    $requiredNames = @(
        'SecurityPolicy', 'AuditPolicy', 'RegistryPolicyManifest', 'FirewallPolicy',
        'PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory',
        'MembershipInventory', 'WinRMListenerInventory', 'OptionalFeatureInventory'
    )
    if ([string]$manifest.SchemaVersion -in @('1.4.0', '1.5.0', '1.6.0')) { $requiredNames += 'NetworkProtocolInventory' }
    if ([string]$manifest.SchemaVersion -in @('1.5.0', '1.6.0')) { $requiredNames += 'StoredServicePolicyInventory' }
    $expectedPaths = @{
        SecurityPolicy = 'security-policy.inf'
        AuditPolicy = 'audit-policy.csv'
        RegistryPolicyManifest = 'RegistryPolicy/files.json'
        FirewallPolicy = 'firewall.wfw'
        PriorPolicyInventory = 'Inventories/prior-policy.json'
        RegistryValuesInventory = 'Inventories/registry-values.json'
        ServiceInventory = 'Inventories/services.json'
        MembershipInventory = 'Inventories/group-memberships.json'
        WinRMListenerInventory = 'Inventories/winrm-listeners.json'
        OptionalFeatureInventory = 'Inventories/optional-features.json'
        NetworkProtocolInventory = 'Inventories/network-protocols.json'
        StoredServicePolicyInventory = 'Inventories/service-policy.json'
        FirewallRulesInventory = 'Inventories/firewall-rules.json'
    }
    $allowedArtifactNames = @(
        'LGPOBackup', 'SecurityPolicy', 'AuditPolicy', 'RegistryPolicyManifest', 'FirewallPolicy',
        'PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory', 'StoredServicePolicyInventory', 'MembershipInventory',
        'WinRMListenerInventory', 'OptionalFeatureInventory', 'FirewallRulesInventory', 'NetworkProtocolInventory',
        'RegistryPolicy:gpt.ini', 'RegistryPolicy:Machine-Registry.pol', 'RegistryPolicy:User-Registry.pol'
    )
    $artifactNames = @($manifest.Artifacts | ForEach-Object { [string]$_.Name })
    if (@($artifactNames | Sort-Object -Unique).Count -ne $artifactNames.Count) {
        throw 'The durable recovery manifest contains duplicate artifact names.'
    }
    $unrecognizedArtifacts = @($artifactNames | Where-Object {
        $_ -notin $allowedArtifactNames -and $_ -notlike 'LGPOFile:*' -and
        $_ -notmatch '^MembershipStageInventory:[0-9a-fA-F]{32}$' -and
        -not ([string]$manifest.SchemaVersion -in @('1.4.0', '1.5.0', '1.6.0') -and $_ -match '^NetworkProtocolStageInventory:[0-9a-fA-F]{32}$') -and
        -not ([string]$manifest.SchemaVersion -in @('1.5.0', '1.6.0') -and $_ -match '^OptionalFeatureStageInventory:[0-9a-fA-F]{32}$') -and
        -not ([string]$manifest.SchemaVersion -eq '1.6.0' -and $_ -match '^FirewallCleanupStageInventory:[0-9a-fA-F]{32}$')
    })
    if ($unrecognizedArtifacts.Count -gt 0) {
        throw "The durable recovery manifest contains unrecognized artifact entries: $($unrecognizedArtifacts -join ', ')."
    }
    foreach ($requiredName in $requiredNames) {
        $artifact = @($manifest.Artifacts | Where-Object { $_.Name -eq $requiredName })
        if ($artifact.Count -ne 1 -or -not $artifact[0].Required -or $artifact[0].Status -ne 'Captured') {
            throw "The durable recovery manifest is missing the required artifact '$requiredName'."
        }
        if (([string]$artifact[0].RelativePath).Replace('\', '/') -ne $expectedPaths[$requiredName]) {
            throw "The durable recovery artifact '$requiredName' is not stored at its expected path."
        }
    }
    if ([string]$manifest.SchemaVersion -in @('1.5.0', '1.6.0')) {
        $servicePolicyArtifact = @($manifest.Artifacts | Where-Object Name -eq 'StoredServicePolicyInventory')
        if ($servicePolicyArtifact.Count -ne 1 -or [string]$servicePolicyArtifact[0].Kind -ne 'Inventory' -or
            -not [bool]$servicePolicyArtifact[0].Required -or [string]$servicePolicyArtifact[0].Status -ne 'Captured' -or
            ([string]$servicePolicyArtifact[0].RelativePath).Replace('\', '/') -ne $expectedPaths.StoredServicePolicyInventory) {
            throw 'The durable stored service-policy inventory has an invalid required/path record.'
        }
        $servicePolicyInventory = Read-LocalGpoInventoryJson -Path (Join-Path $backupPath $servicePolicyArtifact[0].RelativePath) -Description 'stored service-policy inventory'
        Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $servicePolicyInventory -Manifest $manifest
    }
    foreach ($optionalInventoryName in @('FirewallRulesInventory')) {
        $optionalArtifact = @($manifest.Artifacts | Where-Object { $_.Name -eq $optionalInventoryName })
        if ($optionalArtifact.Count -ne 1) {
            throw "The durable recovery manifest has no selection record for '$optionalInventoryName'."
        }
        if ($optionalArtifact[0].Status -eq 'Captured' -and
            ([string]$optionalArtifact[0].RelativePath).Replace('\', '/') -ne $expectedPaths[$optionalInventoryName]) {
            throw "The durable recovery artifact '$optionalInventoryName' is not stored at its expected path."
        }
    }
    foreach ($registryName in @('RegistryPolicy:gpt.ini', 'RegistryPolicy:Machine-Registry.pol', 'RegistryPolicy:User-Registry.pol')) {
        $registryArtifact = @($manifest.Artifacts | Where-Object { $_.Name -eq $registryName })
        if ($registryArtifact.Count -ne 1 -or $registryArtifact[0].Status -notin @('Captured', 'Absent')) {
            throw "The durable recovery manifest has no confirmed captured/absent record for '$registryName'."
        }
        if ($registryArtifact[0].Status -eq 'Captured') {
            $expectedRegistryPath = 'RegistryPolicy/' + $registryName.Substring('RegistryPolicy:'.Length)
            if (-not $registryArtifact[0].Required -or ([string]$registryArtifact[0].RelativePath).Replace('\', '/') -ne $expectedRegistryPath) {
                throw "The captured registry policy artifact '$registryName' has an invalid required/path record."
            }
        } elseif ($registryArtifact[0].Required -or -not [string]::IsNullOrWhiteSpace([string]$registryArtifact[0].RelativePath)) {
            throw "The absent registry policy artifact '$registryName' has an invalid required/path record."
        }
    }
    $lgpoFiles = @($manifest.Artifacts | Where-Object { $_.Name -like 'LGPOFile:*' -and $_.Status -eq 'Captured' -and $_.Required })
    if ($lgpoFiles.Count -eq 0 -or @($lgpoFiles | Where-Object { $_.Name -match 'Backup\.xml$' }).Count -eq 0) {
        throw 'The durable recovery manifest has no captured LGPO Backup.xml artifact catalog.'
    }
    $lgpoBackupArtifact = @($manifest.Artifacts | Where-Object { $_.Name -eq 'LGPOBackup' })
    if ($lgpoBackupArtifact.Count -ne 1 -or $lgpoBackupArtifact[0].Required -or $lgpoBackupArtifact[0].Status -ne 'Captured' -or
        [long]$lgpoBackupArtifact[0].Length -le 0 -or ([string]$lgpoBackupArtifact[0].RelativePath).Replace('\', '/') -notlike 'LGPO/*') {
        throw 'The durable recovery manifest has an invalid LGPO backup summary record.'
    }
    $actualLgpoFiles = @(Get-ChildItem -LiteralPath (Join-Path $backupPath 'LGPO') -File -Recurse -ErrorAction Stop | ForEach-Object {
        'LGPOFile:' + (Get-LocalGpoRelativePath -Root $backupPath -Path $_.FullName)
    } | Sort-Object -Unique)
    $recordedLgpoFiles = @($lgpoFiles | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    if (($actualLgpoFiles -join "`n") -ne ($recordedLgpoFiles -join "`n")) {
        throw 'The durable LGPO file catalog does not match the files stored in the recovery folder.'
    }

    $registryManifestArtifact = @($manifest.Artifacts | Where-Object { $_.Name -eq 'RegistryPolicyManifest' })[0]
    $registryManifestPath = Join-Path $backupPath ([string]$registryManifestArtifact.RelativePath)
    try { $registrySourceRecords = @(Get-Content -LiteralPath $registryManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
    catch { throw "The durable registry policy file catalog could not be parsed: $($_.Exception.Message)" }
    $registrySourceNames = @($registrySourceRecords | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    $expectedRegistrySourceNames = @(@('Machine-Registry.pol', 'User-Registry.pol', 'gpt.ini') | Sort-Object -Unique)
    if (($registrySourceNames -join ',') -ne ($expectedRegistrySourceNames -join ',') -or $registrySourceRecords.Count -ne 3) {
        throw 'The durable registry policy file catalog does not contain exactly gpt.ini and Machine/User Registry.pol records.'
    }
    foreach ($sourceRecord in $registrySourceRecords) {
        $artifactName = 'RegistryPolicy:' + [string]$sourceRecord.Name
        $policyArtifact = @($manifest.Artifacts | Where-Object { $_.Name -eq $artifactName })[0]
        if ([bool]$sourceRecord.Present) {
            $recordedRelativePath = ([string]$sourceRecord.BackupPath).Replace('\', '/')
            if ($sourceRecord.Status -ne 'Captured' -or $null -eq $policyArtifact -or $policyArtifact.Status -ne 'Captured' -or
                $recordedRelativePath -ne ([string]$policyArtifact.RelativePath).Replace('\', '/')) {
                throw "The durable registry source catalog disagrees with artifact '$artifactName'."
            }
        } elseif ($sourceRecord.Status -ne 'Absent' -or $null -eq $policyArtifact -or $policyArtifact.Status -ne 'Absent' -or
            -not [string]::IsNullOrWhiteSpace([string]$sourceRecord.BackupPath)) {
            throw "The durable registry source catalog has an invalid absence record for '$artifactName'."
        }
    }

    $firewallSelected = [bool]$manifest.Selection.FirewallChangesSelected
    $firewallInventory = @($manifest.Artifacts | Where-Object { $_.Name -eq 'FirewallRulesInventory' })
    if ($firewallSelected) {
        if ($firewallInventory.Count -ne 1 -or -not $firewallInventory[0].Required -or $firewallInventory[0].Status -ne 'Captured') {
            throw 'The durable recovery manifest is missing the required firewall-rule inventory for the selected operations.'
        }
    } elseif ($firewallInventory.Count -ne 1 -or $firewallInventory[0].Required -or $firewallInventory[0].Status -ne 'Skipped') {
        throw 'The durable recovery manifest has an invalid firewall-rule inventory selection record.'
    }

    $selectedOperations = @($manifest.Selection.SelectedOperations | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($selectedOperations.Count -eq 0 -or @($selectedOperations | Sort-Object -Unique).Count -ne $selectedOperations.Count) {
        throw 'The durable recovery manifest has no valid, unique selected-operation list.'
    }
    if (-not $firewallSelected -and @($selectedOperations | Where-Object { $_ -in @('Configure Firewall', 'Add Firewall Ports', 'Mitigate ZeroLogon') }).Count -gt 0) {
        throw 'The durable operation selection includes firewall changes even though the manifest records -SkipFirewall.'
    }
    if ($OperationName -notin $selectedOperations -or $OperationName -notin (Get-LocalGpoEpicMutationDefinitions).Keys) {
        throw "Operation '$OperationName' is not authorized by the durable selected-operation list."
    }
    if (-not $firewallSelected -and $OperationName -in @('Configure Firewall', 'Add Firewall Ports', 'Mitigate ZeroLogon')) {
        throw "Operation '$OperationName' is not authorized because firewall changes were suppressed for this session."
    }

    $currentIdentity = Get-LocalGpoMachineIdentity
    foreach ($identityProperty in @('ComputerName', 'Domain', 'PartOfDomain', 'DomainRole', 'MachineGuid', 'OSCaption', 'OSVersion', 'OSBuildNumber', 'Architecture')) {
        $expectedValue = [string]$manifest.MachineIdentity.$identityProperty
        $currentValue = [string]$currentIdentity.$identityProperty
        if (-not [string]::Equals($expectedValue, $currentValue, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The durable recovery manifest belongs to a different machine identity ('$identityProperty' mismatch)."
        }
    }

    if ($null -eq $manifest.Ownership -or [string]$manifest.Ownership.SchemaVersion -ne '2.0.0' -or
        [string]$manifest.Ownership.Status -ne 'Active' -or [string]::IsNullOrWhiteSpace([string]$manifest.Ownership.SessionId)) {
        throw 'The durable recovery manifest has no active, versioned ownership session.'
    }
    $sessionId = [guid]::Empty
    if (-not [guid]::TryParse([string]$manifest.Ownership.SessionId, [ref]$sessionId) -or
        [string]$manifest.Ownership.JournalRelativePath -ne 'ownership-journal.jsonl') {
        throw 'The durable recovery manifest has an invalid ownership session identifier or journal path.'
    }
    $journalPath = Get-LocalGpoOwnershipJournalPath -Manifest $manifest
    if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf)) {
        throw 'The durable ownership journal is missing; no mutation is authorized.'
    }
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    foreach ($pendingOperation in @($journalState.Pending)) {
        if ([string]$pendingOperation.Intent.OperationId -ne $AllowPendingOperationId) {
            throw "Ownership operation '$($pendingOperation.Intent.OperationName)' has an unresolved durable intent; its result is uncertain and no further mutation is authorized."
        }
    }
    if (@($journalState.PendingMutations).Count -gt 0) {
        throw "Concrete mutation '$($journalState.PendingMutations[0].Intent.Entry.EntryId)' has an unresolved durable intent; its result is uncertain and no further mutation is authorized."
    }

    return $manifest
}

function Get-LocalGpoManifestInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)][string]$Name)

    $artifact = @($Manifest.Artifacts | Where-Object Name -eq $Name)
    if ($artifact.Count -ne 1 -or $artifact[0].Status -ne 'Captured' -or [string]::IsNullOrWhiteSpace([string]$artifact[0].RelativePath)) {
        throw "The durable recovery manifest has no captured '$Name' artifact."
    }
    return Read-LocalGpoInventoryJson -Path (Join-Path $Manifest.BackupPath $artifact[0].RelativePath) -Description $Name
}

function Assert-LocalGpoChannelPriorState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][ValidateSet('RDP', 'WinRM')][string]$Channel,
        [switch]$RequireMembership
    )

    $services = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'ServiceInventory'
    $serviceName = if ($Channel -eq 'RDP') { 'TermService' } else { 'WinRM' }
    $service = @($services.Services | Where-Object Name -eq $serviceName)
    if ($service.Count -ne 1 -or $service[0].Status -notin @('Captured', 'Absent')) {
        throw "The $Channel channel mutation is prohibited because the prior $serviceName service state was not captured or confirmed absent."
    }

    if ($Channel -eq 'WinRM') {
        $listeners = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'WinRMListenerInventory'
        if ($listeners.Status -notin @('Captured', 'Absent')) {
            throw "The WinRM channel mutation is prohibited because listener discovery is $($listeners.Status). Capture an adequate listener inventory before retrying."
        }
    }

    if ($RequireMembership) {
        $memberships = Get-LocalGpoManifestInventory -Manifest $Manifest -Name 'MembershipInventory'
        $groupSid = if ($Channel -eq 'RDP') { 'S-1-5-32-555' } else { 'S-1-5-32-580' }
        $group = @($memberships.Groups | Where-Object SID -eq $groupSid)
        if ($group.Count -ne 1 -or $group[0].Status -notin @('Captured', 'Absent')) {
            throw "The $Channel membership mutation is prohibited because group discovery is unavailable. Capture adequate membership state before retrying."
        }
    }
}

function Assert-LocalGpoOperationPriorState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)][string]$OperationName)

    $channelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $Manifest.Selection.ChannelSelections
    switch ($OperationName) {
        'Remove RDP Users' {
            if ($channelSelections.RDP -ne 'TeardownSelected') {
                throw "Remove RDP Users is not authorized while the RDP channel selection is '$($channelSelections.RDP)'."
            }
            break
        }
        'Remove Remote Management' {
            if ($channelSelections.RDP -eq 'Unresolved' -or $channelSelections.WinRM -eq 'Unresolved') {
                throw 'Remote-management operation cannot start until the RDP and WinRM decisions are resolved at their original steps.'
            }
            break
        }
    }
}

function Resolve-LocalGpoOwnershipChannelSelection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('RDP', 'WinRM')][string]$Channel,
        [Parameter(Mandatory = $true)][ValidateSet('Preserved', 'TeardownSelected')][string]$Selection,
        [object]$State = $null
    )

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'No active durable ownership session exists.' }
    $manifestPath = [string]$script:LocalGpoOwnershipSession.ManifestPath
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $script:LocalGpoOwnershipSession.SelectedOperations[0]
    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
    $current = [string]$selections.$Channel
    if ($current -eq $Selection) { return }
    if ($current -ne 'Unresolved') {
        throw "The durable $Channel selection is '$current' and cannot be changed to '$Selection' during the current session."
    }

    Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
        Event = 'ChannelSelectionResolved'
        Channel = $Channel
        FromSelection = $current
        ToSelection = $Selection
    })
    if ($State) {
        Write-Status "Resolved $Channel channel selection to $Selection" -LogOnly -State $State
    }
    $manifest.Selection.ChannelSelections.$Channel = $Selection
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $script:LocalGpoOwnershipSession.ChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
    $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $script:LocalGpoOwnershipSession.SelectedOperations[0]
}

function Get-LocalGpoOperationChannelSelections {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$OperationName, [hashtable]$OperationOptions = @{})

    $selections = @{ RDP = 'Unresolved'; WinRM = 'Unresolved' }
    if ($OperationName -eq 'Remove RDP Users') {
        $selections.RDP = 'TeardownSelected'
    } elseif ($OperationName -eq 'Remove Remote Management') {
        $selections.RDP = if ([bool]$OperationOptions.SkipRDP) { 'Preserved' } else { 'TeardownSelected' }
        $selections.WinRM = if ([bool]$OperationOptions.SkipWinRM -or [bool]$OperationOptions.PreserveManagementPort) { 'Preserved' } else { 'TeardownSelected' }
    }
    return $selections
}

function Start-LocalGpoOwnershipSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]]$SelectedOperations,
        [string]$BackupPath,
        $ChannelSelections = @{},
        [switch]$SkipFirewall,
        $Preflight,
        [object]$State = $null
    )

    if ($SelectedOperations.Count -eq 0) { throw 'An ownership session requires at least one selected mutation operation.' }
    $unknownOperations = @($SelectedOperations | Where-Object { $_ -notin (Get-LocalGpoEpicMutationDefinitions).Keys })
    if ($unknownOperations.Count -gt 0) { throw "Unsupported ownership operation(s): $($unknownOperations -join ', ')." }

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $stateRunId = [string]$State.RunId
    if ([string]::IsNullOrWhiteSpace($stateRunId)) {
        throw 'An ownership session requires a resolved run state with a RunId.'
    }

    if ($null -ne $script:LocalGpoOwnershipSession) {
        $activeRunId = [string]$script:LocalGpoOwnershipSession.RunId
        $activeRunState = $script:LocalGpoOwnershipSession.RunState
        if ($null -eq $activeRunState -or -not [object]::ReferenceEquals($activeRunState, $State) -or
            [string]::IsNullOrWhiteSpace($activeRunId) -or
            -not [string]::Equals($activeRunId, $stateRunId, [StringComparison]::Ordinal)) {
            throw "An active durable ownership session belongs to a different run state; authorization cannot be reused across invocations (active '$activeRunId', requested '$stateRunId')."
        }
        foreach ($operationName in $SelectedOperations) {
            if ($operationName -notin $script:LocalGpoOwnershipSession.SelectedOperations) {
                throw "Nested operation '$operationName' was not selected when the durable ownership session was prepared."
            }
        }
        $script:LocalGpoOwnershipSession.Depth++
        return [pscustomobject]@{ Session = $script:LocalGpoOwnershipSession; Token = [guid]::NewGuid().ToString('N'); IsRoot = $false }
    }

    $resolvedChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $ChannelSelections
    if ($null -eq $Preflight) {
        $Preflight = Assert-LocalGpoOperationEntry -SkipFirewall:$SkipFirewall -BackupOnly
    }
    if ([string]::IsNullOrWhiteSpace([string]$Preflight.LGPOPath)) {
        throw 'LGPO.exe was not resolved; the ownership session cannot create validated backups.'
    }
    if ([string]::IsNullOrWhiteSpace($BackupPath)) { $BackupPath = Get-LocalGpoBackupRunPath -State $State }
    $selected = @($SelectedOperations | Sort-Object -Unique)
    $preparation = Prepare-LocalGpoBackup -LGPOPath ([string]$Preflight.LGPOPath) -BackupPath $BackupPath -SelectedOperations $selected -ChannelSelections @{ RDP = $resolvedChannelSelections.RDP; WinRM = $resolvedChannelSelections.WinRM } -SkipFirewall:$SkipFirewall
    if ($preparation.Status -ne 'Ready') {
        throw 'Backup preparation returned without a durable Ready manifest; no hardening changes are authorized.'
    }

    $manifestPath = [string]$preparation.ManifestPath
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $ownershipMetadata = [pscustomobject]@{
        SchemaVersion = '2.0.0'
        SessionId = [guid]::NewGuid().ToString('N')
        Status = 'Active'
        StartedAtUtc = [DateTime]::UtcNow.ToString('o')
        ClosedAtUtc = $null
        JournalRelativePath = 'ownership-journal.jsonl'
    }
    $manifest | Add-Member -MemberType NoteProperty -Name Ownership -Value $ownershipMetadata -Force
    $ownershipHistory = New-LocalGpoOwnershipHistoryDocument -Manifest $manifest -ManifestPath $manifestPath
    $manifest | Add-Member -MemberType NoteProperty -Name OwnershipHistory -Value $ownershipHistory -Force
    $journalPath = Get-LocalGpoOwnershipJournalPath -Manifest $manifest
    $startRecord = [pscustomobject]@{
        Event = 'SessionStarted'
        SessionId = [string]$manifest.Ownership.SessionId
        SelectedOperations = @($selected)
        FirewallChangesSelected = [bool]$manifest.Selection.FirewallChangesSelected
        ChannelSelections = $manifest.Selection.ChannelSelections
    }
    Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record $startRecord
    Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $manifestPath
    $validatedOwnershipHistory = Get-LocalGpoValidatedOwnershipHistory -ManifestPath $manifestPath

    $session = [pscustomobject]@{
        ManifestPath = $manifestPath
        BackupPath = [string]$manifest.BackupPath
        LGPOPath = [string]$Preflight.LGPOPath
        SessionId = [string]$manifest.Ownership.SessionId
        RunId = $stateRunId
        RunState = $State
        SelectedOperations = @($selected)
        Depth = 1
        FirewallChangesSelected = [bool]$manifest.Selection.FirewallChangesSelected
        ChannelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
        OwnershipHistoryStatus = [string]$validatedOwnershipHistory.Status
        OwnershipHistoryDiagnostics = @($validatedOwnershipHistory.Diagnostics)
        OwnershipHistoryEffects = @($validatedOwnershipHistory.Effects)
        Faulted = $false
    }
    $script:LocalGpoOwnershipSession = $session
    try {
        $null = Assert-LocalGpoDurableOwnershipSession -ManifestPath $manifestPath -OperationName $selected[0]
    } catch {
        $session.Faulted = $true
        $script:LocalGpoOwnershipSession = $null
        throw
    }
    if ([string]$validatedOwnershipHistory.Status -in @('Incomplete', 'Ambiguous')) {
        $diagnosticCodes = @($validatedOwnershipHistory.Diagnostics | ForEach-Object { [string]$_.Code } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
        $diagnosticSample = @($validatedOwnershipHistory.Diagnostics | Select-Object -First 2 | ForEach-Object { [string]$_.Message } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ' '
        $diagnosticSummary = '{0} finding(s); codes: {1}' -f @($validatedOwnershipHistory.Diagnostics).Count, ($diagnosticCodes -join ', ')
        if (-not [string]::IsNullOrWhiteSpace($diagnosticSample)) { $diagnosticSummary += '. ' + $diagnosticSample }
        Write-Status -Level Warning -State $State -Message ("Predecessor ownership history is {0} ({1}); only validated effects are linked." -f $validatedOwnershipHistory.Status, $diagnosticSummary)
    }
    return [pscustomobject]@{ Session = $session; Token = [guid]::NewGuid().ToString('N'); IsRoot = $true }
}

function Enter-LocalGpoOwnershipOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [hashtable]$OperationOptions = @{},
        [object]$State = $null
    )

    $firewallOperations = @('Configure Firewall', 'Add Firewall Ports', 'Mitigate ZeroLogon', 'Remove Remote Management')
    $requestedChannelSelections = Get-LocalGpoOperationChannelSelections -OperationName $OperationName -OperationOptions $OperationOptions
    if ($null -ne $script:LocalGpoOwnershipSession) {
        if ($OperationName -notin $script:LocalGpoOwnershipSession.SelectedOperations) {
            throw "Nested operation '$OperationName' was not selected when the durable ownership session was prepared."
        }
        $ownershipToken = Start-LocalGpoOwnershipSession -SelectedOperations @($OperationName) -State $State
        try {
            foreach ($channel in @('RDP', 'WinRM')) {
                if ($requestedChannelSelections[$channel] -ne 'Unresolved') {
                    Resolve-LocalGpoOwnershipChannelSelection -Channel $channel -Selection $requestedChannelSelections[$channel] -State $State
                }
            }
            Assert-LocalGpoSelectedOperationPrerequisites -OperationName $OperationName -OperationOptions $OperationOptions | Out-Null
            $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $ownershipToken.Session.ManifestPath -OperationName $OperationName
            Assert-LocalGpoOperationPriorState -Manifest $manifest -OperationName $OperationName
            return $ownershipToken
        } catch {
            Exit-LocalGpoOwnershipSession -SessionToken $ownershipToken -State $State
            throw
        }
    }

    $skipFirewallInventory = $OperationName -notin $firewallOperations
    if ([bool]$OperationOptions.SkipFirewallRules -or [bool]$OperationOptions.SkipFirewall) {
        $skipFirewallInventory = $true
    }
    $preflight = Assert-LocalGpoOperationEntry `
        -OperationName $OperationName `
        -OperationOptions $OperationOptions `
        -SkipFirewall:$skipFirewallInventory
    $ownershipToken = Start-LocalGpoOwnershipSession `
        -SelectedOperations @($OperationName) `
        -ChannelSelections $requestedChannelSelections `
        -SkipFirewall:$skipFirewallInventory `
        -Preflight $preflight `
        -State $State
    try {
        $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $ownershipToken.Session.ManifestPath -OperationName $OperationName
        Assert-LocalGpoOperationPriorState -Manifest $manifest -OperationName $OperationName
        return $ownershipToken
    } catch {
        Exit-LocalGpoOwnershipSession -SessionToken $ownershipToken -State $State
        throw
    }
}

function Exit-LocalGpoOwnershipSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$SessionToken,
        [object]$State = $null
    )

    $session = $SessionToken.Session
    if ($null -eq $session -or $null -eq $script:LocalGpoOwnershipSession -or
        -not [string]::Equals([string]$session.SessionId, [string]$script:LocalGpoOwnershipSession.SessionId, [StringComparison]::Ordinal)) {
        return
    }
    if ($null -ne $session.RunState) {
        # Session ownership is tied to this exact invocation state. Cleanup
        # diagnostics must follow that state even if a stale caller supplied a
        # different one or omitted it.
        $State = $session.RunState
    } elseif (-not $State) {
        $State = Resolve-HardeningState -State $null
    }
    $script:LocalGpoOwnershipSession.Depth--
    if ($script:LocalGpoOwnershipSession.Depth -gt 0) { return }

    try {
        $manifest = Get-Content -LiteralPath $session.ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
        foreach ($pendingMutation in @($journalState.PendingMutations)) {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'MutationUncertain'
                MutationSchemaVersion = [string]$pendingMutation.Intent.MutationSchemaVersion
                MutationId = [string]$pendingMutation.Intent.MutationId
                OperationId = [string]$pendingMutation.Intent.OperationId
                OperationName = [string]$pendingMutation.Intent.OperationName
                StepLabel = [string]$pendingMutation.Intent.StepLabel
                EntryId = [string]$pendingMutation.Intent.Entry.EntryId
                Outcome = 'SessionClosedWithUnresolvedMutation'
                ObservationStatus = 'Unknown'
                ObservedState = $null
                Error = 'The process ended without a durable mutation outcome.'
            })
        }
        foreach ($pendingSnapshotAction in @($journalState.PendingSnapshotActions)) {
            $snapshotIntent = $pendingSnapshotAction.Intent
            $unknownOutcomes = New-Object 'System.Collections.Generic.List[object]'
            foreach ($volume in @($snapshotIntent.IntendedState.Volumes)) {
                $unknownOutcomes.Add([pscustomobject]@{
                    VolumeIdentity = [string]$volume.VolumeIdentity
                    Volume = [string]$volume.Volume
                    Status = if ([bool]$volume.CreationRequested) { 'Unknown' } else { 'Skipped' }
                    SnapshotId = $null
                    ReturnValue = $null
                    Error = if ([bool]$volume.CreationRequested) { 'The per-volume result was not durably recorded before the session closed.' } else { $null }
                })
            }
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'SnapshotActionUncertain'
                SnapshotActionSchemaVersion = [string]$snapshotIntent.SnapshotActionSchemaVersion
                SnapshotActionId = [string]$snapshotIntent.SnapshotActionId
                OperationId = [string]$snapshotIntent.OperationId
                OperationName = [string]$snapshotIntent.OperationName
                StepLabel = [string]$snapshotIntent.StepLabel
                ActionStatus = 'Uncertain'
                Outcome = 'SessionClosedWithUnresolvedSnapshotAction'
                Outcomes = $unknownOutcomes.ToArray()
            })
        }
        foreach ($pending in @($journalState.Pending)) {
            Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                Event = 'Uncertain'
                OperationId = [string]$pending.Intent.OperationId
                OperationName = [string]$pending.Intent.OperationName
                StepLabel = [string]$pending.Intent.StepLabel
                Outcome = 'SessionClosedWithUnresolvedIntent'
                Error = 'The operation ended without a durable completion or failure record.'
            })
        }
        $manifest.Ownership.Status = if ($journalState.Pending.Count -gt 0 -or $journalState.PendingMutations.Count -gt 0 -or $session.Faulted) { 'Uncertain' } else { 'Closed' }
        $manifest.Ownership.ClosedAtUtc = [DateTime]::UtcNow.ToString('o')
        Save-LocalGpoBackupManifest -Manifest $manifest -ManifestPath $session.ManifestPath
    } catch {
        $session.Faulted = $true
        try { Write-Status -Level Error "Could not close durable Local-GPO ownership session: $($_.Exception.Message)" -State $State } catch { }
    } finally {
        $script:LocalGpoOwnershipSession = $null
    }
}

function Start-LocalGpoOwnershipIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [string]$StepLabel,
        [hashtable]$OperationOptions = @{}
    )

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'No active durable ownership session exists.' }
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath -OperationName $OperationName
    Assert-LocalGpoOperationPriorState -Manifest $manifest -OperationName $OperationName
    $operationId = [guid]::NewGuid().ToString('N')
    $resolvedOperationOptions = @{}
    foreach ($key in $OperationOptions.Keys) { $resolvedOperationOptions[[string]$key] = $OperationOptions[$key] }
    $networkProtocolStage = $null
    $networkProtocolStageArtifactName = $null
    if ($OperationName -eq 'Disable Unused Network Protocols') {
        $networkProtocolStage = Get-LocalGpoNetworkProtocolInventory
        Assert-LocalGpoNetworkProtocolInventoryContent -Inventory $networkProtocolStage
        $networkProtocolStageArtifactName = Write-LocalGpoNetworkProtocolStageInventory -OperationId $operationId -Inventory $networkProtocolStage
        $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath -OperationName $OperationName
        $networkProtocolStage = Get-LocalGpoValidatedNetworkProtocolStageInventory -Manifest $manifest -OperationId $operationId
    }
    $firewallCleanupStageArtifactName = $null
    if ($OperationName -eq 'Remove Remote Management') {
        $resolvedOperationOptions.FirewallCleanupTargets = @()
        $resolvedOperationOptions.FirewallCleanupStageArtifactName = ''
        $channelSelections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
        $sshSelection = if ([bool]$resolvedOperationOptions.SkipSSH) { 'Preserved' } else { 'TeardownSelected' }
        $firewallAllowed = [bool]$manifest.Selection.FirewallChangesSelected -and
            -not [bool]$resolvedOperationOptions.SkipFirewallRules -and -not [bool]$resolvedOperationOptions.SkipFirewall
        $anyChannelSelected = $channelSelections.RDP -eq 'TeardownSelected' -or
            $channelSelections.WinRM -eq 'TeardownSelected' -or $sshSelection -eq 'TeardownSelected'
        if ($firewallAllowed -and $anyChannelSelected) {
            $sshdService = Get-LocalGpoDirectServiceObservation -ServiceName 'sshd'
            $stageSelections = [pscustomobject]@{
                RDP = [string]$channelSelections.RDP
                WinRM = [string]$channelSelections.WinRM
                SSH = $sshSelection
            }
            $firewallCleanupStageArtifactName = Write-LocalGpoFirewallCleanupStageInventory `
                -OperationId $operationId -ChannelSelections $stageSelections -SshdService $sshdService
            $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath -OperationName $OperationName
            $stageArtifact = @($manifest.Artifacts | Where-Object { [string]$_.Name -ceq $firewallCleanupStageArtifactName })
            if ($stageArtifact.Count -ne 1) { throw 'The durable remote firewall cleanup stage inventory was not recorded before operation intent.' }
            $stagePath = Join-Path ([string]$manifest.BackupPath) ([string]$stageArtifact[0].RelativePath)
            $stageInventory = Read-LocalGpoInventoryJson -Path $stagePath -Description 'remote firewall cleanup stage inventory'
            $resolvedOperationOptions.FirewallCleanupTargets = @($stageInventory.CleanupTargets)
            $resolvedOperationOptions.FirewallCleanupStageArtifactName = $firewallCleanupStageArtifactName
            $null = Get-LocalGpoValidatedFirewallCleanupStageInventory -Manifest $manifest `
                -ArtifactName $firewallCleanupStageArtifactName -OperationId $operationId -OperationOptions $resolvedOperationOptions
        }
    }
    $inventoryArtifacts = @($manifest.Artifacts | Where-Object {
        $_.Kind -eq 'Inventory' -and $_.Status -eq 'Captured' -and $_.Required -and
        $_.Name -in @('PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory', 'StoredServicePolicyInventory', 'MembershipInventory', 'WinRMListenerInventory', 'OptionalFeatureInventory', 'FirewallRulesInventory', 'NetworkProtocolInventory')
    } | ForEach-Object {
        [pscustomobject]@{ Name = [string]$_.Name; RelativePath = [string]$_.RelativePath; SHA256 = [string]$_.SHA256 }
    })
    if ($null -ne $networkProtocolStageArtifactName) {
        $stageArtifact = @($manifest.Artifacts | Where-Object Name -ceq $networkProtocolStageArtifactName)
        if ($stageArtifact.Count -ne 1 -or $stageArtifact[0].Status -ne 'Captured' -or [string]::IsNullOrWhiteSpace([string]$stageArtifact[0].SHA256)) {
            throw 'The durable network-protocol stage inventory was not recorded before operation intent.'
        }
        $inventoryArtifacts += [pscustomobject]@{ Name = [string]$stageArtifact[0].Name; RelativePath = [string]$stageArtifact[0].RelativePath; SHA256 = [string]$stageArtifact[0].SHA256 }
    }
    if ($null -ne $firewallCleanupStageArtifactName) {
        $stageArtifact = @($manifest.Artifacts | Where-Object Name -ceq $firewallCleanupStageArtifactName)
        if ($stageArtifact.Count -ne 1 -or $stageArtifact[0].Status -ne 'Captured' -or [string]::IsNullOrWhiteSpace([string]$stageArtifact[0].SHA256)) {
            throw 'The durable remote firewall cleanup stage inventory was not recorded before operation intent.'
        }
        $inventoryArtifacts += [pscustomobject]@{ Name = [string]$stageArtifact[0].Name; RelativePath = [string]$stageArtifact[0].RelativePath; SHA256 = [string]$stageArtifact[0].SHA256 }
    }
    if ($inventoryArtifacts.Count -lt 6) {
        throw 'The durable recovery manifest does not contain the complete prior-state inventory required for an operation intent.'
    }
    $priorState = [pscustomobject]@{ Status = 'Captured'; Artifacts = $inventoryArtifacts }
    $definitionParameters = @{
        OperationName = $OperationName
        Manifest = $manifest
        OperationOptions = $resolvedOperationOptions
    }
    if ($null -ne $networkProtocolStage) { $definitionParameters.NetworkProtocolStageInventory = $networkProtocolStage }
    $ownedEntries = @(Get-LocalGpoOperationOwnedEntries @definitionParameters)
    $mutationDefinitions = @(Get-LocalGpoOperationMutationDefinitions @definitionParameters | ForEach-Object {
        [pscustomobject]@{
            SchemaVersion = [string]$_.SchemaVersion
            EntryId = [string]$_.EntryId
            Identity = [string]$_.Identity
            Type = [string]$_.Type
            Store = [string]$_.Store
            ResourceName = [string]$_.ResourceName
            ResourceInstanceId = [string]$_.ResourceInstanceId
            Channel = [string]$_.Channel
            FirewallControlled = [bool]$_.FirewallControlled
            DirectMutation = [bool]$_.DirectMutation
        }
    })
    Assert-LocalGpoMutationJournalValueSafe -Value $resolvedOperationOptions -Path 'OperationOptions'
    Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
        Event = 'Intent'
        OperationId = $operationId
        OperationName = $OperationName
        StepLabel = $StepLabel
        PriorState = $priorState
        OwnedEntries = $ownedEntries
        MutationDefinitions = $mutationDefinitions
        OperationOptions = $resolvedOperationOptions
        Outcome = $null
        Error = $null
    })
    return [pscustomobject]@{ OperationId = $operationId; OperationName = $OperationName; StepLabel = $StepLabel; PriorState = $priorState; MutationDefinitions = $mutationDefinitions; OperationOptions = $resolvedOperationOptions }
}

function Complete-LocalGpoOwnershipIntent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Intent,
        [Parameter(Mandatory = $true)][ValidateSet('Completed', 'Failed', 'Uncertain')][string]$Status,
        [string]$Outcome,
        [string]$ErrorMessage
    )

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'The ownership session ended before the operation outcome was recorded.' }
    $manifest = Get-Content -LiteralPath $script:LocalGpoOwnershipSession.ManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    if (-not $journalState.Operations.ContainsKey([string]$Intent.OperationId) -or $null -ne $journalState.Operations[[string]$Intent.OperationId].Terminal) {
        throw "Ownership intent '$($Intent.OperationId)' is not open and cannot receive a terminal record."
    }
    $openMutations = @($journalState.PendingMutations | Where-Object { [string]$_.Intent.OperationId -eq [string]$Intent.OperationId })
    if ($openMutations.Count -gt 0) {
        throw "Operation '$($Intent.OperationName)' cannot complete while concrete mutation '$($openMutations[0].Intent.Entry.EntryId)' has no durable outcome."
    }
    $openSnapshotActions = @($journalState.PendingSnapshotActions | Where-Object { [string]$_.Intent.OperationId -eq [string]$Intent.OperationId })
    if ($openSnapshotActions.Count -gt 0) {
        throw "Operation '$($Intent.OperationName)' cannot complete while VSS snapshot action '$($openSnapshotActions[0].Intent.SnapshotActionId)' has no durable outcome."
    }
    Write-LocalGpoOwnershipJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
        Event = $Status
        OperationId = [string]$Intent.OperationId
        OperationName = [string]$Intent.OperationName
        StepLabel = [string]$Intent.StepLabel
        Outcome = $Outcome
        Error = $ErrorMessage
    })
}
