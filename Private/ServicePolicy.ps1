#Requires -Version 5.1

# Windows PowerShell 5.1 does not load System.ServiceProcess until a real ServiceController is
# created, so [System.ServiceProcess.ServiceControllerStatus] and [System.ServiceProcess.TimeoutException]
# (used here and in RemoteManagement.ps1) fail with 'Unable to find type' when Get-Service is mocked or
# has not run yet. Load it eagerly; on non-Windows hosts the assembly does not exist and is not needed.
if ($env:OS -eq 'Windows_NT') {
    try { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop }
    catch { Write-Warning "Could not load System.ServiceProcess: $($_.Exception.Message)" }
}

$script:LocalGpoManagedServicePolicyNames = @('RemoteRegistry', 'WinRM', 'sshd')
$script:LocalGpoStoredServicePolicyNames = @('RemoteRegistry', 'WinRM', 'sshd', 'TermService')

function ConvertFrom-LocalGpoServiceSecurityDescriptorResult {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][int]$ExitCode, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Output)

    if ($ExitCode -ne 0) {
        return [pscustomobject]@{ Status = 'Unavailable'; SDDL = $null; Reason = "sc.exe sdshow returned exit code $ExitCode." }
    }
    $candidate = @([regex]::Split($Output, "\r?\n") | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -match '^(?i:(?:O|G|D|S):)' })
    if ($candidate.Count -ne 1 -or $candidate[0] -match '[\r\n\x00"]' -or $candidate[0] -notmatch '^(?i:(?:O|G|D|S):)') {
        return [pscustomobject]@{ Status = 'Unavailable'; SDDL = $null; Reason = 'sc.exe sdshow did not return one valid service SDDL record.' }
    }
    return [pscustomobject]@{ Status = 'Captured'; SDDL = [string]$candidate[0]; Reason = $null }
}

function Get-LocalGpoServiceSecurityDescriptor {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'WinRM', 'sshd')][string]$ServiceName)

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        return [pscustomobject]@{ Status = 'Unavailable'; SDDL = $null; Reason = 'Service security descriptors are available only on Windows.' }
    }
    try {
        $result = Invoke-LocalGpoBackupNativeCommand -ExecutablePath 'sc.exe' -ArgumentList @('sdshow', $ServiceName)
        return ConvertFrom-LocalGpoServiceSecurityDescriptorResult -ExitCode ([int]$result.ExitCode) -Output ([string]$result.Output)
    } catch {
        return [pscustomobject]@{ Status = 'Unavailable'; SDDL = $null; Reason = $_.Exception.Message }
    }
}

function Test-LocalGpoServiceSecurityDescriptor {
    [CmdletBinding()]
    param([AllowNull()][string]$SDDL)
    return (-not [string]::IsNullOrWhiteSpace($SDDL) -and $SDDL -notmatch '[\r\n\x00"]' -and $SDDL -match '^(?i:(?:O|G|D|S):)')
}

function New-LocalGpoMinimalSecurityTemplateText {
    [CmdletBinding()]
    param()
    return '[Version]' + [Environment]::NewLine + 'signature="$CHICAGO$"' + [Environment]::NewLine +
        'Revision=1' + [Environment]::NewLine + '[Service General Setting]' + [Environment]::NewLine
}

function Get-LocalGpoSecurityTemplateLineRecords {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    $records = New-Object 'System.Collections.Generic.List[object]'
    foreach ($match in [regex]::Matches($Text, '(?s)(.*?)(\r\n|\n|\r|$)')) {
        if ($match.Length -eq 0) { continue }
        $line = [string]$match.Groups[1].Value
        $terminator = [string]$match.Groups[2].Value
        if ($line.Length -eq 0 -and $terminator.Length -eq 0) { continue }
        $records.Add([pscustomobject]@{ Text = $line; Terminator = $terminator })
    }
    return $records.ToArray()
}

function ConvertFrom-LocalGpoSecurityTemplateServicePolicy {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    $definitions = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    $inServiceSection = $false
    foreach ($record in (Get-LocalGpoSecurityTemplateLineRecords -Text $Text)) {
        $line = [string]$record.Text
        if ($line -match '^\s*\[(?<Section>[^\]]+)\]\s*(?:;.*)?$') {
            $inServiceSection = [string]::Equals($Matches.Section.Trim(), 'Service General Setting', [StringComparison]::OrdinalIgnoreCase)
            continue
        }
        if (-not $inServiceSection -or [string]::IsNullOrWhiteSpace($line) -or $line -match '^\s*;') { continue }

        $firstComma = $line.IndexOf(',')
        if ($firstComma -le 0) { throw "Security template has a malformed service definition: '$line'." }
        $secondComma = $line.IndexOf(',', $firstComma + 1)
        $serviceName = $line.Substring(0, $firstComma).Trim().Trim('"')
        $startupToken = if ($secondComma -lt 0) { $line.Substring($firstComma + 1).Trim() } else { $line.Substring($firstComma + 1, $secondComma - $firstComma - 1).Trim() }
        if ($serviceName -notmatch '^[A-Za-z0-9_.-]{1,256}$') { throw "Security template has an invalid service name in '$line'." }
        $startupValue = 0
        if (-not [int]::TryParse($startupToken, [ref]$startupValue) -or $startupValue -lt 0 -or $startupValue -gt 4) {
            throw "Security template has an unsupported startup value '$startupToken' for service '$serviceName'."
        }
        $securityDescriptor = $null
        if ($secondComma -ge 0) {
            $descriptorToken = $line.Substring($secondComma + 1).Trim()
            if ($descriptorToken.StartsWith('"') -and $descriptorToken.EndsWith('"') -and $descriptorToken.Length -ge 2) {
                $descriptorToken = $descriptorToken.Substring(1, $descriptorToken.Length - 2)
            }
            if (-not [string]::IsNullOrWhiteSpace($descriptorToken)) {
                if ($descriptorToken -match '[\r\n\x00"]' -or $descriptorToken -notmatch '^(?i:(?:O|G|D|S):)') {
                    throw "Security template has an invalid service security descriptor for '$serviceName': '$descriptorToken'."
                }
                $securityDescriptor = $descriptorToken
            }
        }
        $identity = $serviceName.ToUpperInvariant()
        if ($seen.ContainsKey($identity)) { throw "Security template contains more than one Services definition for '$serviceName'." }
        $seen[$identity] = $true
        $definitions.Add([pscustomobject]@{
            Identity = 'SystemServicePolicy:' + $serviceName
            ServiceName = $serviceName
            Present = $true
            StartupValue = [int]$startupValue
            StartupType = ConvertTo-LocalGpoServiceStartupType -StartupValue $startupValue
            SecurityDescriptor = $securityDescriptor
            RawLine = $line
            Status = 'Captured'
        })
    }
    return $definitions.ToArray()
}

function ConvertTo-LocalGpoServiceStartupValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('Boot', 'System', 'Automatic', 'Manual', 'Disabled')][string]$StartupType)
    switch ($StartupType) {
        'Boot' { return 0 }
        'System' { return 1 }
        'Automatic' { return 2 }
        'Manual' { return 3 }
        'Disabled' { return 4 }
    }
}

function ConvertTo-LocalGpoServiceStartupType {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateRange(0, 4)][int]$StartupValue)
    switch ($StartupValue) {
        0 { return 'Boot' }
        1 { return 'System' }
        2 { return 'Automatic' }
        3 { return 'Manual' }
        4 { return 'Disabled' }
    }
}

function Get-LocalGpoSecurityTemplateFileEncoding {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254 -and $bytes[2] -eq 0 -and $bytes[3] -eq 0) {
        return [pscustomobject]@{ Encoding = New-Object System.Text.UTF32Encoding($false, $true); Name = 'UTF32LE' }
    }
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0 -and $bytes[1] -eq 0 -and $bytes[2] -eq 254 -and $bytes[3] -eq 255) {
        return [pscustomobject]@{ Encoding = New-Object System.Text.UTF32Encoding($true, $true); Name = 'UTF32BE' }
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) {
        return [pscustomobject]@{ Encoding = New-Object System.Text.UnicodeEncoding($false, $true); Name = 'UTF16LE' }
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255) {
        return [pscustomobject]@{ Encoding = New-Object System.Text.UnicodeEncoding($true, $true); Name = 'UTF16BE' }
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {
        return [pscustomobject]@{ Encoding = New-Object System.Text.UTF8Encoding($true); Name = 'UTF8BOM' }
    }
    # Security templates produced by secedit/LGPO are Unicode when no BOM is
    # present. Keep that Windows format rather than the host's locale default.
    return [pscustomobject]@{ Encoding = New-Object System.Text.UnicodeEncoding($false, $false); Name = 'UTF16LE' }
}

function Read-LocalGpoSecurityTemplateFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Security template was not found: '$Path'." }
    $encodingInfo = Get-LocalGpoSecurityTemplateFileEncoding -Path $Path
    return [pscustomobject]@{
        Path = [IO.Path]::GetFullPath($Path)
        Text = [IO.File]::ReadAllText($Path, $encodingInfo.Encoding)
        Encoding = $encodingInfo.Encoding
        EncodingName = $encodingInfo.Name
    }
}

function Get-LocalGpoStoredServicePolicyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$LGPOBackupPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$LGPOFileArtifacts
    )

    $matchingFiles = @(Get-ChildItem -LiteralPath $LGPOBackupPath -Filter 'GptTmpl.inf' -File -Recurse -ErrorAction Stop | Where-Object {
        $_.FullName -match '(?i)[\\/]Machine[\\/]Microsoft[\\/]Windows NT[\\/]SecEdit[\\/]GptTmpl\.inf$'
    })
    if ($matchingFiles.Count -gt 1) { throw "LGPO backup contains more than one machine GptTmpl.inf security template under '$LGPOBackupPath'." }
    $sourceArtifactName = $null
    $sourceHash = $null
    $sourceRelativePath = $null
    $definitions = @()
    if ($matchingFiles.Count -eq 1) {
        $sourcePath = [IO.Path]::GetFullPath($matchingFiles[0].FullName)
        $relative = Get-LocalGpoRelativePath -Root $LGPOBackupPath -Path $sourcePath
        $sourceRelativePath = [string]$relative
        $relativeFromLGPO = ([string]$relative).Replace('\', '/')
        $sourceArtifact = @($LGPOFileArtifacts | Where-Object {
            $artifactRelative = ([string]$_.RelativePath).Replace('\', '/')
            $artifactRelative -match ('(?i)(?:^|/)'+[regex]::Escape($relativeFromLGPO)+'$')
        })
        if ($sourceArtifact.Count -ne 1 -or [string]$sourceArtifact[0].Status -ne 'Captured' -or [string]::IsNullOrWhiteSpace([string]$sourceArtifact[0].SHA256)) {
            throw "The local security template '$sourcePath' has no hash-validated LGPO backup artifact."
        }
        $sourceArtifactName = [string]$sourceArtifact[0].Name
        $sourceRelativePath = [string]$sourceArtifact[0].RelativePath
        $sourceHash = [string]$sourceArtifact[0].SHA256
        $document = Read-LocalGpoSecurityTemplateFile -Path $sourcePath
        $definitions = @(ConvertFrom-LocalGpoSecurityTemplateServicePolicy -Text $document.Text)
    }

    $selectedDefinitions = New-Object 'System.Collections.Generic.List[object]'
    foreach ($serviceName in $script:LocalGpoStoredServicePolicyNames) {
        $serviceMatches = @($definitions | Where-Object { [string]::Equals([string]$_.ServiceName, $serviceName, [StringComparison]::OrdinalIgnoreCase) })
        if ($serviceMatches.Count -gt 1) { throw "Stored System Services policy contains duplicate definitions for '$serviceName'." }
        if ($serviceMatches.Count -eq 1) {
            $definition = $serviceMatches[0]
            $selectedDefinitions.Add([pscustomobject]@{
                Identity = 'SystemServicePolicy:' + $serviceName
                ServiceName = $serviceName
                Present = $true
                StartupValue = [int]$definition.StartupValue
                StartupType = [string]$definition.StartupType
                SecurityDescriptor = $definition.SecurityDescriptor
                RawLine = [string]$definition.RawLine
                Status = 'Captured'
            })
        } else {
            $selectedDefinitions.Add([pscustomobject]@{
                Identity = 'SystemServicePolicy:' + $serviceName
                ServiceName = $serviceName
                Present = $false
                StartupValue = $null
                StartupType = $null
                SecurityDescriptor = $null
                RawLine = $null
                Status = 'Absent'
            })
        }
    }
    return [pscustomobject]@{
        SchemaVersion = '1.0.0'
        Status = 'Captured'
        SourceStatus = if ($matchingFiles.Count -eq 1) { 'Captured' } else { 'Absent' }
        SourceArtifactName = $sourceArtifactName
        SourceRelativePath = $sourceRelativePath
        SourceSHA256 = $sourceHash
        Definitions = $selectedDefinitions.ToArray()
    }
}

function Assert-LocalGpoStoredServicePolicyInventoryContent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Inventory, [Parameter(Mandatory = $true)]$Manifest)

    if ([string]$Inventory.SchemaVersion -ne '1.0.0' -or [string]$Inventory.Status -ne 'Captured' -or
        [string]$Inventory.SourceStatus -notin @('Captured', 'Absent')) {
        throw 'The durable stored service-policy inventory has an unsupported schema or status.'
    }
    $names = @($script:LocalGpoStoredServicePolicyNames)
    $records = @($Inventory.Definitions)
    if ($records.Count -ne $names.Count) { throw 'The stored service-policy inventory does not contain the exact package service set.' }
    foreach ($serviceName in $names) {
        $serviceMatches = @($records | Where-Object { [string]::Equals([string]$_.ServiceName, $serviceName, [StringComparison]::OrdinalIgnoreCase) })
        if ($serviceMatches.Count -ne 1 -or [string]$serviceMatches[0].Identity -cne ('SystemServicePolicy:' + $serviceName) -or
            [string]$serviceMatches[0].Status -notin @('Captured', 'Absent') -or [bool]$serviceMatches[0].Present -ne ([string]$serviceMatches[0].Status -eq 'Captured')) {
            throw "Stored service-policy identity '$serviceName' is missing, duplicated, or inconsistent."
        }
        if ([string]$serviceMatches[0].Status -eq 'Captured') {
            if ($null -eq $serviceMatches[0].StartupValue -or [int]$serviceMatches[0].StartupValue -lt 0 -or [int]$serviceMatches[0].StartupValue -gt 4 -or
                [string]$serviceMatches[0].StartupType -cne (ConvertTo-LocalGpoServiceStartupType -StartupValue ([int]$serviceMatches[0].StartupValue)) -or
                [string]::IsNullOrWhiteSpace([string]$serviceMatches[0].RawLine)) {
                throw "Stored service-policy definition '$serviceName' has invalid startup or source-line data."
            }
        } elseif ($null -ne $serviceMatches[0].StartupValue -or $null -ne $serviceMatches[0].StartupType -or
            $null -ne $serviceMatches[0].SecurityDescriptor -or $null -ne $serviceMatches[0].RawLine) {
            throw "Absent stored service-policy definition '$serviceName' contains fabricated prior data."
        }
    }
    if ([string]$Inventory.SourceStatus -eq 'Captured') {
        if ([string]::IsNullOrWhiteSpace([string]$Inventory.SourceArtifactName) -or
            [string]::IsNullOrWhiteSpace([string]$Inventory.SourceRelativePath) -or
            [string]$Inventory.SourceSHA256 -notmatch '^[0-9A-Fa-f]{64}$') {
            throw 'Captured stored service-policy inventory has no source template artifact identity/hash.'
        }
        $source = @($Manifest.Artifacts | Where-Object { [string]$_.Name -ceq [string]$Inventory.SourceArtifactName })
        if ($source.Count -ne 1 -or [string]$source[0].Status -ne 'Captured' -or
            [string]$source[0].SHA256 -cne [string]$Inventory.SourceSHA256 -or
            [string]$source[0].RelativePath -cne ([string]$Inventory.SourceRelativePath)) {
            throw 'Stored service-policy inventory source does not match a hash-validated LGPO backup artifact.'
        }
    } elseif (-not [string]::IsNullOrWhiteSpace([string]$Inventory.SourceArtifactName) -or
        -not [string]::IsNullOrWhiteSpace([string]$Inventory.SourceRelativePath) -or
        -not [string]::IsNullOrWhiteSpace([string]$Inventory.SourceSHA256) -or
        @($records | Where-Object Status -eq 'Captured').Count -gt 0) {
        throw 'Absent source security template contains fabricated stored service-policy definitions.'
    }
}

function Assert-LocalGpoServicePolicyDefinitionIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ServiceName, [Parameter(Mandatory = $true)]$Definition)
    if ($ServiceName -notin $script:LocalGpoManagedServicePolicyNames -or
        [string]$Definition.ServiceName -cne $ServiceName -or
        [string]$Definition.Identity -cne ('SystemServicePolicy:' + $ServiceName)) {
        throw "Service-policy definition does not match the package-owned stored identity for '$ServiceName'."
    }
}

function Get-LocalGpoServicePolicyDefinitionFromText {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$ServiceName)
    $serviceMatches = @(ConvertFrom-LocalGpoSecurityTemplateServicePolicy -Text $Text | Where-Object { [string]::Equals([string]$_.ServiceName, $ServiceName, [StringComparison]::OrdinalIgnoreCase) })
    if ($serviceMatches.Count -gt 1) { throw "Security template contains duplicate service definitions for '$ServiceName'." }
    if ($serviceMatches.Count -eq 0) {
        return [pscustomobject]@{ Identity = 'SystemServicePolicy:' + $ServiceName; ServiceName = $ServiceName; Present = $false; StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent' }
    }
    return $serviceMatches[0]
}

function Set-LocalGpoServiceTemplateLineStartup {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Line, [Parameter(Mandatory = $true)][ValidateRange(0, 4)][int]$StartupValue)
    $firstComma = $Line.IndexOf(',')
    if ($firstComma -lt 0) { throw "Security template has a malformed service definition: '$Line'." }
    $secondComma = $Line.IndexOf(',', $firstComma + 1)
    $startupEnd = if ($secondComma -lt 0) { $Line.Length } else { $secondComma }
    $startupField = $Line.Substring($firstComma + 1, $startupEnd - $firstComma - 1)
    if ($startupField -notmatch '^(?<Leading>\s*)\d+(?<Trailing>\s*)$') { throw "Security template has a malformed startup field in '$Line'." }
    return $Line.Substring(0, $firstComma + 1) + $Matches.Leading + [string]$StartupValue + $Matches.Trailing + $Line.Substring($startupEnd)
}

function Set-LocalGpoServiceTemplateLineDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Line,
        [Parameter(Mandatory = $true)][ValidateRange(0, 4)][int]$StartupValue,
        [Parameter(Mandatory = $true)][string]$SecurityDescriptor
    )
    if (-not (Test-LocalGpoServiceSecurityDescriptor -SDDL $SecurityDescriptor)) {
        throw 'A valid current service security descriptor is required for a System Services policy definition.'
    }
    $updated = Set-LocalGpoServiceTemplateLineStartup -Line $Line -StartupValue $StartupValue
    $firstComma = $updated.IndexOf(',')
    $secondComma = $updated.IndexOf(',', $firstComma + 1)
    $startupEnd = if ($secondComma -lt 0) { $updated.Length } else { $secondComma }
    return $updated.Substring(0, $startupEnd) + ',"' + $SecurityDescriptor + '"'
}

function Set-LocalGpoSecurityTemplateServiceDefinitions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$ServiceStartupChanges,
        [Parameter(Mandatory = $true)][string[]]$InstalledServiceNames,
        [System.Collections.IDictionary]$SecurityDescriptors = @{}
    )

    $changes = @{}
    $skippedAbsent = New-Object 'System.Collections.Generic.List[string]'
    foreach ($descriptorName in $SecurityDescriptors.Keys) {
        if ([string]$descriptorName -notin $script:LocalGpoManagedServicePolicyNames) {
            throw "Service security descriptor for '$descriptorName' is outside the package-managed service set."
        }
    }
    foreach ($requestedName in $ServiceStartupChanges.Keys) {
        $name = [string]$requestedName
        if ($name -notin $script:LocalGpoManagedServicePolicyNames) {
            throw "Service startup policy for '$name' is outside the package-managed service set; TermService startup must remain unchanged."
        }
        if (@($InstalledServiceNames | Where-Object { [string]::Equals([string]$_, $name, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
            $skippedAbsent.Add($name)
            continue
        }
        $change = $ServiceStartupChanges[$requestedName]
        $startupType = if ($change -is [string]) { [string]$change } else { [string]$change.StartupType }
        if ($startupType -cne 'Disabled') {
            throw "Service startup policy for '$name' has a fixed forward value of Disabled."
        }
        $startupValue = ConvertTo-LocalGpoServiceStartupValue -StartupType $startupType
        $changes[$name] = [pscustomobject]@{ StartupType = $startupType; StartupValue = $startupValue }
    }

    $lineRecords = New-Object 'System.Collections.Generic.List[object]'
    foreach ($lineRecord in (Get-LocalGpoSecurityTemplateLineRecords -Text $Text)) { $lineRecords.Add($lineRecord) }
    $definitions = @(ConvertFrom-LocalGpoSecurityTemplateServicePolicy -Text $Text)
    $allChanges = New-Object 'System.Collections.Generic.List[object]'
    $changedSet = @{}
    $inside = $false
    for ($index = 0; $index -lt $lineRecords.Count; $index++) {
        $line = [string]$lineRecords[$index].Text
        if ($line -match '^\s*\[(?<Section>[^\]]+)\]\s*(?:;.*)?$' -and [string]::Equals($Matches.Section.Trim(), 'Service General Setting', [StringComparison]::OrdinalIgnoreCase)) {
            $inside = $true
        } elseif ($line -match '^\s*\[') {
            $inside = $false
        }
        if (-not $inside -or $line -match '^\s*(?:;|\[)|^\s*$') { continue }
        $firstComma = $line.IndexOf(',')
        if ($firstComma -lt 0) { continue }
        $existingName = $line.Substring(0, $firstComma).Trim().Trim('"')
        if (-not $changes.ContainsKey($existingName)) { continue }
        $change = $changes[$existingName]
        $descriptorKey = @($SecurityDescriptors.Keys | Where-Object { [string]::Equals([string]$_, [string]$existingName, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
        if ($descriptorKey.Count -ne 1 -or -not (Test-LocalGpoServiceSecurityDescriptor -SDDL ([string]$SecurityDescriptors[$descriptorKey[0]]))) {
            throw "No valid current service security descriptor was supplied for installed service '$existingName'; refusing to import a startup policy that might alter its descriptor."
        }
        $updatedLine = Set-LocalGpoServiceTemplateLineDefinition -Line $line -StartupValue ([int]$change.StartupValue) -SecurityDescriptor ([string]$SecurityDescriptors[$descriptorKey[0]])
        $lineRecords[$index].Text = $updatedLine
        $changedSet[$existingName.ToUpperInvariant()] = $true
        $allChanges.Add((Get-LocalGpoServicePolicyDefinitionFromText -Text ('[Service General Setting]' + [Environment]::NewLine + $updatedLine) -ServiceName $existingName))
    }

    $missing = @($changes.Keys | Where-Object { -not $changedSet.ContainsKey(([string]$_).ToUpperInvariant()) })
    if ($missing.Count -gt 0) {
        $lineEnding = [Environment]::NewLine
        $firstTerminator = @($lineRecords | Where-Object { -not [string]::IsNullOrEmpty([string]$_.Terminator) } | Select-Object -First 1)
        if ($firstTerminator.Count -eq 1) { $lineEnding = [string]$firstTerminator[0].Terminator }
        $sectionStart = -1
        $insertAt = -1
        $inside = $false
        for ($index = 0; $index -lt $lineRecords.Count; $index++) {
            $line = [string]$lineRecords[$index].Text
            if ($line -match '^\s*\[(?<Section>[^\]]+)\]\s*(?:;.*)?$') {
                if ([string]::Equals($Matches.Section.Trim(), 'Service General Setting', [StringComparison]::OrdinalIgnoreCase)) {
                    $inside = $true; $sectionStart = $index; $insertAt = $lineRecords.Count
                } elseif ($inside) { $insertAt = $index; break }
                else { $inside = $false }
            }
        }
        if ($sectionStart -lt 0) {
            if ($lineRecords.Count -gt 0 -and [string]::IsNullOrEmpty([string]$lineRecords[$lineRecords.Count - 1].Terminator)) {
                $lineRecords[$lineRecords.Count - 1].Terminator = $lineEnding
            }
            if ($lineRecords.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$lineRecords[$lineRecords.Count - 1].Text)) {
                $lineRecords.Add([pscustomobject]@{ Text = ''; Terminator = $lineEnding })
            }
            $lineRecords.Add([pscustomobject]@{ Text = '[Service General Setting]'; Terminator = $lineEnding })
            $insertAt = $lineRecords.Count
        }
        foreach ($name in $missing) {
            $descriptorKey = @($SecurityDescriptors.Keys | Where-Object { [string]::Equals([string]$_, [string]$name, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
            if ($descriptorKey.Count -ne 1 -or -not (Test-LocalGpoServiceSecurityDescriptor -SDDL ([string]$SecurityDescriptors[$descriptorKey[0]]))) {
                throw "No valid current service security descriptor was supplied for installed service '$name'; refusing to import a startup policy that might alter its descriptor."
            }
            $descriptor = [string]$SecurityDescriptors[$descriptorKey[0]]
            $change = $changes[$name]
            $serviceLine = '{0},{1},"{2}"' -f $name, [int]$change.StartupValue, $descriptor
            $newRecord = [pscustomobject]@{ Text = $serviceLine; Terminator = $lineEnding }
            $lineRecords.Insert($insertAt, $newRecord)
            $insertAt++
            $changedSet[$name.ToUpperInvariant()] = $true
            $allChanges.Add((Get-LocalGpoServicePolicyDefinitionFromText -Text ('[Service General Setting]' + $lineEnding + $serviceLine) -ServiceName $name))
        }
    }
    $resultText = [string]::Join('', @($lineRecords | ForEach-Object { [string]$_.Text + [string]$_.Terminator }))
    return [pscustomobject]@{
        Text = $resultText
        Definitions = $allChanges.ToArray()
        SkippedAbsentServices = $skippedAbsent.ToArray()
    }
}

function New-LocalGpoServicePolicyImportText {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object[]]$Definitions)
    if ($Definitions.Count -eq 0) { throw 'A System Services policy import must select at least one installed service.' }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('[Version]'); $lines.Add('signature="$CHICAGO$"'); $lines.Add('Revision=1'); $lines.Add('[Service General Setting]')
    $seen = @{}
    foreach ($definition in $Definitions) {
        $name = [string]$definition.ServiceName
        if ($name -notin $script:LocalGpoManagedServicePolicyNames -or [bool]$definition.Present -ne $true -or
            [int]$definition.StartupValue -ne 4) {
            throw "System Services import contains an unselected or invalid startup definition for '$name'."
        }
        $identity = $name.ToUpperInvariant()
        if ($seen.ContainsKey($identity)) { throw "System Services import repeats service '$name'." }
        $seen[$identity] = $true
        $line = [string]$definition.RawLine
        if ([string]::IsNullOrWhiteSpace($line)) { throw "System Services import has no template row for '$name'." }
        $parsed = Get-LocalGpoServicePolicyDefinitionFromText -Text ('[Service General Setting]' + [Environment]::NewLine + $line) -ServiceName $name
        if ([int]$parsed.StartupValue -ne [int]$definition.StartupValue) { throw "System Services import row does not match selected startup value for '$name'." }
        $lines.Add($line)
    }
    return [string]::Join([Environment]::NewLine, $lines.ToArray()) + [Environment]::NewLine
}

function Write-LocalGpoSecurityTemplateFile {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [System.Text.Encoding]$Encoding)
    if ($null -eq $Encoding) { $Encoding = New-Object System.Text.UnicodeEncoding($false, $true) }
    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null }
    $temporary = Join-Path $directory ('.' + [IO.Path]::GetFileName($Path) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temporary, $Text, $Encoding)
        Sync-LocalGpoBackupFile -Path $temporary
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $backup = Join-Path $directory ('.' + [IO.Path]::GetFileName($Path) + '.' + [guid]::NewGuid().ToString('N') + '.bak')
            try {
                [IO.File]::Replace($temporary, $Path, $backup)
                Sync-LocalGpoBackupFile -Path $Path
            }
            finally { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }
        } else { Move-Item -LiteralPath $temporary -Destination $Path -ErrorAction Stop }
    } finally { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }
}

function Invoke-LocalGpoServicePolicyImport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TemplatePath,
        [string]$LGPOPath,
        [switch]$UseSecedit,
        [hashtable]$Progress
    )
    if ($null -ne $Progress) { $Progress.ImportStatus = 'Started'; $Progress.ImportExitCode = $null; $Progress.Tool = if ($UseSecedit) { 'secedit' } else { 'LGPO' } }
    if (-not (Test-Path -LiteralPath $TemplatePath -PathType Leaf)) { throw "Selected service security template was not written: '$TemplatePath'." }
    $null = Assert-LocalGpoBackupArtifactContent -Path $TemplatePath -Kind 'SecurityTemplate'
    try {
        if ($UseSecedit) {
            $databasePath = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoServicePolicy-' + [guid]::NewGuid().ToString('N') + '.sdb')
            $result = Invoke-LocalGpoBackupNativeCommand -ExecutablePath 'secedit.exe' -ArgumentList @('/configure', '/db', $databasePath, '/cfg', $TemplatePath, '/areas', 'SERVICES')
            if ($null -ne $Progress) { $Progress.ImportExitCode = [int]$result.ExitCode }
            if ([int]$result.ExitCode -ne 0) { throw "secedit System Services import failed with exit code $($result.ExitCode): $($result.Output)" }
            if ($null -ne $Progress) { $Progress.ImportStatus = 'Succeeded' }
            return [pscustomobject]@{ Tool = 'secedit'; ExitCode = [int]$result.ExitCode; Output = [string]$result.Output }
        }
        $resolvedLGPO = Install-LGPO -LGPOPath $LGPOPath
        $result = Invoke-LGPONativeCommand -ExecutablePath $resolvedLGPO -ArgumentList @('/s', $TemplatePath)
        if ($null -ne $Progress) { $Progress.ImportExitCode = [int]$result.ExitCode }
        if ([int]$result.ExitCode -ne 0) { throw "LGPO System Services import failed with exit code $($result.ExitCode): $($result.Output)" }
        if ($null -ne $Progress) { $Progress.ImportStatus = 'Succeeded' }
        return [pscustomobject]@{ Tool = 'LGPO'; ExitCode = [int]$result.ExitCode; Output = [string]$result.Output }
    } catch {
        if ($null -ne $Progress -and [string]$Progress.ImportStatus -eq 'Started') { $Progress.ImportStatus = 'Failed' }
        throw
    }
}

function Set-LocalGpoServiceStartupPolicy {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$SourceTemplatePath,
        [Parameter(Mandatory = $true)][string]$OutputTemplatePath,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$ServiceStartupChanges,
        [Parameter(Mandatory = $true)][string[]]$InstalledServiceNames,
        [System.Collections.IDictionary]$SecurityDescriptors = @{},
        [string]$LGPOPath,
        [switch]$UseSecedit,
        [switch]$NoStoredTemplate,
        [hashtable]$Progress
    )
    if ($NoStoredTemplate) {
        if (-not [string]::IsNullOrWhiteSpace($SourceTemplatePath)) { throw 'A no-stored-template import cannot also specify SourceTemplatePath.' }
        $sourceText = New-LocalGpoMinimalSecurityTemplateText
    } else {
        if ([string]::IsNullOrWhiteSpace($SourceTemplatePath)) { throw 'SourceTemplatePath is required unless -NoStoredTemplate is selected.' }
        $document = Read-LocalGpoSecurityTemplateFile -Path $SourceTemplatePath
        $sourceText = [string]$document.Text
    }
    $selected = Set-LocalGpoSecurityTemplateServiceDefinitions -Text $sourceText -ServiceStartupChanges $ServiceStartupChanges `
        -InstalledServiceNames $InstalledServiceNames -SecurityDescriptors $SecurityDescriptors
    if (@($selected.Definitions).Count -eq 0) {
        return [pscustomobject]@{ Status = 'NoInstalledServices'; Definitions = @(); SkippedAbsentServices = @($selected.SkippedAbsentServices); Import = $null }
    }
    $importText = New-LocalGpoServicePolicyImportText -Definitions $selected.Definitions
    Write-LocalGpoSecurityTemplateFile -Path $OutputTemplatePath -Text $importText
    $import = Invoke-LocalGpoServicePolicyImport -TemplatePath $OutputTemplatePath -LGPOPath $LGPOPath -UseSecedit:$UseSecedit -Progress $Progress
    return [pscustomobject]@{ Status = 'Applied'; Definitions = @($selected.Definitions); SkippedAbsentServices = @($selected.SkippedAbsentServices); Import = $import; TemplateText = $importText }
}

function Get-LocalGpoMachineServiceSecurityTemplatePath {
    [CmdletBinding()]
    param()
    if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; machine System Services policy cannot be observed.' }
    return Join-Path $env:windir 'System32/GroupPolicy/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
}

function Get-LocalGpoCurrentServicePolicyDefinition {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'WinRM', 'sshd')][string]$ServiceName)
    $path = Get-LocalGpoMachineServiceSecurityTemplatePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return [pscustomobject]@{ Identity = 'SystemServicePolicy:' + $ServiceName; ServiceName = $ServiceName; Present = $false; StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent' }
    }
    return Get-LocalGpoServicePolicyDefinitionFromText -Text (Read-LocalGpoSecurityTemplateFile -Path $path).Text -ServiceName $ServiceName
}

function Invoke-LocalGpoServiceStartupPolicyMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'WinRM', 'sshd')][string]$ServiceName,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$SourceTemplatePath,
        [switch]$NoStoredTemplate,
        [Parameter(Mandatory = $true)][string]$CurrentSecurityDescriptor,
        [Parameter(Mandatory = $true)][string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )
    if (-not (Test-LocalGpoServiceSecurityDescriptor -SDDL $CurrentSecurityDescriptor)) {
        throw "The current security descriptor for '$ServiceName' is invalid; refusing to change its service startup policy."
    }
    if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; machine System Services policy cannot be imported.' }
    $gptIniPath = Join-Path $env:windir 'System32/GroupPolicy/gpt.ini'
    $localTemplatePath = Get-LocalGpoMachineServiceSecurityTemplatePath
    $getMachinePolicyVersionCommand = (Get-Command -Name Get-LocalGpoMachinePolicyVersion -CommandType Function -ErrorAction Stop).ScriptBlock
    $updateMachinePolicyVersionCommand = (Get-Command -Name Update-LocalGpoMachinePolicyVersion -CommandType Function -ErrorAction Stop).ScriptBlock
    $setServiceStartupPolicyCommand = (Get-Command -Name Set-LocalGpoServiceStartupPolicy -CommandType Function -ErrorAction Stop).ScriptBlock
    $boundedPolicyRefreshCommand = (Get-Command -Name Invoke-LocalGpoBoundedPolicyRefresh -CommandType Function -ErrorAction Stop).ScriptBlock
    $readCurrentServiceSecurityDescriptorCommand = (Get-Command -Name Get-LocalGpoServiceSecurityDescriptor -CommandType Function -ErrorAction Stop).ScriptBlock
    $testServiceSecurityDescriptorCommand = (Get-Command -Name Test-LocalGpoServiceSecurityDescriptor -CommandType Function -ErrorAction Stop).ScriptBlock
    $currentServicePolicyDefinitionCommand = (Get-Command -Name Get-LocalGpoCurrentServicePolicyDefinition -CommandType Function -ErrorAction Stop).ScriptBlock
    $progress = @{
        Tool = 'LGPO'
        ImportStatus = 'NotStarted'
        ImportExitCode = $null
        RefreshStatus = 'NotStarted'
        RefreshExitCode = $null
    }
    $temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoServicePolicy-' + [guid]::NewGuid().ToString('N'))
    $outputTemplatePath = Join-Path $temporaryRoot 'selected-services.inf'
    $mutation = {
        $liveDescriptor = & $readCurrentServiceSecurityDescriptorCommand -ServiceName $ServiceName
        if ($null -eq $liveDescriptor -or [string]$liveDescriptor.Status -ne 'Captured' -or
            -not (& $testServiceSecurityDescriptorCommand -SDDL ([string]$liveDescriptor.SDDL))) {
            throw "The current security descriptor for '$ServiceName' is unavailable at import time; refusing to change its startup policy."
        }
        if (-not [string]::Equals([string]$liveDescriptor.SDDL, $CurrentSecurityDescriptor, [StringComparison]::Ordinal)) {
            throw "The current security descriptor for '$ServiceName' changed after backup capture; refusing to overwrite the newer descriptor."
        }
        $priorVersion = & $getMachinePolicyVersionCommand -GPTPath $gptIniPath
        try {
            $sourceParameters = @{
                OutputTemplatePath = $outputTemplatePath
                ServiceStartupChanges = @{ $ServiceName = 'Disabled' }
                InstalledServiceNames = @($ServiceName)
                SecurityDescriptors = @{ $ServiceName = $CurrentSecurityDescriptor }
                LGPOPath = $LGPOPath
                Progress = $progress
            }
            if ($NoStoredTemplate) { $sourceParameters.NoStoredTemplate = $true }
            else { $sourceParameters.SourceTemplatePath = $SourceTemplatePath }
            $result = & $setServiceStartupPolicyCommand @sourceParameters
            if ([string]$result.Status -ne 'Applied' -or @($result.Definitions).Count -ne 1) {
                throw "Service startup policy for '$ServiceName' did not produce exactly one installed-service definition."
            }
            $null = & $updateMachinePolicyVersionCommand -GPTPath $gptIniPath -PriorVersion $priorVersion
            $progress.RefreshStatus = 'Started'
            try {
                $refresh = & $boundedPolicyRefreshCommand -TimeoutSeconds $RefreshTimeoutSeconds
                $progress.RefreshStatus = 'Succeeded'
                $progress.RefreshExitCode = [int]$refresh.ExitCode
            } catch {
                $progress.RefreshStatus = 'Failed'
                throw
            }
        } finally {
            Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $observe = {
        return [pscustomobject]@{
            Definition = & $currentServicePolicyDefinitionCommand -ServiceName $ServiceName
            Import = [pscustomobject]@{
                Tool = [string]$progress.Tool
                Status = [string]$progress.ImportStatus
                ExitCode = $progress.ImportExitCode
                RefreshStatus = [string]$progress.RefreshStatus
                RefreshExitCode = $progress.RefreshExitCode
            }
        }
    }
    $intended = [pscustomobject]@{ ServiceName = $ServiceName; StartupType = 'Disabled'; StartupValue = 4 }
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationContext.OperationName `
        -EntryId ('ServicePolicy.' + $ServiceName) -IntendedState $intended -Mutation $mutation -Observe $observe
}

function Assert-LocalGpoServicePolicyPriorDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$StoredPolicyInventory,
        [Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'WinRM', 'sshd')][string]$ServiceName
    )

    $baseline = @($StoredPolicyInventory.Definitions | Where-Object { [string]$_.ServiceName -ceq $ServiceName })
    if ($baseline.Count -ne 1) { throw "The stored service-policy baseline for '$ServiceName' is missing or duplicated." }
    $current = Get-LocalGpoCurrentServicePolicyDefinition -ServiceName $ServiceName
    if (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $baseline[0]) { return }

    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $Manifest -AllowPending
    foreach ($mutationState in @($journalState.Mutations.Values)) {
        $intent = $mutationState.Intent
        $terminal = $mutationState.Terminal
        if ($null -eq $intent -or $null -eq $terminal -or
            [string]$intent.Entry.EntryId -cne ('ServicePolicy.' + $ServiceName) -or
            [string]$intent.IntendedState.ServiceName -cne $ServiceName -or
            [string]$intent.IntendedState.StartupType -cne 'Disabled' -or
            [int]$intent.IntendedState.StartupValue -ne 4 -or
            [string]$terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed') -or
            $null -eq $terminal.ObservedState -or $null -eq $terminal.ObservedState.Definition) {
            continue
        }
        if (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $terminal.ObservedState.Definition) { return }
    }

    throw "Stored System Services policy for '$ServiceName' changed after backup and does not match an earlier journaled package-owned policy result."
}

function Invoke-LocalGpoServiceStartupPolicyAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][ValidateSet('RemoteRegistry', 'WinRM', 'sshd')][string]$ServiceName,
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$ServiceInventory,
        [Parameter(Mandatory = $true)]$StoredPolicyInventory
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $serviceRecords = @($ServiceInventory.Services | Where-Object { [string]::Equals([string]$_.Name, $ServiceName, [StringComparison]::OrdinalIgnoreCase) })
    if ($serviceRecords.Count -ne 1 -or [string]$serviceRecords[0].Status -notin @('Captured', 'Absent')) {
        throw "The prior $ServiceName service state is not durably captured; its startup policy cannot be applied."
    }
    if ([string]$serviceRecords[0].Status -eq 'Absent') {
        Write-Status -Level Skip -Tag $ServiceName "Service $ServiceName is absent; no startup policy was imported." -State $State
        return
    }
    $descriptor = $serviceRecords[0].SecurityDescriptor
    if ($null -eq $descriptor -or [string]$descriptor.Status -ne 'Captured' -or
        -not (Test-LocalGpoServiceSecurityDescriptor -SDDL ([string]$descriptor.SDDL))) {
        throw "The current security descriptor for installed service '$ServiceName' is unavailable; no startup policy was imported."
    }

    Assert-LocalGpoServicePolicyPriorDefinition -Manifest $Manifest -StoredPolicyInventory $StoredPolicyInventory -ServiceName $ServiceName
    if ([string]$StoredPolicyInventory.SourceStatus -eq 'Captured') {
        $sourceTemplatePath = Join-Path ([string]$Manifest.BackupPath) ([string]$StoredPolicyInventory.SourceRelativePath)
        if (-not (Test-Path -LiteralPath $sourceTemplatePath -PathType Leaf)) {
            throw "The stored source security template for service policy was not found: '$sourceTemplatePath'."
        }
        $noStoredTemplate = $false
    } elseif ([string]$StoredPolicyInventory.SourceStatus -eq 'Absent') {
        $sourceTemplatePath = ''
        $noStoredTemplate = $true
    } else {
        throw "The stored source service template has unsupported status '$($StoredPolicyInventory.SourceStatus)'."
    }

    Write-Status "Applying disabled startup policy to installed service $ServiceName while preserving its current service descriptor..." -State $State
    $lgpoPath = if ($null -ne $State -and $null -ne $State.Context -and $null -ne $State.Context.LGPOPath) {
        [string]$State.Context.LGPOPath
    } elseif ($null -ne $script:LocalGpoOwnershipSession) {
        [string]$script:LocalGpoOwnershipSession.LGPOPath
    } else {
        $null
    }
    $parameters = @{
        OperationContext = $OperationContext
        ServiceName = $ServiceName
        SourceTemplatePath = $sourceTemplatePath
        CurrentSecurityDescriptor = [string]$descriptor.SDDL
        LGPOPath = $lgpoPath
    }
    if ($noStoredTemplate) { $parameters.NoStoredTemplate = $true }
    $null = Invoke-LocalGpoServiceStartupPolicyMutation @parameters
    Write-Status -Level Success "Stored startup policy verified: $ServiceName is Disabled; its current security descriptor was preserved." -State $State
}

function Invoke-LocalGpoRemoteManagementPolicyAction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication', 'WinRM.Policy.AllowAutoConfig',
            'ServicePolicy.RemoteRegistry', 'ServicePolicy.WinRM', 'ServicePolicy.sshd'
        )]
        [string]$ActionName
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ($null -eq $script:LocalGpoOwnershipSession) { throw 'Remote-management policy requires an active durable ownership session.' }
    $manifest = Assert-LocalGpoDurableOwnershipSession -ManifestPath $script:LocalGpoOwnershipSession.ManifestPath -OperationName 'Remove Remote Management'
    $selections = ConvertTo-LocalGpoChannelSelections -ChannelSelections $manifest.Selection.ChannelSelections
    if ($selections.RDP -eq 'Unresolved' -or $selections.WinRM -eq 'Unresolved') {
        throw 'Remote-management policy cannot be applied until the RDP and WinRM decisions are resolved.'
    }
    $operationOptions = @{}
    if ($null -ne $OperationContext.OperationOptions) {
        if ($OperationContext.OperationOptions -is [System.Collections.IDictionary]) {
            foreach ($key in $OperationContext.OperationOptions.Keys) { $operationOptions[[string]$key] = $OperationContext.OperationOptions[$key] }
        } else {
            foreach ($property in $OperationContext.OperationOptions.PSObject.Properties) { $operationOptions[$property.Name] = $property.Value }
        }
    }
    $isRdpAction = $ActionName -like 'RDP.Policy.*'
    $isWinRmAction = $ActionName -eq 'WinRM.Policy.AllowAutoConfig' -or $ActionName -eq 'ServicePolicy.WinRM'
    if ($isRdpAction -and $selections.RDP -ne 'TeardownSelected') {
        Write-Status -Level Skip -Tag RDP 'RDP policy preserved by the selected channel decision.' -State $State
        return
    }
    if ($isWinRmAction -and $selections.WinRM -ne 'TeardownSelected') {
        Write-Status -Level Skip -Tag WinRM 'WinRM policy preserved by the selected channel decision.' -State $State
        return
    }
    if ($ActionName -eq 'ServicePolicy.sshd' -and [bool]$OperationContext.OperationOptions.SkipSSH) {
        Write-Status -Level Skip -Tag SSH 'sshd service startup policy preserved by -SkipSSH.' -State $State
        return
    }

    Assert-LocalGpoRemoteManagementActionPrerequisites -ActionName $ActionName -OperationOptions $operationOptions | Out-Null

    $lgpoPath = if ($null -ne $State -and $null -ne $State.Context -and $null -ne $State.Context.LGPOPath) {
        [string]$State.Context.LGPOPath
    } elseif ($null -ne $script:LocalGpoOwnershipSession) {
        [string]$script:LocalGpoOwnershipSession.LGPOPath
    } else {
        $null
    }
    switch ($ActionName) {
        'RDP.Policy.fDenyTSConnections' {
            Write-Status -Tag RDP 'Applying machine RDP policy: fDenyTSConnections=1...' -State $State
            $null = Invoke-LocalGpoMachineRegistryPolicyMutation -Stage RDP -OperationName $OperationContext.OperationName `
                -EntryId $ActionName -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' `
                -ValueName 'fDenyTSConnections' -Type DWord -Value ([uint32]1) -LGPOPath $lgpoPath
            Write-Status -Level Success -Tag RDP 'Stored RDP policy verified: fDenyTSConnections=1.' -State $State
            break
        }
        'RDP.Policy.UserAuthentication' {
            Write-Status -Tag RDP 'Applying machine RDP policy: UserAuthentication=1...' -State $State
            $null = Invoke-LocalGpoMachineRegistryPolicyMutation -Stage RDP -OperationName $OperationContext.OperationName `
                -EntryId $ActionName -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' `
                -ValueName 'UserAuthentication' -Type DWord -Value ([uint32]1) -LGPOPath $lgpoPath
            Write-Status -Level Success -Tag RDP 'Stored RDP policy verified: UserAuthentication=1.' -State $State
            break
        }
        'WinRM.Policy.AllowAutoConfig' {
            Write-Status -Tag WinRM 'Applying machine WinRM policy: AllowAutoConfig=0...' -State $State
            $null = Invoke-LocalGpoMachineRegistryPolicyMutation -Stage WinRM -OperationName $OperationContext.OperationName `
                -EntryId $ActionName -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' `
                -ValueName 'AllowAutoConfig' -Type DWord -Value ([uint32]0) -LGPOPath $lgpoPath
            Write-Status -Level Success -Tag WinRM 'Stored WinRM policy verified: AllowAutoConfig=0. Address filters were left unchanged.' -State $State
            break
        }
        default {
            $serviceName = switch ($ActionName) {
                'ServicePolicy.RemoteRegistry' { 'RemoteRegistry' }
                'ServicePolicy.WinRM' { 'WinRM' }
                'ServicePolicy.sshd' { 'sshd' }
            }
            $serviceInventory = Get-LocalGpoManifestInventory -Manifest $manifest -Name 'ServiceInventory'
            $storedPolicyInventory = Get-LocalGpoManifestInventory -Manifest $manifest -Name 'StoredServicePolicyInventory'
            Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $storedPolicyInventory -Manifest $manifest
            Invoke-LocalGpoServiceStartupPolicyAction -OperationContext $OperationContext -ServiceName $serviceName `
                -Manifest $manifest -ServiceInventory $serviceInventory -StoredPolicyInventory $storedPolicyInventory
            break
        }
    }
}

function Set-LocalGpoServiceSecurityTemplateDefinitions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][object[]]$PriorDefinitions,
        [Parameter(Mandatory = $true)][object[]]$ExpectedCurrentDefinitions
    )
    $resultText = $Text
    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($prior in $PriorDefinitions) {
        $name = [string]$prior.ServiceName
        Assert-LocalGpoServicePolicyDefinitionIdentity -ServiceName $name -Definition $prior
        $expected = @($ExpectedCurrentDefinitions | Where-Object { [string]::Equals([string]$_.ServiceName, $name, [StringComparison]::OrdinalIgnoreCase) })
        if ($expected.Count -ne 1) { throw "Service-policy recovery has no unique journaled current definition for '$name'." }
        $current = Get-LocalGpoServicePolicyDefinitionFromText -Text $resultText -ServiceName $name
        if (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $prior) {
            $results.Add([pscustomobject]@{ ServiceName = $name; Status = 'AlreadyRestored'; PriorDefinition = $prior })
            continue
        }
        if (-not (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $expected[0])) {
            $results.Add([pscustomobject]@{ ServiceName = $name; Status = 'Conflict'; PriorDefinition = $prior })
            continue
        }
        $resultText = Set-LocalGpoSecurityTemplateServicePolicyRow -Text $resultText -ServiceName $name -PriorDefinition $prior
        $results.Add([pscustomobject]@{ ServiceName = $name; Status = 'Restored'; PriorDefinition = $prior })
    }
    return [pscustomobject]@{ Text = $resultText; Entries = $results.ToArray() }
}

function Test-LocalGpoServicePolicyDefinitionEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)
    if ([string]$Left.ServiceName -ine [string]$Right.ServiceName -or [bool]$Left.Present -ne [bool]$Right.Present) { return $false }
    if (-not [bool]$Left.Present) { return $true }
    return ([int]$Left.StartupValue -eq [int]$Right.StartupValue -and
        [string]::Equals([string]$Left.SecurityDescriptor, [string]$Right.SecurityDescriptor, [StringComparison]::Ordinal) -and
        [string]$Left.RawLine -eq [string]$Right.RawLine)
}

function Set-LocalGpoSecurityTemplateServicePolicyRow {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string]$ServiceName, [Parameter(Mandatory = $true)]$PriorDefinition)
    $lineRecords = New-Object 'System.Collections.Generic.List[object]'
    foreach ($record in (Get-LocalGpoSecurityTemplateLineRecords -Text $Text)) { $lineRecords.Add($record) }
    $matchedLineIndexes = New-Object 'System.Collections.Generic.List[int]'
    $inside = $false
    for ($index = 0; $index -lt $lineRecords.Count; $index++) {
        $line = [string]$lineRecords[$index].Text
        if ($line -match '^\s*\[(?<Section>[^\]]+)\]\s*(?:;.*)?$') {
            $inside = [string]::Equals($Matches.Section.Trim(), 'Service General Setting', [StringComparison]::OrdinalIgnoreCase)
            continue
        }
        if (-not $inside) { continue }
        $comma = $line.IndexOf(',')
        if ($comma -gt 0 -and [string]::Equals($line.Substring(0, $comma).Trim().Trim('"'), $ServiceName, [StringComparison]::OrdinalIgnoreCase)) {
            $matchedLineIndexes.Add($index)
        }
    }
    if ($matchedLineIndexes.Count -gt 1) { throw "Security template contains duplicate service definitions for '$ServiceName'." }
    if ([bool]$PriorDefinition.Present) {
        if ([string]::IsNullOrWhiteSpace([string]$PriorDefinition.RawLine)) { throw "Captured prior service-policy definition for '$ServiceName' has no source row." }
        if ($matchedLineIndexes.Count -eq 1) { $lineRecords[$matchedLineIndexes[0]].Text = [string]$PriorDefinition.RawLine }
        else {
            $newline = [Environment]::NewLine
            $sectionEnd = $lineRecords.Count
            $sectionFound = $false
            $inside = $false
            for ($index = 0; $index -lt $lineRecords.Count; $index++) {
                $line = [string]$lineRecords[$index].Text
                if ($line -match '^\s*\[(?<Section>[^\]]+)\]\s*(?:;.*)?$') {
                    if ([string]::Equals($Matches.Section.Trim(), 'Service General Setting', [StringComparison]::OrdinalIgnoreCase)) { $sectionFound = $true; $inside = $true; $sectionEnd = $lineRecords.Count }
                    elseif ($inside) { $sectionEnd = $index; break }
                }
            }
            if (-not $sectionFound) {
                if ($lineRecords.Count -gt 0 -and [string]::IsNullOrEmpty([string]$lineRecords[$lineRecords.Count - 1].Terminator)) { $lineRecords[$lineRecords.Count - 1].Terminator = $newline }
                $lineRecords.Add([pscustomobject]@{ Text = '[Service General Setting]'; Terminator = $newline })
                $sectionEnd = $lineRecords.Count
            }
            $lineRecords.Insert($sectionEnd, [pscustomobject]@{ Text = [string]$PriorDefinition.RawLine; Terminator = $newline })
        }
    } elseif ($matchedLineIndexes.Count -eq 1) {
        $lineRecords.RemoveAt($matchedLineIndexes[0])
    }
    return [string]::Join('', @($lineRecords | ForEach-Object { [string]$_.Text + [string]$_.Terminator }))
}

function Restore-LocalGpoServicePolicyDefinitions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$MachineGptTmplPath,
        [Parameter(Mandatory = $true)][object[]]$PriorDefinitions,
        [Parameter(Mandatory = $true)][object[]]$ExpectedCurrentDefinitions,
        [Parameter(Mandatory = $true)][string]$GptIniPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60,
        [switch]$DeferPolicyRefresh
    )
    if (-not (Test-Path -LiteralPath $MachineGptTmplPath -PathType Leaf)) { throw "Machine GptTmpl.inf was not found: '$MachineGptTmplPath'." }
    $priorVersion = Get-LocalGpoMachinePolicyVersion -GPTPath $GptIniPath
    $document = Read-LocalGpoSecurityTemplateFile -Path $MachineGptTmplPath
    $restoration = Set-LocalGpoServiceSecurityTemplateDefinitions -Text $document.Text -PriorDefinitions $PriorDefinitions -ExpectedCurrentDefinitions $ExpectedCurrentDefinitions
    if (@($restoration.Entries | Where-Object Status -eq 'Conflict').Count -gt 0) {
        return [pscustomobject]@{ Status = 'Conflict'; Entries = @($restoration.Entries); Error = 'Current stored System Services policy differs from the last journaled state.' }
    }
    if (@($restoration.Entries | Where-Object Status -eq 'Restored').Count -gt 0) {
        Write-LocalGpoSecurityTemplateFile -Path $MachineGptTmplPath -Text $restoration.Text -Encoding $document.Encoding
        $null = Update-LocalGpoMachinePolicyVersion -GPTPath $GptIniPath -PriorVersion $priorVersion
        if ($DeferPolicyRefresh) {
            return [pscustomobject]@{ Status = 'Restored'; Entries = @($restoration.Entries); Refresh = $null; RefreshDeferred = $true }
        }
        $refresh = Invoke-LocalGpoBoundedPolicyRefresh -TimeoutSeconds $RefreshTimeoutSeconds
        return [pscustomobject]@{ Status = 'Restored'; Entries = @($restoration.Entries); Refresh = $refresh }
    }
    return [pscustomobject]@{ Status = 'AlreadyRestored'; Entries = @($restoration.Entries); Refresh = $null; RefreshDeferred = [bool]$DeferPolicyRefresh }
}

function Assert-LocalGpoServicePolicyIntent {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$OperationName, [Parameter(Mandatory = $true)]$Definition, [Parameter(Mandatory = $true)]$IntendedState)
    $entryId = [string]$Definition.EntryId
    $serviceName = switch ($entryId) {
        'ServicePolicy.RemoteRegistry' { 'RemoteRegistry' }
        'ServicePolicy.WinRM' { 'WinRM' }
        'ServicePolicy.sshd' { 'sshd' }
        default { throw "System Services policy entry '$entryId' is not package-owned." }
    }
    if ($OperationName -cne 'Remove Remote Management' -or [string]$Definition.Type -cne 'SystemServicePolicy' -or
        [string]$Definition.Identity -cne ('SystemServicePolicy:' + $serviceName) -or
        [string]$Definition.Store -cne 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' -or
        [string]$IntendedState.ServiceName -cne $serviceName -or [int]$IntendedState.StartupValue -ne 4 -or
        [string]$IntendedState.StartupType -cne 'Disabled') {
        throw "System Services policy intent for '$entryId' does not match the fixed disabled-startup contract."
    }
    $expected = @('ServiceName', 'StartupType', 'StartupValue')
    if ((@($IntendedState.PSObject.Properties | ForEach-Object Name | Sort-Object) -join '|') -cne (@($expected | Sort-Object) -join '|')) {
        throw 'System Services policy intent contains unsupported or secret-bearing fields.'
    }
}

function Get-LocalGpoServicePolicyExpectedSecurityDescriptor {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object[]]$PriorStateReferences, [Parameter(Mandatory = $true)][string]$ServiceName)
    $matches = @($PriorStateReferences | Where-Object {
        [string]$_.SelectorType -eq 'Service' -and [string]$_.ArtifactName -eq 'ServiceInventory' -and
        [string]$_.Match.Name -eq $ServiceName
    })
    if ($matches.Count -ne 1 -or $null -eq $matches[0].StoredService -or
        [string]$matches[0].StoredService.SecurityDescriptor.Status -ne 'Captured') {
        throw "The durable prior-state references contain no captured current security descriptor for '$ServiceName'."
    }
    $descriptor = [string]$matches[0].StoredService.SecurityDescriptor.SDDL
    if (-not (Test-LocalGpoServiceSecurityDescriptor -SDDL $descriptor)) {
        throw "The durable current security descriptor for '$ServiceName' is invalid."
    }
    return $descriptor
}

function Assert-LocalGpoServicePolicyObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Definition,
        [Parameter(Mandatory = $true)]$IntendedState,
        [Parameter(Mandatory = $true)]$ObservedState,
        [AllowNull()][string]$ExpectedSecurityDescriptor,
        [switch]$RequireSuccess
    )
    foreach ($field in @('Definition', 'Import')) {
        if ($null -eq $ObservedState.PSObject.Properties[$field]) { throw "System Services policy observation has no '$field' record." }
    }
    $observedDefinition = $ObservedState.Definition
    Assert-LocalGpoServicePolicyDefinitionIdentity -ServiceName ([string]$IntendedState.ServiceName) -Definition $observedDefinition
    $importSucceeded = [string]$ObservedState.Import.Status -eq 'Succeeded'
    if ([string]$observedDefinition.Status -notin @('Captured', 'Absent')) {
        throw "System Services policy observation for '$($IntendedState.ServiceName)' has an invalid definition status."
    }
    if ([bool]$observedDefinition.Present) {
        if ($null -eq $observedDefinition.StartupValue -or [int]$observedDefinition.StartupValue -lt 0 -or
            [int]$observedDefinition.StartupValue -gt 4 -or
            ($null -ne $observedDefinition.SecurityDescriptor -and
                -not (Test-LocalGpoServiceSecurityDescriptor -SDDL ([string]$observedDefinition.SecurityDescriptor)))) {
            throw "System Services policy observation for '$($IntendedState.ServiceName)' has invalid definition data."
        }
    }
    if ($importSucceeded -and (-not [bool]$observedDefinition.Present -or
        [int]$observedDefinition.StartupValue -ne [int]$IntendedState.StartupValue)) {
        throw "System Services policy observation for '$($IntendedState.ServiceName)' does not show the fixed Disabled startup value."
    }
    if ([string]$ObservedState.Import.Tool -notin @('LGPO', 'secedit') -or
        [string]$ObservedState.Import.Status -notin @('Succeeded', 'Failed', 'NotStarted')) {
        throw "System Services policy observation for '$($IntendedState.ServiceName)' is invalid."
    }
    if ([string]$ObservedState.Import.RefreshStatus -notin @('NotStarted', 'Started', 'Succeeded', 'Failed')) {
        throw "System Services policy observation for '$($IntendedState.ServiceName)' has an invalid refresh status."
    }
    if ($importSucceeded -and -not [string]::IsNullOrWhiteSpace($ExpectedSecurityDescriptor) -and
        -not [string]::Equals([string]$observedDefinition.SecurityDescriptor, $ExpectedSecurityDescriptor, [StringComparison]::Ordinal)) {
        throw "System Services policy '$($IntendedState.ServiceName)' changed its current service security descriptor."
    }
    if ($RequireSuccess -and ([string]$ObservedState.Import.Status -ne 'Succeeded' -or
        [string]$ObservedState.Import.RefreshStatus -ne 'Succeeded')) {
        throw "System Services policy '$($IntendedState.ServiceName)' cannot complete without a successful import and policy refresh."
    }
}

function Get-LocalGpoServiceRecoveryTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect)

    $entry = $Effect.Intent.Entry
    $serviceName = switch ([string]$Effect.Type) {
        'SystemServicePolicy' { [string]$Effect.Intent.IntendedState.ServiceName }
        'WinRMService' { 'WinRM' }
        'DirectServiceConfiguration' {
            switch ([string]$entry.EntryId) {
                'Service.RemoteRegistry' { 'RemoteRegistry' }
                'Service.sshd' { 'sshd' }
                default { throw "Direct service recovery entry '$($entry.EntryId)' is not package-owned." }
            }
        }
        'Service' {
            if ([string]$entry.EntryId -cne 'Service.TermService') { throw "Service recovery entry '$($entry.EntryId)' is not package-owned." }
            'TermService'
        }
        default { throw "Mutation type '$($Effect.Type)' is not an owned service recovery effect." }
    }
    if ($serviceName -notin @('RemoteRegistry', 'WinRM', 'sshd', 'TermService')) {
        throw "Service recovery target '$serviceName' is outside the package-managed service set."
    }
    $expectedType = switch ($serviceName) {
        'TermService' { 'Service' }
        'WinRM' { if ([string]$Effect.Type -eq 'SystemServicePolicy') { 'SystemServicePolicy' } else { 'WinRMService' } }
        { $_ -in @('RemoteRegistry', 'sshd') } { if ([string]$Effect.Type -eq 'SystemServicePolicy') { 'SystemServicePolicy' } else { 'DirectServiceConfiguration' } }
    }
    if ([string]$entry.EntryId -cne $(if ($expectedType -eq 'SystemServicePolicy') { 'ServicePolicy.' + $serviceName } else { 'Service.' + $serviceName }) -or
        [string]$entry.Type -cne [string]$Effect.Type -or
        [string]$entry.Identity -cne $(if ($expectedType -eq 'SystemServicePolicy') { 'SystemServicePolicy:' + $serviceName } else { 'Service:' + $serviceName }) -or
        [string]$entry.Store -cne $(if ($expectedType -eq 'SystemServicePolicy') { 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' } else { 'ServiceControlManager' })) {
        throw "Service recovery entry '$($entry.EntryId)' does not match its package-owned identity."
    }
    return [pscustomobject]@{
        Name = $serviceName
        Identity = 'Service:' + $serviceName
        ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $serviceName
        Type = [string]$Effect.Type
    }
}

function ConvertTo-LocalGpoServiceRecoveryDelayedState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$ServiceRecord, [Parameter(Mandatory = $true)]$Target)

    $configuration = $ServiceRecord.Configuration
    if ($null -eq $configuration) { throw "Service '$($Target.Name)' has no captured startup configuration." }
    $keyPresent = $true
    if ($null -ne $configuration.PSObject.Properties['DelayedAutoStartKeyPresent']) {
        if ($configuration.DelayedAutoStartKeyPresent -isnot [bool]) { throw "Service '$($Target.Name)' has malformed DelayedAutoStart key-presence evidence." }
        $keyPresent = [bool]$configuration.DelayedAutoStartKeyPresent
    }
    $present = $false
    if ($null -ne $configuration.PSObject.Properties['DelayedAutoStartPresent']) {
        if ($configuration.DelayedAutoStartPresent -isnot [bool]) { throw "Service '$($Target.Name)' has malformed DelayedAutoStart value-presence evidence." }
        $present = [bool]$configuration.DelayedAutoStartPresent
    } elseif ($null -ne $configuration.DelayedAutoStart) {
        $present = $true
    }
    $status = if ($null -ne $configuration.PSObject.Properties['DelayedAutoStartStatus']) {
        [string]$configuration.DelayedAutoStartStatus
    } elseif ($present) { 'Captured' } else { 'Absent' }
    $type = if ($null -ne $configuration.PSObject.Properties['DelayedAutoStartType']) {
        $configuration.DelayedAutoStartType
    } elseif ($present) { 'DWord' } else { $null }
    $value = if ($present) { $configuration.DelayedAutoStart } else { $null }
    $state = [pscustomobject]@{
        Path = [string]$Target.ConfigurationPath; Name = 'DelayedAutoStart'; KeyPresent = $keyPresent
        Present = $present; Type = $type; Value = $value; Status = $status
    }
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $state -Target $Target -Description 'Hash-validated service baseline'
    return $state
}

function Get-LocalGpoServiceRecoveryBaseline {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Target)

    $serviceReferences = @($Effect.Intent.PriorStateReferences | Where-Object {
        [string]$_.SelectorType -ceq 'Service' -and [string]$_.ArtifactName -ceq 'ServiceInventory' -and
        [string]$_.Collection -ceq 'Services' -and [string]$_.Match.Name -ceq $Target.Name -and
        $null -ne $_.PSObject.Properties['StoredService'] -and [string]$_.StoredService.Name -ceq $Target.Name
    })
    $expectedCount = if ($Target.Type -eq 'SystemServicePolicy') { 0 } else { 1 }
    if ($Target.Type -eq 'DirectServiceConfiguration') { $expectedCount = 1 }
    if ($Target.Type -eq 'SystemServicePolicy') {
        # The policy effect carries service inventory evidence alongside the
        # stored definition, even though its own phase only restores policy.
        $serviceReferences = @($Effect.Intent.PriorStateReferences | Where-Object {
            [string]$_.SelectorType -ceq 'Service' -and [string]$_.ArtifactName -ceq 'ServiceInventory' -and
            [string]$_.Match.Name -ceq $Target.Name -and $null -ne $_.PSObject.Properties['StoredService']
        })
        $expectedCount = 1
    }
    if ($serviceReferences.Count -ne $expectedCount -or [string]$serviceReferences[0].StateStatus -cne 'Captured' -or
        [string]$serviceReferences[0].StoredService.Status -cne 'Captured' -or
        $null -eq $serviceReferences[0].StoredService.Configuration -or $null -eq $serviceReferences[0].StoredService.Runtime) {
        throw "Service '$($Target.Name)' recovery has no unique hash-validated configuration and runtime baseline."
    }
    $stored = $serviceReferences[0].StoredService
    $startup = [string]$stored.Configuration.StartMode
    $runtime = [string]$stored.Runtime.State
    if ($startup -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled') -or
        $runtime -notin @('Running', 'Stopped', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending')) {
        throw "Service '$($Target.Name)' has unsupported baseline startup or runtime state."
    }
    return [pscustomobject]@{
        Name = $Target.Name; Status = 'Captured'; RuntimeState = $runtime; StartMode = $startup
        DelayedAutoStart = ConvertTo-LocalGpoServiceRecoveryDelayedState -ServiceRecord $stored -Target $Target
        StoredService = $stored
    }
}

function Get-LocalGpoServiceRecoveryStoredPolicyDefinition {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)][string]$ServiceName)

    $references = @($Effect.Intent.PriorStateReferences | Where-Object {
        $null -ne $_.PSObject.Properties['StoredServicePolicyDefinition'] -and
        [string]$_.SelectorType -ceq 'ServicePolicy' -and [string]$_.ArtifactName -ceq 'StoredServicePolicyInventory' -and
        [string]$_.Match.ServiceName -ceq $ServiceName
    })
    if ($references.Count -ne 1) { throw "Service '$ServiceName' recovery has no unique stored System Services policy baseline." }
    $definition = $references[0].StoredServicePolicyDefinition
    Assert-LocalGpoServicePolicyDefinitionIdentity -ServiceName $ServiceName -Definition $definition
    return $definition
}

function ConvertTo-LocalGpoServiceRecoverySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Status,
        [AllowEmptyString()][string]$RuntimeState,
        [AllowEmptyString()][string]$StartMode,
        [Parameter(Mandatory = $true)]$DelayedAutoStart
    )
    if ($Status -notin @('Captured', 'Absent')) { throw "Service '$Name' recovery observation has an invalid status." }
    if ($Status -eq 'Captured' -and ($RuntimeState -notin @('Running', 'Stopped', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
        $StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled'))) {
        throw "Service '$Name' recovery observation has an invalid runtime or startup state."
    }
    if ($Status -eq 'Absent' -and (-not [string]::IsNullOrEmpty($RuntimeState) -or -not [string]::IsNullOrEmpty($StartMode))) {
        throw "Absent service '$Name' recovery observation contains fabricated configuration."
    }
    return [pscustomobject]@{
        Name = $Name; Status = $Status; RuntimeState = $RuntimeState; StartMode = $StartMode
        DelayedAutoStart = $DelayedAutoStart
    }
}

function ConvertTo-LocalGpoServiceRecoveryStartMode {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('Boot', 'System', 'Automatic', 'Manual', 'Disabled')][string]$StartupType)
    if ($StartupType -eq 'Automatic') { return 'Auto' }
    return $StartupType
}

function Get-LocalGpoServiceRecoveryCurrentObservation {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Target)

    $services = @(Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Target.Name) -ErrorAction Stop)
    if ($services.Count -gt 1) { throw "Win32_Service returned duplicate '$($Target.Name)' service records." }
    if ($services.Count -eq 0) {
        $delay = [pscustomobject]@{
            Path = [string]$Target.ConfigurationPath; Name = 'DelayedAutoStart'; KeyPresent = $false
            Present = $false; Type = $null; Value = $null; Status = 'Absent'
        }
        return ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status Absent -RuntimeState '' -StartMode '' -DelayedAutoStart $delay
    }
    $service = $services[0]
    if ([string]$service.Name -cne $Target.Name -or [string]$service.State -notin @('Running', 'Stopped', 'Start Pending', 'Stop Pending', 'Paused', 'Pause Pending', 'Continue Pending') -or
        [string]$service.StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw "Win32_Service returned invalid current recovery data for '$($Target.Name)'."
    }
    $delay = Get-LocalGpoRegistryValueState -Path ([string]$Target.ConfigurationPath) -Name 'DelayedAutoStart'
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $delay -Target $Target -Description 'Current service observation'
    return ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status Captured `
        -RuntimeState ([string]$service.State) -StartMode ([string]$service.StartMode) -DelayedAutoStart $delay
}

function Test-LocalGpoServiceRecoverySnapshotEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)
    return ([string]$Left.Name -ceq [string]$Right.Name -and [string]$Left.Status -ceq [string]$Right.Status -and
        [string]$Left.RuntimeState -ceq [string]$Right.RuntimeState -and [string]$Left.StartMode -ceq [string]$Right.StartMode -and
        (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $Left.DelayedAutoStart -Right $Right.DelayedAutoStart))
}

function Get-LocalGpoServiceRecoveryExpectedState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)]$Baseline)

    $intent = $Effect.Intent
    $prior = $Baseline
    $immediate = $null
    $forward = $null
    switch ([string]$Target.Type) {
        'DirectServiceConfiguration' {
            $syntheticDefinition = [pscustomobject]@{
                EntryId = [string]$intent.Entry.EntryId; Identity = [string]$intent.Entry.Identity
                Type = 'DirectServiceConfiguration'; Store = [string]$intent.Entry.Store
                Channel = if ($Target.Name -eq 'sshd') { 'SSH' } else { $null }
                DirectMutation = $true; FirewallControlled = $false
            }
            Assert-LocalGpoDirectServiceActionIntent -OperationName ([string]$Effect.OperationName) -Definition $syntheticDefinition `
                -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState `
                -PriorStateReferences $intent.PriorStateReferences -EarlierOwnedPolicyMutations @($Context.OwnershipState.Mutations.Values)
            $immediate = ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status $intent.ImmediatePriorState.Status `
                -RuntimeState ([string]$intent.ImmediatePriorState.RuntimeState) -StartMode ([string]$intent.ImmediatePriorState.StartMode) `
                -DelayedAutoStart $intent.ImmediatePriorState.DelayedAutoStart
            Assert-LocalGpoDirectServiceActionObservation -OperationName ([string]$Effect.OperationName) -Definition $syntheticDefinition `
                -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState -ObservedState $Effect.Terminal.ObservedState
            $forward = ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status $Effect.Terminal.ObservedState.Status `
                -RuntimeState ([string]$Effect.Terminal.ObservedState.RuntimeState) -StartMode ([string]$Effect.Terminal.ObservedState.StartMode) `
                -DelayedAutoStart $Effect.Terminal.ObservedState.DelayedAutoStart
        }
        'WinRMService' {
            $syntheticDefinition = [pscustomobject]@{
                EntryId = 'Service.WinRM'; Identity = 'Service:WinRM'; Type = 'WinRMService'
                Store = 'ServiceControlManager'; Channel = 'WinRM'; FirewallControlled = $false
            }
            Assert-LocalGpoWinRMActionIntent -OperationName ([string]$Effect.OperationName) -Definition $syntheticDefinition `
                -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState -PriorStateReferences $intent.PriorStateReferences
            $immediateStatus = [string]$intent.ImmediatePriorState.Status
            $serviceTarget = [pscustomobject]@{ Name = 'WinRM'; ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' }
            Assert-LocalGpoDirectServiceDelayedAutoStartState -State $intent.ImmediatePriorState.DelayedAutoStart `
                -Target $serviceTarget -Description 'Immediate WinRM service observation'
            $immediate = ConvertTo-LocalGpoServiceRecoverySnapshot -Name 'WinRM' -Status $immediateStatus `
                -RuntimeState ([string]$intent.ImmediatePriorState.RuntimeState) -StartMode ([string]$intent.ImmediatePriorState.StartMode) `
                -DelayedAutoStart $intent.ImmediatePriorState.DelayedAutoStart
            if ($immediateStatus -ne [string]$Baseline.Status -or
                ($immediateStatus -eq 'Captured' -and ([string]$immediate.RuntimeState -cne [string]$Baseline.RuntimeState -or
                    [string]$immediate.StartMode -cne [string]$Baseline.StartMode))) {
                throw 'WinRM baseline and immediate service observations differ; its service recovery target is uncertain.'
            }
            Assert-LocalGpoWinRMActionObservation -Definition $syntheticDefinition -IntendedState $intent.IntendedState `
                -ImmediatePriorState $intent.ImmediatePriorState -ObservedState $Effect.Terminal.ObservedState
            $observed = $Effect.Terminal.ObservedState
            $status = if ([string]::IsNullOrEmpty([string]$observed.RuntimeState)) { 'Absent' } else { 'Captured' }
            Assert-LocalGpoDirectServiceDelayedAutoStartState -State $observed.DelayedAutoStart `
                -Target $serviceTarget -Description 'Forward WinRM service observation'
            $forward = ConvertTo-LocalGpoServiceRecoverySnapshot -Name 'WinRM' -Status $status `
                -RuntimeState ([string]$observed.RuntimeState) -StartMode ([string]$observed.StartMode) -DelayedAutoStart $observed.DelayedAutoStart
        }
        'Service' {
            $syntheticDefinition = [pscustomobject]@{
                EntryId = 'Service.TermService'; Identity = 'Service:TermService'; Type = 'Service'
                Store = 'ServiceControlManager'; Channel = 'RDP'; DirectMutation = $true; FirewallControlled = $false
            }
            Assert-LocalGpoRDPActionIntent -OperationName ([string]$Effect.OperationName) -Definition $syntheticDefinition `
                -IntendedState $intent.IntendedState -ImmediatePriorState $intent.ImmediatePriorState -PriorStateReferences $intent.PriorStateReferences
            $immediate = ConvertTo-LocalGpoServiceRecoverySnapshot -Name 'TermService' -Status ([string]$intent.ImmediatePriorState.Status) `
                -RuntimeState ([string]$intent.ImmediatePriorState.RuntimeState) -StartMode ([string]$intent.ImmediatePriorState.StartMode) `
                -DelayedAutoStart $Baseline.DelayedAutoStart
            Assert-LocalGpoRDPActionObservation -Definition $syntheticDefinition -IntendedState $intent.IntendedState `
                -ImmediatePriorState $intent.ImmediatePriorState -ObservedState $Effect.Terminal.ObservedState
            $observed = $Effect.Terminal.ObservedState
            $forward = ConvertTo-LocalGpoServiceRecoverySnapshot -Name 'TermService' -Status ([string]$observed.Status) `
                -RuntimeState ([string]$observed.RuntimeState) -StartMode ([string]$observed.StartMode) -DelayedAutoStart $Baseline.DelayedAutoStart
            if ([string]$Baseline.RuntimeState -ne [string]$immediate.RuntimeState -or [string]$Baseline.StartMode -ne [string]$immediate.StartMode) {
                throw 'TermService baseline and immediate observations differ; stop-only recovery cannot infer which runtime state to restore.'
            }
        }
    }
    return [pscustomobject]@{ Baseline = $prior; Immediate = $immediate; Forward = $forward }
}

function Get-LocalGpoServiceRecoveryAllowedStates {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect, [Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)]$Expected)

    $states = New-Object 'System.Collections.Generic.List[object]'
    foreach ($candidate in @($Expected.Baseline, $Expected.Immediate, $Expected.Forward)) {
        if ($null -ne $candidate -and -not @($states | Where-Object { Test-LocalGpoServiceRecoverySnapshotEqual -Left $_ -Right $candidate }).Count) {
            $states.Add($candidate)
        }
    }
    if ($Target.Name -ne 'TermService' -and [string]$Expected.Forward.Status -eq 'Captured') {
        $partiallyRestored = ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status Captured `
            -RuntimeState ([string]$Expected.Forward.RuntimeState) -StartMode ([string]$Expected.Baseline.StartMode) `
            -DelayedAutoStart $Expected.Baseline.DelayedAutoStart
        if (-not @($states | Where-Object { Test-LocalGpoServiceRecoverySnapshotEqual -Left $_ -Right $partiallyRestored }).Count) {
            $states.Add($partiallyRestored)
        }
    }
    if ($Target.Name -ne 'TermService') {
        foreach ($policyEffect in @($Context.Effects | Where-Object { $_.Type -eq 'SystemServicePolicy' -and [string]$_.Intent.IntendedState.ServiceName -ceq $Target.Name })) {
            $policyBaseline = Get-LocalGpoServiceRecoveryStoredPolicyDefinition -Effect $policyEffect -ServiceName $Target.Name
            if (-not [bool]$policyBaseline.Present) { continue }
            $policyStartup = ConvertTo-LocalGpoServiceRecoveryStartMode -StartupType (ConvertTo-LocalGpoServiceStartupType -StartupValue ([int]$policyBaseline.StartupValue))
            $runtimes = @($Expected.Baseline.RuntimeState, $Expected.Forward.RuntimeState) | Select-Object -Unique
            foreach ($runtime in $runtimes) {
                $candidate = ConvertTo-LocalGpoServiceRecoverySnapshot -Name $Target.Name -Status Captured `
                    -RuntimeState ([string]$runtime) -StartMode $policyStartup -DelayedAutoStart $Expected.Baseline.DelayedAutoStart
                if (-not @($states | Where-Object { Test-LocalGpoServiceRecoverySnapshotEqual -Left $_ -Right $candidate }).Count) { $states.Add($candidate) }
            }
        }
    }
    return $states.ToArray()
}

function Get-LocalGpoServiceRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $target = Get-LocalGpoServiceRecoveryTarget -Effect $Effect
        $baseline = Get-LocalGpoServiceRecoveryBaseline -Effect $Effect -Target $target
        if ([string]$baseline.RuntimeState -notin @('Running', 'Stopped')) {
            return [pscustomobject]@{ Status = 'Unsupported'; Reason = "Service '$($target.Name)' baseline runtime '$($baseline.RuntimeState)' is not a supported recoverable state." }
        }
        if ($target.Type -eq 'SystemServicePolicy') { throw 'SystemServicePolicy uses its stored-definition recovery plan.' }
        $expected = Get-LocalGpoServiceRecoveryExpectedState -Context $Context -Effect $Effect -Target $target -Baseline $baseline
        $current = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
        $allowed = @(Get-LocalGpoServiceRecoveryAllowedStates -Context $Context -Effect $Effect -Target $target -Expected $expected)
        if (-not @($allowed | Where-Object { Test-LocalGpoServiceRecoverySnapshotEqual -Left $_ -Right $current }).Count) {
            return [pscustomobject]@{ Status = 'Conflict'; Reason = "Service '$($target.Name)' runtime or live configuration changed outside validated baseline, immediate, forward, or policy-refresh states."; Observation = $current }
        }
        if (Test-LocalGpoServiceRecoverySnapshotEqual -Left $current -Right $baseline) {
            $needsPolicyRefresh = $false
            foreach ($policyEffect in @($Context.Effects | Where-Object { $_.Type -eq 'SystemServicePolicy' -and [string]$_.Intent.IntendedState.ServiceName -ceq $target.Name })) {
                $policyBaseline = Get-LocalGpoServiceRecoveryStoredPolicyDefinition -Effect $policyEffect -ServiceName $target.Name
                if ([bool]$policyBaseline.Present -and [string]$policyBaseline.StartupType -cne [string]$baseline.StartMode) { $needsPolicyRefresh = $true }
            }
            if (-not $needsPolicyRefresh) {
                return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = "Service '$($target.Name)' live configuration and runtime match the captured baseline."; Observation = $current }
            }
        }
        return [pscustomobject]@{ Status = 'Ready'; Reason = "Service '$($target.Name)' configuration and runtime are within validated owned states and can be restored."; Observation = $current }
    } catch {
        return [pscustomobject]@{ Status = 'Uncertain'; Reason = "Service recovery plan could not validate captured state: $($_.Exception.Message)" }
    }
}

function Get-LocalGpoServicePolicyRecoveryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $target = Get-LocalGpoServiceRecoveryTarget -Effect $Effect
        $null = Get-LocalGpoServiceRecoveryBaseline -Effect $Effect -Target $target
        $priorReferences = @($Effect.Intent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredServicePolicyDefinition'] })
        $expectedPrior = Get-LocalGpoServiceRecoveryStoredPolicyDefinition -Effect $Effect -ServiceName $target.Name
        $intended = $Effect.Intent.IntendedState
        if ([string]$Effect.OperationName -cne 'Remove Remote Management' -or
            [string]$intended.ServiceName -cne $target.Name -or [string]$intended.StartupType -cne 'Disabled' -or [int]$intended.StartupValue -ne 4 -or
            $priorReferences.Count -ne 1 -or [string]$Effect.Terminal.Event -notin @('MutationCompleted', 'MutationPartial', 'MutationFailed') -or
            $null -eq $Effect.Terminal.ObservedState) {
            throw 'Stored service-policy intent or forward observation is incomplete.'
        }
        $forward = $Effect.Terminal.ObservedState.Definition
        $descriptor = Get-LocalGpoServicePolicyExpectedSecurityDescriptor -PriorStateReferences $Effect.Intent.PriorStateReferences -ServiceName $target.Name
        Assert-LocalGpoServicePolicyObservation -Definition $Effect.Intent.Entry -IntendedState $intended `
            -ObservedState $Effect.Terminal.ObservedState -ExpectedSecurityDescriptor $descriptor
        $current = Get-LocalGpoCurrentServicePolicyDefinition -ServiceName $target.Name
        if (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $expectedPrior) {
            return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = "Stored service policy for '$($target.Name)' matches its captured baseline."; Observation = $current }
        }
        if (-not (Test-LocalGpoServicePolicyDefinitionEqual -Left $current -Right $forward)) {
            return [pscustomobject]@{ Status = 'Conflict'; Reason = "Stored service policy for '$($target.Name)' changed outside its validated forward definition."; Observation = $current }
        }
        return [pscustomobject]@{ Status = 'Ready'; Reason = "Stored service policy for '$($target.Name)' matches its journaled forward definition."; Observation = $current }
    } catch {
        return [pscustomobject]@{ Status = 'Uncertain'; Reason = "Stored service-policy plan could not validate captured state: $($_.Exception.Message)" }
    }
}

function Set-LocalGpoServiceRecoveryStartupMode {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)][ValidateSet('Boot', 'System', 'Auto', 'Manual', 'Disabled')][string]$StartupMode)

    $current = Get-LocalGpoServiceRecoveryCurrentObservation -Target $Target
    if ([string]$current.Status -ne 'Captured') { throw "Service '$($Target.Name)' is absent; startup mode cannot be restored." }
    if ([string]$current.StartMode -ceq $StartupMode) { return }
    switch ($StartupMode) {
        'Auto' { Set-Service -Name $Target.Name -StartupType Automatic -ErrorAction Stop }
        'Manual' { Set-Service -Name $Target.Name -StartupType Manual -ErrorAction Stop }
        'Disabled' { Set-Service -Name $Target.Name -StartupType Disabled -ErrorAction Stop }
        'Boot' { New-ItemProperty -LiteralPath $Target.ConfigurationPath -Name Start -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null }
        'System' { New-ItemProperty -LiteralPath $Target.ConfigurationPath -Name Start -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null }
    }
}

function Set-LocalGpoServiceRecoveryDelayedAutoStart {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Target, [Parameter(Mandatory = $true)]$DesiredState)

    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $DesiredState -Target $Target -Description 'Captured delayed-start target'
    if (-not [bool]$DesiredState.KeyPresent) { throw "Service '$($Target.Name)' baseline has no configuration key; automatic key deletion is unsupported." }
    $current = Get-LocalGpoRegistryValueState -Path $Target.ConfigurationPath -Name 'DelayedAutoStart'
    Assert-LocalGpoDirectServiceDelayedAutoStartState -State $current -Target $Target -Description 'Current delayed-start state'
    if (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $current -Right $DesiredState) { return }
    if ([bool]$DesiredState.Present) {
        New-ItemProperty -LiteralPath $Target.ConfigurationPath -Name 'DelayedAutoStart' -Value ([uint32]$DesiredState.Value) `
            -PropertyType DWord -Force -ErrorAction Stop | Out-Null
    } elseif ([bool]$current.Present) {
        Remove-ItemProperty -LiteralPath $Target.ConfigurationPath -Name 'DelayedAutoStart' -Force -ErrorAction Stop
    }
}

function Invoke-LocalGpoServiceRecoveryRuntimeTransition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ServiceName,
        [Parameter(Mandatory = $true)][ValidateSet('Running', 'Stopped')][string]$DesiredState,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 30
    )

    $serviceObjects = @(Get-Service -Name $ServiceName -ErrorAction Stop)
    if ($serviceObjects.Count -ne 1 -or [string]$serviceObjects[0].Name -cne $ServiceName) {
        throw "Service '$ServiceName' is not uniquely available for runtime recovery."
    }
    $controller = $serviceObjects[0]
    $desiredStatus = if ($DesiredState -eq 'Running') { [System.ServiceProcess.ServiceControllerStatus]::Running } else { [System.ServiceProcess.ServiceControllerStatus]::Stopped }
    if ($controller.Status -eq $desiredStatus) { return }
    if ($DesiredState -eq 'Running') { $controller.Start() } else { $controller.Stop() }
    try {
        $controller.WaitForStatus($desiredStatus, [TimeSpan]::FromSeconds($TimeoutSeconds))
    } catch {
        $base = $_.Exception.GetBaseException()
        if ($base -is [System.TimeoutException] -or $base -is [System.ServiceProcess.TimeoutException]) {
            throw "Service '$ServiceName' did not reach '$DesiredState' within the bounded $TimeoutSeconds second recovery wait."
        }
        throw
    }
}

function Invoke-LocalGpoServiceRecoveryLiveState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    try {
        $target = Get-LocalGpoServiceRecoveryTarget -Effect $Effect
        $baseline = Get-LocalGpoServiceRecoveryBaseline -Effect $Effect -Target $target
        $expected = Get-LocalGpoServiceRecoveryExpectedState -Context $Context -Effect $Effect -Target $target -Baseline $baseline
        $allowed = @(Get-LocalGpoServiceRecoveryAllowedStates -Context $Context -Effect $Effect -Target $target -Expected $expected)
        $current = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
        if (-not @($allowed | Where-Object { Test-LocalGpoServiceRecoverySnapshotEqual -Left $_ -Right $current }).Count) {
            return [pscustomobject]@{ Status = 'Conflict'; Reason = "Service '$($target.Name)' changed after recovery planning; live restoration was refused."; Observation = $current }
        }
        if ([string]$current.Status -eq 'Absent') {
            if ([string]$baseline.Status -eq 'Absent') { return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = "Service '$($target.Name)' remains absent as captured."; Observation = $current } }
            return [pscustomobject]@{ Status = 'Conflict'; Reason = "Service '$($target.Name)' disappeared after hardening; it cannot be recreated safely."; Observation = $current }
        }
        if ($target.Type -ne 'Service') {
            Set-LocalGpoServiceRecoveryStartupMode -Target $target -StartupMode ([string]$baseline.StartMode)
            $afterStartup = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
            if (-not @($allowed | Where-Object {
                [string]$_.Status -eq [string]$afterStartup.Status -and [string]$_.RuntimeState -eq [string]$afterStartup.RuntimeState -and
                [string]$_.StartMode -eq [string]$afterStartup.StartMode
            }).Count) { throw "Service '$($target.Name)' changed unexpectedly while restoring startup mode." }
            Set-LocalGpoServiceRecoveryDelayedAutoStart -Target $target -DesiredState $baseline.DelayedAutoStart
        }
        $beforeRuntime = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
        if ([string]$beforeRuntime.StartMode -ne [string]$baseline.StartMode -or
            -not (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $beforeRuntime.DelayedAutoStart -Right $baseline.DelayedAutoStart)) {
            throw "Service '$($target.Name)' live startup configuration did not reach its captured baseline."
        }
        if ([string]$beforeRuntime.RuntimeState -notin @('Running', 'Stopped')) {
            return [pscustomobject]@{ Status = 'Unsupported'; Reason = "Service '$($target.Name)' current runtime '$($beforeRuntime.RuntimeState)' cannot be restored safely."; Observation = $beforeRuntime }
        }
        if ([string]$beforeRuntime.RuntimeState -ne [string]$baseline.RuntimeState) {
            Invoke-LocalGpoServiceRecoveryRuntimeTransition -ServiceName $target.Name -DesiredState ([string]$baseline.RuntimeState) -TimeoutSeconds 30
        }
        $verified = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
        if (-not (Test-LocalGpoServiceRecoverySnapshotEqual -Left $verified -Right $baseline)) {
            return [pscustomobject]@{
                Status = 'Uncertain'; Reason = "Service '$($target.Name)' recovery did not verify both live configuration and runtime."
                Observation = [pscustomobject]@{
                    ServiceName = $target.Name; LiveConfiguration = [pscustomobject]@{ Status = if ($verified.StartMode -eq $baseline.StartMode -and (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $verified.DelayedAutoStart -Right $baseline.DelayedAutoStart)) { 'Restored' } else { 'Uncertain' }; StartMode = $verified.StartMode; DelayedAutoStart = $verified.DelayedAutoStart }
                    Runtime = [pscustomobject]@{ Status = if ($verified.RuntimeState -eq $baseline.RuntimeState) { 'Restored' } else { 'Uncertain' }; State = $verified.RuntimeState }
                }
            }
        }
        return [pscustomobject]@{
            Status = 'Restored'; Reason = "Service '$($target.Name)' live configuration and runtime match the captured baseline; endpoint and listener recovery are outside this service result."
            Observation = [pscustomobject]@{
                ServiceName = $target.Name
                LiveConfiguration = [pscustomobject]@{ Status = 'Restored'; StartMode = $verified.StartMode; DelayedAutoStart = $verified.DelayedAutoStart }
                Runtime = [pscustomobject]@{ Status = 'Restored'; State = $verified.RuntimeState }
            }
        }
    } catch {
        return [pscustomobject]@{ Status = 'Failed'; Reason = "Service live-state recovery failed: $($_.Exception.Message)" }
    }
}

function Verify-LocalGpoServiceRecoveryState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Effect)

    $target = Get-LocalGpoServiceRecoveryTarget -Effect $Effect
    $baseline = Get-LocalGpoServiceRecoveryBaseline -Effect $Effect -Target $target
    $current = Get-LocalGpoServiceRecoveryCurrentObservation -Target $target
    $liveMatches = [string]$current.StartMode -ceq [string]$baseline.StartMode -and
        (Test-LocalGpoDirectServiceDelayedAutoStartEqual -Left $current.DelayedAutoStart -Right $baseline.DelayedAutoStart)
    $runtimeMatches = [string]$current.RuntimeState -ceq [string]$baseline.RuntimeState
    if ([string]$baseline.Status -eq 'Absent' -and [string]$current.Status -eq 'Absent') {
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = "Service '$($target.Name)' remains absent as captured."; Observation = [pscustomobject]@{ ServiceName = $target.Name; LiveConfiguration = @{ Status = 'NotApplicable' }; Runtime = @{ Status = 'NotApplicable' } } }
    }
    if ($liveMatches -and $runtimeMatches) {
        return [pscustomobject]@{
            Status = 'Restored'; Reason = "Service '$($target.Name)' live configuration and runtime were independently verified; endpoint and listener recovery are not implied."
            Observation = [pscustomobject]@{
                ServiceName = $target.Name
                LiveConfiguration = [pscustomobject]@{ Status = 'Restored'; StartMode = $current.StartMode; DelayedAutoStart = $current.DelayedAutoStart }
                Runtime = [pscustomobject]@{ Status = 'Restored'; State = $current.RuntimeState }
            }
        }
    }
    return [pscustomobject]@{
        Status = 'Uncertain'; Reason = "Service '$($target.Name)' final live configuration or runtime differs from the captured baseline."
        Observation = [pscustomobject]@{
            ServiceName = $target.Name
            LiveConfiguration = [pscustomobject]@{ Status = if ($liveMatches) { 'Restored' } else { 'Uncertain' }; StartMode = $current.StartMode; DelayedAutoStart = $current.DelayedAutoStart }
            Runtime = [pscustomobject]@{ Status = if ($runtimeMatches) { 'Restored' } else { 'Uncertain' }; State = $current.RuntimeState }
        }
    }
}
