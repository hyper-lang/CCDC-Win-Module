#Requires -Version 5.1

function Test-LocalGpoRegistryRecoveryWindowsHost {
    return [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
}

function Assert-LocalGpoRecoveryPathNoReparsePoint {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Root)

    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $currentPath = [IO.Path]::GetFullPath($Path)
    while ($true) {
        if (Test-Path -LiteralPath $currentPath) {
            $item = Get-Item -LiteralPath $currentPath -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Recovery path '$currentPath' is a reparse point; refusing to follow it."
            }
        }
        if ([string]::Equals($currentPath.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar), $rootPath, [StringComparison]::OrdinalIgnoreCase)) { break }
        $parent = [IO.Directory]::GetParent($currentPath)
        if ($null -eq $parent) { throw "Recovery path '$Path' is not contained by '$Root'." }
        $currentPath = $parent.FullName
    }
}

function Assert-LocalGpoRecoveryArtifactIntegrity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)

    if ($null -eq $Manifest.Artifacts -or @($Manifest.Artifacts).Count -eq 0) {
        throw 'The recovery manifest has no artifact catalog.'
    }
    $names = @($Manifest.Artifacts | ForEach-Object { [string]$_.Name })
    if (@($names | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or @($names | Sort-Object -Unique).Count -ne $names.Count) {
        throw 'The recovery artifact catalog has an empty or duplicate artifact name.'
    }
    foreach ($artifact in @($Manifest.Artifacts)) {
        $status = [string]$artifact.Status
        if ($status -notin @('Captured', 'Absent', 'Skipped')) {
            throw "Recovery artifact '$($artifact.Name)' has unsupported status '$status'."
        }
        if ($status -ne 'Captured') {
            if (-not [string]::IsNullOrWhiteSpace([string]$artifact.RelativePath) -or
                -not [string]::IsNullOrWhiteSpace([string]$artifact.SHA256) -or [long]$artifact.Length -ne 0) {
                throw "Non-captured recovery artifact '$($artifact.Name)' contains a fabricated path, length, or hash."
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace([string]$artifact.RelativePath)) {
            throw "Captured recovery artifact '$($artifact.Name)' has no relative path."
        }
        $artifactPath = Join-Path ([string]$Manifest.BackupPath) ([string]$artifact.RelativePath)
        $relative = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $artifactPath
        if (-not [string]::Equals($relative.Replace('\', '/'), ([string]$artifact.RelativePath).Replace('\', '/'), [StringComparison]::OrdinalIgnoreCase)) {
            throw "Recovery artifact '$($artifact.Name)' has a path that escapes or aliases its run directory."
        }
        Assert-LocalGpoRecoveryPathNoReparsePoint -Path $artifactPath -Root ([string]$Manifest.BackupPath)
        if ([string]$artifact.Kind -eq 'DirectoryBackup') {
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Container)) { throw "Recovery directory artifact '$($artifact.Name)' is missing." }
            continue
        }
        if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) { throw "Captured recovery artifact '$($artifact.Name)' is missing." }
        $item = Get-Item -LiteralPath $artifactPath -ErrorAction Stop
        if ($item.Length -le 0 -or $null -eq $artifact.Length -or [long]$item.Length -ne [long]$artifact.Length) {
            throw "Recovery artifact '$($artifact.Name)' has an invalid length."
        }
        if ([string]$artifact.SHA256 -notmatch '^[0-9A-Fa-f]{64}$') { throw "Recovery artifact '$($artifact.Name)' has an invalid SHA-256 record." }
        $hash = Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256 -ErrorAction Stop
        if (-not [string]::Equals([string]$hash.Hash, [string]$artifact.SHA256, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Recovery artifact '$($artifact.Name)' failed its SHA-256 validation."
        }
    }
}

function Assert-LocalGpoRegistryPolicyRecoveryArtifactCatalog {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)

    $expectedPaths = @{
        SecurityPolicy = 'security-policy.inf'; AuditPolicy = 'audit-policy.csv'
        RegistryPolicyManifest = 'RegistryPolicy/files.json'; FirewallPolicy = 'firewall.wfw'
        PriorPolicyInventory = 'Inventories/prior-policy.json'; RegistryValuesInventory = 'Inventories/registry-values.json'
        ServiceInventory = 'Inventories/services.json'; MembershipInventory = 'Inventories/group-memberships.json'
        WinRMListenerInventory = 'Inventories/winrm-listeners.json'; OptionalFeatureInventory = 'Inventories/optional-features.json'
        NetworkProtocolInventory = 'Inventories/network-protocols.json'
        StoredServicePolicyInventory = 'Inventories/service-policy.json'
        FirewallRulesInventory = 'Inventories/firewall-rules.json'
    }
    $requiredNames = @('SecurityPolicy', 'AuditPolicy', 'RegistryPolicyManifest', 'FirewallPolicy', 'PriorPolicyInventory', 'RegistryValuesInventory', 'ServiceInventory', 'MembershipInventory', 'WinRMListenerInventory', 'OptionalFeatureInventory')
    if ([string]$Manifest.SchemaVersion -in @('1.4.0', '1.5.0', '1.6.0')) { $requiredNames += 'NetworkProtocolInventory' }
    if ([string]$Manifest.SchemaVersion -in @('1.5.0', '1.6.0')) { $requiredNames += 'StoredServicePolicyInventory' }
    $allowedNames = @($requiredNames + @('LGPOBackup', 'FirewallRulesInventory', 'RegistryPolicy:gpt.ini', 'RegistryPolicy:Machine-Registry.pol', 'RegistryPolicy:User-Registry.pol'))
    $names = @($Manifest.Artifacts | ForEach-Object { [string]$_.Name })
    $unknown = @($names | Where-Object {
        $_ -notin $allowedNames -and $_ -notlike 'LGPOFile:*' -and
        -not ([string]$Manifest.SchemaVersion -in @('1.3.0', '1.4.0', '1.5.0', '1.6.0') -and $_ -match '^MembershipStageInventory:[0-9a-fA-F]{32}$') -and
        -not ([string]$Manifest.SchemaVersion -in @('1.4.0', '1.5.0', '1.6.0') -and $_ -match '^NetworkProtocolStageInventory:[0-9a-fA-F]{32}$') -and
        -not ([string]$Manifest.SchemaVersion -eq '1.6.0' -and $_ -match '^FirewallCleanupStageInventory:[0-9a-fA-F]{32}$')
    })
    if ($unknown.Count -gt 0) { throw "Recovery manifest contains unrecognized artifact entries: $($unknown -join ', ')." }
    foreach ($requiredName in $requiredNames) {
        $artifact = @($Manifest.Artifacts | Where-Object Name -eq $requiredName)
        if ($artifact.Count -ne 1 -or -not [bool]$artifact[0].Required -or [string]$artifact[0].Status -ne 'Captured' -or
            ([string]$artifact[0].RelativePath).Replace('\', '/') -ne $expectedPaths[$requiredName]) {
            throw "Recovery manifest has an invalid required artifact record for '$requiredName'."
        }
    }
    if ([string]$Manifest.SchemaVersion -in @('1.5.0', '1.6.0')) {
        $servicePolicyArtifact = @($Manifest.Artifacts | Where-Object Name -eq 'StoredServicePolicyInventory')
        if ($servicePolicyArtifact.Count -ne 1 -or [string]$servicePolicyArtifact[0].Kind -ne 'Inventory' -or
            -not [bool]$servicePolicyArtifact[0].Required -or [string]$servicePolicyArtifact[0].Status -ne 'Captured' -or
            ([string]$servicePolicyArtifact[0].RelativePath).Replace('\', '/') -ne $expectedPaths.StoredServicePolicyInventory) {
            throw 'Recovery manifest has an invalid stored service-policy inventory artifact.'
        }
        $servicePolicyInventory = Read-LocalGpoInventoryJson -Path (Join-Path ([string]$Manifest.BackupPath) $servicePolicyArtifact[0].RelativePath) -Description 'stored service-policy inventory'
        Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $servicePolicyInventory -Manifest $Manifest
    }
    foreach ($registryName in @('RegistryPolicy:gpt.ini', 'RegistryPolicy:Machine-Registry.pol', 'RegistryPolicy:User-Registry.pol')) {
        $artifact = @($Manifest.Artifacts | Where-Object Name -eq $registryName)
        if ($artifact.Count -ne 1 -or [string]$artifact[0].Status -notin @('Captured', 'Absent')) { throw "Recovery manifest has no valid captured/absent record for '$registryName'." }
        if ([string]$artifact[0].Status -eq 'Captured') {
            $path = 'RegistryPolicy/' + $registryName.Substring('RegistryPolicy:'.Length)
            if (-not [bool]$artifact[0].Required -or ([string]$artifact[0].RelativePath).Replace('\', '/') -ne $path) { throw "Captured recovery artifact '$registryName' has an invalid path or requirement flag." }
        } elseif ([bool]$artifact[0].Required -or -not [string]::IsNullOrWhiteSpace([string]$artifact[0].RelativePath)) {
            throw "Absent recovery artifact '$registryName' contains a fabricated path or required flag."
        }
    }
    $registryManifest = @($Manifest.Artifacts | Where-Object Name -eq 'RegistryPolicyManifest')[0]
    $registryManifestPath = Join-Path ([string]$Manifest.BackupPath) ([string]$registryManifest.RelativePath)
    try { $sources = @(Get-Content -LiteralPath $registryManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
    catch { throw "Registry policy source catalog could not be parsed: $($_.Exception.Message)" }
    $sourceNames = @($sources | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    $expectedSourceNames = @(@('Machine-Registry.pol', 'User-Registry.pol', 'gpt.ini') | Sort-Object -Unique)
    if ($sources.Count -ne 3 -or ($sourceNames -join ',') -ne ($expectedSourceNames -join ',')) {
        throw 'Registry policy source catalog does not contain exactly gpt.ini and Machine/User Registry.pol records.'
    }
    foreach ($source in $sources) {
        $name = 'RegistryPolicy:' + [string]$source.Name
        $artifact = @($Manifest.Artifacts | Where-Object Name -eq $name)[0]
        if ([bool]$source.Present) {
            if ([string]$source.Status -ne 'Captured' -or [string]$artifact.Status -ne 'Captured' -or
                ([string]$source.BackupPath).Replace('\', '/') -ne ([string]$artifact.RelativePath).Replace('\', '/')) {
                throw "Registry policy source catalog disagrees with captured artifact '$name'."
            }
        } elseif ([string]$source.Status -ne 'Absent' -or [string]$artifact.Status -ne 'Absent' -or
            -not [string]::IsNullOrWhiteSpace([string]$source.BackupPath)) {
            throw "Registry policy source catalog has an invalid absence record for '$name'."
        }
    }
    $lgpoBackup = @($Manifest.Artifacts | Where-Object Name -eq 'LGPOBackup')
    if ($lgpoBackup.Count -ne 1 -or [string]$lgpoBackup[0].Status -ne 'Captured' -or [bool]$lgpoBackup[0].Required -or
        ([string]$lgpoBackup[0].RelativePath).Replace('\', '/') -notlike 'LGPO/*') {
        throw 'Recovery manifest has an invalid LGPO backup summary.'
    }
    $recordedFiles = @($Manifest.Artifacts | Where-Object { [string]$_.Name -like 'LGPOFile:*' -and [string]$_.Status -eq 'Captured' -and [bool]$_.Required })
    if ($recordedFiles.Count -eq 0 -or @($recordedFiles | Where-Object { [string]$_.Name -match 'Backup\.xml$' }).Count -eq 0) {
        throw 'Recovery manifest has no captured LGPO Backup.xml file record.'
    }
    $actualFiles = @(Get-ChildItem -LiteralPath (Join-Path ([string]$Manifest.BackupPath) 'LGPO') -File -Recurse -ErrorAction Stop | ForEach-Object {
        'LGPOFile:' + (Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $_.FullName)
    } | Sort-Object -Unique)
    $recordedNames = @($recordedFiles | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    if (($actualFiles -join "`n") -ne ($recordedNames -join "`n")) { throw 'LGPO file catalog does not match files in the recovery folder.' }

    $selectedOperations = @($Manifest.Selection.SelectedOperations | ForEach-Object { [string]$_ })
    $knownOperations = @((Get-LocalGpoEpicMutationDefinitions).Keys)
    if ($selectedOperations.Count -eq 0 -or @($selectedOperations | Sort-Object -Unique).Count -ne $selectedOperations.Count -or
        @($selectedOperations | Where-Object { $_ -notin $knownOperations }).Count -gt 0) {
        throw 'Recovery manifest has an empty, duplicate, or unrecognized selected-operation list.'
    }
    if (-not [bool]$Manifest.Selection.FirewallChangesSelected -and @($selectedOperations | Where-Object { $_ -in @('Configure Firewall', 'Add Firewall Ports', 'Mitigate ZeroLogon') }).Count -gt 0) {
        throw 'Recovery manifest selects firewall mutations while firewall changes are disabled.'
    }
}

function Assert-LocalGpoRegistryPolicyRecoveryManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ManifestPath, [string]$LGPOPath)

    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { throw "Recovery manifest was not found: '$ManifestPath'." }
    $resolvedManifestPath = [IO.Path]::GetFullPath($ManifestPath)
    try { $manifest = Get-Content -LiteralPath $resolvedManifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "Recovery manifest could not be parsed: $($_.Exception.Message)" }
    if ([string]$manifest.SchemaVersion -notin @('1.2.0', '1.3.0', '1.4.0', '1.5.0', '1.6.0') -or [string]$manifest.Status -ne 'Ready') {
        throw "Unsupported or incomplete recovery manifest (schema '$($manifest.SchemaVersion)', status '$($manifest.Status)')."
    }
    $backupPath = [IO.Path]::GetFullPath([string]$manifest.BackupPath)
    $expectedManifestPath = [IO.Path]::GetFullPath((Join-Path $backupPath 'run-manifest.json'))
    if (-not [string]::Equals($resolvedManifestPath, $expectedManifestPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Recovery manifest path does not match its recorded backup directory.'
    }
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $resolvedManifestPath -Root $backupPath
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $backupPath -Root $backupPath
    Assert-LocalGpoBackupManifestReady -Manifest $manifest -ManifestPath $resolvedManifestPath
    Assert-LocalGpoRegistryPolicyRecoveryArtifactCatalog -Manifest $manifest
    Assert-LocalGpoRecoveryArtifactIntegrity -Manifest $manifest

    $runId = [string]$manifest.RunId
    if ([string]::IsNullOrWhiteSpace($runId) -or $runId.Contains('\') -or $runId.Contains('/') -or $runId.Contains([char]0) -or $runId.Length -gt 240) {
        throw 'Recovery manifest has an invalid run identifier.'
    }
    $currentIdentity = Get-LocalGpoMachineIdentity
    foreach ($propertyName in @('ComputerName', 'Domain', 'PartOfDomain', 'DomainRole', 'MachineGuid', 'OSCaption', 'OSVersion', 'OSBuildNumber', 'Architecture')) {
        if ($null -eq $manifest.MachineIdentity -or $null -eq $manifest.MachineIdentity.PSObject.Properties[$propertyName]) {
            throw "Recovery manifest has no machine identity field '$propertyName'."
        }
        if (-not [string]::Equals([string]$manifest.MachineIdentity.$propertyName, [string]$currentIdentity.$propertyName, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Recovery manifest belongs to a different machine identity ('$propertyName' mismatch)."
        }
    }
    if ($null -eq $manifest.Ownership -or [string]$manifest.Ownership.SchemaVersion -ne '2.0.0' -or
        [string]$manifest.Ownership.Status -notin @('Active', 'Closed', 'Uncertain')) {
        throw 'Recovery manifest has no supported ownership history.'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [string]$manifest.PermissionProtection.Status -ne 'Protected') {
        throw 'Recovery manifest does not record verified SYSTEM/Administrators-only backup access.'
    }
    $sessionGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$manifest.Ownership.SessionId, [ref]$sessionGuid) -or
        [string]$manifest.Ownership.JournalRelativePath -ne 'ownership-journal.jsonl') {
        throw 'Recovery manifest has an invalid ownership session identifier or journal path.'
    }
    if (-not [string]::IsNullOrWhiteSpace($LGPOPath)) { $script:ConfiguredLGPOPath = $LGPOPath }
    $journalPath = Get-LocalGpoOwnershipJournalPath -Manifest $manifest
    $null = Get-LocalGpoRelativePath -Root $backupPath -Path $journalPath
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $journalPath -Root $backupPath
    $journalState = Assert-LocalGpoOwnershipJournalState -Manifest $manifest -AllowPending
    if ([string]$manifest.Ownership.Status -eq 'Closed' -and ($journalState.Pending.Count -gt 0 -or $journalState.PendingMutations.Count -gt 0)) {
        throw 'The ownership manifest is closed while its journal still has an interrupted operation or mutation.'
    }
    return [pscustomobject]@{ Manifest = $manifest; JournalState = $journalState; ManifestPath = $resolvedManifestPath }
}

function ConvertTo-LocalGpoRegistryRecoveryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Type, [AllowNull()]$Value)

    $kind = [Microsoft.Win32.RegistryValueKind]::Unknown
    try { $kind = [Microsoft.Win32.RegistryValueKind][Enum]::Parse([Microsoft.Win32.RegistryValueKind], $Type, $true) }
    catch { throw "Unsupported captured live registry type '$Type'." }
    if (-not [Enum]::IsDefined([Microsoft.Win32.RegistryValueKind], $kind) -or $kind -eq [Microsoft.Win32.RegistryValueKind]::Unknown) {
        throw "Unsupported captured live registry type '$Type'."
    }
    switch ($kind) {
        { $_ -in @([Microsoft.Win32.RegistryValueKind]::DWord, [Microsoft.Win32.RegistryValueKind]::QWord) } {
            try { $number = [uint64]$Value } catch { throw "Captured $Type registry data is not an unsigned integer." }
            if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
                if ($number -gt [uint32]::MaxValue) { throw 'Captured DWord registry data exceeds the 32-bit range.' }
                return [pscustomobject]@{ Kind = $kind; Value = [uint32]$number }
            }
            return [pscustomobject]@{ Kind = $kind; Value = [uint64]$number }
        }
        { $_ -in @([Microsoft.Win32.RegistryValueKind]::String, [Microsoft.Win32.RegistryValueKind]::ExpandString) } {
            if ($Value -isnot [string]) { throw "Captured $Type registry data is not a string." }
            return [pscustomobject]@{ Kind = $kind; Value = [string]$Value }
        }
        { $_ -in @([Microsoft.Win32.RegistryValueKind]::Binary, [Microsoft.Win32.RegistryValueKind]::None) } {
            if ($Value -is [byte[]]) { $bytes = [byte[]]$Value }
            else {
                $items = @($Value)
                if ($items.Count -gt 1048576) { throw 'Captured binary registry data exceeds the recovery size limit.' }
                $buffer = New-Object 'System.Collections.Generic.List[byte]'
                foreach ($item in $items) {
                    try { $byteValue = [int]$item } catch { throw "Captured $Type registry data contains a non-byte value." }
                    if ($byteValue -lt 0 -or $byteValue -gt 255) { throw "Captured $Type registry data contains an out-of-range byte." }
                    $buffer.Add([byte]$byteValue)
                }
                $bytes = $buffer.ToArray()
            }
            return [pscustomobject]@{ Kind = $kind; Value = $bytes }
        }
        ([Microsoft.Win32.RegistryValueKind]::MultiString) {
            $items = @($Value)
            if ($items.Count -gt 65536) { throw 'Captured multi-string registry data exceeds the recovery size limit.' }
            $strings = New-Object 'System.Collections.Generic.List[string]'
            foreach ($item in $items) {
                if ($item -isnot [string]) { throw 'Captured multi-string registry data contains a non-string value.' }
                $strings.Add([string]$item)
            }
            return [pscustomobject]@{ Kind = $kind; Value = $strings.ToArray() }
        }
        default { throw "Unsupported captured live registry type '$Type'." }
    }
}

function Test-LocalGpoRegistryRecoveryLiveValueEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ([bool]$Left.Present -ne [bool]$Right.Present) { return $false }
    if (-not [bool]$Left.Present) { return $true }
    if (-not [string]::Equals([string]$Left.Type, [string]$Right.Type, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    try {
        $leftValue = ConvertTo-LocalGpoRegistryRecoveryValue -Type ([string]$Left.Type) -Value $Left.Value
        $rightValue = ConvertTo-LocalGpoRegistryRecoveryValue -Type ([string]$Right.Type) -Value $Right.Value
    } catch { return $false }
    switch ($leftValue.Kind) {
        { $_ -in @([Microsoft.Win32.RegistryValueKind]::DWord, [Microsoft.Win32.RegistryValueKind]::QWord) } { return ([uint64]$leftValue.Value -eq [uint64]$rightValue.Value) }
        { $_ -in @([Microsoft.Win32.RegistryValueKind]::Binary, [Microsoft.Win32.RegistryValueKind]::None) } {
            $leftBytes = [byte[]]$leftValue.Value; $rightBytes = [byte[]]$rightValue.Value
            if ($leftBytes.Length -ne $rightBytes.Length) { return $false }
            for ($index = 0; $index -lt $leftBytes.Length; $index++) { if ($leftBytes[$index] -ne $rightBytes[$index]) { return $false } }
            return $true
        }
        ([Microsoft.Win32.RegistryValueKind]::MultiString) {
            return ([string]::Join("`n", [string[]]$leftValue.Value) -ceq [string]::Join("`n", [string[]]$rightValue.Value))
        }
        default { return [string]::Equals([string]$leftValue.Value, [string]$rightValue.Value, [StringComparison]::Ordinal) }
    }
}

function Set-LocalGpoRegistryRecoveryLiveValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$State)

    $normalizedPath = ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$State.Path)
    $key = $null
    try {
        if ([bool]$State.Present) {
            $typed = ConvertTo-LocalGpoRegistryRecoveryValue -Type ([string]$State.Type) -Value $State.Value
            $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($normalizedPath)
            if ($null -eq $key) { throw "Could not open HKLM\$normalizedPath for writing." }
            $key.SetValue([string]$State.Name, $typed.Value, $typed.Kind)
        } else {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($normalizedPath, $true)
            if ($null -ne $key) {
                if ([string]$State.Name -in @($key.GetValueNames())) { $key.DeleteValue([string]$State.Name, $false) }
                $key.Dispose(); $key = $null
                if (-not [bool]$State.KeyPresent) {
                    $emptyKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($normalizedPath, $false)
                    if ($null -ne $emptyKey) {
                        $isEmpty = @($emptyKey.GetValueNames()).Count -eq 0 -and @($emptyKey.GetSubKeyNames()).Count -eq 0
                        $emptyKey.Dispose()
                        if ($isEmpty) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($normalizedPath, $false) }
                    }
                }
            }
        }
    } finally { if ($null -ne $key) { $key.Dispose() } }
}

function Get-LocalGpoRegistryPolicyRecoveryJournalPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest)
    $path = Join-Path ([string]$Manifest.BackupPath) 'registry-policy-recovery.jsonl'
    $null = Get-LocalGpoRelativePath -Root ([string]$Manifest.BackupPath) -Path $path
    return $path
}

function Get-LocalGpoRegistryPolicyRecoveryJournalState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)]$OwnershipState)

    $path = Get-LocalGpoRegistryPolicyRecoveryJournalPath -Manifest $Manifest
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return [pscustomobject]@{ Records = @(); Entries = @{}; NextSequence = 1 } }
    Assert-LocalGpoRecoveryPathNoReparsePoint -Path $path -Root ([string]$Manifest.BackupPath)
    $records = New-Object 'System.Collections.Generic.List[object]'
    $entries = @{}
    $recoveryIds = @{}
    $openEntries = @{}
    $sequence = 1
    foreach ($line in @(Get-Content -LiteralPath $path -ErrorAction Stop)) {
        if ([string]::IsNullOrWhiteSpace([string]$line)) { throw 'The registry-policy recovery journal contains an empty record.' }
        try { $record = $line | ConvertFrom-Json -ErrorAction Stop } catch { throw "Registry-policy recovery journal record $sequence is invalid: $($_.Exception.Message)" }
        if ([string]$record.SchemaVersion -ne '1.0.0' -or [int]$record.Sequence -ne $sequence -or
            [string]$record.RunId -ne [string]$Manifest.RunId -or [string]$record.SessionId -ne [string]$Manifest.Ownership.SessionId) {
            throw "Registry-policy recovery journal has invalid schema, sequence, run, or session identity at record $sequence."
        }
        $recoveryId = [string]$record.RecoveryId
        $guid = [guid]::Empty
        if (-not [guid]::TryParse($recoveryId, [ref]$guid)) { throw "Registry-policy recovery journal record $sequence has an invalid recovery identifier." }
        if ($record.Event -eq 'RecoveryStarted') {
            if ($recoveryIds.ContainsKey($recoveryId) -or $null -eq $record.MutationIds) { throw "Registry-policy recovery journal repeats or malforms recovery '$recoveryId'." }
            $listedMutationIds = @($record.MutationIds | ForEach-Object { [string]$_ })
            if (@($listedMutationIds | Sort-Object -Unique).Count -ne $listedMutationIds.Count) { throw "Registry-policy recovery '$recoveryId' repeats a mutation identity." }
            foreach ($listedId in $listedMutationIds) {
                if (-not $OwnershipState.Mutations.ContainsKey($listedId) -or [string]$OwnershipState.Mutations[$listedId].Intent.Entry.Type -ne 'MachineRegistryPolValue') {
                    throw "Registry-policy recovery '$recoveryId' includes a mutation that is not an owned machine policy entry."
                }
            }
            $recoveryIds[$recoveryId] = @{}
            foreach ($listedId in $listedMutationIds) { $recoveryIds[$recoveryId][$listedId] = $true }
        } else {
            if (-not $recoveryIds.ContainsKey($recoveryId)) { throw "Registry-policy recovery journal event '$($record.Event)' has no session start." }
            $mutationId = [string]$record.MutationId
            if (-not $OwnershipState.Mutations.ContainsKey($mutationId)) { throw "Registry-policy recovery journal references unknown owned mutation '$mutationId'." }
            if ($record.Event -eq 'RecoveryIntent') {
                if ($openEntries.ContainsKey($mutationId)) { throw "Registry-policy recovery mutation '$mutationId' has overlapping recovery intents." }
                if (-not $recoveryIds[$recoveryId].ContainsKey($mutationId)) { throw "Registry-policy recovery '$recoveryId' was not started for mutation '$mutationId'." }
                $ownerIntent = $OwnershipState.Mutations[$mutationId].Intent
                if ([string]$record.EntryId -ne [string]$ownerIntent.Entry.EntryId -or
                    $null -eq $record.PSObject.Properties['PriorDefinition'] -or $null -eq $record.PSObject.Properties['PriorLiveValue'] -or $null -eq $record.PSObject.Properties['IntendedState']) {
                    throw "Registry-policy recovery intent for '$mutationId' has an invalid entry or incomplete state snapshot."
                }
                $ownerDefinition = @($ownerIntent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredDefinition'] })
                $ownerLiveValue = @($ownerIntent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredValue'] })
                if ($ownerDefinition.Count -ne 1 -or $ownerLiveValue.Count -ne 1 -or
                    (ConvertTo-Json -InputObject $record.PriorDefinition -Compress -Depth 8) -ne (ConvertTo-Json -InputObject $ownerDefinition[0].StoredDefinition -Compress -Depth 8) -or
                    (ConvertTo-Json -InputObject $record.PriorLiveValue -Compress -Depth 8) -ne (ConvertTo-Json -InputObject $ownerLiveValue[0].StoredValue -Compress -Depth 8) -or
                    (ConvertTo-Json -InputObject $record.IntendedState -Compress -Depth 8) -ne (ConvertTo-Json -InputObject $ownerIntent.IntendedState -Compress -Depth 8)) {
                    throw "Registry-policy recovery intent for '$mutationId' does not match its owned mutation history."
                }
                $openEntries[$mutationId] = $record
            } elseif ($record.Event -in @('RecoveryCompleted', 'RecoveryPartial', 'RecoveryFailed', 'RecoveryUncertain', 'RecoveryUnsupported')) {
                if (-not $openEntries.ContainsKey($mutationId) -or [string]$record.EntryId -ne [string]$openEntries[$mutationId].EntryId -or
                    [string]$record.RecoveryId -ne [string]$openEntries[$mutationId].RecoveryId) {
                    throw "Registry-policy recovery terminal '$($record.Event)' has no matching intent for '$mutationId'."
                }
                if ($record.Event -eq 'RecoveryCompleted') {
                    if ([string]$record.ImportStatus -ne 'Succeeded' -or [string]$record.RefreshStatus -ne 'Succeeded' -or
                        $null -eq $record.ObservedState -or $null -eq $record.ObservedState.Definition -or $null -eq $record.ObservedState.LiveValue -or $null -eq $record.ObservedState.Refresh) {
                        throw "Completed registry-policy recovery '$mutationId' has no successful import, refresh, and final observations."
                    }
                } elseif ([string]::IsNullOrWhiteSpace([string]$record.Reason)) {
                    throw "Registry-policy recovery outcome '$($record.Event)' for '$mutationId' has no reason."
                }
                $openEntries.Remove($mutationId)
                $entries[$mutationId] = [pscustomobject]@{ Intent = $record; Terminal = $record }
            } elseif ($record.Event -ne 'RecoveryStarted') { throw "Registry-policy recovery journal contains unsupported event '$($record.Event)'." }
        }
        $records.Add($record)
        $sequence++
    }
    foreach ($mutationId in @($openEntries.Keys)) { $entries[$mutationId] = [pscustomobject]@{ Intent = $openEntries[$mutationId]; Terminal = $null } }
    return [pscustomobject]@{ Records = $records.ToArray(); Entries = $entries; NextSequence = $sequence }
}

function Write-LocalGpoRegistryPolicyRecoveryJournalRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [Parameter(Mandatory = $true)]$Record)

    $path = Get-LocalGpoRegistryPolicyRecoveryJournalPath -Manifest $Manifest
    $state = Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $Manifest -OwnershipState $script:LocalGpoRecoveryOwnershipState
    $data = [ordered]@{
        SchemaVersion = '1.0.0'; Sequence = [int]$state.NextSequence; RunId = [string]$Manifest.RunId
        SessionId = [string]$Manifest.Ownership.SessionId; AtUtc = [DateTime]::UtcNow.ToString('o')
    }
    foreach ($property in $Record.PSObject.Properties) { if (-not $data.Contains($property.Name)) { $data[$property.Name] = $property.Value } }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($existing in $state.Records) { $lines.Add((ConvertTo-Json -InputObject $existing -Depth 20 -Compress)) }
    $lines.Add((ConvertTo-Json -InputObject $data -Depth 20 -Compress))
    $temporary = '{0}.{1}.tmp' -f $path, [guid]::NewGuid().ToString('N')
    $previous = '{0}.{1}.previous' -f $path, [guid]::NewGuid().ToString('N')
    try {
        Write-LocalGpoDurableText -Path $temporary -Text (($lines -join [Environment]::NewLine) + [Environment]::NewLine)
        if (Test-Path -LiteralPath $path -PathType Leaf) { [IO.File]::Replace($temporary, $path, $previous) }
        else { [IO.File]::Move($temporary, $path) }
        Sync-LocalGpoBackupFile -Path $path
        $verified = Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $Manifest -OwnershipState $script:LocalGpoRecoveryOwnershipState
        if ($verified.NextSequence -ne ($state.NextSequence + 1) -or [string]$verified.Records[-1].Event -ne [string]$data.Event) {
            throw 'Registry-policy recovery journal replacement failed full-history verification.'
        }
        if (Test-Path -LiteralPath $previous -PathType Leaf) { Remove-Item -LiteralPath $previous -Force -ErrorAction Stop }
    } catch {
        if ((Test-Path -LiteralPath $previous -PathType Leaf) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            $failed = '{0}.{1}.failed' -f $path, [guid]::NewGuid().ToString('N')
            [IO.File]::Replace($previous, $path, $failed)
            Remove-Item -LiteralPath $failed -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
        throw "Could not durably append registry-policy recovery history: $($_.Exception.Message)"
    }
}

function New-LocalGpoRegistryPolicyRecoveryEntryPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$MutationState, [Parameter(Mandatory = $true)]$MutationCatalog)

    $intent = $MutationState.Intent
    $entryId = [string]$intent.Entry.EntryId
    $result = [ordered]@{ MutationId = [string]$intent.MutationId; EntryId = $entryId; Status = 'Ready'; Reason = $null; ExpectedDefinition = $null }
    if ([string]$intent.MutationSchemaVersion -ne '1.1.0') {
        $result.Status = 'Unsupported'; $result.Reason = 'Registry mutation journal lacks live-value and refresh observations.'
        return [pscustomobject]$result
    }
    $definition = @($MutationCatalog | Where-Object EntryId -eq $entryId)
    if ($definition.Count -ne 1 -or [string]$definition[0].Type -ne 'MachineRegistryPolValue') {
        throw "Owned registry-policy mutation '$entryId' does not match the current package catalog."
    }
    $targetIdentity = [string]$definition[0].Identity -replace '^(?i:MachineRegistryPol):', ''
    $separator = $targetIdentity.LastIndexOf('\')
    if ($separator -lt 1 -or $separator -eq ($targetIdentity.Length - 1)) { throw "Registry-policy catalog identity for '$entryId' is malformed." }
    $targetPath = ConvertTo-LocalGpoMachineRegistryPath -Path $targetIdentity.Substring(0, $separator)
    $targetName = $targetIdentity.Substring($separator + 1)
    $storedDefinitionRefs = @($intent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredDefinition'] })
    $storedLiveRefs = @($intent.PriorStateReferences | Where-Object { $null -ne $_.PSObject.Properties['StoredValue'] })
    if ($storedDefinitionRefs.Count -ne 1 -or $storedLiveRefs.Count -ne 1) { throw "Owned registry-policy mutation '$entryId' has incomplete prior definition/live-state evidence." }
    $priorDefinition = $storedDefinitionRefs[0].StoredDefinition
    $priorLiveValue = $storedLiveRefs[0].StoredValue
    if (-not [string]::Equals((ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$priorDefinition.Path)), $targetPath, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$priorDefinition.Name, $targetName, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals((ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$priorLiveValue.Path)), $targetPath, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$priorLiveValue.Name, $targetName, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Owned registry-policy mutation '$entryId' prior-state selectors do not match its catalog identity."
    }
    if ([bool]$priorDefinition.Present) {
        if ([string]$priorDefinition.Type -notin @('DWord', 'String')) {
            $result.Status = 'Unsupported'; $result.Reason = "Captured machine policy type '$($priorDefinition.Type)' is not safely supported for restore."
            return [pscustomobject]$result
        }
        $null = ConvertTo-LocalGpoPolicyPayload -Type ([string]$priorDefinition.Type) -Value $priorDefinition.Value
    } elseif ($null -ne $priorDefinition.Type -or $null -ne $priorDefinition.Value) {
        throw "Owned registry-policy mutation '$entryId' has malformed prior definition absence evidence."
    }
    if ([string]$priorLiveValue.Status -notin @('Captured', 'Absent') -or
        ([string]$priorLiveValue.Status -eq 'Captured' -and -not [bool]$priorLiveValue.Present) -or
        ([string]$priorLiveValue.Status -eq 'Absent' -and [bool]$priorLiveValue.Present)) {
        throw "Owned registry-policy mutation '$entryId' has malformed prior live-value evidence."
    }
    if ([bool]$priorLiveValue.Present) {
        try { $null = ConvertTo-LocalGpoRegistryRecoveryValue -Type ([string]$priorLiveValue.Type) -Value $priorLiveValue.Value }
        catch { $result.Status = 'Unsupported'; $result.Reason = $_.Exception.Message; return [pscustomobject]$result }
    } elseif ($null -ne $priorLiveValue.Type -or $null -ne $priorLiveValue.Value) {
        throw "Owned registry-policy mutation '$entryId' has malformed prior live-value absence evidence."
    }
    $intended = $intent.IntendedState
    if ($null -eq $intended -or $null -eq $intended.PSObject.Properties['Present']) { throw "Owned registry-policy mutation '$entryId' has malformed intended state." }
    if ([bool]$intended.Present) {
        if ([string]$intended.Type -notin @('DWord', 'String')) { throw "Owned registry-policy mutation '$entryId' has an unsupported intended type." }
        $null = ConvertTo-LocalGpoPolicyPayload -Type ([string]$intended.Type) -Value $intended.Value
    } elseif ($null -ne $intended.Type -or $null -ne $intended.Value) { throw "Owned registry-policy mutation '$entryId' has malformed intended absence state." }
    $fixed = @{
        'SMB.SMB1' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]0 }
        'SMB.SMB2' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]1 }
        'SMB.EnableSecuritySignature' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]1 }
        'SMB.RequireSecuritySignature' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]1 }
        'WDigest.UseLogonCredential' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]0 }
        'RDP.Policy.fDenyTSConnections' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]1 }
        'RDP.Policy.UserAuthentication' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]1 }
        'WinRM.Policy.AllowAutoConfig' = [pscustomobject]@{ Type = 'DWord'; Value = [uint32]0 }
        'PowerShell.ExecutionPolicy' = [pscustomobject]@{ Type = 'String'; Value = 'Restricted' }
    }
    if ($fixed.ContainsKey($entryId) -and (-not [bool]$intended.Present -or
        [string]$intended.Type -ne [string]$fixed[$entryId].Type -or
        -not (Test-LocalGpoMachineRegistryPolicyDefinitionEqual -Left $intended -Right ([pscustomobject]@{ Present = $true; Type = $fixed[$entryId].Type; Value = $fixed[$entryId].Value })))) {
        throw "Owned registry-policy mutation '$entryId' has a tampered hardening intention."
    }
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryPath -Value $targetPath -Force
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryName -Value $targetName -Force
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryPriorDefinition -Value $priorDefinition -Force
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryPriorLiveValue -Value $priorLiveValue -Force
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryObservedState -Value $(if ($null -ne $MutationState.Terminal) { $MutationState.Terminal.ObservedState } else { $null }) -Force
    $intent | Add-Member -MemberType NoteProperty -Name RecoveryTerminalEvent -Value $(if ($null -ne $MutationState.Terminal) { [string]$MutationState.Terminal.Event } else { $null }) -Force
    $result.TargetPath = $targetPath
    $result.TargetName = $targetName
    $result.PriorDefinition = $priorDefinition
    $result.PriorLiveValue = $priorLiveValue
    $result.IntendedState = $intended
    $result.ExpectedDefinition = [pscustomobject]@{
        Path = $targetPath; Name = $targetName; Present = [bool]$intended.Present; Type = $intended.Type; Value = $intended.Value
    }
    $result.MutationState = $MutationState
    return [pscustomobject]$result
}

function Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual {
    [CmdletBinding()]
    param($Left, $Right)
    if ($null -eq $Left -or $null -eq $Right) { return $false }
    if (-not [string]::Equals((ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$Left.Path)), (ConvertTo-LocalGpoMachineRegistryPath -Path ([string]$Right.Path)), [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$Left.Name, [string]$Right.Name, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    return Test-LocalGpoMachineRegistryPolicyDefinitionEqual -Left $Left -Right $Right
}

function New-LocalGpoRegistryPolicyExpectedLiveState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Definition, [Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    if (-not [bool]$Definition.Present) { return [pscustomobject]@{ Path = $Path; Name = $Name; Present = $false; Type = $null; Value = $null; Status = 'Absent' } }
    $liveType = if ([string]$Definition.Type -eq 'DWord') { 'DWord' } else { 'String' }
    return [pscustomobject]@{ Path = $Path; Name = $Name; Present = $true; Type = $liveType; Value = $Definition.Value; Status = 'Captured' }
}

function Test-LocalGpoRegistryPolicyRecoveryCurrentState {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)]$CurrentState, [Parameter(Mandatory = $true)]$RecoveryHistory)

    $intent = $Plan.MutationState.Intent
    $priorDefinition = $Plan.PriorDefinition
    $priorLive = $Plan.PriorLiveValue
    $currentDefinition = $CurrentState.Definition
    $currentLive = $CurrentState.LiveValue
    $priorPolicyLive = New-LocalGpoRegistryPolicyExpectedLiveState -Definition $priorDefinition -Path ('HKLM:\' + $Plan.TargetPath) -Name $Plan.TargetName
    $priorLiveMatch = Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $priorLive
    if ([bool]$priorDefinition.Present) { $priorLiveMatch = $priorLiveMatch -or (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $priorPolicyLive) }
    $priorMatch = (Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $currentDefinition -Right $priorDefinition) -and $priorLiveMatch
    $history = $RecoveryHistory.Entries[[string]$intent.MutationId]
    if ($null -ne $history -and $null -ne $history.Terminal -and [string]$history.Terminal.Event -eq 'RecoveryCompleted') {
        $completedObservation = $history.Terminal.ObservedState
        $completedMatch = $priorMatch -and $null -ne $completedObservation -and
            (Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $currentDefinition -Right $completedObservation.Definition) -and
            (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $completedObservation.LiveValue)
        return [pscustomobject]@{ Status = if ($completedMatch) { 'AlreadyRestored' } else { 'Conflict' }; Reason = if ($completedMatch) { 'A prior recovery completed and the target still matches its captured state.' } else { 'The registry changed after a previously completed recovery.' } }
    }
    if ($null -ne $history -and $null -ne $history.Terminal -and [string]$history.Terminal.Event -eq 'RecoveryUnsupported') {
        return [pscustomobject]@{ Status = 'Unsupported'; Reason = [string]$history.Terminal.Reason }
    }
    if ($null -ne $history -and $null -ne $history.Terminal -and [string]$history.Terminal.Event -eq 'RecoveryUncertain' -and -not $priorMatch) {
        return [pscustomobject]@{ Status = 'Conflict'; Reason = [string]$history.Terminal.Reason }
    }
    $hasTerminalEvent = $null -ne $history.Terminal -and $history.Terminal.PSObject.Properties['Event']
$recoveryInProgress = $null -ne $history -and ($null -eq $history.Terminal -or -not $hasTerminalEvent -or [string]$history.Terminal.Event -in @('RecoveryPartial', 'RecoveryFailed', 'RecoveryUncertain'))
    if ($priorMatch) {
        if ($recoveryInProgress) {
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'Recovery is incomplete; current policy and live state match the captured state or the restored policy result, so the captured live value can be reapplied.' }
        }
        return [pscustomobject]@{ Status = 'AlreadyRestored'; Reason = 'Current policy and live state already match the captured prior state.' }
    }
    $observed = $intent.RecoveryObservedState
    if ($null -ne $observed -and $null -ne $observed.Definition -and $null -ne $observed.LiveValue) {
        if ((Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $currentDefinition -Right $observed.Definition) -and
            (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $observed.LiveValue)) {
            return [pscustomobject]@{ Status = 'Ready'; Reason = 'Current policy and live state match the durable mutation observation.' }
        }
        if ([string]$observed.Refresh.RefreshStatus -eq 'Succeeded' -and
            (Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $currentDefinition -Right $Plan.ExpectedDefinition)) {
            $refreshedLive = New-LocalGpoRegistryPolicyExpectedLiveState -Definition $Plan.ExpectedDefinition -Path ('HKLM:\' + $Plan.TargetPath) -Name $Plan.TargetName
            if (-not (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $refreshedLive)) {
                return [pscustomobject]@{ Status = 'Conflict'; Reason = 'The journal records a successful policy refresh, but the live registry value no longer matches that refreshed policy.' }
            }
        }
    }
    $intendedLive = New-LocalGpoRegistryPolicyExpectedLiveState -Definition $Plan.ExpectedDefinition -Path ('HKLM:\' + $Plan.TargetPath) -Name $Plan.TargetName
    $expectedDefinitions = @($priorDefinition, $Plan.ExpectedDefinition)
    $definitionMatch = $false
    foreach ($candidate in $expectedDefinitions) {
        if (Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $currentDefinition -Right $candidate) { $definitionMatch = $true; break }
    }
    $liveMatch = (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $priorLive) -or
        (Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $currentLive -Right $intendedLive)
    if ($definitionMatch -and $liveMatch) {
        return [pscustomobject]@{ Status = 'Ready'; Reason = 'Current policy state is a safe prior, intended, or interrupted-recovery state.' }
    }
    return [pscustomobject]@{ Status = 'Conflict'; Reason = 'Current policy or live value differs from every journaled state; refusing to overwrite the newer value.' }
}

function Get-LocalGpoRecoveryOrderingBlockerList {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Ordering, [Parameter(Mandatory = $true)][string]$MutationId)

    # Always return a real array. `$x = if (...) { @($one) } else { @() }` unrolls a
    # single blocker into a bare PSCustomObject, and Windows PowerShell 5.1 has no
    # intrinsic .Count on that, so `.Count -gt 0` was false and a later overlapping
    # owner was silently ignored. The leading comma stops pipeline unrolling.
    $found = New-Object 'System.Collections.Generic.List[object]'
    if ($Ordering.Blockers.ContainsKey($MutationId)) {
        foreach ($blocker in $Ordering.Blockers[$MutationId]) { $found.Add($blocker) }
    }
    return , $found.ToArray()
}

function Invoke-LocalGpoOwnedRegistryPolicyRecovery {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60,
        [switch]$DeferLiveValueRestore,
        [AllowEmptyCollection()][string[]]$MutationIds
    )

    $recoveryId = [guid]::NewGuid().ToString('N')
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $restoredCount = 0
    $partialCount = 0
    $unsupportedCount = 0
    $failedCount = 0
    $uncertainCount = 0
    $plannedCount = 0
    $recoveryStarted = $false
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $pendingLiveRestores = New-Object 'System.Collections.Generic.List[object]'
    $previousLGPOPath = [string]$script:ConfiguredLGPOPath
    try {
        if ($null -ne $script:LocalGpoOwnershipSession) {
            throw 'An ownership session is active in this process; registry-policy recovery cannot run concurrently with hardening.'
        }
        if (-not (Test-LocalGpoRegistryRecoveryWindowsHost)) {
            return [pscustomobject]@{ Status = 'Unsupported'; RecoveryId = $recoveryId; Entries = @(); Error = 'Registry-policy recovery requires Windows.' }
        }
        $validated = Assert-LocalGpoRegistryPolicyRecoveryManifest -ManifestPath $ManifestPath -LGPOPath $LGPOPath
        $manifest = $validated.Manifest
        $script:LocalGpoRecoveryOwnershipState = $validated.JournalState
        $catalog = @(Get-LocalGpoOperationMutationDefinitions)
        $recoveryHistory = Get-LocalGpoRegistryPolicyRecoveryJournalState -Manifest $manifest -OwnershipState $validated.JournalState
        if ($PSBoundParameters.ContainsKey('MutationIds')) {
            $requestedIds = @($MutationIds | ForEach-Object { [string]$_ } | Sort-Object -Unique)
            if ($requestedIds.Count -ne @($MutationIds).Count) { throw 'Registry recovery mutation filter contains duplicate or empty IDs.' }
            $knownIds = @($validated.JournalState.Mutations.Values | Where-Object {
                [string]$_.Intent.Entry.Type -eq 'MachineRegistryPolValue'
            } | ForEach-Object { [string]$_.Intent.MutationId })
            $unknownIds = @($requestedIds | Where-Object { $_ -notin $knownIds })
            if ($unknownIds.Count -gt 0) { throw "Registry recovery mutation filter contains unknown IDs: $($unknownIds -join ', ')." }
        } else { $requestedIds = $null }
        $policyMutationIds = @($validated.JournalState.Mutations.Values | Where-Object {
            [string]$_.Intent.Entry.Type -eq 'MachineRegistryPolValue' -and
            ($null -eq $requestedIds -or [string]$_.Intent.MutationId -in $requestedIds)
        } | ForEach-Object { [string]$_.Intent.MutationId })
        $ordering = Get-LocalGpoRecoveryOrderingAssessment -ManifestPath $validated.ManifestPath -Manifest $manifest `
            -OwnershipState $validated.JournalState -CurrentMutationIds $policyMutationIds
        $plans = New-Object 'System.Collections.Generic.List[object]'
        foreach ($mutationState in @($validated.JournalState.Mutations.Values)) {
            if ([string]$mutationState.Intent.Entry.Type -ne 'MachineRegistryPolValue') { continue }
            if ($null -ne $requestedIds -and [string]$mutationState.Intent.MutationId -notin $requestedIds) { continue }
            $plan = New-LocalGpoRegistryPolicyRecoveryEntryPlan -MutationState $mutationState -MutationCatalog $catalog
            $existingRecovery = $recoveryHistory.Entries[[string]$plan.MutationId]
            $terminal = $existingRecovery.Terminal
            $hasTerminalEvent = $null -ne $terminal -and $terminal.PSObject.Properties['Event']
            if (-not $hasTerminalEvent) {
                $plan | Add-Member -MemberType NoteProperty -Name RecoveryIntent -Value $existingRecovery.Intent -Force
            }
            $orderingBlockers = Get-LocalGpoRecoveryOrderingBlockerList -Ordering $ordering -MutationId ([string]$plan.MutationId)
            if ($orderingBlockers.Count -gt 0) {
                $blockerSummary = @($orderingBlockers | ForEach-Object {
                    if (-not [string]::IsNullOrWhiteSpace([string]$_.Reason)) { [string]$_.Reason }
                    else { "run '$($_.LaterRunId)' mutation '$($_.LaterMutationId)' ($($_.LaterLifecycleStatus)) owns '$($_.ResourceIdentity)'" }
                } | Sort-Object -Unique) -join '; '
                $plan.Status = 'Uncertain'
                $plan.Reason = "Recovery ordering is unresolved because a later overlapping owner exists: $blockerSummary"
                $plan | Add-Member -MemberType NoteProperty -Name OrderingBlockers -Value $orderingBlockers -Force
            }
            if ($plan.Status -eq 'Ready') {
                try {
                    $path = 'HKLM:\' + [string]$plan.TargetPath
                    $definition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $LGPOPath
                    $liveValue = Get-LocalGpoRegistryValueState -Path $path -Name $plan.TargetName
                    $plan | Add-Member -MemberType NoteProperty -Name CurrentState -Value ([pscustomobject]@{ Definition = $definition; LiveValue = $liveValue; Refresh = $null }) -Force
                    $decision = Test-LocalGpoRegistryPolicyRecoveryCurrentState -Plan $plan -CurrentState $plan.CurrentState -RecoveryHistory $recoveryHistory
                    $plan.Status = [string]$decision.Status
                    $plan.Reason = [string]$decision.Reason
                } catch {
                    $plan.Status = 'Uncertain'
                    $plan.Reason = "Could not observe current owned registry state for '$($plan.TargetPath)\$($plan.TargetName)': $($_.Exception.Message)"
                }
            }
            $plans.Add($plan)
        }
        if ($plans.Count -eq 0) {
            return [pscustomobject]@{ Status = 'Unsupported'; RecoveryId = $recoveryId; Entries = @(); Error = 'Ownership history contains no machine Registry.pol mutations.' }
        }
        $readyPlans = @($plans | Where-Object Status -eq 'Ready')
        if ($readyPlans.Count -gt 0) {
            $resolvedLGPO = Install-LGPO -LGPOPath $LGPOPath
            $script:ConfiguredLGPOPath = $resolvedLGPO
        }
        $script:LocalGpoRecoveryOwnershipState = $validated.JournalState
        foreach ($plan in $plans) {
            if ($plan.Status -eq 'AlreadyRestored') {
                $entryResult = [pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'AlreadyRestored'; Reason = $plan.Reason }
                $entries.Add($entryResult); $restoredCount++; continue
            }
            if ($plan.Status -eq 'Unsupported') {
                $unsupportedCount++
                $entryResult = [pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'Unsupported'; Reason = $plan.Reason }
                $entries.Add($entryResult); continue
            }
            if ($plan.Status -eq 'Conflict' -or $plan.Status -eq 'Uncertain') {
                $uncertainCount++
                if ($null -ne $plan.PSObject.Properties['OrderingBlockers'] -and -not $WhatIfPreference) {
                    if (-not $recoveryStarted) {
                        Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                            Event = 'RecoveryStarted'; RecoveryId = $recoveryId; MutationIds = @($plans | ForEach-Object MutationId)
                        })
                        $recoveryStarted = $true
                    }
                    $entryRecoveryId = $recoveryId
                    if ($null -ne $plan.RecoveryIntent) {
                        $entryRecoveryId = [string]$plan.RecoveryIntent.RecoveryId
                    } else {
                        Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                            Event = 'RecoveryIntent'; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                            PriorDefinition = $plan.PriorDefinition; PriorLiveValue = $plan.PriorLiveValue; IntendedState = $plan.IntendedState
                        })
                    }
                    Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                        Event = 'RecoveryUncertain'; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                        ImportStatus = 'NotStarted'; RefreshStatus = 'NotStarted'; ObservedState = $plan.CurrentState
                        OrderingBlockers = @($plan.OrderingBlockers); Reason = [string]$plan.Reason
                    })
                }
                $entryResult = [pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'Uncertain'; Reason = $plan.Reason }
                $entries.Add($entryResult); continue
            }
            if (-not $PSCmdlet.ShouldProcess(('{0}\{1}' -f $plan.TargetPath, $plan.TargetName), 'Restore owned Local Group Policy registry entry')) {
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'Planned'; Reason = $plan.Reason })
                $plannedCount++
                continue
            }
            if (-not $recoveryStarted) {
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = 'RecoveryStarted'; RecoveryId = $recoveryId; MutationIds = @($plans | ForEach-Object MutationId)
                })
                $recoveryStarted = $true
            }
            $entryRecoveryId = $recoveryId
            if ($null -ne $plan.RecoveryIntent) {
                # A crash may leave a durable intent without its terminal event. Reuse that
                # intent's recovery ID and continue it instead of appending an overlapping one.
                $entryRecoveryId = [string]$plan.RecoveryIntent.RecoveryId
            } else {
                $intentRecord = [pscustomobject]@{
                    Event = 'RecoveryIntent'; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    PriorDefinition = $plan.PriorDefinition; PriorLiveValue = $plan.PriorLiveValue; IntendedState = $plan.IntendedState
                }
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record $intentRecord
            }
            $progress = @{ ImportStatus = 'NotStarted'; ImportExitCode = $null; RefreshStatus = 'NotStarted'; RefreshExitCode = $null }
            try {
                $path = 'HKLM:\' + [string]$plan.TargetPath
                $importArguments = @{ RegistryPath = $path; ValueName = $plan.TargetName; LGPOPath = $resolvedLGPO; Progress = $progress; RefreshTimeoutSeconds = $RefreshTimeoutSeconds }
                if ([bool]$plan.PriorDefinition.Present) {
                    $importArguments.Type = [string]$plan.PriorDefinition.Type
                    $importArguments.Value = $plan.PriorDefinition.Value
                    $null = Invoke-LocalGpoMachineRegistryPolicyImport @importArguments
                } else {
                    $null = Invoke-LocalGpoMachineRegistryPolicyImport @importArguments -Clear
                }
                $finalDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                $definitionRestored = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $finalDefinition -Right $plan.PriorDefinition
                if (-not $definitionRestored) {
                    throw 'Restored policy definition did not match the captured prior state after refresh.'
                }
                # gpupdate refreshes every machine policy definition. Defer
                # tattooed live-value restoration until all selected policy
                # imports and refreshes finish, or a later entry can overwrite
                # an earlier entry's restored live value.
                $pendingLiveRestores.Add([pscustomobject]@{
                    Plan = $plan; RecoveryId = $entryRecoveryId; Progress = $progress
                })
            } catch {
                $errorText = $_.Exception.Message
                $observedAfterFailure = $null
                try {
                    $observedAfterFailure = [pscustomobject]@{
                        Definition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath ('HKLM:\' + [string]$plan.TargetPath) -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                        LiveValue = Get-LocalGpoRegistryValueState -Path ('HKLM:\' + [string]$plan.TargetPath) -Name $plan.TargetName
                        Refresh = [pscustomobject]$progress
                    }
                } catch { $errorText += " Current-state observation failed: $($_.Exception.Message)" }
                $policyAtPrior = $false
                if ($null -ne $observedAfterFailure) {
                    $policyAtPrior = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $observedAfterFailure.Definition -Right $plan.PriorDefinition
                }
                $terminalEvent = if ($policyAtPrior -or [string]$progress.ImportStatus -eq 'Succeeded') { 'RecoveryPartial' } elseif ([string]$progress.ImportStatus -eq 'Failed' -or [string]$progress.ImportStatus -eq 'NotStarted') { 'RecoveryFailed' } else { 'RecoveryUncertain' }
$entryStatus = if ($terminalEvent -eq 'RecoveryPartial') { 'Partial' } elseif ($terminalEvent -eq 'RecoveryFailed') { 'Failed' } else { 'Uncertain' }
                if ($entryStatus -eq 'Partial') { $partialCount++ } elseif ($entryStatus -eq 'Failed') { $failedCount++ } else { $uncertainCount++ }
                $errors.Add("$($plan.EntryId): $errorText")
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = $terminalEvent; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    ImportStatus = [string]$progress.ImportStatus; RefreshStatus = [string]$progress.RefreshStatus
                    ObservedState = $observedAfterFailure; Reason = $errorText
                })
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = $entryStatus; Reason = $errorText })
            }
        }
        if ($DeferLiveValueRestore) {
            return [pscustomobject]@{
                Status = 'DefinitionsRestored'; RecoveryId = $recoveryId; Entries = $entries.ToArray()
                PendingLiveRestores = $pendingLiveRestores.ToArray(); RestoredCount = $restoredCount
                PartialCount = $partialCount; UnsupportedCount = $unsupportedCount; FailedCount = $failedCount
                UncertainCount = $uncertainCount; PlannedCount = $plannedCount; Errors = $errors.ToArray()
                ManifestPath = [string]$ManifestPath; LGPOPath = [string]$resolvedLGPO
            }
        }
        foreach ($pendingRestore in $pendingLiveRestores) {
            $plan = $pendingRestore.Plan
            $entryRecoveryId = [string]$pendingRestore.RecoveryId
            $progress = $pendingRestore.Progress
            $path = 'HKLM:\' + [string]$plan.TargetPath
            try {
                # Restore the exact captured live value (including absence)
                # after the final policy refresh, independently of the stored
                # Registry.pol definition that was just verified above.
                Set-LocalGpoRegistryRecoveryLiveValue -State $plan.PriorLiveValue
                $finalDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                $finalLiveValue = Get-LocalGpoRegistryValueState -Path $path -Name $plan.TargetName
                $definitionRestored = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $finalDefinition -Right $plan.PriorDefinition
                $liveRestored = Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $finalLiveValue -Right $plan.PriorLiveValue
                if (-not $definitionRestored -or -not $liveRestored) {
                    throw 'Restored policy definition or live value did not match the captured prior state after the final refresh.'
                }
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = 'RecoveryCompleted'; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    ImportStatus = [string]$progress.ImportStatus; RefreshStatus = [string]$progress.RefreshStatus
                    ObservedState = [pscustomobject]@{ Definition = $finalDefinition; LiveValue = $finalLiveValue; Refresh = [pscustomobject]$progress }
                    Reason = 'Captured policy definition and live value were restored and observed.'
                })
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'Complete'; Reason = 'Prior registry policy and live state verified.' })
                $restoredCount++
            } catch {
                $errorText = $_.Exception.Message
                $observedAfterFailure = $null
                try {
                    $observedAfterFailure = [pscustomobject]@{
                        Definition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                        LiveValue = Get-LocalGpoRegistryValueState -Path $path -Name $plan.TargetName
                        Refresh = [pscustomobject]$progress
                    }
                } catch { $errorText += " Current-state observation failed: $($_.Exception.Message)" }
                $policyAtPrior = $false
                if ($null -ne $observedAfterFailure) {
                    $policyAtPrior = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $observedAfterFailure.Definition -Right $plan.PriorDefinition
                }
                $terminalEvent = if ($policyAtPrior -or [string]$progress.ImportStatus -eq 'Succeeded') { 'RecoveryPartial' } else { 'RecoveryUncertain' }
                $entryStatus = if ($terminalEvent -eq 'RecoveryPartial') { 'Partial' } else { 'Uncertain' }
                if ($entryStatus -eq 'Partial') { $partialCount++ } else { $uncertainCount++ }
                $errors.Add("$($plan.EntryId): $errorText")
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = $terminalEvent; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    ImportStatus = [string]$progress.ImportStatus; RefreshStatus = [string]$progress.RefreshStatus
                    ObservedState = $observedAfterFailure; Reason = $errorText
                })
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = $entryStatus; Reason = $errorText })
            }
        }
    } catch {
        $errors.Add($_.Exception.Message)
        return [pscustomobject]@{ Status = 'Failed'; RecoveryId = $recoveryId; Entries = $entries.ToArray(); RestoredCount = $restoredCount; PartialCount = $partialCount; UnsupportedCount = $unsupportedCount; FailedCount = $failedCount; UncertainCount = $uncertainCount; PlannedCount = $plannedCount; Errors = $errors.ToArray() }
    } finally {
        $script:LocalGpoRecoveryOwnershipState = $null
        $script:ConfiguredLGPOPath = $previousLGPOPath
    }
    if ($uncertainCount -gt 0) { $status = 'Uncertain' }
    elseif ($partialCount -gt 0 -or ($failedCount -gt 0 -and $restoredCount -gt 0) -or ($unsupportedCount -gt 0 -and $restoredCount -gt 0) -or ($plannedCount -gt 0 -and ($restoredCount -gt 0 -or $unsupportedCount -gt 0))) { $status = 'Partial' }
    elseif ($failedCount -gt 0) { $status = 'Failed' }
    elseif ($unsupportedCount -gt 0) { $status = if ($restoredCount -gt 0) { 'Partial' } else { 'Unsupported' } }
    elseif ($plannedCount -gt 0) { $status = 'Planned' }
    else { $status = 'Complete' }
    return [pscustomobject]@{
        Status = $status; RecoveryId = $recoveryId; Entries = $entries.ToArray(); RestoredCount = $restoredCount; PartialCount = $partialCount
        UnsupportedCount = $unsupportedCount; FailedCount = $failedCount; UncertainCount = $uncertainCount; PlannedCount = $plannedCount; Errors = $errors.ToArray()
    }
}

function Complete-LocalGpoDeferredRegistryPolicyRecovery {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$DeferredResult,
        [string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )

    $entries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in @($DeferredResult.Entries)) { $entries.Add($entry) }
    $restoredCount = [int]$DeferredResult.RestoredCount
    $partialCount = [int]$DeferredResult.PartialCount
    $unsupportedCount = [int]$DeferredResult.UnsupportedCount
    $failedCount = [int]$DeferredResult.FailedCount
    $uncertainCount = [int]$DeferredResult.UncertainCount
    $plannedCount = [int]$DeferredResult.PlannedCount
    $errors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($errorText in @($DeferredResult.Errors)) { if (-not [string]::IsNullOrWhiteSpace([string]$errorText)) { $errors.Add([string]$errorText) } }
    $previousLGPOPath = [string]$script:ConfiguredLGPOPath
    try {
        if ($null -ne $script:LocalGpoOwnershipSession) {
            throw 'An ownership session is active in this process; deferred registry recovery cannot run concurrently with hardening.'
        }
        $validated = Assert-LocalGpoRegistryPolicyRecoveryManifest -ManifestPath ([string]$DeferredResult.ManifestPath) -LGPOPath $LGPOPath
        $manifest = $validated.Manifest
        $script:LocalGpoRecoveryOwnershipState = $validated.JournalState
        $resolvedLGPO = if (-not [string]::IsNullOrWhiteSpace($LGPOPath)) { Install-LGPO -LGPOPath $LGPOPath } else { [string]$DeferredResult.LGPOPath }
        if ([string]::IsNullOrWhiteSpace($resolvedLGPO)) { $resolvedLGPO = Install-LGPO -LGPOPath $LGPOPath }
        $script:ConfiguredLGPOPath = $resolvedLGPO

        foreach ($pendingRestore in @($DeferredResult.PendingLiveRestores)) {
            $plan = $pendingRestore.Plan
            $entryRecoveryId = [string]$pendingRestore.RecoveryId
            $progress = $pendingRestore.Progress
            $path = 'HKLM:\' + [string]$plan.TargetPath
            try {
                Set-LocalGpoRegistryRecoveryLiveValue -State $plan.PriorLiveValue
                $finalDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                $finalLiveValue = Get-LocalGpoRegistryValueState -Path $path -Name $plan.TargetName
                $definitionRestored = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $finalDefinition -Right $plan.PriorDefinition
                $liveRestored = Test-LocalGpoRegistryRecoveryLiveValueEqual -Left $finalLiveValue -Right $plan.PriorLiveValue
                if (-not $definitionRestored -or -not $liveRestored) {
                    throw 'Restored policy definition or live value did not match the captured prior state after all policy refreshes.'
                }
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = 'RecoveryCompleted'; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    ImportStatus = [string]$progress.ImportStatus; RefreshStatus = [string]$progress.RefreshStatus
                    ObservedState = [pscustomobject]@{ Definition = $finalDefinition; LiveValue = $finalLiveValue; Refresh = [pscustomobject]$progress }
                    Reason = 'Captured policy definition and live value were restored and observed after all definition refreshes.'
                })
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = 'Complete'; Reason = 'Prior registry policy and live state verified.' })
                $restoredCount++
            } catch {
                $errorText = $_.Exception.Message
                $observedAfterFailure = $null
                try {
                    $observedAfterFailure = [pscustomobject]@{
                        Definition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $path -ValueName $plan.TargetName -LGPOPath $resolvedLGPO
                        LiveValue = Get-LocalGpoRegistryValueState -Path $path -Name $plan.TargetName
                        Refresh = [pscustomobject]$progress
                    }
                } catch { $errorText += " Current-state observation failed: $($_.Exception.Message)" }
                $policyAtPrior = $false
                if ($null -ne $observedAfterFailure) {
                    $policyAtPrior = Test-LocalGpoRegistryPolicyRecoveryDefinitionEqual -Left $observedAfterFailure.Definition -Right $plan.PriorDefinition
                }
                $terminalEvent = if ($policyAtPrior -or [string]$progress.ImportStatus -eq 'Succeeded') { 'RecoveryPartial' } else { 'RecoveryUncertain' }
                $entryStatus = if ($terminalEvent -eq 'RecoveryPartial') { 'Partial' } else { 'Uncertain' }
                if ($entryStatus -eq 'Partial') { $partialCount++ } else { $uncertainCount++ }
                $errors.Add("$($plan.EntryId): $errorText")
                Write-LocalGpoRegistryPolicyRecoveryJournalRecord -Manifest $manifest -Record ([pscustomobject]@{
                    Event = $terminalEvent; RecoveryId = $entryRecoveryId; MutationId = $plan.MutationId; EntryId = $plan.EntryId
                    ImportStatus = [string]$progress.ImportStatus; RefreshStatus = [string]$progress.RefreshStatus
                    ObservedState = $observedAfterFailure; Reason = $errorText
                })
                $entries.Add([pscustomobject]@{ MutationId = $plan.MutationId; EntryId = $plan.EntryId; Status = $entryStatus; Reason = $errorText })
            }
        }
    } catch {
        $errors.Add($_.Exception.Message)
        return [pscustomobject]@{
            Status = 'Failed'; RecoveryId = [string]$DeferredResult.RecoveryId; Entries = $entries.ToArray()
            RestoredCount = $restoredCount; PartialCount = $partialCount; UnsupportedCount = $unsupportedCount
            FailedCount = $failedCount; UncertainCount = $uncertainCount; PlannedCount = $plannedCount; Errors = $errors.ToArray()
        }
    } finally {
        $script:LocalGpoRecoveryOwnershipState = $null
        $script:ConfiguredLGPOPath = $previousLGPOPath
    }
    if ($uncertainCount -gt 0) { $status = 'Uncertain' }
    elseif ($partialCount -gt 0 -or ($failedCount -gt 0 -and $restoredCount -gt 0) -or ($unsupportedCount -gt 0 -and $restoredCount -gt 0) -or ($plannedCount -gt 0 -and ($restoredCount -gt 0 -or $unsupportedCount -gt 0))) { $status = 'Partial' }
    elseif ($failedCount -gt 0) { $status = 'Failed' }
    elseif ($unsupportedCount -gt 0) { $status = if ($restoredCount -gt 0) { 'Partial' } else { 'Unsupported' } }
    elseif ($plannedCount -gt 0) { $status = 'Planned' }
    else { $status = 'Complete' }
    return [pscustomobject]@{
        Status = $status; RecoveryId = [string]$DeferredResult.RecoveryId; Entries = $entries.ToArray()
        RestoredCount = $restoredCount; PartialCount = $partialCount; UnsupportedCount = $unsupportedCount
        FailedCount = $failedCount; UncertainCount = $uncertainCount; PlannedCount = $plannedCount; Errors = $errors.ToArray()
    }
}

function Restore-LocalGpoOwnedRegistryPolicy {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)][string]$ManifestPath,
        [string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )

    $arguments = @{ ManifestPath = $ManifestPath; RefreshTimeoutSeconds = $RefreshTimeoutSeconds }
    if ($PSBoundParameters.ContainsKey('LGPOPath')) { $arguments.LGPOPath = $LGPOPath }
    return Invoke-LocalGpoOwnedRegistryPolicyRecovery @arguments
}
