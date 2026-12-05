#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoVerification-' + [guid]::NewGuid().ToString('N'))
$oldWindir = $env:windir

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Get-Check {
    param($Result, [string]$Component, [string]$Name)
    $componentRecord = @($Result.Components | Where-Object Name -eq $Component)
    Assert-True ($componentRecord.Count -eq 1) "component '$Component' is present"
    $check = @($componentRecord[0].Checks | Where-Object Name -eq $Name)
    Assert-True ($check.Count -eq 1) "check '$Name' is present in '$Component'; have: $(@($componentRecord[0].Checks | ForEach-Object Name) -join ', ')"
    return $check[0]
}

function Get-ComponentStatus {
    param($Result, [string]$Component)
    return [string]@($Result.Components | Where-Object Name -eq $Component)[0].Status
}

function Get-FileSnapshot {
    param([string]$Root)
    $lines = foreach ($file in @(Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName)) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        '{0}|{1}|{2}|{3}' -f $file.FullName, $file.Length, $hash, $file.LastWriteTimeUtc.Ticks
    }
    return (@($lines) -join "`n")
}

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = $null
try {
    $module = & $loaderPath -UpstreamModulePath $upstreamRoot
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null

    $windowsRoot = Join-Path $temporaryRoot 'WindowsRoot'
    $machineDirectory = Join-Path $windowsRoot 'System32/GroupPolicy/Machine'
    $secEditDirectory = Join-Path $machineDirectory 'Microsoft/Windows NT/SecEdit'
    New-Item -ItemType Directory -Path $secEditDirectory -Force | Out-Null
    $registryPolPath = Join-Path $machineDirectory 'Registry.pol'
    [IO.File]::WriteAllBytes($registryPolPath, [byte[]](80, 82, 101, 103, 0, 0, 0, 0))
    $templateText = "[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Service General Setting]`r`nWinRM,4,`"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)`"`r`n"
    [IO.File]::WriteAllText((Join-Path $secEditDirectory 'GptTmpl.inf'), $templateText, [Text.Encoding]::Unicode)
    $env:windir = $windowsRoot

    $backupRoot = Join-Path $temporaryRoot 'Backups/run-1'
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    $secretSentinel = 'SENTINEL-SECRET-VALUE-9917'
    $manifestPath = Join-Path $backupRoot 'run-manifest.json'
    $manifestJson = ([pscustomobject]@{
        SchemaVersion = '1.6.0'; Status = 'Ready'; BackupPath = $backupRoot; RunId = 'run-1'
        Selection = [pscustomobject]@{ SelectedOperations = @('Mitigate EternalBlue'); FirewallChangesSelected = $false }
        Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString(); Status = 'Closed'; JournalRelativePath = 'ownership-journal.jsonl' }
        Notes = $secretSentinel
    } | ConvertTo-Json -Depth 6)
    [IO.File]::WriteAllText($manifestPath, $manifestJson, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $backupRoot 'ownership-journal.jsonl'), '{}', [Text.Encoding]::ASCII)
    $fakeLgpo = Join-Path $temporaryRoot 'tools/LGPO.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $fakeLgpo) -Force | Out-Null
    [IO.File]::WriteAllBytes($fakeLgpo, [byte[]](77, 90))
    $emptyCache = Join-Path $temporaryRoot 'empty-cache'
    New-Item -ItemType Directory -Path $emptyCache -Force | Out-Null

    # Install the doubles once. Every write, recovery, and acquisition entry
    # point is a trap that records the call and throws, so a read-only
    # command cannot pass these tests by swallowing a write.
    & $module {
        param($WindowsRoot, $EmptyCache)
        $script:VerifyTrapCalls = New-Object 'System.Collections.Generic.List[string]'
        $trapNames = @(
            'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Set-Service', 'Stop-Service', 'Start-Service',
            'Set-ExecutionPolicy', 'Set-Content', 'Add-Content', 'Out-File', 'Remove-Item', 'Copy-Item', 'Move-Item', 'New-Item',
            'Install-LGPO', 'Get-LocalGpoMachineRegistryPolicyDefinition', 'Invoke-WebRequest', 'Start-BitsTransfer', 'Save-LGPOArchive', 'Expand-LGPOArchive', 'secedit', 'secedit.exe',
            'Start-Process', 'Invoke-LocalGpoBackupNativeCommand', 'Invoke-LocalGpoOwnedMutation', 'Write-LocalGpoDurableText',
            'Write-LocalGpoOwnershipJournalRecord', 'Write-LocalGpoAggregateRecoveryProgress', 'Write-LocalGpoRegistryPolicyRecoveryJournalRecord',
            'Save-LocalGpoBackupManifest', 'Invoke-LocalGpoBoundedPolicyRefresh', 'Invoke-LocalGpoMachineRegistryPolicyImport',
            'Invoke-LocalGpoServicePolicyImport', 'Set-LocalGpoRegistryRecoveryLiveValue', 'Restore-LocalGpoHardening'
        )
        foreach ($trapName in $trapNames) {
            $body = [scriptblock]::Create("`$script:VerifyTrapCalls.Add('$trapName'); throw 'Write trap fired: $trapName'")
            Set-Item -Path ('Function:script:' + $trapName) -Value $body
        }
        Set-Item -Path Function:script:Get-LGPOCacheDirectory -Value ([scriptblock]::Create("param([string]`$CachePath) return '$($EmptyCache -replace "'", "''")'"))
        Set-Item -Path Function:script:Assert-LGPOExecutable -Value {
            param([string]$ExecutablePath)
            $script:V.LgpoInspections.Add($ExecutablePath)
            return [version]'3.0'
        }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            if ($ArgumentList[0] -ne '/parse' -and $ArgumentList[0] -ne '/?') {
                $script:VerifyTrapCalls.Add('LGPO ' + ($ArgumentList -join ' '))
                throw "LGPO write trap fired: $($ArgumentList -join ' ')"
            }
            $script:V.LgpoParseCalls++
            if ($script:V.ParseExitCode -ne 0) { return [pscustomobject]@{ ExitCode = $script:V.ParseExitCode; Output = 'mock parse failure' } }
            $text = 'Computer' + [Environment]::NewLine
            foreach ($record in $script:V.Definitions) {
                if ($record.Type -eq 'DWord') { $data = 'DWORD:0x{0:X8}' -f [uint32]$record.Value } else { $data = 'SZ:' + [string]$record.Value }
                $text += [string]::Join([Environment]::NewLine, @($record.Path, $record.Name, $data)) + [Environment]::NewLine
            }
            return [pscustomobject]@{ ExitCode = 0; Output = $text }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            if ($script:V.LiveFailure) { throw 'mock registry read failure' }
            $key = ($Path + '|' + $Name).ToUpperInvariant()
            if ($script:V.Live.ContainsKey($key)) {
                $value = $script:V.Live[$key]
                return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $true; Present = $true; Type = $value.Type; Value = $value.Value; Status = 'Captured' }
            }
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Get-CimInstance -Value {
            param([string]$ClassName, [string]$Filter, $ErrorAction)
            if ($script:V.CimFailure) { throw 'mock CIM failure' }
            $name = [regex]::Match($Filter, "Name='([^']+)'").Groups[1].Value
            if ($script:V.Services.ContainsKey($name)) { return [pscustomobject]$script:V.Services[$name] }
            return $null
        }
        Set-Item -Path Function:script:Get-SmbServerConfiguration -Value {
            param($ErrorAction)
            if ($script:V.SmbFailure) { throw 'mock SMB failure' }
            return [pscustomobject]$script:V.Smb
        }
        Set-Item -Path Function:script:Get-ExecutionPolicy -Value {
            param([string]$Scope, [switch]$List, $ErrorAction)
            if ($script:V.ExecutionPolicyFailure) { throw 'mock execution policy failure' }
            if ($PSBoundParameters.ContainsKey('Scope')) { return $script:V.ExecScopes[$Scope] }
            return $script:V.ExecEffective
        }
        Set-Item -Path Function:script:Get-LocalGpoMachineIdentity -Value {
            if ($script:V.IdentityFailure) { throw 'mock identity failure' }
            return [pscustomobject]@{ PartOfDomain = [bool]$script:V.PartOfDomain }
        }
        Set-Item -Path Function:script:Test-LocalGpoRegistryRecoveryWindowsHost -Value { return $true }
        Set-Item -Path Function:script:Assert-LocalGpoBackupManifestReady -Value {
            param($Manifest, [string]$ManifestPath, [switch]$AllowPreparing)
            $script:V.HelperCalls.Add('Ready')
            if ($script:V.ReadyFailure) { throw $script:V.ReadyFailure }
        }
        Set-Item -Path Function:script:Assert-LocalGpoBackupManifestArtifacts -Value {
            param($Manifest)
            $script:V.HelperCalls.Add('Artifacts')
            if ($script:V.ArtifactFailure) { throw $script:V.ArtifactFailure }
        }
        Set-Item -Path Function:script:Get-LocalGpoValidatedOwnershipHistory -Value {
            param([string]$ManifestPath)
            $script:V.HelperCalls.Add('History')
            return [pscustomobject]@{ Status = $script:V.HistoryStatus; Effects = @(); Diagnostics = @() }
        }
        Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value {
            param($Manifest, [switch]$AllowPending)
            $script:V.HelperCalls.Add('Journal')
            $mutations = @{}
            $pending = New-Object 'System.Collections.Generic.List[object]'
            foreach ($spec in $script:V.Mutations) {
                $intent = [pscustomobject]@{
                    Sequence = [int]$spec.Sequence; OperationId = 'op-' + $spec.Id; OperationName = 'Op'
                    Entry = [pscustomobject]@{ EntryId = $spec.EntryId; Type = $spec.Type; Identity = 'X:' + $spec.EntryId; PasswordNote = 'password=hunter2' }
                    IntendedState = [pscustomobject]$spec.Intended
                }
                $terminal = $null
                if ($null -ne $spec.Event) { $terminal = [pscustomobject]@{ Event = $spec.Event; ObservedState = [pscustomobject]$spec.Observed } }
                $record = [pscustomobject]@{ Intent = $intent; Terminal = $terminal }
                $mutations[$spec.Id] = $record
                if ($null -eq $terminal) { $pending.Add($record) }
            }
            return [pscustomobject]@{
                Records = @(); Operations = @{}; Pending = @(); Mutations = $mutations; PendingMutations = $pending.ToArray()
                SnapshotActions = @{}; PendingSnapshotActions = @()
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryPolicyRecoveryJournalState -Value {
            param($Manifest, $OwnershipState)
            $script:V.HelperCalls.Add('RecoveryJournal')
            $entries = @{}
            foreach ($id in @($script:V.RecoveredIds)) { $entries[$id] = [pscustomobject]@{ Intent = $null; Terminal = [pscustomobject]@{ Event = 'RecoveryCompleted' } } }
            foreach ($id in @($script:V.RecoveryOpenIds)) { $entries[$id] = [pscustomobject]@{ Intent = $null; Terminal = $null } }
            return [pscustomobject]@{ Records = @(); Entries = $entries; NextSequence = 1 }
        }
        Set-Item -Path Function:script:Get-LocalGpoAggregateRecoveryDependencies -Value {
            param($Effects, $Manifest)
            return [pscustomobject]@{ Chains = @(); EffectIds = @() }
        }
        Set-Item -Path Function:script:Read-LocalGpoAggregateRecoveryProgress -Value {
            param($Manifest, $Effects, $Dependencies)
            $script:V.HelperCalls.Add('Progress')
            return $null
        }
    } $windowsRoot $emptyCache

    function Reset-Fixture {
        param([scriptblock]$Customize)
        & $module {
            param($Customize, $RegistryPolFile, $FakeLgpo)
            $script:VerifyTrapCalls.Clear()
            $smbPath = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            $script:V = @{
                LgpoInspections = New-Object 'System.Collections.Generic.List[string]'
                HelperCalls = New-Object 'System.Collections.Generic.List[string]'
                LgpoParseCalls = 0
                ParseExitCode = 0
                LiveFailure = $false; CimFailure = $false; SmbFailure = $false; ExecutionPolicyFailure = $false; IdentityFailure = $false
                PartOfDomain = $false
                ReadyFailure = $null; ArtifactFailure = $null; HistoryStatus = 'Complete'
                RecoveredIds = @(); RecoveryOpenIds = @()
                Definitions = @(
                    [pscustomobject]@{ Path = $smbPath; Name = 'SMB1'; Type = 'DWord'; Value = 0 }
                    [pscustomobject]@{ Path = $smbPath; Name = 'SMB2'; Type = 'DWord'; Value = 1 }
                    [pscustomobject]@{ Path = $smbPath; Name = 'EnableSecuritySignature'; Type = 'DWord'; Value = 1 }
                    [pscustomobject]@{ Path = $smbPath; Name = 'RequireSecuritySignature'; Type = 'DWord'; Value = 1 }
                    [pscustomobject]@{ Path = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Type = 'DWord'; Value = 0 }
                    [pscustomobject]@{ Path = 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'; Name = 'ExecutionPolicy'; Type = 'String'; Value = 'Restricted' }
                )
                Live = @{
                    ('HKLM:\' + $smbPath + '|SMB1').ToUpperInvariant() = @{ Type = 'DWord'; Value = 0 }
                    ('HKLM:\' + $smbPath + '|SMB2').ToUpperInvariant() = @{ Type = 'DWord'; Value = 1 }
                    ('HKLM:\' + $smbPath + '|EnableSecuritySignature').ToUpperInvariant() = @{ Type = 'DWord'; Value = 1 }
                    ('HKLM:\' + $smbPath + '|RequireSecuritySignature').ToUpperInvariant() = @{ Type = 'DWord'; Value = 1 }
                    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential'.ToUpperInvariant() = @{ Type = 'DWord'; Value = 0 }
                    'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell|ExecutionPolicy'.ToUpperInvariant() = @{ Type = 'String'; Value = 'Restricted' }
                }
                Smb = @{ EnableSMB1Protocol = $false; EnableSMB2Protocol = $true; EnableSecuritySignature = $true; RequireSecuritySignature = $true }
                Services = @{
                    WinRM = @{ StartMode = 'Disabled'; State = 'Stopped' }
                    TermService = @{ StartMode = 'Manual'; State = 'Running' }
                    RemoteRegistry = @{ StartMode = 'Disabled'; State = 'Stopped' }
                    LanmanServer = @{ StartMode = 'Auto'; State = 'Running' }
                }
                ExecScopes = @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined'; Process = 'Undefined'; CurrentUser = 'Undefined'; LocalMachine = 'Restricted' }
                ExecEffective = 'Restricted'
                Mutations = @()
            }
            $completed = @{ Refresh = @{ ImportStatus = 'Succeeded'; RefreshStatus = 'Succeeded' } }
            $sequence = 0
            $specs = New-Object 'System.Collections.Generic.List[object]'
            foreach ($entry in @(@('SMB.SMB1', 0), @('SMB.SMB2', 1), @('SMB.EnableSecuritySignature', 1), @('SMB.RequireSecuritySignature', 1), @('WDigest.UseLogonCredential', 0))) {
                $sequence++
                $specs.Add(@{ Id = 'm' + $sequence; Sequence = $sequence; EntryId = $entry[0]; Type = 'MachineRegistryPolValue'; Intended = @{ Present = $true; Type = 'DWord'; Value = $entry[1] }; Event = 'MutationCompleted'; Observed = $completed })
            }
            $sequence++
            $specs.Add(@{ Id = 'm' + $sequence; Sequence = $sequence; EntryId = 'PowerShell.ExecutionPolicy'; Type = 'MachineRegistryPolValue'; Intended = @{ Present = $true; Type = 'String'; Value = 'Restricted' }; Event = 'MutationCompleted'; Observed = $completed })
            $sequence++
            $specs.Add(@{ Id = 'm' + $sequence; Sequence = $sequence; EntryId = 'ServicePolicy.WinRM'; Type = 'SystemServicePolicy'; Intended = @{ ServiceName = 'WinRM'; StartupType = 'Disabled'; StartupValue = 4 }; Event = 'MutationCompleted'; Observed = @{ Import = @{ Status = 'Succeeded'; RefreshStatus = 'Succeeded' } } })
            $script:V.Mutations = $specs.ToArray()
            if ($null -ne $Customize) { & ([scriptblock]::Create([string]$Customize)) }
        } $(if ($null -ne $Customize) { $Customize.ToString() } else { $null }) $registryPolPath $fakeLgpo
    }

    function Invoke-Verify {
        param([hashtable]$Parameters)
        return (& $module { param($p) Test-LocalGpoHardening @p } $Parameters)
    }

    function Get-ModuleState {
        param([string]$Expression)
        return (& $module ([scriptblock]::Create($Expression)))
    }

    $manifestParameters = @{ ManifestPath = $manifestPath; LGPOPath = $fakeLgpo }

    # --- Export contract ---------------------------------------------------
    $exported = @(Get-Command -Module LocalGpoHardening | ForEach-Object Name)
    Assert-True ('Test-LocalGpoHardening' -in $exported) 'Get-Command -Module LocalGpoHardening lists Test-LocalGpoHardening'
    Assert-True ('Install-LGPO' -in $exported -and 'Restore-LocalGpoHardening' -in $exported) 'existing explicit exports remain'
    $privateNames = @(Get-ModuleState '@(Get-Command -Module LocalGpoHardening | ForEach-Object Name).Count')
    Assert-True ($privateNames[0] -gt 0) 'module command listing is available inside the module'
    Assert-True ('Get-LocalGpoVerificationRegistryCheck' -notin $exported) 'verification helpers stay private'

    # --- Healthy manifest run: no writes, helpers reused --------------------
    Reset-Fixture
    $before = Get-FileSnapshot -Root $backupRoot
    $beforeWindows = Get-FileSnapshot -Root $windowsRoot
    $result = Invoke-Verify $manifestParameters
    Assert-True ($result.Status -eq 'Verified') "healthy host verifies; got $($result.Status): $(@($result.Components | ForEach-Object { foreach ($c in $_.Checks) { if ($c.Status -notin @('Verified','Observed','NotApplicable')) { $c.Name + '=' + $c.Status + ' ' + $c.Detail } } }) -join '; ')"
    Assert-True ($result.Mode -eq 'Manifest') 'manifest mode is reported'
    $calls = @(Get-ModuleState '$script:V.HelperCalls.ToArray()')
    foreach ($expectedCall in @('Ready', 'Artifacts', 'History', 'Journal', 'RecoveryJournal', 'Progress')) {
        Assert-True ($expectedCall -in $calls) "verification reuses the '$expectedCall' helper"
    }
    Assert-True ((Get-FileSnapshot -Root $backupRoot) -eq $before) 'the backup root is unchanged by verification'
    Assert-True ((Get-FileSnapshot -Root $windowsRoot) -eq $beforeWindows) 'the local policy files are unchanged by verification'
    Assert-True (@(Get-ModuleState '$script:VerifyTrapCalls.ToArray()').Count -eq 0) 'no write, recovery, or acquisition trap fired'
    Assert-True ((Get-ModuleState '$script:V.LgpoParseCalls') -ge 1) 'the stored Registry.pol is parsed with the existing LGPO'
    Assert-True ((Get-Check $result 'Smb' 'SMB.Live.EnableSMB1Protocol').Status -eq 'Verified') 'live SMB1 is verified'
    Assert-True ((Get-Check $result 'RegistryPolicy' 'RegistryPolicy.WDigest.UseLogonCredential').Status -eq 'Verified') 'WDigest is verified from definition and live value'
    Assert-True ((Get-Check $result 'ExecutionPolicy' 'ExecutionPolicy.Effective').Status -eq 'Verified') 'execution policy is effective'
    Assert-True ((Get-Check $result 'Services' 'Service.WinRM').Status -eq 'Verified') 'WinRM stopped+Disabled matches the stored policy'
    Assert-True ((Get-Check $result 'RegistryPolicy' 'RegistryPolicy.RDP.Policy.fDenyTSConnections').Status -eq 'Observed') 'unjournaled RDP policy is observed, not judged'

    # --- Credential-free output ---------------------------------------------
    Reset-Fixture { $script:V.ArtifactFailure = 'artifact failed password=hunter2 for the run' }
    $secretResult = Invoke-Verify $manifestParameters
    $serialized = $secretResult | ConvertTo-Json -Depth 12
    Assert-True ($serialized -notmatch 'hunter2') 'failure text is redacted'
    Assert-True ($serialized -notmatch $secretSentinel) 'manifest fields outside the whitelist are not copied'
    Assert-True ((Get-Check $secretResult 'Artifacts' 'Artifacts.RequiredIntegrity').Status -eq 'Mismatch') 'an artifact helper failure is a mismatch'
    Assert-True ($secretResult.Status -eq 'Mismatch') 'artifact failure makes the overall status Mismatch'

    Reset-Fixture { $script:V.ReadyFailure = 'manifest not ready' }
    $notReady = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $notReady 'Manifest' 'Manifest.Ready').Status -eq 'Mismatch') 'a manifest readiness failure is reported'

    Reset-Fixture { $script:V.HistoryStatus = 'Missing' }
    $historyMissing = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $historyMissing 'OwnershipHistory' 'OwnershipHistory.Links').Status -eq 'Unavailable') 'missing ownership history is unavailable, not asserted'
    Assert-True ($historyMissing.Status -eq 'Incomplete') 'unavailable evidence makes the result Incomplete'

    $missingManifest = Invoke-Verify @{ ManifestPath = (Join-Path $backupRoot 'absent.json'); LGPOPath = $fakeLgpo }
    Assert-True ((Get-Check $missingManifest 'Manifest' 'Manifest.Read').Status -eq 'Unavailable') 'a missing manifest is unavailable'

    # --- Import success is not effective equivalence -------------------------
    $smbLiveKey = ('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|SMB1').ToUpperInvariant()
    Reset-Fixture {
        $script:V.Live[('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|SMB1').ToUpperInvariant()] = @{ Type = 'DWord'; Value = 1 }
        $script:V.Smb.EnableSMB1Protocol = $true
    }
    $localOnly = Invoke-Verify $manifestParameters
    $smb1 = Get-Check $localOnly 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1'
    Assert-True ($smb1.Status -eq 'LocalOnly') "a matching definition with a differing live value is LocalOnly, got $($smb1.Status)"
    Assert-True ($smb1.Outcome.ImportStatus -eq 'Succeeded' -and $smb1.Outcome.RefreshStatus -eq 'Succeeded') 'the successful import/refresh outcome is reported separately'
    Assert-True ($localOnly.Status -ne 'Verified') 'import success never produces a Verified result by itself'
    Assert-True ((Get-Check $localOnly 'Smb' 'SMB.Live.EnableSMB1Protocol').Status -eq 'Mismatch') 'live SMB1 enabled is a mismatch'

    Reset-Fixture {
        $script:V.PartOfDomain = $true
        $script:V.Live[('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters|SMB1').ToUpperInvariant()] = @{ Type = 'DWord'; Value = 1 }
    }
    $domainOverride = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $domainOverride 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'DomainOverride') 'a domain-joined host reports a possible domain override'
    Assert-True ($domainOverride.DomainJoined -eq $true) 'domain membership is reported'

    Reset-Fixture {
        $script:V.Definitions = @($script:V.Definitions | Where-Object { $_.Name -ne 'SMB2' })
    }
    $effectiveOnly = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $effectiveOnly 'RegistryPolicy' 'RegistryPolicy.SMB.SMB2').Status -eq 'EffectiveOnly') 'a live value without a stored definition is EffectiveOnly'

    Reset-Fixture {
        $script:V.Definitions = @($script:V.Definitions | Where-Object { $_.Name -ne 'UseLogonCredential' })
        $script:V.Live.Remove('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential'.ToUpperInvariant())
    }
    $neither = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $neither 'RegistryPolicy' 'RegistryPolicy.WDigest.UseLogonCredential').Status -eq 'Mismatch') 'neither definition nor live value present is a mismatch'
    Assert-True ($neither.Status -eq 'Mismatch') 'a mismatch is the overall status'

    # --- Execution policy scopes ---------------------------------------------
    Reset-Fixture { $script:V.ExecScopes.MachinePolicy = 'RemoteSigned'; $script:V.ExecEffective = 'RemoteSigned' }
    $override = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $override 'ExecutionPolicy' 'ExecutionPolicy.LocalMachine').Status -eq 'Verified') 'LocalMachine Restricted is still reported'
    $overrideCheck = Get-Check $override 'ExecutionPolicy' 'ExecutionPolicy.Overrides'
    Assert-True ($overrideCheck.Status -eq 'PolicyOverride' -and $overrideCheck.Detail -match 'MachinePolicy=RemoteSigned') 'a MachinePolicy override is reported'
    Assert-True ($override.Status -eq 'Incomplete') 'an override leaves the result Incomplete rather than Verified'

    Reset-Fixture { $script:V.ExecScopes.UserPolicy = 'Unrestricted'; $script:V.ExecEffective = 'Unrestricted' }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'ExecutionPolicy' 'ExecutionPolicy.Overrides').Detail -match 'UserPolicy=Unrestricted') 'a UserPolicy override is reported'

    Reset-Fixture { $script:V.ExecScopes.LocalMachine = 'RemoteSigned'; $script:V.ExecEffective = 'RemoteSigned' }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'ExecutionPolicy' 'ExecutionPolicy.LocalMachine').Status -eq 'Mismatch') 'LocalMachine not Restricted is a mismatch'

    Reset-Fixture { $script:V.ExecutionPolicyFailure = $true }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'ExecutionPolicy' 'ExecutionPolicy.Scopes').Status -eq 'Unavailable') 'unreadable execution policy scopes are unavailable'

    # --- Services ------------------------------------------------------------
    Reset-Fixture { $script:V.Services.WinRM = @{ StartMode = 'Disabled'; State = 'Running' } }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'Services' 'Service.WinRM').Status -eq 'RestartRequired') 'a Disabled but running service needs a stop or restart'

    Reset-Fixture { $script:V.Services.WinRM = @{ StartMode = 'Auto'; State = 'Running' } }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'Services' 'Service.WinRM').Status -eq 'LocalOnly') 'a stored Disabled definition with live Auto startup is LocalOnly'

    Reset-Fixture { $script:V.CimFailure = $true }
    $cimResult = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $cimResult 'Services' 'Service.WinRM').Status -eq 'Unavailable') 'unreadable services are unavailable'

    Reset-Fixture { $script:V.SmbFailure = $true }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'Smb' 'SMB.Live.EnableSMB1Protocol').Status -eq 'Unavailable') 'unreadable live SMB is unavailable'

    Reset-Fixture { $script:V.LiveFailure = $true }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'Unavailable') 'unreadable live registry values are unavailable'

    # --- Interrupted and recovered effects -----------------------------------
    Reset-Fixture {
        $script:V.Mutations = @($script:V.Mutations | ForEach-Object { if ($_.EntryId -eq 'SMB.SMB1') { $_.Event = $null; $_.Observed = $null }; $_ })
    }
    $interrupted = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $interrupted 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'Interrupted') 'a mutation without a terminal record is Interrupted'
    Assert-True ((Get-Check $interrupted 'OwnershipJournal' 'OwnershipJournal.Pending').Status -eq 'Interrupted') 'the journal reports unresolved intents'
    Assert-True ($interrupted.Status -eq 'Interrupted') 'an interrupted action is the overall status when nothing mismatches'

    Reset-Fixture { $script:V.RecoveredIds = @('m2'); $script:V.Definitions = @($script:V.Definitions | Where-Object { $_.Name -ne 'SMB2' }) }
    $recovered = Invoke-Verify $manifestParameters
    $recoveredCheck = Get-Check $recovered 'RegistryPolicy' 'RegistryPolicy.SMB.SMB2'
    Assert-True ($recoveredCheck.Status -eq 'Recovered' -and $recoveredCheck.Detail -match 'Recovery was recorded') 'a recovered effect is reported as Recovered and not as a mismatch'

    Reset-Fixture { $script:V.RecoveryOpenIds = @('m1') }
    Assert-True ((Get-Check (Invoke-Verify $manifestParameters) 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'Interrupted') 'an interrupted recovery is Interrupted'

    # --- Restart requirements ------------------------------------------------
    Reset-Fixture {
        $script:V.Mutations = @($script:V.Mutations) + @(@{ Id = 'm99'; Sequence = 99; EntryId = 'Telnet.Feature'; Type = 'OptionalFeature'; Intended = @{ Present = $false }; Event = 'MutationCompleted'; Observed = @{ RestartRequired = $true; ObservedFeatureRestartRequired = 'Required' } })
    }
    $restartResult = Invoke-Verify $manifestParameters
    Assert-True ((Get-ComponentStatus $restartResult 'Restart') -eq 'RestartRequired') 'a journaled restart requirement is surfaced'

    # --- LGPO inspection without acquisition ---------------------------------
    Reset-Fixture
    $noLgpo = Invoke-Verify @{ ManifestPath = $manifestPath; LGPOPath = (Join-Path $temporaryRoot 'tools/missing/LGPO.exe') }
    Assert-True ((Get-Check $noLgpo 'Lgpo' 'Lgpo.Executable').Status -eq 'Unavailable') 'an absent LGPO is unavailable'
    Assert-True ((Get-Check $noLgpo 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'Unavailable') 'stored definitions are unavailable without LGPO'
    Assert-True (@(Get-ModuleState '$script:VerifyTrapCalls.ToArray()').Count -eq 0) 'a missing LGPO triggers no Install-LGPO, download, or archive call'

    Reset-Fixture { $script:V.ParseExitCode = 12 }
    $parseFail = Invoke-Verify $manifestParameters
    Assert-True ((Get-Check $parseFail 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'Unavailable') 'a failed LGPO parse is not read as an absent definition'

    $absentPolicyRoot = Join-Path $temporaryRoot 'absent-policy'
    New-Item -ItemType Directory -Path $absentPolicyRoot -Force | Out-Null
    Reset-Fixture { $script:V.Definitions = @() }
    $absentPolicy = Invoke-Verify @{ RegistryPolicyPath = (Join-Path $absentPolicyRoot 'Registry.pol'); ServicePolicyPath = (Join-Path $absentPolicyRoot 'GptTmpl.inf') }
    Assert-True ((Get-Check $absentPolicy 'Lgpo' 'Lgpo.Executable').Status -eq 'NotApplicable') 'no Registry.pol means LGPO is not needed'
    Assert-True ((Get-Check $absentPolicy 'RegistryPolicy' 'RegistryPolicy.SMB.SMB1').Status -eq 'EffectiveOnly') 'absent policy files with live hardened values are EffectiveOnly'
    Assert-True ((Get-ModuleState '$script:V.LgpoInspections.Count') -eq 0) 'LGPO is not even inspected when it is not needed'

    # --- Baseline mode -------------------------------------------------------
    Reset-Fixture
    $baseline = Invoke-Verify @{ LGPOPath = $fakeLgpo }
    Assert-True ($baseline.Mode -eq 'Baseline' -and $baseline.Status -eq 'Verified') 'baseline mode verifies the core entries without a manifest'
    Assert-True (@($baseline.Components | Where-Object Name -eq 'Manifest').Count -eq 0) 'baseline mode does not claim manifest evidence'
    Assert-True ((Get-Check $baseline 'Services' 'Service.WinRM').Status -eq 'Observed') 'baseline mode only observes services'

    # --- Final write-trap accounting ------------------------------------------
    Assert-True ((Get-FileSnapshot -Root $backupRoot) -eq $before) 'the backup root is still unchanged after every scenario'
    Assert-True ((Get-FileSnapshot -Root $windowsRoot) -eq $beforeWindows) 'the policy files are still unchanged after every scenario'

    Write-Host 'Read-only verification assertions passed.' -ForegroundColor Green
} finally {
    if ($null -ne $module) { Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue }
    $env:windir = $oldWindir
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
