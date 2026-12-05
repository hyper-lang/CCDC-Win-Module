#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoRegistryPolicy-' + [guid]::NewGuid().ToString('N'))
$oldWindir = $env:windir

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$ExpectedText, [string]$Message)
    $caught = $null
    try { & $Action } catch { $caught = $_.Exception.Message }
    Assert-True ($null -ne $caught) "$Message throws"
    Assert-True ($caught -match [regex]::Escape($ExpectedText)) "$Message includes '$ExpectedText'; actual: $caught"
}

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = & $loaderPath -UpstreamModulePath $upstreamRoot

function Reset-RegistryPolicyRunState {
    param([Parameter(Mandatory = $true)][string]$StepLabel)

    & $module {
        param([string]$Label)
        $runState = $script:RegistryPolicyTestState.RunState
        $runState.OperationResults = @{ Total = 0; Successful = 0; Failed = 0; Skipped = 0; Warnings = @() }
        $runState.NextStepLabel = $Label
        $runState.Context.OS = [pscustomobject]@{ OSFamily = 'Client11'; OSVersion = 'Windows 11' }
    } $StepLabel
}

function Invoke-RegistryPolicyComponent {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Mitigate-EternalBlue', 'Protect-Mimikatz', 'Set-RestrictedExecutionPolicy')][string]$Name,
        [Parameter(Mandatory = $true)][string]$StepLabel
    )

    Reset-RegistryPolicyRunState -StepLabel $StepLabel
    $runState = & $module { $script:RegistryPolicyTestState.RunState }
    & $module {
        param([string]$ComponentName, [object]$State, [string]$Label)
        switch ($ComponentName) {
            'Mitigate-EternalBlue' { Mitigate-EternalBlue -State $State -StepLabel $Label }
            'Protect-Mimikatz' { Protect-Mimikatz -State $State -StepLabel $Label }
            'Set-RestrictedExecutionPolicy' { Set-RestrictedExecutionPolicy -State $State -StepLabel $Label }
        }
    } $Name $runState $StepLabel
}

try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    $windowsRoot = Join-Path $temporaryRoot 'WindowsRoot'
    $machineDirectory = Join-Path $windowsRoot 'System32/GroupPolicy/Machine'
    New-Item -ItemType Directory -Path $machineDirectory -Force | Out-Null
    $newLine = [Environment]::NewLine
    [IO.File]::WriteAllText((Join-Path $windowsRoot 'System32/GroupPolicy/gpt.ini'), ('[General]' + $newLine + 'Version=327681' + $newLine), [Text.Encoding]::ASCII)
    [IO.File]::WriteAllBytes((Join-Path $machineDirectory 'Registry.pol'), [byte[]](80, 82, 101, 103, 0, 0, 0, 0))
    $env:windir = $windowsRoot

    & $module {
        $script:RegistryPolicyTestState = @{
            Definitions = @{}
            LiveValues = @{}
            Imports = @()
            BoundaryCalls = @()
            Partials = @()
            RefreshCalls = 0
            ImportExitCode = 0
            ApplyBeforeImportFailure = $false
            BumpGptOnImport = $false
            RefreshError = $null
            ParseExitCode = 0
            FailImportNumber = $null
            FailImportExitCode = 23
            ActiveOperationId = $null
            LastObservation = $null
            ExecutionPolicyScopes = @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined'; Process = 'Undefined'; CurrentUser = 'Undefined'; LocalMachine = 'Undefined' }
            EffectiveExecutionPolicy = 'Restricted'
            ExecutionPolicyCalls = @()
            SMBObservationCalls = 0
            AuditOperations = @()
            AuditPrerequisiteCalls = @()
            AuditBodyCalls = 0
            AuditErrors = @()
        }
        $script:RegistryPolicyTestState.RunState = New-HardeningRunState
        $script:RegistryPolicyTestState.RunState.Context.OS = [pscustomobject]@{ OSFamily = 'Client11'; OSVersion = 'Windows 11' }
        Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) return 'C:\Tools\LGPO.exe' }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            if ($ArgumentList[0] -eq '/t') {
                $filePath = $ArgumentList[1]
                $bytes = [IO.File]::ReadAllBytes($filePath)
                if ($bytes.Length -lt 2 -or $bytes[0] -ne 255 -or $bytes[1] -ne 254) { throw 'LGPO text import was not UTF-16LE.' }
                $text = [IO.File]::ReadAllText($filePath, (New-Object System.Text.UnicodeEncoding($false, $true)))
                $script:RegistryPolicyTestState.Imports += ,([pscustomobject]@{ Arguments = @($ArgumentList); Text = $text })
                $importExitCode = [int]$script:RegistryPolicyTestState.ImportExitCode
                if ($null -ne $script:RegistryPolicyTestState.FailImportNumber -and
                    $script:RegistryPolicyTestState.Imports.Count -eq [int]$script:RegistryPolicyTestState.FailImportNumber) {
                    $importExitCode = [int]$script:RegistryPolicyTestState.FailImportExitCode
                }
                $records = @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $text)
                if ($importExitCode -eq 0 -or $script:RegistryPolicyTestState.ApplyBeforeImportFailure) {
                    foreach ($record in $records) {
                        $identity = $record.Path.ToUpperInvariant() + '|' + $record.Name.ToUpperInvariant()
                        if ($record.Type -eq 'CLEAR') { $script:RegistryPolicyTestState.Definitions.Remove($identity) }
                        else { $script:RegistryPolicyTestState.Definitions[$identity] = $record }
                    }
                }
                if ($script:RegistryPolicyTestState.BumpGptOnImport) {
                    $path = Join-Path $env:windir 'System32/GroupPolicy/gpt.ini'
                    $prior = Get-LocalGpoMachinePolicyVersion -GPTPath $path
                    $null = Update-LocalGpoMachinePolicyVersion -GPTPath $path -PriorVersion $prior
                }
                return [pscustomobject]@{ ExitCode = $importExitCode; Output = 'mock import' }
            }
            if ($ArgumentList[0] -eq '/parse') {
                if ($script:RegistryPolicyTestState.ParseExitCode -ne 0) {
                    return [pscustomobject]@{ ExitCode = [int]$script:RegistryPolicyTestState.ParseExitCode; Output = 'mock parse failure' }
                }
                $text = 'Computer' + [Environment]::NewLine
                foreach ($record in $script:RegistryPolicyTestState.Definitions.Values) {
                    if ($record.Type -eq 'DWord') { $data = 'DWORD:0x{0:X8}' -f [uint32]$record.Value }
                    elseif ($record.Type -eq 'String') { $data = 'SZ:' + [string]$record.Value }
                    else { $data = [string]$record.Type }
                    $text += [string]::Join([Environment]::NewLine, @($record.Path, $record.Name, $data)) + [Environment]::NewLine
                }
                return [pscustomobject]@{ ExitCode = 0; Output = $text }
            }
            throw "Unexpected LGPO arguments: $($ArgumentList -join ' ')"
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            $script:RegistryPolicyTestState.RefreshCalls++
            if ($script:RegistryPolicyTestState.RefreshError) { throw $script:RegistryPolicyTestState.RefreshError }
            foreach ($definition in @($script:RegistryPolicyTestState.Definitions.Values)) {
                if ($definition.Type -in @('DWord', 'String')) {
                    $identity = $definition.Path.ToUpperInvariant() + '|' + $definition.Name.ToUpperInvariant()
                    $script:RegistryPolicyTestState.LiveValues[$identity] = [pscustomobject]@{
                        Path = 'HKLM:\' + $definition.Path; Name = $definition.Name; KeyPresent = $true
                        Present = $true; Type = $definition.Type; Value = $definition.Value; Status = 'Captured'
                    }
                    if ($definition.Path -ieq 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -and $definition.Name -ieq 'ExecutionPolicy') {
                        $script:RegistryPolicyTestState.ExecutionPolicyScopes.LocalMachine = [string]$definition.Value
                    }
                }
            }
            [pscustomobject]@{ ExitCode = 0; Output = 'mock refresh' }
        }
        Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
            param([string]$Path, [string]$Name)
            $normalized = ConvertTo-LocalGpoMachineRegistryPath -Path $Path
            $identity = $normalized.ToUpperInvariant() + '|' + $Name.ToUpperInvariant()
            if ($script:RegistryPolicyTestState.LiveValues.ContainsKey($identity)) { return $script:RegistryPolicyTestState.LiveValues[$identity] }
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyPresent = $false; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
        }
        Set-Item -Path Function:script:Get-ExecutionPolicy -Value {
            [CmdletBinding()]
            param([string]$Scope, [switch]$List)
            if ($PSBoundParameters.ContainsKey('Scope')) {
                $script:RegistryPolicyTestState.ExecutionPolicyCalls += $Scope
                return [string]$script:RegistryPolicyTestState.ExecutionPolicyScopes[$Scope]
            }
            $script:RegistryPolicyTestState.ExecutionPolicyCalls += 'Effective'
            return [string]$script:RegistryPolicyTestState.EffectiveExecutionPolicy
        }
        Set-Item -Path Function:script:Invoke-LocalGpoOwnedMutation -Value {
            param([string]$OperationName, [string]$EntryId, $IntendedState, [scriptblock]$Mutation, [scriptblock]$Observe)
            $script:RegistryPolicyTestState.BoundaryCalls += ,([pscustomobject]@{ OperationName = $OperationName; EntryId = $EntryId; IntendedState = $IntendedState })
            try {
                $null = & $Mutation
                $script:RegistryPolicyTestState.LastObservation = & $Observe
                return $script:RegistryPolicyTestState.LastObservation
            }
            catch {
                $failure = $_.Exception.Message
                $observed = $null
                try {
                    $observed = & $Observe
                    $script:RegistryPolicyTestState.LastObservation = $observed
                } catch { $failure += '; observation failed: ' + $_.Exception.Message }
                $script:RegistryPolicyTestState.Partials += ,([pscustomobject]@{ EntryId = $EntryId; Error = $failure; Observed = $observed })
                throw "Mutation '$EntryId' partially executed: $failure"
            }
        }
    }

    $dwordText = & $module { New-LocalGpoMachineRegistryPolicyText -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName SMB1 -Type DWord -Value 0 }
    Assert-True ($dwordText -match '(?m)^Computer$' -and $dwordText -match '(?m)^DWORD:0x00000000$') 'DWORD payload uses computer scope and an explicit 32-bit value'
    $stringText = & $module { New-LocalGpoMachineRegistryPolicyText -RegistryPath 'HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -ValueName ExecutionPolicy -Type REG_SZ -Value Restricted }
    Assert-True ($stringText -match '(?m)^SZ:Restricted$') 'REG_SZ payload uses LGPO text string encoding'
    Assert-Throws { & $module { New-LocalGpoMachineRegistryPolicyText -RegistryPath 'HKCU:\Software\Test' -ValueName Value -Type DWord -Value 1 } } 'Invalid machine registry policy path' 'user hive paths are rejected'

    $remotePolicyCases = @(
        [pscustomobject]@{ Stage = 'RDP'; EntryId = 'RDP.Policy.fDenyTSConnections'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'fDenyTSConnections'; Value = [uint32]1 },
        [pscustomobject]@{ Stage = 'RDP'; EntryId = 'RDP.Policy.UserAuthentication'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'UserAuthentication'; Value = [uint32]1 },
        [pscustomobject]@{ Stage = 'WinRM'; EntryId = 'WinRM.Policy.AllowAutoConfig'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowAutoConfig'; Value = [uint32]0 }
    )
    foreach ($remotePolicyCase in $remotePolicyCases) {
        $null = & $module {
            param($Case)
            Invoke-LocalGpoMachineRegistryPolicyMutation -Stage $Case.Stage -OperationName 'Remove Remote Management' `
                -EntryId $Case.EntryId -RegistryPath $Case.Path -ValueName $Case.Name -Type DWord -Value $Case.Value -LGPOPath 'C:\Tools\LGPO.exe'
        } $remotePolicyCase
        $payload = & $module { param([string]$Text) @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text) } $(& $module { $script:RegistryPolicyTestState.Imports[-1].Text })
        Assert-True (@($payload).Count -eq 1 -and $payload[0].Path -eq ($remotePolicyCase.Path -replace '^HKLM:\\?', '') -and
            $payload[0].Name -eq $remotePolicyCase.Name -and $payload[0].Type -eq 'DWord' -and [uint32]$payload[0].Value -eq [uint32]$remotePolicyCase.Value) `
            "$($remotePolicyCase.EntryId) emits exactly its fixed machine Registry.pol DWORD payload"
    }
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage RDP -OperationName 'Remove Remote Management' -EntryId RDP.Policy.fDenyTSConnections -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ValueName fDenyTSConnections -Type DWord -Value 0 -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'fixed required value' 'RDP policy rejects any forward value other than one'
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage WinRM -OperationName 'Remove Remote Management' -EntryId WinRM.Policy.AllowAutoConfig -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -ValueName IPv4Filter -Type DWord -Value 0 -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'does not match catalog entry' 'WinRM address-filter values are not package-owned mutations'
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage RDP -OperationName 'Remove Remote Management' -EntryId RDP.Policy.UserAuthentication -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ValueName UserAuthentication -Clear -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'cannot clear an owned entry' 'RDP owned values have no removal/clear forward action'

    & $module {
        $script:RegistryPolicyTestState.Definitions['SOFTWARE\POLICIES\LOCALGPOTESTS|KEEP'] = [pscustomobject]@{
            Path = 'SOFTWARE\Policies\LocalGpoTests'; Name = 'Keep'; Present = $true; Type = 'DWord'; Value = 9; Status = 'Captured'
        }
    }
    $gptVersionBeforeSMB = & $module { Get-LocalGpoMachinePolicyVersion -GPTPath (Join-Path $env:windir 'System32/GroupPolicy/gpt.ini') }
    $smbResult = & $module {
        Invoke-LocalGpoMachineRegistryPolicyMutation -Stage SMB -OperationName 'Mitigate EternalBlue' -EntryId 'SMB.SMB1' -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName SMB1 -Type DWord -Value 0 -LGPOPath 'C:\Tools\LGPO.exe'
    }
    $smbState = & $module {
        [pscustomobject]@{
            Keep = $script:RegistryPolicyTestState.Definitions['SOFTWARE\POLICIES\LOCALGPOTESTS|KEEP'].Value
            Text = $script:RegistryPolicyTestState.Imports[-1].Text
            Arguments = @($script:RegistryPolicyTestState.Imports[-1].Arguments)
            Boundary = $script:RegistryPolicyTestState.BoundaryCalls[-1]
        }
    }
    Assert-True ($smbResult.Definition.Present -and $smbResult.Definition.Type -eq 'DWord' -and $smbResult.Definition.Value -eq 0 -and
        $smbResult.LiveValue.Present -and $smbResult.LiveValue.Value -eq 0 -and $smbResult.Refresh.RefreshStatus -eq 'Succeeded') 'SMB mutation observes its stored definition, live value, and refresh result'
    Assert-True ($smbState.Keep -eq 9 -and $smbState.Text -notmatch '(?i)LocalGpoTests') 'one-entry LGPO text leaves unrelated definitions intact'
    Assert-True ($smbState.Arguments.Count -eq 2 -and $smbState.Arguments[0] -eq '/t') 'policy application uses only the narrow LGPO text import mode'
    Assert-True ($smbState.Boundary.EntryId -eq 'SMB.SMB1' -and $smbState.Boundary.IntendedState.Type -eq 'DWord') 'the mutation crosses the concrete ownership boundary'
    $gptVersion = & $module { Get-LocalGpoMachinePolicyVersion -GPTPath (Join-Path $env:windir 'System32/GroupPolicy/gpt.ini') }
    Assert-True (([uint32]$gptVersion -band 0xFFFF) -eq (([uint32]$gptVersionBeforeSMB -band 0xFFFF) + 1) -and
        ([uint32]$gptVersion -band 0xFFFF0000) -eq ([uint32]$gptVersionBeforeSMB -band 0xFFFF0000)) 'gpt.ini advances only the machine version and keeps the user version'

    $operationManifestPath = Join-Path $temporaryRoot 'prepared-smb-operation.json'
    [IO.File]::WriteAllText($operationManifestPath, '{}', [Text.Encoding]::ASCII)
    & $module {
        param([string]$ManifestPath)
        foreach ($identity in @($script:RegistryPolicyTestState.Definitions.Keys | Where-Object { $_ -like 'SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|*' })) {
            $script:RegistryPolicyTestState.Definitions.Remove($identity)
        }
        $script:RegistryPolicyTestState.Imports = @()
        $script:RegistryPolicyTestState.BoundaryCalls = @()
        $script:RegistryPolicyTestState.Partials = @()
        $script:RegistryPolicyTestState.StatusWrites = @()
        $script:RegistryPolicyTestState.Completions = @()
        $script:RegistryPolicyTestState.FailImportNumber = $null
        $script:RegistryPolicyTestState.ImportExitCode = 0
        $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $false
        $script:RegistryPolicyTestState.RefreshError = $null
        $script:RegistryPolicyTestState.OperationManifestPath = $ManifestPath
        $script:RegistryPolicyTestState.ActiveOperationId = $null
        $script:RegistryPolicyTestState.SMBObservationCalls = 0
        Set-Item -Path Function:script:Initialize-System -Value {
            param([switch]$Force, [string]$LogPath, [object]$State = $null)
            if (-not $State) { throw 'Initialize-System requires the explicitly supplied run State.' }
            $script:RegistryPolicyTestState.CapturedState = $State
            $State.Context.Initialized = $true
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:RegistryPolicyTestState.StatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; LogMessage = $LogMessage; State = $State })
        }
        Set-Item -Path Function:script:Set-OperationStatus -Value {
            param([string]$Name, [string]$Status, [object]$State)
            $script:RegistryPolicyTestState.LastOperationStatus = $Status
            $script:RegistryPolicyTestState.LastOperationState = $State
        }
        Set-Item -Path Function:script:Enter-LocalGpoOwnershipOperation -Value {
            param([string]$OperationName, [hashtable]$OperationOptions, [object]$State = $null)
            if ($OperationName -notin @('Mitigate EternalBlue', 'Patch Mimikatz', 'Set Execution Policy')) { throw "Unexpected operation entry: $OperationName" }
            if (-not $State) { throw "Ownership operation '$OperationName' requires the same explicit run State." }
            $session = [pscustomobject]@{ ManifestPath = $script:RegistryPolicyTestState.OperationManifestPath; LGPOPath = 'C:\Tools\LGPO.exe'; Faulted = $false; RunState = $State; RunId = $State.RunId }
            $script:LocalGpoOwnershipSession = $session
            [pscustomobject]@{ Session = $session; IsRoot = $true }
        }
        Set-Item -Path Function:script:Exit-LocalGpoOwnershipSession -Value {
            param($SessionToken, [object]$State)
            if ($State -and $SessionToken.Session.RunState -and -not [object]::ReferenceEquals($State, $SessionToken.Session.RunState)) {
                throw 'Ownership cleanup received a different run State than the owning session.'
            }
            $script:RegistryPolicyTestState.LastCleanupState = $State
            $script:LocalGpoOwnershipSession = $null
        }
        Set-Item -Path Function:script:Start-LocalGpoOwnershipIntent -Value {
            param([string]$OperationName, [string]$StepLabel, [hashtable]$OperationOptions)
            $operationId = [guid]::NewGuid().ToString('N')
            $script:RegistryPolicyTestState.ActiveOperationId = $operationId
            [pscustomobject]@{ OperationId = $operationId; OperationName = $OperationName; StepLabel = $StepLabel; OperationOptions = $OperationOptions }
        }
        Set-Item -Path Function:script:Complete-LocalGpoOwnershipIntent -Value {
            param($Intent, [string]$Status, [string]$Outcome, [string]$ErrorMessage)
            $script:RegistryPolicyTestState.Completions += ,([pscustomobject]@{ OperationId = $Intent.OperationId; Status = $Status; Outcome = $Outcome; ErrorMessage = $ErrorMessage })
        }
        Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value {
            param($Manifest, [switch]$AllowPending)
            $operations = @{}
            $operations[[string]$script:RegistryPolicyTestState.ActiveOperationId] = [pscustomobject]@{ Terminal = $null }
            [pscustomobject]@{ Operations = $operations }
        }
        Set-Item -Path Function:script:Get-SmbServerConfiguration -Value {
            param([string]$ErrorAction)
            $script:RegistryPolicyTestState.SMBObservationCalls++
            [pscustomobject]@{
                EnableSMB1Protocol = $false
                EnableSMB2Protocol = $true
                EnableSMB3Protocol = $true
                EnableSecuritySignature = $true
                RequireSecuritySignature = $true
            }
        }
    } $operationManifestPath

    Invoke-RegistryPolicyComponent -Name Mitigate-EternalBlue -StepLabel 'Step 6/13'
    $directSmb = & $module {
        [pscustomobject]@{
            BoundaryCalls = @($script:RegistryPolicyTestState.BoundaryCalls)
            Imports = @($script:RegistryPolicyTestState.Imports)
            KeepValue = $script:RegistryPolicyTestState.Definitions['SOFTWARE\POLICIES\LOCALGPOTESTS|KEEP'].Value
            SMBDefinitions = @($script:RegistryPolicyTestState.Definitions.Values | Where-Object { $_.Path -like 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' })
            StatusWrites = @($script:RegistryPolicyTestState.StatusWrites)
            SMBObservationCalls = $script:RegistryPolicyTestState.SMBObservationCalls
            OperationStatus = $script:RegistryPolicyTestState.LastOperationStatus
            OperationState = $script:RegistryPolicyTestState.LastOperationState
            CleanupState = $script:RegistryPolicyTestState.LastCleanupState
            RunState = $script:RegistryPolicyTestState.RunState
            OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
            Completions = @($script:RegistryPolicyTestState.Completions)
        }
    }
    $expectedSmbEntries = @('SMB.SMB1', 'SMB.SMB2', 'SMB.EnableSecuritySignature', 'SMB.RequireSecuritySignature')
    $expectedSmbValues = @(0, 1, 1, 1)
    Assert-True (($directSmb.BoundaryCalls.EntryId -join ',') -eq ($expectedSmbEntries -join ',')) 'direct Mitigate-EternalBlue enters the prepared ownership path and journals exactly four SMB entries in order'
    Assert-True ($directSmb.BoundaryCalls.Count -eq 4 -and @($directSmb.BoundaryCalls | Where-Object OperationName -ne 'Mitigate EternalBlue').Count -eq 0) 'each SMB policy value is passed through the concrete mutation boundary under the original operation name'
    for ($index = 0; $index -lt 4; $index++) {
        $boundaryCall = $directSmb.BoundaryCalls[$index]
        Assert-True ($boundaryCall.OperationName -eq 'Mitigate EternalBlue' -and $boundaryCall.EntryId -eq $expectedSmbEntries[$index] -and
            $boundaryCall.IntendedState.Present -and $boundaryCall.IntendedState.Type -eq 'DWord' -and $boundaryCall.IntendedState.Value -eq $expectedSmbValues[$index]) "concrete recovery entry $($expectedSmbEntries[$index]) records its exact intended DWORD"
        $parsedImport = & $module { param([string]$Text) ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text } $directSmb.Imports[$index].Text
        Assert-True ($parsedImport.Count -eq 1 -and $parsedImport[0].Path -eq 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -and
            $parsedImport[0].Name -eq $directSmb.BoundaryCalls[$index].EntryId.Substring('SMB.'.Length) -and
            $parsedImport[0].Type -eq 'DWord' -and $parsedImport[0].Value -eq $expectedSmbValues[$index]) "LGPO import $($expectedSmbEntries[$index]) contains only its exact machine DWORD"
        Assert-True ($directSmb.Imports[$index].Arguments[0] -eq '/t') "LGPO import $($expectedSmbEntries[$index]) uses the narrow text-import interface"
    }
    Assert-True ($directSmb.SMBDefinitions.Count -eq 4 -and $directSmb.KeepValue -eq 9) 'SMB policy changes exactly four server values and preserves unrelated definitions'
    Assert-True ($directSmb.SMBObservationCalls -eq 1 -and $directSmb.OperationStatus -eq 'Completed' -and $directSmb.OperationResults.Successful -eq 1) 'direct entry reads live SMB configuration after policy application and completes under the existing operation logger'
    Assert-True ([object]::ReferenceEquals($directSmb.RunState, $directSmb.OperationState) -and
        [object]::ReferenceEquals($directSmb.RunState, $directSmb.CleanupState) -and
        @($directSmb.StatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $directSmb.RunState) }).Count -eq 0 -and
        $directSmb.RunState.NextStepLabel -eq 'Step 6/13') 'SMB logs, operation status, ownership cleanup, counters, and step label belong to the exact supplied run State'
    $directSmbLog = @($directSmb.StatusWrites | ForEach-Object Message) -join "`n"
    Assert-True ($directSmbLog -match 'Stored machine policy \(Machine\\Registry\.pol\)' -and $directSmbLog -match 'Live SMB Server configuration' -and
        $directSmbLog -match 'Restart requirement: no SMBv1/SMBv2 protocol restart is indicated') 'operation logging separates stored policy, live configuration, and restart status'

    & $module {
        $script:RegistryPolicyTestState.Imports = @()
        $script:RegistryPolicyTestState.BoundaryCalls = @()
        $script:RegistryPolicyTestState.Partials = @()
        $script:RegistryPolicyTestState.StatusWrites = @()
        $script:RegistryPolicyTestState.Completions = @()
        $script:RegistryPolicyTestState.FailImportNumber = 2
        $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $true
        $script:RegistryPolicyTestState.SMBObservationCalls = 0
    }
    Invoke-RegistryPolicyComponent -Name Mitigate-EternalBlue -StepLabel 'Step 6/13'
    $directSmbPartial = & $module {
        [pscustomobject]@{
            BoundaryCalls = @($script:RegistryPolicyTestState.BoundaryCalls)
            Imports = @($script:RegistryPolicyTestState.Imports)
            Partials = @($script:RegistryPolicyTestState.Partials)
            SMBObservationCalls = $script:RegistryPolicyTestState.SMBObservationCalls
            OperationStatus = $script:RegistryPolicyTestState.LastOperationStatus
            OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
            Completions = @($script:RegistryPolicyTestState.Completions)
        }
    }
    Assert-True ($directSmbPartial.Imports.Count -eq 2 -and $directSmbPartial.BoundaryCalls.Count -eq 2 -and $directSmbPartial.Partials.Count -eq 1) 'a partial policy import stops before applying later SMB definitions and records the partial mutation'
    Assert-True ($directSmbPartial.Partials[0].EntryId -eq 'SMB.SMB2' -and $directSmbPartial.Partials[0].Observed.Definition.Value -eq 1 -and
        $directSmbPartial.Partials[0].Observed.Refresh.ImportStatus -eq 'Failed') 'partial direct-entry failure retains the imported Registry.pol observation'
    Assert-True ($directSmbPartial.SMBObservationCalls -eq 0 -and $directSmbPartial.OperationStatus -like 'Failed with error:*' -and $directSmbPartial.OperationResults.Failed -eq 1) 'failed policy application does not claim live SMB verification or successful operation completion'
    & $module {
        $script:RegistryPolicyTestState.FailImportNumber = $null
        $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $false
        $script:RegistryPolicyTestState.ImportExitCode = 0
    }

    & $module {
        $state = $script:RegistryPolicyTestState
        $state.Imports = @()
        $state.BoundaryCalls = @()
        $state.Partials = @()
        $state.StatusWrites = @()
        $state.Completions = @()
        $state.AuditOperations = @()
        $state.AuditPrerequisiteCalls = @()
        $state.AuditBodyCalls = 0
        $state.ImportExitCode = 0
        $state.FailImportNumber = $null
        $state.ApplyBeforeImportFailure = $false
        $state.RefreshError = $null
        $state.ActiveOperationId = $null
        $state.Definitions['SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|NEGOTIATE'] = [pscustomobject]@{
            Path = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'Negotiate'; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
        }
        $state.Definitions['SYSTEM\CURRENTCONTROLSET\CONTROL\LSA|RUNASPPL'] = [pscustomobject]@{
            Path = 'SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RunAsPPL'; Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
        }
        $state.WDigestBaselineDefinitionCount = $state.Definitions.Count
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value { param([string[]]$Name) @($Name) }
        Set-Item -Path Function:script:Assert-LocalGpoSelectedOperationPrerequisites -Value {
            param([string]$OperationName, [hashtable]$OperationOptions)
            if ($OperationName -ne 'Audit SeDebugPrivilege') { throw "Unexpected audit prerequisite operation: $OperationName" }
            $script:RegistryPolicyTestState.AuditPrerequisiteCalls += $OperationName
        }
        Set-Item -Path Function:script:check-SeDebugPrivilege -Value { $script:RegistryPolicyTestState.AuditBodyCalls++ }
        # Save original before overwriting, to delegate non-audit operations
        $originalInherited = $script:LocalGpoInheritedInvokeHardeningOperation
        $script:LocalGpoInheritedInvokeHardeningOperation = {
            param([string]$OperationName, [scriptblock]$ScriptBlock, [string[]]$OSCompatibility, [string]$ProgressMessage, [string[]]$TargetComputerName, [object]$State, [string]$StepLabel)
            if ($OperationName -ne 'Audit SeDebugPrivilege') { 
                return & $originalInherited @PSBoundParameters 
            }
            $testState = $script:RegistryPolicyTestState
            $testState.AuditOperations += ,([pscustomobject]@{ OperationName = $OperationName; ProgressMessage = $ProgressMessage; State = $State; StepLabel = $StepLabel })
            try {
                & $ScriptBlock
                Set-OperationStatus $OperationName 'Executed successfully' -State $State
            } catch {
                $testState.AuditErrors += $_.Exception.Message
                Set-OperationStatus $OperationName "Failed with error: $($_.Exception.Message)" -State $State
            }
        }
    }
    Invoke-RegistryPolicyComponent -Name Protect-Mimikatz -StepLabel 'Step 8/13'
    $directWdigest = & $module {
        $state = $script:RegistryPolicyTestState
        $wdigestIdentity = 'SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|USELOGONCREDENTIAL'
        [pscustomobject]@{
            BoundaryCalls = @($state.BoundaryCalls)
            Imports = @($state.Imports)
            Definitions = @($state.Definitions.Values)
            Target = $state.Definitions[$wdigestIdentity]
            Negotiate = $state.Definitions['SYSTEM\CURRENTCONTROLSET\CONTROL\SECURITYPROVIDERS\WDIGEST|NEGOTIATE']
            LsaProtection = $state.Definitions['SYSTEM\CURRENTCONTROLSET\CONTROL\LSA|RUNASPPL']
            BaselineDefinitionCount = $state.WDigestBaselineDefinitionCount
            AuditOperations = @($state.AuditOperations)
            AuditPrerequisiteCalls = @($state.AuditPrerequisiteCalls)
            AuditBodyCalls = $state.AuditBodyCalls
            AuditErrors = @($state.AuditErrors)
            StatusWrites = @($state.StatusWrites)
            OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
            OperationStatus = $state.LastOperationStatus
            OperationState = $state.LastOperationState
            RunState = $state.RunState
        }
    }
    Assert-True ($directWdigest.BoundaryCalls.Count -eq 1 -and
        $directWdigest.BoundaryCalls[0].OperationName -eq 'Patch Mimikatz' -and
        $directWdigest.BoundaryCalls[0].EntryId -eq 'WDigest.UseLogonCredential' -and
        $directWdigest.BoundaryCalls[0].IntendedState.Present -and
        $directWdigest.BoundaryCalls[0].IntendedState.Type -eq 'DWord' -and
        $directWdigest.BoundaryCalls[0].IntendedState.Value -eq 0) 'direct Protect-Mimikatz enters the ownership boundary with the fixed WDigest DWORD intent'
    $wdigestPayload = & $module { param([string]$Text) ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text } $directWdigest.Imports[0].Text
    Assert-True ($wdigestPayload.Count -eq 1 -and $wdigestPayload[0].Path -eq 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -and
        $wdigestPayload[0].Name -eq 'UseLogonCredential' -and $wdigestPayload[0].Type -eq 'DWord' -and $wdigestPayload[0].Value -eq 0 -and
        $directWdigest.Imports[0].Arguments[0] -eq '/t') 'WDigest import contains only UseLogonCredential REG_DWORD 0 through the narrow text import'
    Assert-True ($directWdigest.Target.Value -eq 0 -and $directWdigest.Negotiate.Value -eq 1 -and $directWdigest.LsaProtection.Value -eq 1 -and
        $directWdigest.Definitions.Count -eq ($directWdigest.BaselineDefinitionCount + 1)) 'WDigest application preserves Negotiate, LSA protection, and all unrelated machine policy definitions'
    $directWdigestLog = @($directWdigest.StatusWrites | ForEach-Object Message) -join "`n"
    Assert-True ($directWdigestLog -match 'Stored policy verified for WDigest UseLogonCredential=0' -and
        $directWdigestLog -match 'System restart recommended for changes to take full effect') 'successful WDigest policy verification retains restart messaging'
    Assert-True ($directWdigest.AuditOperations.Count -eq 1 -and $directWdigest.AuditOperations[0].OperationName -eq 'Audit SeDebugPrivilege' -and
        $directWdigest.AuditPrerequisiteCalls.Count -eq 1 -and $directWdigest.AuditBodyCalls -eq 1) 'direct Protect-Mimikatz retains a separate SeDebugPrivilege audit wrapper and body'
    Assert-True (@($directWdigest.StatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $directWdigest.RunState) }).Count -eq 0 -and
        [object]::ReferenceEquals($directWdigest.AuditOperations[0].State, $directWdigest.RunState) -and
        [object]::ReferenceEquals($directWdigest.OperationState, $directWdigest.RunState) -and
        $directWdigest.AuditOperations[0].StepLabel -eq 'Step 8/13' -and $directWdigest.OperationResults.Successful -eq 1) 'WDigest and audit logs, status, and counters use the same explicit run State and step label'

    & $module {
        $state = $script:RegistryPolicyTestState
        $state.Imports = @()
        $state.BoundaryCalls = @()
        $state.Partials = @()
        $state.StatusWrites = @()
        $state.AuditOperations = @()
        $state.AuditPrerequisiteCalls = @()
        $state.AuditBodyCalls = 0
        $state.AuditErrors = @()
        $state.ImportExitCode = 23
        $state.FailImportNumber = $null
        $state.ApplyBeforeImportFailure = $true
    }
    Invoke-RegistryPolicyComponent -Name Protect-Mimikatz -StepLabel 'Step 8/13'
    $failedWdigest = & $module {
        [pscustomobject]@{
            BoundaryCalls = @($script:RegistryPolicyTestState.BoundaryCalls)
            Partials = @($script:RegistryPolicyTestState.Partials)
            AuditOperations = @($script:RegistryPolicyTestState.AuditOperations)
            AuditPrerequisiteCalls = @($script:RegistryPolicyTestState.AuditPrerequisiteCalls)
            AuditBodyCalls = $script:RegistryPolicyTestState.AuditBodyCalls
            AuditErrors = @($script:RegistryPolicyTestState.AuditErrors)
            StatusWrites = @($script:RegistryPolicyTestState.StatusWrites)
            OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
        }
    }
    Assert-True ($failedWdigest.BoundaryCalls.Count -eq 1 -and $failedWdigest.Partials.Count -eq 1 -and
        $failedWdigest.Partials[0].EntryId -eq 'WDigest.UseLogonCredential' -and
        $failedWdigest.Partials[0].Observed.Definition.Value -eq 0 -and
        $failedWdigest.Partials[0].Observed.Refresh.ImportExitCode -eq 23) 'a nonzero LGPO native result records the partially applied WDigest definition and exit code'
    Assert-True ($failedWdigest.OperationResults.Failed -eq 1 -and $failedWdigest.AuditOperations.Count -eq 1 -and
        $failedWdigest.AuditPrerequisiteCalls.Count -eq 1 -and $failedWdigest.AuditBodyCalls -eq 1) 'the independent SeDebugPrivilege audit still runs after WDigest policy failure'
    Assert-True (@($failedWdigest.StatusWrites | Where-Object { $_.Level -eq 'Error' -and $_.Message -like 'Patch Mimikatz :*' }).Count -eq 1 -and
        @($failedWdigest.StatusWrites | Where-Object { $_.Message -like 'System restart recommended*' }).Count -eq 0) 'failed native import is logged as failed and does not claim success or restart readiness'

    & $module {
        $state = $script:RegistryPolicyTestState
        $state.Imports = @()
        $state.BoundaryCalls = @()
        $state.Partials = @()
        $state.StatusWrites = @()
        $state.AuditOperations = @()
        $state.AuditPrerequisiteCalls = @()
        $state.AuditBodyCalls = 0
        $state.ImportExitCode = 0
        $state.ApplyBeforeImportFailure = $false
        $state.RefreshError = 'mock WDigest policy refresh failure'
    }
    Invoke-RegistryPolicyComponent -Name Protect-Mimikatz -StepLabel 'Step 8/13'
    $refreshFailure = & $module {
        [pscustomobject]@{
            Partials = @($script:RegistryPolicyTestState.Partials)
            AuditBodyCalls = $script:RegistryPolicyTestState.AuditBodyCalls
            AuditPrerequisiteCalls = @($script:RegistryPolicyTestState.AuditPrerequisiteCalls)
            OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
        }
    }
    Assert-True ($refreshFailure.OperationResults.Failed -eq 1 -and $refreshFailure.AuditPrerequisiteCalls.Count -eq 1 -and $refreshFailure.AuditBodyCalls -eq 1 -and
        $refreshFailure.Partials[0].Observed.Refresh.RefreshStatus -eq 'Failed') 'a policy refresh failure is recorded as partial while the separate audit continues'
    & $module { $script:RegistryPolicyTestState.RefreshError = $null }

    $runExecutionPolicyScenario = {
        param(
            [hashtable]$Scopes,
            [string]$EffectivePolicy = 'Restricted',
            [int]$ImportExitCode = 0,
            [bool]$ApplyBeforeImportFailure = $false,
            [string]$RefreshError
        )
        & $module {
            param($ScopeValues, $Policy, $NativeExitCode, $ApplyPartial, $PolicyRefreshError)
            $state = $script:RegistryPolicyTestState
            $identity = 'SOFTWARE\MICROSOFT\POWERSHELL\1\SHELLIDS\MICROSOFT.POWERSHELL|EXECUTIONPOLICY'
            $state.Definitions.Remove($identity)
            $state.LiveValues.Remove($identity)
            $state.Imports = @()
            $state.BoundaryCalls = @()
            $state.Partials = @()
            $state.StatusWrites = @()
            $state.Completions = @()
            $state.LastObservation = $null
            $state.ExecutionPolicyCalls = @()
            $state.ImportExitCode = $NativeExitCode
            $state.ApplyBeforeImportFailure = $ApplyPartial
            $state.RefreshError = $PolicyRefreshError
            $state.ExecutionPolicyScopes = @{ MachinePolicy = 'Undefined'; UserPolicy = 'Undefined'; Process = 'Undefined'; CurrentUser = 'Undefined'; LocalMachine = 'Undefined' }
            foreach ($scopeName in $ScopeValues.Keys) { $state.ExecutionPolicyScopes[$scopeName] = [string]$ScopeValues[$scopeName] }
            $state.EffectiveExecutionPolicy = $Policy
        } $Scopes $EffectivePolicy $ImportExitCode $ApplyBeforeImportFailure $RefreshError
        Invoke-RegistryPolicyComponent -Name Set-RestrictedExecutionPolicy -StepLabel 'Step 13/13'
        return (& $module {
            $state = $script:RegistryPolicyTestState
            [pscustomobject]@{
                Imports = @($state.Imports)
                BoundaryCalls = @($state.BoundaryCalls)
                Partials = @($state.Partials)
                Observation = $state.LastObservation
                StatusWrites = @($state.StatusWrites)
                OperationStatus = $state.LastOperationStatus
                OperationResults = $script:RegistryPolicyTestState.CapturedState.OperationResults
                RunState = $state.RunState
                Completions = @($state.Completions)
                ScopeCalls = @($state.ExecutionPolicyCalls)
            }
        })
    }

    $executionPolicySuccess = & $runExecutionPolicyScenario @{}
    $executionPolicyPayload = & $module {
        param([string]$Text)
        @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text)
    } $executionPolicySuccess.Imports[0].Text
    Assert-True ($executionPolicySuccess.BoundaryCalls.Count -eq 1 -and
        $executionPolicySuccess.BoundaryCalls[0].OperationName -eq 'Set Execution Policy' -and
        $executionPolicySuccess.BoundaryCalls[0].EntryId -eq 'PowerShell.ExecutionPolicy' -and
        $executionPolicySuccess.OperationStatus -eq 'Completed' -and $executionPolicySuccess.OperationResults.Successful -eq 1) 'Set-RestrictedExecutionPolicy executes the registered Step 13 component through the normal operation logger'
    Assert-True (@($executionPolicySuccess.StatusWrites | Where-Object { -not [object]::ReferenceEquals($_.State, $executionPolicySuccess.RunState) }).Count -eq 0 -and
        $executionPolicySuccess.RunState.NextStepLabel -eq 'Step 13/13') 'execution-policy logs, counters, and Step 13 label belong to the explicit run State'
    Assert-True ($executionPolicyPayload.Count -eq 1 -and $executionPolicyPayload[0].Path -eq 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -and
        $executionPolicyPayload[0].Name -eq 'ExecutionPolicy' -and $executionPolicyPayload[0].Type -eq 'String' -and $executionPolicyPayload[0].Value -eq 'Restricted' -and
        $executionPolicySuccess.Imports[0].Arguments[0] -eq '/t' -and
        $executionPolicySuccess.Imports[0].Text -notmatch '(?i)EnableScripts|MachinePolicy|SOFTWARE\\Policies') 'step 13 imports only the custom LocalMachine REG_SZ entry and introduces no EnableScripts or MachinePolicy policy'
    Assert-True ($executionPolicySuccess.Observation.Definition.Present -and $executionPolicySuccess.Observation.Definition.Value -eq 'Restricted' -and
        $executionPolicySuccess.Observation.LiveValue.Present -and $executionPolicySuccess.Observation.LiveValue.Type -eq 'String' -and
        $executionPolicySuccess.Observation.LiveValue.Value -eq 'Restricted' -and
        $executionPolicySuccess.Observation.Refresh.ImportStatus -eq 'Succeeded' -and
        $executionPolicySuccess.Observation.Refresh.RefreshStatus -eq 'Succeeded' -and
        $executionPolicySuccess.Observation.ExecutionPolicy.LocalMachineScope -eq 'Restricted' -and
        $executionPolicySuccess.Observation.ExecutionPolicy.EffectivePolicy -eq 'Restricted' -and
        @($executionPolicySuccess.ScopeCalls | Where-Object { $_ -in @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser', 'LocalMachine') }).Count -eq 5 -and
        'Effective' -in $executionPolicySuccess.ScopeCalls) 'component observations independently verify stored definition, live value, LocalMachine scope, precedence scopes, and effective policy after refresh'

    $processBypass = & $runExecutionPolicyScenario @{ Process = 'Bypass' } 'Bypass'
    $processBypassWarnings = @($processBypass.StatusWrites | Where-Object Level -eq 'Warning' | ForEach-Object Message)
    Assert-True ($processBypass.OperationResults.Successful -eq 1 -and
        @($processBypassWarnings | Where-Object { $_ -match "'Bypass' is effective at scope Process" -and $_ -match 'overrides LocalMachine Restricted' }).Count -eq 1) 'Process Bypass remains effective while the component records an accurate precedence warning'

    $domainOverride = & $runExecutionPolicyScenario @{ MachinePolicy = 'AllSigned'; UserPolicy = 'Bypass' } 'AllSigned'
    $domainOverrideWarnings = @($domainOverride.StatusWrites | Where-Object Level -eq 'Warning' | ForEach-Object Message)
    Assert-True ($domainOverride.OperationResults.Successful -eq 1 -and
        @($domainOverrideWarnings | Where-Object { $_ -match "'AllSigned' is effective at scope MachinePolicy" -and $_ -match 'scope value' }).Count -eq 1 -and
        @($domainOverrideWarnings | Where-Object { $_ -match 'scope UserPolicy' }).Count -eq 0) 'domain override warning names the controlling MachinePolicy value and does not report a shadowed UserPolicy value as effective'

    $mismatchedFirstScope = & $runExecutionPolicyScenario @{ MachinePolicy = 'AllSigned'; Process = 'Bypass' } 'Bypass'
    $mismatchedFirstScopeWarnings = @($mismatchedFirstScope.StatusWrites | Where-Object Level -eq 'Warning' | ForEach-Object Message)
    Assert-True ($mismatchedFirstScope.OperationResults.Successful -eq 1 -and
        $null -eq $mismatchedFirstScope.Observation.ExecutionPolicy.ControllingScope -and
        $null -eq $mismatchedFirstScope.Observation.ExecutionPolicy.ControllingPolicy -and
        @($mismatchedFirstScopeWarnings | Where-Object { $_ -match 'do not establish which higher-precedence setting' }).Count -eq 1 -and
        @($mismatchedFirstScopeWarnings | Where-Object { $_ -match 'scope (MachinePolicy|Process)' }).Count -eq 0) 'inconsistent MachinePolicy and effective observations produce a warning without naming the mismatched first scope or a lower matching scope as controlling'

    $unmatchedScopes = & $runExecutionPolicyScenario @{ MachinePolicy = 'AllSigned'; UserPolicy = 'Bypass' } 'RemoteSigned'
    $unmatchedScopeWarnings = @($unmatchedScopes.StatusWrites | Where-Object Level -eq 'Warning' | ForEach-Object Message)
    Assert-True ($unmatchedScopes.OperationResults.Successful -eq 1 -and
        $null -eq $unmatchedScopes.Observation.ExecutionPolicy.ControllingScope -and
        @($unmatchedScopeWarnings | Where-Object { $_ -match 'do not establish which higher-precedence setting' }).Count -eq 1 -and
        @($unmatchedScopeWarnings | Where-Object { $_ -match 'scope (MachinePolicy|UserPolicy)' }).Count -eq 0) 'when no observed higher-precedence value matches the effective policy, the warning makes no specific override claim'

    $executionPolicyImportFailure = & $runExecutionPolicyScenario @{} 'Restricted' 23 $false
    Assert-True ($executionPolicyImportFailure.OperationResults.Failed -eq 1 -and
        $executionPolicyImportFailure.OperationStatus -like 'Failed with error:*' -and
        $executionPolicyImportFailure.Partials.Count -eq 1 -and
        $executionPolicyImportFailure.Partials[0].Observed.Refresh.ImportStatus -eq 'Failed' -and
        @($executionPolicyImportFailure.StatusWrites | Where-Object { $_.Level -eq 'Success' }).Count -eq 0) 'LGPO import failure marks the final component failed with a partial observation and no success claim'

    $executionPolicyRefreshFailure = & $runExecutionPolicyScenario @{} 'Restricted' 0 $false 'mock execution-policy refresh failure'
    Assert-True ($executionPolicyRefreshFailure.OperationResults.Failed -eq 1 -and
        $executionPolicyRefreshFailure.Partials.Count -eq 1 -and
        $executionPolicyRefreshFailure.Partials[0].Observed.Definition.Value -eq 'Restricted' -and
        $executionPolicyRefreshFailure.Partials[0].Observed.Refresh.ImportStatus -eq 'Succeeded' -and
        $executionPolicyRefreshFailure.Partials[0].Observed.Refresh.RefreshStatus -eq 'Failed' -and
        @($executionPolicyRefreshFailure.StatusWrites | Where-Object { $_.Level -eq 'Success' }).Count -eq 0) 'refresh failure retains the imported Restricted definition as a partial result without claiming component success'
    & $module {
        $script:RegistryPolicyTestState.RefreshError = $null
        $script:RegistryPolicyTestState.ImportExitCode = 0
        $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $false
    }

    $importsBeforeWrongStage = & $module { $script:RegistryPolicyTestState.Imports.Count }
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage SMB -OperationName 'Remove Remote Management' -EntryId 'RDP.Policy.fDenyTSConnections' -RegistryPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ValueName fDenyTSConnections -Type DWord -Value 1 -LGPOPath 'C:\Tools\LGPO.exe' }
    } "not permitted in the 'SMB' stage" 'later RDP policy cannot import during the SMB stage'
    Assert-True ((& $module { $script:RegistryPolicyTestState.Imports.Count }) -eq $importsBeforeWrongStage) 'stage rejection precedes native policy import'
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage SMB -OperationName 'Mitigate EternalBlue' -EntryId SMB.SMB1 -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName SMB1 -Type DWord -Value 1 -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'fixed required value' 'SMB payloads cannot override the mapped hardening value'
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage WDigest -OperationName 'Patch Mimikatz' -EntryId WDigest.UseLogonCredential -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ValueName UseLogonCredential -Type DWord -Value 1 -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'fixed required value' 'WDigest payloads cannot override the mapped REG_DWORD 0 value'
    Assert-Throws {
        & $module {
            $script:LocalGpoOperationIntentStack.Add([pscustomobject]@{ OperationName = 'Set Execution Policy'; StepLabel = 'Step 6/13' })
            try {
                Assert-LocalGpoRegistryPolicyStageEntry -Stage ExecutionPolicy -OperationName 'Set Execution Policy' -EntryId 'PowerShell.ExecutionPolicy' -RegistryPath 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -ValueName ExecutionPolicy
            } finally {
                $script:LocalGpoOperationIntentStack.RemoveAt($script:LocalGpoOperationIntentStack.Count - 1)
            }
        }
    } 'not permitted at operation label' 'execution policy cannot import under an earlier step label'

    & $module {
        $script:RegistryPolicyTestState.Definitions['SYSTEM\CURRENTCONTROLSET\SERVICES\LANMANSERVER\PARAMETERS|SMB2'] = [pscustomobject]@{
            Path = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'SMB2'; Present = $true; Type = 'DWord'; Value = 1; Status = 'Captured'
        }
    }
    $clearResult = & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage SMB -OperationName 'Mitigate EternalBlue' -EntryId SMB.SMB2 -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName SMB2 -Clear -LGPOPath 'C:\Tools\LGPO.exe' }
    $clearText = & $module { $script:RegistryPolicyTestState.Imports[-1].Text }
    Assert-True (-not $clearResult.Present -and $clearText -match '(?m)^CLEAR$') 'CLEAR removes the stored definition instead of adding a persistent delete policy'

    & $module { $script:RegistryPolicyTestState.ImportExitCode = 23; $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $true }
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage SMB -OperationName 'Mitigate EternalBlue' -EntryId SMB.SMB2 -RegistryPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ValueName SMB2 -Type DWord -Value 1 -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'partially executed' 'nonzero LGPO exit is handled through the ownership boundary'
    $partial = & $module { $script:RegistryPolicyTestState.Partials[-1] }
    Assert-True ($partial.Observed.Definition.Present -and $partial.Observed.Definition.Value -eq 1 -and $partial.Observed.Refresh.ImportStatus -eq 'Failed') 'partial LGPO imports record their stored definition and failed import observation'

    & $module { $script:RegistryPolicyTestState.ImportExitCode = 0; $script:RegistryPolicyTestState.ApplyBeforeImportFailure = $false; $script:RegistryPolicyTestState.RefreshError = 'mock refresh timeout' }
    Assert-Throws {
        & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage ExecutionPolicy -OperationName 'Set Execution Policy' -EntryId PowerShell.ExecutionPolicy -RegistryPath 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -ValueName ExecutionPolicy -Type REG_SZ -Value Restricted -LGPOPath 'C:\Tools\LGPO.exe' -RefreshTimeoutSeconds 5 }
    } 'partially executed' 'a refresh failure is reported after the import'
    $refreshPartial = & $module { $script:RegistryPolicyTestState.Partials[-1] }
    Assert-True ($refreshPartial.Observed.Definition.Present -and $refreshPartial.Observed.Definition.Type -eq 'String' -and $refreshPartial.Observed.Definition.Value -eq 'Restricted' -and
        $refreshPartial.Observed.Refresh.RefreshStatus -eq 'Failed') 'refresh failures retain the imported REG_SZ definition and failed refresh observation'

    & $module { $script:RegistryPolicyTestState.RefreshError = $null; $script:RegistryPolicyTestState.BumpGptOnImport = $true }
    $priorVersion = & $module { Get-LocalGpoMachinePolicyVersion -GPTPath (Join-Path $env:windir 'System32/GroupPolicy/gpt.ini') }
    $null = & $module { Invoke-LocalGpoMachineRegistryPolicyMutation -Stage ExecutionPolicy -OperationName 'Set Execution Policy' -EntryId PowerShell.ExecutionPolicy -RegistryPath 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -ValueName ExecutionPolicy -Type REG_SZ -Value Restricted -LGPOPath 'C:\Tools\LGPO.exe' }
    $afterLGPOVersion = & $module { Get-LocalGpoMachinePolicyVersion -GPTPath (Join-Path $env:windir 'System32/GroupPolicy/gpt.ini') }
    Assert-True ($afterLGPOVersion -eq ($priorVersion + 1)) 'gpt.ini is not double-incremented when LGPO already changes the machine version'

    $badText = 'Computer' + [Environment]::NewLine + 'SOFTWARE\Test' + [Environment]::NewLine + 'Value'
    Assert-Throws { & $module { param($Text) ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text } $badText } 'malformed' 'truncated LGPO text is rejected'
    $badDword = 'Computer' + [Environment]::NewLine + 'SOFTWARE\Test' + [Environment]::NewLine + 'Value' + [Environment]::NewLine + 'DWORD:nope'
    Assert-Throws { & $module { param($Text) ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $Text } $badDword } 'invalid DWORD' 'invalid DWORD data is rejected'
    & $module { $script:RegistryPolicyTestState.ParseExitCode = 12 }
    Assert-Throws {
        & $module { Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath 'SOFTWARE\Policies\LocalGpoTests' -ValueName Keep -RegistryPolicyPath (Join-Path $env:windir 'System32/GroupPolicy/Machine/Registry.pol') -LGPOPath 'C:\Tools\LGPO.exe' }
    } 'exit code 12' 'LGPO parse failures are not interpreted as an absent definition'

    Write-Host 'Registry-policy helper assertions passed.' -ForegroundColor Green
} finally {
    if ($null -ne $module) { Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue }
    $env:windir = $oldWindir
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
