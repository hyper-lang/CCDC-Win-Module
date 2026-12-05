#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoServicePolicy-' + [guid]::NewGuid().ToString('N'))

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
try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    & $module {
        param($Root)

        function Assert-Local {
            param([bool]$Condition, [string]$Message)
            if (-not $Condition) { throw "Assertion failed: $Message" }
        }
        function Assert-ThrowsLocal {
            param([scriptblock]$Action, [string]$ExpectedText, [string]$Message)
            $caught = $null
            try { & $Action } catch { $caught = $_.Exception.Message }
            Assert-Local ($null -ne $caught) "$Message throws"
            Assert-Local ($caught -match [regex]::Escape($ExpectedText)) "$Message includes '$ExpectedText'; actual: $caught"
        }

        $templateText = @(
            '[Version]'
            'signature="$CHICAGO$"'
            'Revision=1'
            '[Service General Setting]'
            'WinRM,3,"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"'
            'TermService,3,"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"'
            'MSSQLSERVER,2,"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"'
            '[Privilege Rights]'
            'SeDebugPrivilege = *S-1-5-32-544'
            ''
        ) -join "`r`n"
        $templateText += "`r`n"
        $securityDescriptor = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
        $winRMCurrentDescriptor = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)'

        $recoveryTarget = [pscustomobject]@{
            Name = 'RemoteRegistry'; ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'
        }
        $script:DelayedRecoveryTestState = [pscustomobject]@{
            Current = [pscustomobject]@{
                Path = $recoveryTarget.ConfigurationPath; Name = 'DelayedAutoStart'; KeyPresent = $true
                Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
            }
            Writes = (New-Object 'System.Collections.Generic.List[object]')
        }
        $delayedRecoveryOriginals = @{
            Reader = (Get-Command Get-LocalGpoRegistryValueState -CommandType Function).ScriptBlock
            NewProperty = (Get-Command New-ItemProperty -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
            RemoveProperty = (Get-Command Remove-ItemProperty -CommandType Function -ErrorAction SilentlyContinue).ScriptBlock
        }
        try {
            Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value {
                param([string]$Path, [string]$Name)
                if ($Path -cne $script:DelayedRecoveryTestState.Current.Path -or $Name -cne 'DelayedAutoStart') { throw 'unexpected delayed-start observation target' }
                return $script:DelayedRecoveryTestState.Current
            }
            Set-Item -Path Function:script:Remove-ItemProperty -Value {
                [CmdletBinding()] param([string]$LiteralPath, [string]$Name, [switch]$Force)
                $script:DelayedRecoveryTestState.Writes.Add([pscustomobject]@{ Action = 'Remove'; Path = $LiteralPath; Name = $Name })
                $script:DelayedRecoveryTestState.Current = [pscustomobject]@{
                    Path = $LiteralPath; Name = $Name; KeyPresent = $true; Present = $false
                    Type = $null; Value = $null; Status = 'Absent'
                }
            }
            Set-Item -Path Function:script:New-ItemProperty -Value {
                [CmdletBinding()] param([string]$LiteralPath, [string]$Name, $Value, [string]$PropertyType, [switch]$Force)
                $script:DelayedRecoveryTestState.Writes.Add([pscustomobject]@{ Action = 'Set'; Path = $LiteralPath; Name = $Name; Type = $PropertyType; Value = [uint32]$Value })
                $script:DelayedRecoveryTestState.Current = [pscustomobject]@{
                    Path = $LiteralPath; Name = $Name; KeyPresent = $true; Present = $true
                    Type = $PropertyType; Value = [uint32]$Value; Status = 'Captured'
                }
            }
            $priorDelayedAbsence = [pscustomobject]@{
                Path = $recoveryTarget.ConfigurationPath; Name = 'DelayedAutoStart'; KeyPresent = $true
                Present = $false; Type = $null; Value = $null; Status = 'Absent'
            }
            Set-LocalGpoServiceRecoveryDelayedAutoStart -Target $recoveryTarget -DesiredState $priorDelayedAbsence
            Assert-Local ($script:DelayedRecoveryTestState.Current.Status -eq 'Absent' -and
                @($script:DelayedRecoveryTestState.Writes | Where-Object Action -eq 'Remove').Count -eq 1) `
                'service recovery removes DelayedAutoStart when the captured registry value was absent'
            $priorDelayedStartup = [pscustomobject]@{
                Path = $recoveryTarget.ConfigurationPath; Name = 'DelayedAutoStart'; KeyPresent = $true
                Present = $true; Type = 'DWord'; Value = [uint32]1; Status = 'Captured'
            }
            Set-LocalGpoServiceRecoveryDelayedAutoStart -Target $recoveryTarget -DesiredState $priorDelayedStartup
            Assert-Local ($script:DelayedRecoveryTestState.Current.Present -and
                $script:DelayedRecoveryTestState.Current.Value -eq 1 -and
                @($script:DelayedRecoveryTestState.Writes | Where-Object { $_.Action -eq 'Set' -and $_.Value -eq 1 }).Count -eq 1) `
                'service recovery restores the captured delayed-start DWORD value and presence'
        } finally {
            Set-Item -Path Function:script:Get-LocalGpoRegistryValueState -Value $delayedRecoveryOriginals.Reader
            if ($null -eq $delayedRecoveryOriginals.NewProperty) { Remove-Item Function:script:New-ItemProperty -ErrorAction SilentlyContinue }
            else { Set-Item -Path Function:script:New-ItemProperty -Value $delayedRecoveryOriginals.NewProperty }
            if ($null -eq $delayedRecoveryOriginals.RemoveProperty) { Remove-Item Function:script:Remove-ItemProperty -ErrorAction SilentlyContinue }
            else { Set-Item -Path Function:script:Remove-ItemProperty -Value $delayedRecoveryOriginals.RemoveProperty }
            Remove-Variable DelayedRecoveryTestState -Scope Script -ErrorAction SilentlyContinue
        }

        $descriptorResult = ConvertFrom-LocalGpoServiceSecurityDescriptorResult -ExitCode 0 -Output ("[SC] sdshow SUCCESS`r`n" + $securityDescriptor + "`r`n")
        Assert-Local ($descriptorResult.Status -eq 'Captured' -and $descriptorResult.SDDL -eq $securityDescriptor) 'service descriptor discovery parses the sole sc.exe SDDL output line'
        Assert-Local ((ConvertFrom-LocalGpoServiceSecurityDescriptorResult -ExitCode 5 -Output 'access denied').Status -eq 'Unavailable') 'failed sc.exe discovery is retained as unavailable evidence'
        Assert-Local ((ConvertFrom-LocalGpoServiceSecurityDescriptorResult -ExitCode 0 -Output ($securityDescriptor + "`r`nD:(A;;CC;;;BA)")).Status -eq 'Unavailable') `
            'ambiguous multiple sc.exe SDDL lines are not accepted as current descriptor evidence'

        $backupRoot = Join-Path $Root 'lgpo-backup'
        $templateRelativeInBackup = 'BackupGUID/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
        $templatePath = Join-Path $backupRoot ($templateRelativeInBackup -replace '/', [IO.Path]::DirectorySeparatorChar)
        New-Item -ItemType Directory -Path (Split-Path -Parent $templatePath) -Force | Out-Null
        Write-LocalGpoSecurityTemplateFile -Path $templatePath -Text $templateText
        $templateHash = (Get-FileHash -LiteralPath $templatePath -Algorithm SHA256).Hash
        $artifactRelative = 'LGPO/BackupGUID/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
        $lgpoArtifact = [pscustomobject]@{
            Name = 'LGPOFile:' + $artifactRelative
            RelativePath = $artifactRelative
            SHA256 = $templateHash
            Status = 'Captured'
        }
        $storedInventory = Get-LocalGpoStoredServicePolicyInventory -LGPOBackupPath $backupRoot -LGPOFileArtifacts @($lgpoArtifact)
        Assert-Local ($storedInventory.SourceStatus -eq 'Captured') 'stored template source is captured from the LGPO backup'
        Assert-Local (@($storedInventory.Definitions | Where-Object { $_.ServiceName -eq 'WinRM' -and $_.Present -and $_.StartupValue -eq 3 }).Count -eq 1) 'stored WinRM definition is independent of live service state'
        Assert-Local (@($storedInventory.Definitions | Where-Object { $_.ServiceName -eq 'RemoteRegistry' -and $_.Status -eq 'Absent' }).Count -eq 1) 'stored policy absence is recorded explicitly for RemoteRegistry'
        Assert-Local (@($storedInventory.Definitions | Where-Object ServiceName -eq 'TermService').Count -eq 1) 'TermService is inventoried as a recovery control'
        $manifestForPolicy = [pscustomobject]@{ Artifacts = @($lgpoArtifact) }
        Assert-LocalGpoStoredServicePolicyInventoryContent -Inventory $storedInventory -Manifest $manifestForPolicy
        $emptyBackupRoot = Join-Path $Root 'empty-lgpo-backup'
        New-Item -ItemType Directory -Path $emptyBackupRoot -Force | Out-Null
        $emptyStoredInventory = Get-LocalGpoStoredServicePolicyInventory -LGPOBackupPath $emptyBackupRoot -LGPOFileArtifacts @()
        Assert-Local ($emptyStoredInventory.SourceStatus -eq 'Absent' -and @($emptyStoredInventory.Definitions | Where-Object { $_.Status -ne 'Absent' }).Count -eq 0) 'absence of stored service policy is explicit when LGPO has no GptTmpl.inf'

        # The separate stored-policy inventory is itself hash-validated and
        # carries a link to the hash-validated LGPO template file.
        $runRoot = Join-Path $Root 'stored-policy-reference'
        $inventoryDirectory = Join-Path $runRoot 'Inventories'
        New-Item -ItemType Directory -Path $inventoryDirectory -Force | Out-Null
        Copy-Item -LiteralPath $templatePath -Destination (Join-Path $runRoot 'lgpo-copy.inf')
        $sourceArtifact = [pscustomobject]@{
            Name = 'LGPOFile:' + $artifactRelative
            RelativePath = 'lgpo-copy.inf'
            SHA256 = (Get-FileHash -LiteralPath (Join-Path $runRoot 'lgpo-copy.inf') -Algorithm SHA256).Hash
            Status = 'Captured'
        }
        $storedInventory.SourceArtifactName = $sourceArtifact.Name
        $storedInventory.SourceRelativePath = $sourceArtifact.RelativePath
        $storedInventory.SourceSHA256 = $sourceArtifact.SHA256
        $inventoryPath = Join-Path $inventoryDirectory 'service-policy.json'
        Write-LocalGpoDurableText -Path $inventoryPath -Text ((ConvertTo-Json -InputObject $storedInventory -Depth 10) + [Environment]::NewLine)
        $inventoryArtifact = [pscustomobject]@{
            Name = 'StoredServicePolicyInventory'
            Kind = 'Inventory'; Required = $true; Status = 'Captured'
            RelativePath = 'Inventories/service-policy.json'
            Length = (Get-Item -LiteralPath $inventoryPath).Length
            SHA256 = (Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash
        }
        $policyManifest = [pscustomobject]@{ BackupPath = $runRoot; Artifacts = @($inventoryArtifact, $sourceArtifact) }
        $serviceInventory = [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Services = @(
                [pscustomobject]@{
                    Name = 'RemoteRegistry'; Status = 'Captured'
                    Configuration = [pscustomobject]@{ StartMode = 'Manual'; DelayedAutoStart = $null }
                    Runtime = [pscustomobject]@{ State = 'Stopped'; ProcessId = 0; ExitCode = 0 }
                    SecurityDescriptor = [pscustomobject]@{ Status = 'Captured'; SDDL = $securityDescriptor; Reason = $null }
                }
            )
        }
        $serviceInventoryPath = Join-Path $inventoryDirectory 'services.json'
        Write-LocalGpoDurableText -Path $serviceInventoryPath -Text ((ConvertTo-Json -InputObject $serviceInventory -Depth 10) + [Environment]::NewLine)
        $serviceInventoryArtifact = [pscustomobject]@{
            Name = 'ServiceInventory'; Kind = 'Inventory'; Required = $true; Status = 'Captured'
            RelativePath = 'Inventories/services.json'; Length = (Get-Item -LiteralPath $serviceInventoryPath).Length
            SHA256 = (Get-FileHash -LiteralPath $serviceInventoryPath -Algorithm SHA256).Hash
        }
        $policyManifest.Artifacts += $serviceInventoryArtifact
        $servicePolicyDefinition = New-LocalGpoMutationDefinition -EntryId 'ServicePolicy.RemoteRegistry' `
            -Identity 'SystemServicePolicy:RemoteRegistry' -Type SystemServicePolicy `
            -Store 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' `
            -PriorStateSources @(
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'StoredServicePolicyInventory' -SourceType ServicePolicy -Collection 'Definitions' -Match @{ ServiceName = 'RemoteRegistry' }),
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'ServiceInventory' -SourceType Service -Collection 'Services' -Match @{ Name = 'RemoteRegistry' })
            )
        $catalog = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Remove Remote Management')
        $storedServiceEntries = @($catalog | Where-Object Type -eq 'SystemServicePolicy')
        Assert-Local ($storedServiceEntries.Count -eq 3 -and
            @($storedServiceEntries | Where-Object Identity -eq 'SystemServicePolicy:RemoteRegistry').Count -eq 1 -and
            @($storedServiceEntries | Where-Object Identity -eq 'SystemServicePolicy:WinRM').Count -eq 1 -and
            @($storedServiceEntries | Where-Object Identity -eq 'SystemServicePolicy:sshd').Count -eq 1 -and
            @($catalog | Where-Object { $_.Type -eq 'SystemServicePolicy' -and $_.Identity -match 'TermService' }).Count -eq 0) `
            'stored startup policy catalog has distinct managed identities and never selects TermService'
        $servicePolicyPrior = @(Get-LocalGpoMutationPriorStateReferences -Manifest $policyManifest -Definition $servicePolicyDefinition -OperationName 'Remove Remote Management')
        Assert-Local ($servicePolicyPrior.Count -eq 2 -and
            @($servicePolicyPrior | Where-Object { $_.SelectorType -eq 'ServicePolicy' -and $_.SHA256 -eq $inventoryArtifact.SHA256 -and $_.StateStatus -eq 'Absent' -and -not $_.StoredServicePolicyDefinition.Present }).Count -eq 1 -and
            @($servicePolicyPrior | Where-Object { $_.SelectorType -eq 'Service' -and $_.SHA256 -eq $serviceInventoryArtifact.SHA256 -and $_.StoredService.SecurityDescriptor.SDDL -eq $securityDescriptor }).Count -eq 1) `
            'stored policy absence and the current service descriptor have separate hash-validated durable references'

        $tamperedInventory = Get-Content -LiteralPath $inventoryPath -Raw | ConvertFrom-Json
        $tamperedInventory.Definitions[0].StartupValue = 4
        Write-LocalGpoDurableText -Path $inventoryPath -Text ((ConvertTo-Json -InputObject $tamperedInventory -Depth 10) + [Environment]::NewLine) -Replace
        Assert-ThrowsLocal { Get-LocalGpoMutationPriorStateReferences -Manifest $policyManifest -Definition $servicePolicyDefinition -OperationName 'Remove Remote Management' } `
            'SHA-256 validation' 'tampered stored-service-policy inventory is rejected'
        Write-LocalGpoDurableText -Path $inventoryPath -Text ((ConvertTo-Json -InputObject $storedInventory -Depth 10) + [Environment]::NewLine) -Replace
        $inventoryArtifact.Length = (Get-Item -LiteralPath $inventoryPath).Length
        $inventoryArtifact.SHA256 = (Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256).Hash

        $priorWinRM = Get-LocalGpoServicePolicyDefinitionFromText -Text $templateText -ServiceName 'WinRM'
        $changes = [ordered]@{ WinRM = 'Disabled'; RemoteRegistry = 'Disabled'; sshd = 'Disabled' }
        $changed = Set-LocalGpoSecurityTemplateServiceDefinitions -Text $templateText -ServiceStartupChanges $changes `
            -InstalledServiceNames @('WinRM', 'sshd') -SecurityDescriptors @{ WinRM = $winRMCurrentDescriptor; sshd = $securityDescriptor }
        Assert-Local (@($changed.Definitions).Count -eq 2 -and @($changed.SkippedAbsentServices).Count -eq 1 -and $changed.SkippedAbsentServices[0] -eq 'RemoteRegistry') `
            'only installed selected services receive startup definitions'
        $changedWinRM = Get-LocalGpoServicePolicyDefinitionFromText -Text $changed.Text -ServiceName 'WinRM'
        Assert-Local ($changedWinRM.StartupValue -eq 4 -and $changedWinRM.SecurityDescriptor -eq $winRMCurrentDescriptor -and
            $changedWinRM.SecurityDescriptor -ne $priorWinRM.SecurityDescriptor) 'the current live service descriptor overrides a stale stored descriptor during startup edit'
        Assert-Local ((Get-LocalGpoServicePolicyDefinitionFromText -Text $changed.Text -ServiceName 'TermService').StartupValue -eq 3) 'TermService startup remains unchanged'
        Assert-Local ((Get-LocalGpoServicePolicyDefinitionFromText -Text $changed.Text -ServiceName 'MSSQLSERVER').StartupValue -eq 2) 'unselected service startup remains unchanged'
        Assert-Local ($changed.Text -match '(?s)\[Privilege Rights\]\r\nSeDebugPrivilege = \*S-1-5-32-544') 'unrelated security-template section remains intact'
        $importText = New-LocalGpoServicePolicyImportText -Definitions $changed.Definitions
        Assert-Local ($importText -match 'WinRM,4,' -and $importText -match 'sshd,4,') 'selected startup entries are encoded in the import template'
        Assert-Local ($importText -notmatch 'TermService|MSSQLSERVER|RemoteRegistry|SeDebugPrivilege') 'unselected, absent, and unrelated template rows are not imported'
        Assert-ThrowsLocal {
            Set-LocalGpoSecurityTemplateServiceDefinitions -Text $templateText -ServiceStartupChanges @{ WinRM = 'Automatic' } `
                -InstalledServiceNames @('WinRM') -SecurityDescriptors @{ WinRM = $winRMCurrentDescriptor }
        } 'fixed forward value of Disabled' 'service-policy helpers reject forward startup values other than Disabled'
        Assert-ThrowsLocal { Set-LocalGpoSecurityTemplateServiceDefinitions -Text $templateText -ServiceStartupChanges @{ TermService = 'Disabled' } -InstalledServiceNames @('TermService') } `
            'TermService startup must remain unchanged' 'TermService cannot be selected for startup policy'
        $termServiceDefinition = Get-LocalGpoServicePolicyDefinitionFromText -Text $templateText -ServiceName 'TermService'
        Assert-ThrowsLocal {
            Set-LocalGpoServiceSecurityTemplateDefinitions -Text $templateText -PriorDefinitions @($termServiceDefinition) `
                -ExpectedCurrentDefinitions @($termServiceDefinition)
        } 'package-owned stored identity' 'TermService cannot enter selective recovery'

        $priorSshd = [pscustomobject]@{
            Identity = 'SystemServicePolicy:sshd'; ServiceName = 'sshd'; Present = $false
            StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent'
        }
        $expectedWinRM = Get-LocalGpoServicePolicyDefinitionFromText -Text $changed.Text -ServiceName 'WinRM'
        $expectedSshd = Get-LocalGpoServicePolicyDefinitionFromText -Text $changed.Text -ServiceName 'sshd'
        $restore = Set-LocalGpoServiceSecurityTemplateDefinitions -Text $changed.Text `
            -PriorDefinitions @($priorWinRM, $priorSshd) -ExpectedCurrentDefinitions @($expectedWinRM, $expectedSshd)
        Assert-Local (@($restore.Entries | Where-Object Status -eq 'Restored').Count -eq 2) 'selective recovery handles overwritten and introduced definitions'
        Assert-Local (Test-LocalGpoServicePolicyDefinitionEqual -Left (Get-LocalGpoServicePolicyDefinitionFromText -Text $restore.Text -ServiceName 'WinRM') -Right $priorWinRM) 'overwritten definition restores prior startup and descriptor'
        Assert-Local (-not (Get-LocalGpoServicePolicyDefinitionFromText -Text $restore.Text -ServiceName 'sshd').Present) 'introduced definition is explicitly removed'
        Assert-Local ((Get-LocalGpoServicePolicyDefinitionFromText -Text $restore.Text -ServiceName 'TermService').StartupValue -eq 3) 'selective recovery leaves TermService unchanged'
        Assert-Local ($restore.Text -match '(?s)\[Privilege Rights\]\r\nSeDebugPrivilege = \*S-1-5-32-544') 'selective recovery preserves unrelated template sections'
        $unexpected = $changed.Text -replace 'WinRM,4,', 'WinRM,2,'
        $conflict = Set-LocalGpoServiceSecurityTemplateDefinitions -Text $unexpected -PriorDefinitions @($priorWinRM) -ExpectedCurrentDefinitions @($expectedWinRM)
        Assert-Local ($conflict.Entries[0].Status -eq 'Conflict') 'recovery does not overwrite a later service-policy change'

        # File helpers preserve Unicode encoding when editing the policy file.
        $editedPath = Join-Path $Root 'encoding-test.inf'
        $unicode = New-Object System.Text.UnicodeEncoding($false, $true)
        [IO.File]::WriteAllText($editedPath, $changed.Text, $unicode)
        $readDocument = Read-LocalGpoSecurityTemplateFile -Path $editedPath
        Assert-Local ($readDocument.EncodingName -eq 'UTF16LE' -and $readDocument.Text -eq $changed.Text) 'UTF-16LE template encoding is detected without changing source text'
        $editedBytes = [IO.File]::ReadAllBytes($editedPath)
        Assert-Local ($editedBytes[0] -eq 255 -and $editedBytes[1] -eq 254) 'UTF-16LE BOM is preserved in a security template file'
        $utf8Path = Join-Path $Root 'encoding-test-utf8.inf'
        [IO.File]::WriteAllText($utf8Path, $templateText, (New-Object System.Text.UTF8Encoding($true)))
        $utf8Document = Read-LocalGpoSecurityTemplateFile -Path $utf8Path
        $utf8Bytes = [IO.File]::ReadAllBytes($utf8Path)
        Assert-Local ($utf8Document.EncodingName -eq 'UTF8BOM' -and $utf8Document.Text -eq $templateText -and
            $utf8Bytes[0] -eq 239 -and $utf8Bytes[1] -eq 187 -and $utf8Bytes[2] -eq 191) 'UTF-8 BOM templates are detected and preserved'

        # Real selective recovery removes a newly introduced definition and
        # restores an overwritten one while retaining other template bytes.
        $recoveryTemplatePath = Join-Path $Root 'recovery/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
        $recoveryGptPath = Join-Path $Root 'recovery/Machine/gpt.ini'
        New-Item -ItemType Directory -Path (Split-Path -Parent $recoveryTemplatePath) -Force | Out-Null
        New-Item -ItemType Directory -Path (Split-Path -Parent $recoveryGptPath) -Force | Out-Null
        [IO.File]::WriteAllText($recoveryTemplatePath, $changed.Text, $unicode)
        $priorGptVersion = [uint32]((5 -shl 16) -bor 17)
        [IO.File]::WriteAllText($recoveryGptPath, "[General]`r`nVersion=$priorGptVersion`r`n", $unicode)
        $script:ServicePolicyTestGptIniPath = $recoveryGptPath
        $script:ServicePolicyTestRefreshVersion = $null
        Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
            param([int]$TimeoutSeconds)
            $script:ServicePolicyTestRefreshVersion = Get-LocalGpoMachinePolicyVersion -GPTPath $script:ServicePolicyTestGptIniPath
            return [pscustomobject]@{ ExitCode = 0; Output = 'refreshed' }
        }
        $gptIniParameter = (Get-Command Restore-LocalGpoServicePolicyDefinitions).Parameters['GptIniPath']
        Assert-Local (@($gptIniParameter.Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory
        }).Count -eq 1) 'service-policy recovery requires the gpt.ini path'
        $fileRestore = Restore-LocalGpoServicePolicyDefinitions -MachineGptTmplPath $recoveryTemplatePath `
            -GptIniPath $recoveryGptPath -PriorDefinitions @($priorWinRM, $priorSshd) `
            -ExpectedCurrentDefinitions @($expectedWinRM, $expectedSshd)
        $recoveredDocument = Read-LocalGpoSecurityTemplateFile -Path $recoveryTemplatePath
        $recoveredGptVersion = Get-LocalGpoMachinePolicyVersion -GPTPath $recoveryGptPath
        Assert-Local ($fileRestore.Status -eq 'Restored' -and $fileRestore.Refresh.Output -eq 'refreshed') 'file recovery applies selected definitions then refreshes policy'
        Assert-Local (([uint32]$script:ServicePolicyTestRefreshVersion -band 0xFFFF) -eq 18 -and
            ([uint32]$script:ServicePolicyTestRefreshVersion -band 0xFFFF0000) -eq ($priorGptVersion -band 0xFFFF0000)) `
            'file recovery advances the machine version before refresh and preserves user-version bits'
        Assert-Local (([uint32]$recoveredGptVersion -band 0xFFFF) -eq 18 -and
            ([uint32]$recoveredGptVersion -band 0xFFFF0000) -eq ($priorGptVersion -band 0xFFFF0000)) `
            'file recovery gpt.ini retains the incremented machine version and prior user-version bits'
        Assert-Local ($recoveredDocument.EncodingName -eq 'UTF16LE' -and $recoveredDocument.Text -match 'WinRM,3,') 'file recovery retains UTF-16LE encoding and prior definition'
        Assert-Local (-not (Get-LocalGpoServicePolicyDefinitionFromText -Text $recoveredDocument.Text -ServiceName 'sshd').Present) 'file recovery deletes an introduced service definition'
        Assert-Local ((Get-LocalGpoServicePolicyDefinitionFromText -Text $recoveredDocument.Text -ServiceName 'TermService').StartupValue -eq 3) 'file recovery leaves TermService startup unchanged'

        [IO.File]::WriteAllText($recoveryTemplatePath, $changed.Text, $unicode)
        [IO.File]::WriteAllText($recoveryGptPath, "[General]`r`nVersion=$priorGptVersion`r`n", $unicode)
        $script:ServicePolicyTestRefreshVersion = $null
        $deferredRestore = Restore-LocalGpoServicePolicyDefinitions -MachineGptTmplPath $recoveryTemplatePath `
            -GptIniPath $recoveryGptPath -PriorDefinitions @($priorWinRM, $priorSshd) `
            -ExpectedCurrentDefinitions @($expectedWinRM, $expectedSshd) -DeferPolicyRefresh
        $deferredDocument = Read-LocalGpoSecurityTemplateFile -Path $recoveryTemplatePath
        Assert-Local ($deferredRestore.Status -eq 'Restored' -and $deferredRestore.RefreshDeferred -and
            $null -eq $deferredRestore.Refresh -and $null -eq $script:ServicePolicyTestRefreshVersion -and
            (Test-LocalGpoServicePolicyDefinitionEqual -Left (Get-LocalGpoServicePolicyDefinitionFromText -Text $deferredDocument.Text -ServiceName 'WinRM') -Right $priorWinRM) -and
            $deferredDocument.Text -match '(?s)\[Privilege Rights\]\r\nSeDebugPrivilege = \*S-1-5-32-544') `
            'aggregate service-policy recovery restores selected rows and unrelated content while deferring the final refresh'

        # LGPO /s and secedit failures must be surfaced instead of appearing
        # as successful policy application.
        $script:ServicePolicyTestNativeExitCode = 0
        $script:ServicePolicyTestNativeCalls = New-Object 'System.Collections.Generic.List[object]'
        Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) return 'C:\Tools\LGPO.exe' }
        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:ServicePolicyTestNativeCalls.Add([pscustomobject]@{ Tool = 'LGPO'; Path = $ExecutablePath; Arguments = $ArgumentList })
            return [pscustomobject]@{ ExitCode = $script:ServicePolicyTestNativeExitCode; Output = 'native test output' }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoBackupNativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:ServicePolicyTestNativeCalls.Add([pscustomobject]@{ Tool = 'secedit'; Path = $ExecutablePath; Arguments = $ArgumentList })
            return [pscustomobject]@{ ExitCode = $script:ServicePolicyTestNativeExitCode; Output = 'native test output' }
        }
        $minimalOutputPath = Join-Path $Root 'minimal-service-policy.inf'
        $minimalResult = Set-LocalGpoServiceStartupPolicy -NoStoredTemplate -SourceTemplatePath '' -OutputTemplatePath $minimalOutputPath `
            -ServiceStartupChanges @{ sshd = 'Disabled' } -InstalledServiceNames @('sshd') `
            -SecurityDescriptors @{ sshd = $securityDescriptor } -LGPOPath 'operator-copy'
        $minimalText = (Read-LocalGpoSecurityTemplateFile -Path $minimalOutputPath).Text
        Assert-Local ($minimalResult.Status -eq 'Applied' -and $minimalText -match '^\[Version\]' -and
            $minimalText -match '\[Service General Setting\]' -and $minimalText -match 'sshd,4,"D:\(' -and
            $minimalText -notmatch 'TermService|MSSQLSERVER|RemoteRegistry|SeDebugPrivilege') 'an absent stored template uses a minimal payload containing only the selected installed service'
        $sourceForImport = Join-Path $Root 'source-for-import.inf'
        Write-LocalGpoSecurityTemplateFile -Path $sourceForImport -Text $templateText
        $outputForImport = Join-Path $Root 'selected-service-policy.inf'
        $script:ServicePolicyTestNativeExitCode = 0
        $applied = Set-LocalGpoServiceStartupPolicy -SourceTemplatePath $sourceForImport -OutputTemplatePath $outputForImport `
            -ServiceStartupChanges @{ WinRM = 'Disabled'; RemoteRegistry = 'Disabled'; sshd = 'Disabled' } `
            -InstalledServiceNames @('WinRM', 'sshd') -SecurityDescriptors @{ WinRM = $winRMCurrentDescriptor; sshd = $securityDescriptor } -LGPOPath 'operator-copy'
        Assert-Local ($applied.Status -eq 'Applied' -and $script:ServicePolicyTestNativeCalls[0].Arguments[0] -eq '/s') 'LGPO security-template import uses only the selected /s payload'
        $importedTemplateText = (Read-LocalGpoSecurityTemplateFile -Path $outputForImport).Text
        Assert-Local ($importedTemplateText -match 'WinRM,4,' -and $importedTemplateText -match 'sshd,4,' -and $importedTemplateText -notmatch 'TermService|MSSQLSERVER') 'LGPO /s payload contains only selected installed startup definitions'
        $script:ServicePolicyTestNativeExitCode = 9
        Assert-ThrowsLocal {
            Set-LocalGpoServiceStartupPolicy -SourceTemplatePath $sourceForImport -OutputTemplatePath $outputForImport `
                -ServiceStartupChanges @{ WinRM = 'Disabled' } -InstalledServiceNames @('WinRM') `
                -SecurityDescriptors @{ WinRM = $winRMCurrentDescriptor } -LGPOPath 'operator-copy'
        } 'LGPO System Services import failed with exit code 9' 'LGPO native failure is reported loudly'
        Assert-ThrowsLocal { Invoke-LocalGpoServicePolicyImport -TemplatePath $outputForImport -UseSecedit } `
            'secedit System Services import failed with exit code 9' 'secedit native failure is reported loudly'

        # The integrated step 9 policy helper must honor the durable channel
        # decisions and submit only the reviewed fixed entries.
        $script:ServiceRemotePolicyTestState = @{
            Manifest = $null
            ServiceInventory = $null
            StoredPolicyInventory = $emptyStoredInventory
            CurrentPolicyDefinitions = @{}
            RegistryCalls = @()
            ServiceCalls = @()
            PrerequisiteCalls = @()
            UnavailableCommands = @()
            ValidateActionPrerequisites = $false
            StatusWrites = @()
            CoordinatorActions = @()
            CoordinatorFailureAction = $null
            CoordinatorJournalFault = $false
        }
        $script:OriginalCurrentServicePolicyDefinitionReader = (Get-Command Get-LocalGpoCurrentServicePolicyDefinition -CommandType Function).ScriptBlock
        $script:OriginalOwnershipJournalStateReader = (Get-Command Assert-LocalGpoOwnershipJournalState -CommandType Function).ScriptBlock
        $script:OriginalServiceStartupPolicyMutation = (Get-Command Invoke-LocalGpoServiceStartupPolicyMutation -CommandType Function).ScriptBlock
        $script:OriginalRemoteManagementActionPrerequisites = (Get-Command Assert-LocalGpoRemoteManagementActionPrerequisites -CommandType Function).ScriptBlock
        $script:OriginalAvailableCommandNames = (Get-Command Get-LocalGpoAvailableCommandNames -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Assert-LocalGpoDurableOwnershipSession -Value {
            param([string]$ManifestPath, [string]$OperationName, [string]$AllowPendingOperationId)
            return $script:ServiceRemotePolicyTestState.Manifest
        }
        Set-Item -Path Function:script:Get-LocalGpoManifestInventory -Value {
            param($Manifest, [string]$Name)
            if ($Name -eq 'ServiceInventory') { return $script:ServiceRemotePolicyTestState.ServiceInventory }
            if ($Name -eq 'StoredServicePolicyInventory') { return $script:ServiceRemotePolicyTestState.StoredPolicyInventory }
            throw "Unexpected test inventory: $Name"
        }
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value {
            param([string]$ServiceName)
            if ($script:ServiceRemotePolicyTestState.CurrentPolicyDefinitions.ContainsKey($ServiceName)) {
                return $script:ServiceRemotePolicyTestState.CurrentPolicyDefinitions[$ServiceName]
            }
            return @($script:ServiceRemotePolicyTestState.StoredPolicyInventory.Definitions | Where-Object ServiceName -eq $ServiceName)[0]
        }
        Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value {
            param($Manifest, [switch]$AllowPending)
            return [pscustomobject]@{ Mutations = $script:ServiceRemotePolicyTestState.OwnedMutations }
        }
        Set-Item -Path Function:script:Assert-LocalGpoRemoteManagementActionPrerequisites -Value {
            param([string]$ActionName, [hashtable]$OperationOptions)
            $state = $script:ServiceRemotePolicyTestState
            $state.PrerequisiteCalls += $ActionName
            if ([bool]$state.ValidateActionPrerequisites) {
                & $script:OriginalRemoteManagementActionPrerequisites -ActionName $ActionName -OperationOptions $OperationOptions | Out-Null
            }
        }
        Set-Item -Path Function:script:Get-LocalGpoAvailableCommandNames -Value {
            param([string[]]$Name)
            $available = @(& $script:OriginalAvailableCommandNames -Name $Name)
            return @($available | Where-Object { $_ -notin $script:ServiceRemotePolicyTestState.UnavailableCommands })
        }
        Set-Item -Path Function:script:Invoke-LocalGpoMachineRegistryPolicyMutation -Value {
            param([string]$Stage, [string]$OperationName, [string]$EntryId, [string]$RegistryPath, [string]$ValueName, [string]$Type, $Value, [string]$LGPOPath)
            $script:ServiceRemotePolicyTestState.RegistryCalls += ,([pscustomobject]@{
                Stage = $Stage; EntryId = $EntryId; RegistryPath = $RegistryPath; ValueName = $ValueName; Type = $Type; Value = $Value
            })
            return [pscustomobject]@{ Definition = [pscustomobject]@{ Present = $true; Type = $Type; Value = $Value } }
        }
        Set-Item -Path Function:script:Invoke-LocalGpoServiceStartupPolicyMutation -Value {
            param($OperationContext, [string]$ServiceName, [AllowEmptyString()][string]$SourceTemplatePath, [switch]$NoStoredTemplate,
                [string]$CurrentSecurityDescriptor, [string]$LGPOPath)
            $script:ServiceRemotePolicyTestState.ServiceCalls += ,([pscustomobject]@{
                ServiceName = $ServiceName; SourceTemplatePath = $SourceTemplatePath; NoStoredTemplate = [bool]$NoStoredTemplate
                CurrentSecurityDescriptor = $CurrentSecurityDescriptor
            })
            return [pscustomobject]@{ Status = 'Captured' }
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:ServiceRemotePolicyTestState.StatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; Tag = $Tag; State = $State })
        }
        function New-ServiceRemotePolicyTestInventory {
            param([string[]]$AbsentServiceNames = @())
            $services = New-Object 'System.Collections.Generic.List[object]'
            foreach ($name in @('RemoteRegistry', 'WinRM', 'sshd')) {
                if ($name -in $AbsentServiceNames) {
                    $services.Add([pscustomobject]@{ Name = $name; Status = 'Absent'; SecurityDescriptor = [pscustomobject]@{ Status = 'Absent'; SDDL = $null } })
                } else {
                    $descriptor = if ($name -eq 'WinRM') { $winRMCurrentDescriptor } else { $securityDescriptor }
                    $services.Add([pscustomobject]@{ Name = $name; Status = 'Captured'; SecurityDescriptor = [pscustomobject]@{ Status = 'Captured'; SDDL = $descriptor } })
                }
            }
            return [pscustomobject]@{ Services = $services.ToArray() }
        }
        function Invoke-ServiceRemotePolicyTestCase {
            param(
                [string]$RDP, [string]$WinRM, [bool]$SkipSSH = $true,
                [string[]]$AbsentServices = @(), [string[]]$Actions = @(),
                [string[]]$UnavailableCommands = @(), [switch]$ValidateActionPrerequisites
            )
            $script:ServiceRemotePolicyTestState.RegistryCalls = @()
            $script:ServiceRemotePolicyTestState.ServiceCalls = @()
            $script:ServiceRemotePolicyTestState.PrerequisiteCalls = @()
            $script:ServiceRemotePolicyTestState.UnavailableCommands = @($UnavailableCommands)
            $script:ServiceRemotePolicyTestState.ValidateActionPrerequisites = [bool]$ValidateActionPrerequisites
            $script:ServiceRemotePolicyTestState.CurrentPolicyDefinitions = @{}
            $script:ServiceRemotePolicyTestState.OwnedMutations = @{}
            $script:ServiceRemotePolicyTestState.Manifest = [pscustomobject]@{
                BackupPath = $Root
                Artifacts = @()
                Selection = [pscustomobject]@{ ChannelSelections = [pscustomobject]@{ RDP = $RDP; WinRM = $WinRM } }
            }
            $script:ServiceRemotePolicyTestState.ServiceInventory = New-ServiceRemotePolicyTestInventory -AbsentServiceNames $AbsentServices
            $script:LocalGpoOwnershipSession = [pscustomobject]@{ ManifestPath = 'test-manifest.json'; LGPOPath = 'operator-copy' }
            $operationContext = [pscustomobject]@{
                OperationName = 'Remove Remote Management'; OperationOptions = @{ SkipSSH = $SkipSSH }
            }
            foreach ($action in $Actions) {
                Invoke-LocalGpoRemoteManagementPolicyAction -OperationContext $operationContext -ActionName $action
            }
            return [pscustomobject]@{
                RegistryCalls = @($script:ServiceRemotePolicyTestState.RegistryCalls)
                ServiceCalls = @($script:ServiceRemotePolicyTestState.ServiceCalls)
                PrerequisiteCalls = @($script:ServiceRemotePolicyTestState.PrerequisiteCalls)
            }
        }

        Assert-ThrowsLocal { Invoke-ServiceRemotePolicyTestCase -RDP Unresolved -WinRM Unresolved -Actions @('RDP.Policy.fDenyTSConnections') } `
            'cannot be applied until the RDP and WinRM decisions are resolved' 'unresolved RDP and WinRM decisions block step 9 policy application'
        Assert-Local (@($script:ServiceRemotePolicyTestState.RegistryCalls).Count -eq 0 -and @($script:ServiceRemotePolicyTestState.ServiceCalls).Count -eq 0) `
            'unresolved decisions do not reach the registry or service mutation helpers'
        Assert-ThrowsLocal { Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM Unresolved -Actions @('ServicePolicy.RemoteRegistry') } `
            'cannot be applied until the RDP and WinRM decisions are resolved' 'one unresolved remote channel blocks step 9 policy application'

        $preservedPolicyState = Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM Preserved -Actions @(
            'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication', 'WinRM.Policy.AllowAutoConfig',
            'ServicePolicy.WinRM', 'ServicePolicy.RemoteRegistry'
        )
        Assert-Local (@($preservedPolicyState.RegistryCalls).Count -eq 0 -and
            (@($preservedPolicyState.ServiceCalls | ForEach-Object ServiceName) -join ',') -eq 'RemoteRegistry') `
            'preserved RDP and WinRM channels stay untouched while independent RemoteRegistry startup policy remains selected'

        $preservedWithMissingPolicyCommands = Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM Preserved `
            -UnavailableCommands @('Get-ItemProperty', 'gpupdate.exe') -ValidateActionPrerequisites -Actions @(
                'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication',
                'WinRM.Policy.AllowAutoConfig', 'ServicePolicy.WinRM'
            )
        Assert-Local (@($preservedWithMissingPolicyCommands.PrerequisiteCalls).Count -eq 0 -and
            @($preservedWithMissingPolicyCommands.RegistryCalls).Count -eq 0 -and
            @($preservedWithMissingPolicyCommands.ServiceCalls).Count -eq 0) `
            'preserved RDP and WinRM policy actions complete without validation or mutation when gpupdate.exe and registry commands are unavailable'

        $rdpPolicyState = Invoke-ServiceRemotePolicyTestCase -RDP TeardownSelected -WinRM Preserved -Actions @(
            'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication', 'ServicePolicy.RemoteRegistry'
        )
        Assert-Local ((@($rdpPolicyState.RegistryCalls | ForEach-Object EntryId) -join ',') -eq 'RDP.Policy.fDenyTSConnections,RDP.Policy.UserAuthentication' -and
            (@($rdpPolicyState.RegistryCalls | ForEach-Object { [string]$_.Value }) -join ',') -eq '1,1' -and
            @($rdpPolicyState.RegistryCalls | Where-Object { $_.RegistryPath -ne 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -or $_.Type -ne 'DWord' }).Count -eq 0 -and
            (@($rdpPolicyState.ServiceCalls | ForEach-Object ServiceName) -join ',') -eq 'RemoteRegistry') `
            'RDP teardown imports only the exact machine DWORD pair and preserves the WinRM channel'

        $winrmPolicyState = Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM TeardownSelected -Actions @(
            'WinRM.Policy.AllowAutoConfig', 'ServicePolicy.RemoteRegistry', 'ServicePolicy.WinRM'
        )
        Assert-Local (@($winrmPolicyState.RegistryCalls).Count -eq 1 -and $winrmPolicyState.RegistryCalls[0].EntryId -eq 'WinRM.Policy.AllowAutoConfig' -and
            $winrmPolicyState.RegistryCalls[0].RegistryPath -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -and
            $winrmPolicyState.RegistryCalls[0].ValueName -eq 'AllowAutoConfig' -and $winrmPolicyState.RegistryCalls[0].Type -eq 'DWord' -and
            [uint32]$winrmPolicyState.RegistryCalls[0].Value -eq 0 -and
            (@($winrmPolicyState.ServiceCalls | ForEach-Object ServiceName) -join ',') -eq 'RemoteRegistry,WinRM') `
            'WinRM teardown imports only AllowAutoConfig=0 and disables startup for RemoteRegistry and WinRM'
        Assert-Local (@($winrmPolicyState.RegistryCalls | Where-Object ValueName -in @('IPv4Filter', 'IPv6Filter')).Count -eq 0) `
            'WinRM address filters are never included in policy mutation'

        $absentServicePolicyState = Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM TeardownSelected -AbsentServices @('RemoteRegistry', 'WinRM', 'sshd') `
            -Actions @('WinRM.Policy.AllowAutoConfig', 'ServicePolicy.RemoteRegistry', 'ServicePolicy.WinRM', 'ServicePolicy.sshd')
        Assert-Local (@($absentServicePolicyState.ServiceCalls).Count -eq 0 -and @($absentServicePolicyState.RegistryCalls).Count -eq 1) `
            'absent RemoteRegistry, WinRM, and sshd services are skipped without fabricating a service-policy import'
        $sshPolicyState = Invoke-ServiceRemotePolicyTestCase -RDP Preserved -WinRM Preserved -SkipSSH $false -Actions @('ServicePolicy.RemoteRegistry', 'ServicePolicy.sshd')
        Assert-Local ((@($sshPolicyState.ServiceCalls | ForEach-Object ServiceName) -join ',') -eq 'RemoteRegistry,sshd' -and
            @($sshPolicyState.ServiceCalls | Where-Object ServiceName -eq 'TermService').Count -eq 0) `
            'installed sshd is selected when allowed and TermService remains outside startup policy'

        # Policy rows changed by this package can be recognized from their
        # validated journal result; a different unjournaled row change is a
        # conflict and must not be overwritten.
        $servicePolicyManifest = $script:ServiceRemotePolicyTestState.Manifest
        $remoteRegistryDisabledDefinition = [pscustomobject]@{
            Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
            StartupValue = 4; StartupType = 'Disabled'; SecurityDescriptor = $securityDescriptor
            RawLine = 'RemoteRegistry,4,"' + $securityDescriptor + '"'; Status = 'Captured'
        }
        $script:ServiceRemotePolicyTestState.CurrentPolicyDefinitions.RemoteRegistry = $remoteRegistryDisabledDefinition
        $script:ServiceRemotePolicyTestState.OwnedMutations = @{
            prior = [pscustomobject]@{
                Intent = [pscustomobject]@{
                    Entry = [pscustomobject]@{ EntryId = 'ServicePolicy.RemoteRegistry' }
                    IntendedState = [pscustomobject]@{ ServiceName = 'RemoteRegistry'; StartupType = 'Disabled'; StartupValue = 4 }
                }
                Terminal = [pscustomobject]@{
                    Event = 'MutationCompleted'
                    ObservedState = [pscustomobject]@{ Definition = $remoteRegistryDisabledDefinition }
                }
            }
        }
        Assert-LocalGpoServicePolicyPriorDefinition -Manifest $servicePolicyManifest `
            -StoredPolicyInventory $emptyStoredInventory -ServiceName RemoteRegistry
        Assert-Local $true 'an earlier journaled service-policy result is recognized after refresh'
        $externalServicePolicyDefinition = [pscustomobject]@{
            Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
            StartupValue = 2; StartupType = 'Automatic'; SecurityDescriptor = $securityDescriptor
            RawLine = 'RemoteRegistry,2,"' + $securityDescriptor + '"'; Status = 'Captured'
        }
        $script:ServiceRemotePolicyTestState.CurrentPolicyDefinitions.RemoteRegistry = $externalServicePolicyDefinition
        $script:ServiceRemotePolicyTestState.OwnedMutations = @{}
        Assert-ThrowsLocal {
            Assert-LocalGpoServicePolicyPriorDefinition -Manifest $servicePolicyManifest `
                -StoredPolicyInventory $emptyStoredInventory -ServiceName RemoteRegistry
        } 'changed after backup' 'an unjournaled stored service-policy edit is refused'

        $directRemoteRegistryDefinition = [pscustomobject]@{
            EntryId = 'Service.RemoteRegistry'; Identity = 'Service:RemoteRegistry'
            Type = 'DirectServiceConfiguration'; Store = 'ServiceControlManager'; Channel = $null
            DirectMutation = $true; FirewallControlled = $false
        }
        $directRemoteRegistryPrior = @(
            [pscustomobject]@{
                SelectorType = 'Service'; ArtifactName = 'ServiceInventory'; Collection = 'Services'
                Match = @{ Name = 'RemoteRegistry' }; StateStatus = 'Captured'
                StoredService = [pscustomobject]@{
                    Name = 'RemoteRegistry'; Status = 'Captured'
                    Configuration = [pscustomobject]@{
                        StartMode = 'Manual'; DelayedAutoStartKeyPresent = $true
                        DelayedAutoStartStatus = 'Absent'; DelayedAutoStartPresent = $false
                        DelayedAutoStartType = $null; DelayedAutoStart = $null
                    }
                    Runtime = [pscustomobject]@{ State = 'Running' }
                }
            },
            [pscustomobject]@{
                SelectorType = 'ServicePolicy'; ArtifactName = 'StoredServicePolicyInventory'; Collection = 'Definitions'
                Match = @{ ServiceName = 'RemoteRegistry' }
                StoredServicePolicyDefinition = [pscustomobject]@{
                    Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
                    StartupValue = 4; StartupType = 'Disabled'; SecurityDescriptor = $securityDescriptor
                    RawLine = 'RemoteRegistry,4,"' + $securityDescriptor + '"'; Status = 'Captured'
                }
            }
        )
        $serviceAfterRefresh = [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o'); Name = 'RemoteRegistry'; Identity = 'Service:RemoteRegistry'
            ConfigurationPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Status = 'Captured'
            RuntimeState = 'Running'; StartMode = 'Disabled'
            DelayedAutoStart = [pscustomobject]@{
                Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry'; Name = 'DelayedAutoStart'
                KeyPresent = $true; Present = $false; Type = $null; Value = $null; Status = 'Absent'
            }
        }
        $ownedRefreshMutation = [pscustomobject]@{
            Intent = [pscustomobject]@{ Entry = [pscustomobject]@{ Type = 'MachineRegistryPolValue' } }
            Terminal = [pscustomobject]@{
                Event = 'MutationCompleted'
                ObservedState = [pscustomobject]@{ Refresh = [pscustomobject]@{ RefreshStatus = 'Succeeded' } }
            }
        }
        $directRemoteRegistryIntent = @{
            OperationName = 'Remove Remote Management'; Definition = $directRemoteRegistryDefinition
            IntendedState = [pscustomobject]@{
                Action = 'StopAndDisable'; ServiceName = 'RemoteRegistry'; ServiceIdentity = 'Service:RemoteRegistry'
                ConfigurationPath = $serviceAfterRefresh.ConfigurationPath; DesiredRuntimeState = 'Stopped'
                DesiredStartupType = 'Disabled'; DelayedAutoStartAction = 'Preserve'; StopTimeoutSeconds = 30
            }
            ImmediatePriorState = $serviceAfterRefresh; PriorStateReferences = $directRemoteRegistryPrior
        }
        Assert-LocalGpoDirectServiceActionIntent @directRemoteRegistryIntent -EarlierOwnedPolicyMutations @($ownedRefreshMutation)
        Assert-ThrowsLocal {
            Assert-LocalGpoDirectServiceActionIntent @directRemoteRegistryIntent
        } 'outside an earlier journaled policy refresh' 'a service startup change is accepted only when an earlier owned policy refresh proves the matching stored setting'
        $externallyChangedRemoteRegistry = $serviceAfterRefresh | Select-Object *
        $externallyChangedRemoteRegistry.RuntimeState = 'Stopped'
        $directRemoteRegistryIntent.ImmediatePriorState = $externallyChangedRemoteRegistry
        Assert-ThrowsLocal {
            Assert-LocalGpoDirectServiceActionIntent @directRemoteRegistryIntent -EarlierOwnedPolicyMutations @($ownedRefreshMutation)
        } 'outside an earlier journaled policy refresh' 'an owned policy refresh does not excuse an external service runtime change'

        # The coordinator interleaves one concrete policy action with each
        # channel, and ordinary failures continue through independent actions.
        Set-Item -Path Function:script:Assert-LocalGpoRemoteManagementActionPrerequisites -Value {
            param([string]$ActionName, [hashtable]$OperationOptions)
        }
        Set-Item -Path Function:script:Invoke-LocalGpoWinRMDirectTeardown -Value { param($OperationContext) $script:ServiceRemotePolicyTestState.CoordinatorActions += 'WinRM.Direct' }
        Set-Item -Path Function:script:Invoke-LocalGpoRemoteRegistryDirectTeardown -Value { param($OperationContext) $script:ServiceRemotePolicyTestState.CoordinatorActions += 'RemoteRegistry.Direct' }
        Set-Item -Path Function:script:Invoke-LocalGpoRDPDirectTeardown -Value { param($OperationContext) $script:ServiceRemotePolicyTestState.CoordinatorActions += 'RDP.Direct' }
        Set-Item -Path Function:script:Invoke-LocalGpoSshdDirectTeardown -Value { param($OperationContext) $script:ServiceRemotePolicyTestState.CoordinatorActions += 'SSH.Direct' }
        Set-Item -Path Function:script:Invoke-LocalGpoRemoteFirewallChannelCleanup -Value {
            param($OperationContext, [string]$Channel)
            $script:ServiceRemotePolicyTestState.CoordinatorActions += "Firewall.$Channel"
        }
        Set-Item -Path Function:script:Invoke-LocalGpoTelnetClientDisable -Value { param($OperationContext) $script:ServiceRemotePolicyTestState.CoordinatorActions += 'Telnet' }
        Set-Item -Path Function:script:Invoke-LocalGpoRemoteManagementPolicyAction -Value {
            param($OperationContext, [string]$ActionName)
            $script:ServiceRemotePolicyTestState.CoordinatorActions += "Policy.$ActionName"
            if ($script:ServiceRemotePolicyTestState.CoordinatorFailureAction -ceq $ActionName) {
                if ($script:ServiceRemotePolicyTestState.CoordinatorJournalFault) { $script:LocalGpoOwnershipSession.Faulted = $true }
                throw "simulated policy failure: $ActionName"
            }
        }
        Set-Item -Path Function:script:Write-Status -Value {
            param([AllowEmptyString()][string]$Message, [string]$Level, [string]$Tag, [switch]$LogOnly, [switch]$NoLog, [string]$LogMessage, [object]$State)
            $script:ServiceRemotePolicyTestState.StatusWrites += ,([pscustomobject]@{ Message = $Message; Level = $Level; Tag = $Tag; State = $State })
        }
        $coordinatorContext = [pscustomobject]@{
            OperationName = 'Remove Remote Management'
            OperationOptions = @{ SkipRDP = $false; SkipSSH = $false; SkipWinRM = $false; SkipFirewallRules = $false; SkipFirewall = $false }
        }
        $script:LocalGpoOwnershipSession = [pscustomobject]@{ Faulted = $false }
        $script:ServiceRemotePolicyTestState.CoordinatorActions = @()
        $script:ServiceRemotePolicyTestState.CoordinatorFailureAction = $null
        Invoke-LocalGpoRemoteManagementComponents -OperationContext $coordinatorContext
        $script:ServiceRemotePolicyTestState.CoordinatorState = $coordinatorContext.State
        $expectedCoordinatorOrder = @(
            'WinRM.Direct', 'Policy.WinRM.Policy.AllowAutoConfig', 'Policy.ServicePolicy.WinRM', 'Firewall.WinRM',
            'RemoteRegistry.Direct', 'Policy.ServicePolicy.RemoteRegistry', 'RDP.Direct',
            'Policy.RDP.Policy.fDenyTSConnections', 'Policy.RDP.Policy.UserAuthentication', 'Firewall.RDP',
            'SSH.Direct', 'Policy.ServicePolicy.sshd', 'Firewall.SSH', 'Telnet'
        )
        Assert-Local ((@($script:ServiceRemotePolicyTestState.CoordinatorActions) -join '|') -eq ($expectedCoordinatorOrder -join '|')) `
            'remote-management policy actions run inside WinRM, RemoteRegistry, RDP, SSH, and Telnet channel order'

        $script:ServiceRemotePolicyTestState.CoordinatorActions = @()
        $script:ServiceRemotePolicyTestState.CoordinatorFailureAction = 'WinRM.Policy.AllowAutoConfig'
        $script:ServiceRemotePolicyTestState.CoordinatorState.NextStepLabel = 'Step 9/13'
        Assert-ThrowsLocal { Invoke-LocalGpoRemoteManagementComponents -OperationContext $coordinatorContext } `
            'Remote-management subaction(s) failed' 'an incomplete remote-management teardown is reported as a failed operation'
        Assert-Local ($script:ServiceRemotePolicyTestState.CoordinatorActions -contains 'Policy.ServicePolicy.RemoteRegistry' -and
            $script:ServiceRemotePolicyTestState.CoordinatorActions -contains 'Policy.ServicePolicy.sshd' -and
            $script:ServiceRemotePolicyTestState.CoordinatorActions[-1] -eq 'Telnet') `
            'ordinary WinRM policy failure does not suppress independent RemoteRegistry, RDP, SSH, firewall, or Telnet actions'
        Assert-Local ($coordinatorContext.StepLabel -eq 'Step 9/13' -and
            @($script:ServiceRemotePolicyTestState.StatusWrites | Where-Object { $_.Level -eq 'Warning' -and
                $_.Message -match 'WinRM.Policy did not complete' -and
                [object]::ReferenceEquals($_.State, $script:ServiceRemotePolicyTestState.CoordinatorState) }).Count -eq 1) `
            'a missing context State and StepLabel are resolved once, then nested warning logs stay on that same run State'

        $script:ServiceRemotePolicyTestState.CoordinatorActions = @()
        $script:ServiceRemotePolicyTestState.CoordinatorJournalFault = $true
        $script:ServiceRemotePolicyTestState.CoordinatorFailureAction = 'WinRM.Policy.AllowAutoConfig'
        $script:LocalGpoOwnershipSession.Faulted = $false
        Assert-ThrowsLocal { Invoke-LocalGpoRemoteManagementComponents -OperationContext $coordinatorContext } `
            'simulated policy failure' 'a journal fault stops the coordinator immediately'
        Assert-Local ((@($script:ServiceRemotePolicyTestState.CoordinatorActions) -join '|') -eq 'WinRM.Direct|Policy.WinRM.Policy.AllowAutoConfig') `
            'a faulted ownership journal prevents later mutations'

        # Exercise the service mutation callback with real temporary machine
        # policy files while substituting only the native importer, refresh,
        # and ownership boundary.
        Set-Item -Path Function:script:Get-LocalGpoCurrentServicePolicyDefinition -Value $script:OriginalCurrentServicePolicyDefinitionReader
        $priorWindir = $env:windir
        $serviceMutationWindowsRoot = Join-Path $Root 'service-mutation-windows'
        $serviceMutationGptPath = Join-Path $serviceMutationWindowsRoot 'System32/GroupPolicy/gpt.ini'
        New-Item -ItemType Directory -Path (Split-Path -Parent $serviceMutationGptPath) -Force | Out-Null
        [IO.File]::WriteAllText($serviceMutationGptPath, "[General]`r`nVersion=327681`r`n", [Text.Encoding]::ASCII)
        $env:windir = $serviceMutationWindowsRoot
        try {
            $script:ServiceMutationTestState = @{
                NativeExitCode = 0
                NativeCalls = @()
                RefreshError = $null
                BoundaryMode = 'Success'
                CurrentDescriptor = $securityDescriptor
                Observation = $null
            }
            Set-Item -Path Function:script:Install-LGPO -Value { param([string]$LGPOPath) return 'C:\Tools\LGPO.exe' }
            Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
                param([string]$ExecutablePath, [string[]]$ArgumentList)
                $script:ServiceMutationTestState.NativeCalls += ,([pscustomobject]@{ ExecutablePath = $ExecutablePath; ArgumentList = @($ArgumentList) })
                if ($script:ServiceMutationTestState.NativeExitCode -eq 0 -and $ArgumentList[0] -eq '/s') {
                    $destination = Join-Path $env:windir 'System32/GroupPolicy/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
                    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
                    Copy-Item -LiteralPath $ArgumentList[1] -Destination $destination -Force
                }
                return [pscustomobject]@{ ExitCode = [int]$script:ServiceMutationTestState.NativeExitCode; Output = 'mock service-policy import' }
            }
            Set-Item -Path Function:script:Invoke-LocalGpoBoundedPolicyRefresh -Value {
                param([int]$TimeoutSeconds)
                if ($script:ServiceMutationTestState.RefreshError) { throw $script:ServiceMutationTestState.RefreshError }
                return [pscustomobject]@{ ExitCode = 0; Output = 'mock policy refresh' }
            }
            Set-Item -Path Function:script:Get-LocalGpoServiceSecurityDescriptor -Value {
                param([string]$ServiceName)
                return [pscustomobject]@{ Status = 'Captured'; SDDL = $script:ServiceMutationTestState.CurrentDescriptor; Reason = $null }
            }
            Set-Item -Path Function:script:Invoke-LocalGpoOwnedMutation -Value {
                param([string]$OperationName, [string]$EntryId, $IntendedState, [scriptblock]$Mutation, [scriptblock]$Observe)
                if ($script:ServiceMutationTestState.BoundaryMode -eq 'IntentFailure') {
                    throw 'simulated MutationIntent journal write failure'
                }
                try { $null = & $Mutation } catch {
                    $script:ServiceMutationTestState.Observation = & $Observe
                    throw
                }
                $script:ServiceMutationTestState.Observation = & $Observe
                if ($script:ServiceMutationTestState.BoundaryMode -eq 'OutcomeFailure') {
                    throw 'simulated MutationCompleted journal write failure'
                }
                return $script:ServiceMutationTestState.Observation
            }
            Set-Item -Path Function:script:Invoke-LocalGpoServiceStartupPolicyMutation -Value $script:OriginalServiceStartupPolicyMutation
            $serviceMutationOperationContext = [pscustomobject]@{ OperationName = 'Remove Remote Management' }
            $null = Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            $serviceMutationSuccess = $script:ServiceMutationTestState.Observation
            $serviceMutationCurrentTemplatePath = Get-LocalGpoMachineServiceSecurityTemplatePath
            if (-not (Test-Path -LiteralPath $serviceMutationCurrentTemplatePath -PathType Leaf)) {
                throw "Service import mock did not create '$serviceMutationCurrentTemplatePath'; calls=$(@($script:ServiceMutationTestState.NativeCalls | ForEach-Object { $_.ArgumentList -join ' ' }) -join '; '); observation=$((ConvertTo-Json -InputObject $serviceMutationSuccess -Depth 5 -Compress))"
            }
            $serviceMutationCurrentTemplate = Read-LocalGpoSecurityTemplateFile -Path $serviceMutationCurrentTemplatePath
            Assert-Local ($serviceMutationSuccess.Definition.StartupValue -eq 4 -and
                $serviceMutationSuccess.Definition.SecurityDescriptor -eq $securityDescriptor -and
                $serviceMutationSuccess.Import.Status -eq 'Succeeded' -and $serviceMutationSuccess.Import.RefreshStatus -eq 'Succeeded' -and
                $script:ServiceMutationTestState.NativeCalls[0].ArgumentList[0] -eq '/s' -and
                $serviceMutationCurrentTemplate.Text -match 'sshd,4,"D:\(') `
                'service startup mutation imports its minimal /s policy, refreshes, and verifies the preserved live descriptor'

            $script:ServiceMutationTestState.CurrentDescriptor = 'D:(A;;CC;;;BA)'
            $nativeCallCount = @($script:ServiceMutationTestState.NativeCalls).Count
            Assert-ThrowsLocal {
                Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                    -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            } 'changed after backup capture' 'a descriptor changed after backup capture is not overwritten by startup policy'
            Assert-Local (@($script:ServiceMutationTestState.NativeCalls).Count -eq $nativeCallCount) 'a stale service descriptor is rejected before LGPO import'
            $script:ServiceMutationTestState.CurrentDescriptor = $securityDescriptor

            $script:ServiceMutationTestState.NativeExitCode = 17
            Assert-ThrowsLocal {
                Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                    -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            } 'LGPO System Services import failed with exit code 17' 'a service import failure fails the owned mutation'
            Assert-Local ($script:ServiceMutationTestState.Observation.Import.Status -eq 'Failed' -and
                $script:ServiceMutationTestState.Observation.Import.RefreshStatus -eq 'NotStarted') 'failed service imports are durably observable without a refresh claim'

            $script:ServiceMutationTestState.NativeExitCode = 0
            $script:ServiceMutationTestState.RefreshError = 'simulated service policy refresh timeout'
            Assert-ThrowsLocal {
                Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                    -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            } 'simulated service policy refresh timeout' 'a service policy refresh failure fails the owned mutation'
            Assert-Local ($script:ServiceMutationTestState.Observation.Import.Status -eq 'Succeeded' -and
                $script:ServiceMutationTestState.Observation.Import.RefreshStatus -eq 'Failed') 'service refresh failure retains the imported definition and reports refresh failure'

            $script:ServiceMutationTestState.RefreshError = $null
            $nativeCallCount = @($script:ServiceMutationTestState.NativeCalls).Count
            $script:ServiceMutationTestState.BoundaryMode = 'IntentFailure'
            Assert-ThrowsLocal {
                Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                    -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            } 'MutationIntent journal write failure' 'a journal intent failure refuses the service policy import'
            Assert-Local (@($script:ServiceMutationTestState.NativeCalls).Count -eq $nativeCallCount) 'a service intent journal failure occurs before LGPO import'

            $script:ServiceMutationTestState.BoundaryMode = 'OutcomeFailure'
            Assert-ThrowsLocal {
                Invoke-LocalGpoServiceStartupPolicyMutation -OperationContext $serviceMutationOperationContext -ServiceName sshd `
                    -SourceTemplatePath '' -NoStoredTemplate -CurrentSecurityDescriptor $securityDescriptor -LGPOPath 'C:\Tools\LGPO.exe'
            } 'MutationCompleted journal write failure' 'a journal outcome failure is surfaced after service policy import'
            Assert-Local ($script:ServiceMutationTestState.Observation.Definition.StartupValue -eq 4 -and
                $script:ServiceMutationTestState.Observation.Import.RefreshStatus -eq 'Succeeded') `
                'an outcome journal failure retains the observed service policy state for uncertainty handling'
        } finally {
            $env:windir = $priorWindir
        }

        # Build an isolated, valid operation journal with one stored-policy
        # mutation. The real journal replay path must validate its identity,
        # prior artifact hash, and observation.
        Set-Item -Path Function:script:Assert-LocalGpoOwnershipJournalState -Value $script:OriginalOwnershipJournalStateReader
        $journalRoot = Join-Path $Root 'journal'
        $journalInventoryPath = Join-Path $journalRoot 'Inventories/service-policy.json'
        New-Item -ItemType Directory -Path (Split-Path -Parent $journalInventoryPath) -Force | Out-Null
        $journalInventory = [pscustomobject]@{
            SchemaVersion = '1.0.0'; Status = 'Captured'; SourceStatus = 'Captured'
            SourceArtifactName = 'LGPOFile:LGPO/BackupGUID/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'
            SourceRelativePath = 'lgpo-copy.inf'; SourceSHA256 = (Get-FileHash -LiteralPath (Join-Path $runRoot 'lgpo-copy.inf') -Algorithm SHA256).Hash
            Definitions = @(
                [pscustomobject]@{ Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $false; StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent' },
                [pscustomobject]@{ Identity = 'SystemServicePolicy:WinRM'; ServiceName = 'WinRM'; Present = $false; StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent' },
                [pscustomobject]@{ Identity = 'SystemServicePolicy:sshd'; ServiceName = 'sshd'; Present = $false; StartupValue = $null; StartupType = $null; SecurityDescriptor = $null; RawLine = $null; Status = 'Absent' },
                [pscustomobject]@{ Identity = 'SystemServicePolicy:TermService'; ServiceName = 'TermService'; Present = $true; StartupValue = 3; StartupType = 'Manual'; SecurityDescriptor = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; RawLine = 'TermService,3,"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"'; Status = 'Captured' }
            )
        }
        Write-LocalGpoDurableText -Path $journalInventoryPath -Text ((ConvertTo-Json -InputObject $journalInventory -Depth 10) + [Environment]::NewLine)
        $journalServicesPath = Join-Path $journalRoot 'Inventories/services.json'
        $journalServices = [pscustomobject]@{
            CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
            Services = @([pscustomobject]@{
                Name = 'RemoteRegistry'; Status = 'Captured'
                Configuration = [pscustomobject]@{ StartMode = 'Manual' }
                Runtime = [pscustomobject]@{ State = 'Stopped'; ProcessId = 0; ExitCode = 0 }
                SecurityDescriptor = [pscustomobject]@{ Status = 'Captured'; SDDL = $securityDescriptor; Reason = $null }
            })
        }
        Write-LocalGpoDurableText -Path $journalServicesPath -Text ((ConvertTo-Json -InputObject $journalServices -Depth 10) + [Environment]::NewLine)
        $journalInventoryArtifact = [pscustomobject]@{
            Name = 'StoredServicePolicyInventory'; Kind = 'Inventory'; Required = $true; Status = 'Captured'
            RelativePath = 'Inventories/service-policy.json'; Length = (Get-Item -LiteralPath $journalInventoryPath).Length
            SHA256 = (Get-FileHash -LiteralPath $journalInventoryPath -Algorithm SHA256).Hash
        }
        $journalServiceArtifact = [pscustomobject]@{
            Name = 'ServiceInventory'; Kind = 'Inventory'; Required = $true; Status = 'Captured'
            RelativePath = 'Inventories/services.json'; Length = (Get-Item -LiteralPath $journalServicesPath).Length
            SHA256 = (Get-FileHash -LiteralPath $journalServicesPath -Algorithm SHA256).Hash
        }
        $journalSourceArtifact = [pscustomobject]@{
            Name = 'LGPOFile:LGPO/BackupGUID/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'; Kind = 'LGPOBackupFile'; Required = $true; Status = 'Captured'
            RelativePath = 'lgpo-copy.inf'; Length = (Get-Item -LiteralPath (Join-Path $runRoot 'lgpo-copy.inf')).Length
            SHA256 = (Get-FileHash -LiteralPath (Join-Path $runRoot 'lgpo-copy.inf') -Algorithm SHA256).Hash
        }
        $journalManifest = [pscustomobject]@{
            SchemaVersion = '1.5.0'; RunId = 'service-policy-journal-test'; BackupPath = $journalRoot
            Selection = [pscustomobject]@{ FirewallChangesSelected = $false; SelectedOperations = @('Remove Remote Management'); ChannelSelections = [pscustomobject]@{ RDP = 'TeardownSelected'; WinRM = 'TeardownSelected' } }
            Artifacts = @($journalInventoryArtifact, $journalServiceArtifact, $journalSourceArtifact)
            Ownership = [pscustomobject]@{ SessionId = [guid]::NewGuid().ToString('D'); JournalRelativePath = 'ownership-journal.jsonl' }
        }
        $journalSourceArtifact.RelativePath = 'lgpo-copy.inf'
        $journalDefinition = New-LocalGpoMutationDefinition -EntryId 'ServicePolicy.RemoteRegistry' `
            -Identity 'SystemServicePolicy:RemoteRegistry' -Type SystemServicePolicy `
            -Store 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf' `
            -PriorStateSources @(
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'StoredServicePolicyInventory' -SourceType ServicePolicy -Collection 'Definitions' -Match @{ ServiceName = 'RemoteRegistry' }),
                (New-LocalGpoMutationPriorStateSource -ArtifactName 'ServiceInventory' -SourceType Service -Collection 'Services' -Match @{ Name = 'RemoteRegistry' })
            )
        $script:ServicePolicyReplayDefinition = $journalDefinition
        Set-Item -Path Function:script:Get-LocalGpoOperationMutationDefinitions -Value {
            param([string]$OperationName, $Manifest, $OperationOptions)
            if ($OperationName -eq 'Remove Remote Management') { return @($script:ServicePolicyReplayDefinition) }
            return @()
        }
        Set-Item -Path Function:script:Get-LocalGpoOperationOwnedEntries -Value {
            param([string]$OperationName, $Manifest, $OperationOptions)
            if ($OperationName -eq 'Remove Remote Management') { return @('SystemServicePolicy:RemoteRegistry') }
            return @()
        }
        $operationId = [guid]::NewGuid().ToString('N')
        $operationOptions = @{}
        $replayPriorReferences = @(Get-LocalGpoMutationPriorStateReferences -Manifest $journalManifest -Definition $journalDefinition -OperationName 'Remove Remote Management')
        $replayChannels = Get-LocalGpoSelectedMutationChannels -Manifest $journalManifest -Definition $journalDefinition -OperationOptions $operationOptions
        $recordDefinition = [pscustomobject]@{
            SchemaVersion = '1.0.0'; EntryId = $journalDefinition.EntryId; Identity = $journalDefinition.Identity
            Type = $journalDefinition.Type; Store = $journalDefinition.Store; ResourceName = $null; ResourceInstanceId = $null
            Channel = $null; FirewallControlled = $false; DirectMutation = $false
        }
        $sessionStart = [pscustomobject]@{
            Event = 'SessionStarted'; SessionId = [string]$journalManifest.Ownership.SessionId
            ChannelSelections = $journalManifest.Selection.ChannelSelections
            SelectedOperations = @('Remove Remote Management'); FirewallChangesSelected = $false
        }
        $operationStart = [pscustomobject]@{
            Event = 'Intent'; OperationId = $operationId; OperationName = 'Remove Remote Management'; StepLabel = 'Step 9/13'
            PriorState = [pscustomobject]@{ Status = 'Captured'; Artifacts = @(
                [pscustomobject]@{ Name = 'StoredServicePolicyInventory'; RelativePath = 'Inventories/service-policy.json'; SHA256 = $journalInventoryArtifact.SHA256 },
                [pscustomobject]@{ Name = 'ServiceInventory'; RelativePath = 'Inventories/services.json'; SHA256 = $journalServiceArtifact.SHA256 }
            ) }
            OwnedEntries = @('SystemServicePolicy:RemoteRegistry'); MutationDefinitions = @($recordDefinition); OperationOptions = $operationOptions
        }
        $mutationStart = [pscustomobject]@{
            Event = 'MutationIntent'; MutationSchemaVersion = '1.0.0'; MutationId = [guid]::NewGuid().ToString('N')
            OperationId = $operationId; OperationName = 'Remove Remote Management'; StepLabel = 'Step 9/13'
            Entry = [pscustomobject]@{ SchemaVersion = '1.0.0'; EntryId = $journalDefinition.EntryId; Identity = $journalDefinition.Identity; Type = $journalDefinition.Type; Store = $journalDefinition.Store; ResourceName = $null; ResourceInstanceId = $null }
            PriorStateReferences = $replayPriorReferences
            IntendedState = [pscustomobject]@{ ServiceName = 'RemoteRegistry'; StartupType = 'Disabled'; StartupValue = 4 }
            ImmediatePriorState = $null; SelectedChannels = $replayChannels; Channels = @(); Outcome = $null
        }
        $mutationObservedDefinition = [pscustomobject]@{
            Identity = 'SystemServicePolicy:RemoteRegistry'; ServiceName = 'RemoteRegistry'; Present = $true
            StartupValue = 4; StartupType = 'Disabled'; SecurityDescriptor = $securityDescriptor
            RawLine = 'RemoteRegistry,4,"' + $securityDescriptor + '"'; Status = 'Captured'
        }
        $mutationEnd = [pscustomobject]@{
            Event = 'MutationCompleted'; MutationSchemaVersion = '1.0.0'; MutationId = $mutationStart.MutationId
            OperationId = $operationId; OperationName = 'Remove Remote Management'; StepLabel = 'Step 9/13'; EntryId = $journalDefinition.EntryId
            Outcome = 'MutationObserved'; ObservationStatus = 'Captured'
            ObservedState = [pscustomobject]@{ Definition = $mutationObservedDefinition; Import = [pscustomobject]@{ Tool = 'LGPO'; Status = 'Succeeded'; ExitCode = 0; RefreshStatus = 'Succeeded'; RefreshExitCode = 0 } }
        }
        Write-LocalGpoOwnershipJournalRecord -Manifest $journalManifest -Record $sessionStart
        Write-LocalGpoOwnershipJournalRecord -Manifest $journalManifest -Record $operationStart
        Write-LocalGpoOwnershipJournalRecord -Manifest $journalManifest -Record $mutationStart
        Write-LocalGpoOwnershipJournalRecord -Manifest $journalManifest -Record $mutationEnd
        $replayed = Assert-LocalGpoOwnershipJournalState -Manifest $journalManifest -AllowPending
        Assert-Local ($replayed.Mutations[$mutationStart.MutationId].Terminal.Event -eq 'MutationCompleted') 'ownership journal replay validates the stored service-policy identity and prior artifact'
        $journalPath = Get-LocalGpoOwnershipJournalPath -Manifest $journalManifest
        $journalRecords = @(Get-LocalGpoOwnershipJournalRecords -Manifest $journalManifest)
        $journalRecords[2].PriorStateReferences[0].StoredServicePolicyDefinition.Present = $true
        $journalRecords[2].PriorStateReferences[0].StoredServicePolicyDefinition.StartupValue = 4
        $tamperedJournalText = [string]::Join([Environment]::NewLine, @($journalRecords | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 20 -Compress })) + [Environment]::NewLine
        [IO.File]::WriteAllText($journalPath, $tamperedJournalText, (New-Object System.Text.UTF8Encoding($false)))
        Assert-ThrowsLocal { Assert-LocalGpoOwnershipJournalState -Manifest $journalManifest -AllowPending } `
            'stored System Services policy definition' 'journal replay rejects changed prior-definition data'
    } $temporaryRoot

    Write-Output 'ServicePolicy.Tests.ps1 passed.'
} finally {
    Remove-Module $module -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
