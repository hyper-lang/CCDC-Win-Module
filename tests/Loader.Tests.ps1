#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoHardening-Upstream-' + [guid]::NewGuid().ToString('N'))
$missingFactoryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoHardening-MissingFactory-' + [guid]::NewGuid().ToString('N'))
$unsupportedFactoryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoHardening-UnsupportedFactory-' + [guid]::NewGuid().ToString('N'))
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$upstreamManifestPath = Join-Path $upstreamRoot 'WindowsHardening.psd1'

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )

    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Assert-Contains {
    param(
        [string]$Actual,
        [string]$Expected,
        [string]$Message
    )

    if ($Actual.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "Assertion failed: $Message. Actual value: '$Actual'"
    }
}

function Get-FunctionAstParameterContract {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.FunctionDefinitionAst]$FunctionAst)

    $parameters = [ordered]@{}
    foreach ($parameterAst in @($FunctionAst.Body.ParamBlock.Parameters)) {
        $name = [string]$parameterAst.Name.VariablePath.UserPath
        $aliases = New-Object 'System.Collections.Generic.List[string]'
        foreach ($attributeAst in @($parameterAst.Attributes)) {
            if ([string]$attributeAst.TypeName.FullName -match '(?i)(^|\.)Alias(Attribute)?$') {
                foreach ($argumentAst in @($attributeAst.PositionalArguments)) {
                    if ($argumentAst -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        $aliases.Add([string]$argumentAst.Value)
                    }
                }
            }
        }
        $parameters[$name] = @($aliases.ToArray())
    }
    return $parameters
}

function Get-TreeFingerprint {
    param([string]$Path)

    $entries = @(Get-ChildItem -LiteralPath $Path -File -Recurse | Sort-Object FullName)
    foreach ($entry in $entries) {
        $hash = Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256
        '{0}|{1}' -f $entry.FullName.Substring($Path.Length), $hash.Hash
    }
}

if (-not (Test-Path -LiteralPath $upstreamManifestPath -PathType Leaf)) {
    throw "Upstream module for loader tests was not found: $upstreamRoot"
}

$upstreamFingerprintBefore = @(Get-TreeFingerprint -Path $upstreamRoot)
$replacementModule = $null
$upstreamMockModule = $null
$fixtureFingerprintBefore = @()

New-Item -ItemType Directory -Path $fixtureRoot -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -Destination $fixtureRoot
Copy-Item -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psm1') -Destination $fixtureRoot
Copy-Item -LiteralPath (Join-Path $upstreamRoot 'Public') -Destination $fixtureRoot -Recurse
if (Test-Path -LiteralPath (Join-Path $upstreamRoot 'Dev') -PathType Container) {
    Copy-Item -LiteralPath (Join-Path $upstreamRoot 'Dev') -Destination $fixtureRoot -Recurse
}

# Replace only fixture copies of the platform checks and runner. The real
# upstream menu implementation remains in the test fixture and is what the
# LocalGpoHardening module loads and dispatches through.
Set-Content -LiteralPath (Join-Path $fixtureRoot 'Public/Invoke-WindowsHardening.ps1') -Encoding UTF8 -Value @'
function Invoke-WindowsHardening {
    [CmdletBinding()]
    param()
    throw 'UPSTREAM RUNNER WAS CALLED'
}
'@
Set-Content -LiteralPath (Join-Path $fixtureRoot 'Public/Helpers/Test-IsAdministrator.ps1') -Encoding UTF8 -Value @'
function Test-IsAdministrator { return $true }
'@
Set-Content -LiteralPath (Join-Path $fixtureRoot 'Public/Messages/Write-Status.ps1') -Encoding UTF8 -Value @'
function Write-Status {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowEmptyString()]
        [string]$Message,
        [ValidateSet('Info', 'Success', 'Warning', 'Error', 'Skip')]
        [string]$Level = 'Info',
        [string]$Tag,
        [switch]$LogOnly,
        [switch]$NoLog,
        [string]$LogMessage,
        [object]$State
    )
    $script:LoaderTestStatusMessages += $Message
    $script:HardeningContext.StatusWrites++
}
'@
Set-Content -LiteralPath (Join-Path $fixtureRoot 'Public/Messages/Write-Banner.ps1') -Encoding UTF8 -Value @'
function Write-Banner {
    param(
        [string]$Message,
        [string]$Style,
        [string]$Color,
        [switch]$Log,
        [object[]]$Body,
        [int]$Width,
        [object]$State
    )
}
'@
$fixtureFingerprintBefore = @(Get-TreeFingerprint -Path $fixtureRoot)

try {
    # The loader checks the root-module dependency contract before importing
    # any upstream Public/Dev scripts. Missing and changed factory shapes must
    # therefore fail here with a useful dependency error, including on Linux.
    foreach ($invalidRoot in @($missingFactoryRoot, $unsupportedFactoryRoot)) {
        New-Item -ItemType Directory -Path $invalidRoot -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $fixtureRoot 'WindowsHardening.psd1') -Destination $invalidRoot
    }
    Set-Content -LiteralPath (Join-Path $missingFactoryRoot 'WindowsHardening.psm1') -Encoding UTF8 -Value @'
function New-HardeningContext { return @{} }
function New-HardeningRunState { return [pscustomobject]@{} }
'@
    $unsupportedModuleText = Get-Content -LiteralPath (Join-Path $fixtureRoot 'WindowsHardening.psm1') -Raw
    $unsupportedModuleText = $unsupportedModuleText.Replace('$script:ImportOsInfo', '$script:UnexpectedImportState')
    Set-Content -LiteralPath (Join-Path $unsupportedFactoryRoot 'WindowsHardening.psm1') -Encoding UTF8 -Value $unsupportedModuleText

    $missingFactoryError = $null
    try {
        $null = & $loaderPath -UpstreamModulePath $missingFactoryRoot
    } catch {
        $missingFactoryError = $_.Exception.Message
    }
    Assert-Contains -Actual $missingFactoryError -Expected 'unsupported upstream run-state dependency contract' -Message 'missing factories are rejected before module import'
    Assert-Contains -Actual $missingFactoryError -Expected 'Resolve-HardeningState' -Message 'missing factory failure identifies the required definition'

    $unsupportedFactoryError = $null
    try {
        $null = & $loaderPath -UpstreamModulePath $unsupportedFactoryRoot
    } catch {
        $unsupportedFactoryError = $_.Exception.Message
    }
    Assert-Contains -Actual $unsupportedFactoryError -Expected 'unsupported upstream run-state dependency contract' -Message 'changed factory dependencies are rejected before module import'
    Assert-Contains -Actual $unsupportedFactoryError -Expected 'New-HardeningContext' -Message 'unsupported dependency failure identifies the affected factory'

    $upstreamMockModule = New-Module -Name WindowsHardening -ScriptBlock {
        function Invoke-WindowsHardening {
            [CmdletBinding()]
            param()
            throw 'UPSTREAM RUNNER WAS CALLED'
        }

        function Invoke-HardeningMenu {
            [CmdletBinding()]
            param([switch]$Force, [string]$Selection)
            if ($Force -and $Selection -eq '1') {
                Invoke-WindowsHardening
            }
        }

        Export-ModuleMember -Function Invoke-WindowsHardening, Invoke-HardeningMenu
    }
    Import-Module -ModuleInfo $upstreamMockModule -Global -ErrorAction Stop

    $originalCommand = Get-Command -Name Invoke-WindowsHardening -CommandType Function -ErrorAction Stop
    Assert-True ($originalCommand.Source -eq 'WindowsHardening') 'the mocked upstream runner is loaded first'

    $replacementModule = & $loaderPath -UpstreamModulePath $fixtureRoot
    Assert-True ($null -ne $replacementModule) 'the replacement module loaded'
    Assert-True ((Get-Command -Name Invoke-WindowsHardening -CommandType Function).Source -eq 'LocalGpoHardening') 'direct command provenance points to the replacement module'
    Assert-True ((Get-Command -Name Invoke-HardeningMenu -CommandType Function).Source -eq 'LocalGpoHardening') 'menu command provenance points to the replacement module'
    Assert-True ((Get-Command -Name Restore-LocalGpoHardening -CommandType Function).Source -eq 'LocalGpoHardening') 'aggregate recovery is explicitly exported by the replacement package'

    $overrideNames = @(
        'Invoke-WindowsHardening', 'Invoke-HardeningOperation', 'Remove-RemoteManagement',
        'Set-FirewallConfiguration', 'Add-FirewallPort', 'Mitigate-ZeroLogon',
        'Set-ZuluPassword', 'Install-Splunk', 'Remove-AdminUsers', 'Remove-RDPUsers',
        'New-HardeningVssSnapshot', 'Mitigate-EternalBlue', 'Set-RestrictedExecutionPolicy',
        'Protect-Mimikatz', 'Create-CCDCUsers', 'Set-AdministratorPassword'
    )
    $upstreamContracts = @{}
    $targetNameSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($overrideName in $overrideNames) { $null = $targetNameSet.Add($overrideName) }
    foreach ($upstreamFile in @(Get-ChildItem -LiteralPath (Join-Path $upstreamRoot 'Public') -Filter '*.ps1' -File -Recurse)) {
        $tokens = $null
        $parseErrors = $null
        $upstreamAst = [System.Management.Automation.Language.Parser]::ParseFile($upstreamFile.FullName, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors.Count -gt 0) { throw "Upstream source did not parse for the signature audit: $($upstreamFile.FullName)" }
        foreach ($functionAst in @($upstreamAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
            if ($targetNameSet.Contains([string]$functionAst.Name)) {
                $upstreamContracts[[string]$functionAst.Name] = Get-FunctionAstParameterContract -FunctionAst $functionAst
            }
        }
    }
    $signatureAuditFailures = New-Object 'System.Collections.Generic.List[string]'
    foreach ($overrideName in $overrideNames) {
        if (-not $upstreamContracts.ContainsKey($overrideName)) {
            $signatureAuditFailures.Add("$overrideName has no upstream function definition")
            continue
        }
        $replacementCommand = Get-Command -Name $overrideName -Module $replacementModule.Name -CommandType Function -ErrorAction SilentlyContinue
        if ($null -eq $replacementCommand) {
            $signatureAuditFailures.Add("$overrideName is not exported by the replacement module")
            continue
        }
        $upstreamContract = $upstreamContracts[$overrideName]
        foreach ($parameterName in $upstreamContract.Keys) {
            if (-not $replacementCommand.Parameters.ContainsKey([string]$parameterName)) {
                $signatureAuditFailures.Add("$overrideName is missing upstream parameter $parameterName")
                continue
            }
            $actualAliases = @($replacementCommand.Parameters[[string]$parameterName].Aliases | ForEach-Object { [string]$_ })
            foreach ($aliasName in @($upstreamContract[$parameterName])) {
                if ($aliasName -notin $actualAliases) {
                    $signatureAuditFailures.Add("$overrideName parameter $parameterName is missing upstream alias $aliasName")
                }
            }
        }
    }
    Assert-True ($signatureAuditFailures.Count -eq 0) ("replacement exports retain every upstream parameter and alias: " + ($signatureAuditFailures -join '; '))

    $factoryStateChecks = & $replacementModule {
        $firstState = New-HardeningRunState
        $secondState = Resolve-HardeningState -State $null
        $contextSnapshot = Get-HardeningContext
        $factoryNames = @('New-HardeningContext', 'New-HardeningRunState', 'Resolve-HardeningState')
        [pscustomobject]@{
            MissingFactories = @($factoryNames | Where-Object { -not (Get-Command -Name $_ -CommandType Function -ErrorAction SilentlyContinue) })
            DistinctRunIds = $firstState.RunId -ne $secondState.RunId
            DistinctContexts = -not [object]::ReferenceEquals($firstState.Context, $secondState.Context)
            DistinctResults = -not [object]::ReferenceEquals($firstState.Results, $secondState.Results)
            DistinctLogEvents = -not [object]::ReferenceEquals($firstState.LogEvents, $secondState.LogEvents)
            DistinctOperationResults = -not [object]::ReferenceEquals($firstState.OperationResults, $secondState.OperationResults)
            DistinctWarnings = -not [object]::ReferenceEquals($firstState.OperationResults.Warnings, $secondState.OperationResults.Warnings)
            DataPath = $firstState.DataPath
            CapturedRunnerHasStateParameter = @($script:LocalGpoReplacementRunnerScriptBlock.Ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'State' }).Count -eq 1
            CapturedRunnerHasLocalPreflight = $script:LocalGpoReplacementRunnerScriptBlock.ToString().Contains('Local-GPO hardening preflight failed')
            ContextSnapshotHasInitialized = $null -ne $contextSnapshot.PSObject.Properties['Initialized']
        }
    }
    Assert-True ($factoryStateChecks.MissingFactories.Count -eq 0) 'the replacement module scope contains all three upstream run-state factories'
    Assert-True $factoryStateChecks.DistinctRunIds 'each run state gets a new run ID'
    Assert-True $factoryStateChecks.DistinctContexts 'each run state gets an independent context'
    Assert-True $factoryStateChecks.DistinctResults 'each run state gets an independent result queue'
    Assert-True $factoryStateChecks.DistinctLogEvents 'each run state gets an independent log-event queue'
    Assert-True $factoryStateChecks.DistinctOperationResults 'each run state gets independent operation counters'
    Assert-True $factoryStateChecks.DistinctWarnings 'each run state gets an independent warnings list'
    Assert-True ([IO.Path]::GetFullPath($factoryStateChecks.DataPath) -eq [IO.Path]::GetFullPath((Join-Path $repoRoot 'Data'))) 'run-state DataPath points into the replacement package'
    Assert-True $factoryStateChecks.CapturedRunnerHasStateParameter 'the captured replacement runner accepts the menu-forwarded State parameter'
    Assert-True $factoryStateChecks.CapturedRunnerHasLocalPreflight 'the captured menu runner is the Local-GPO replacement implementation'
    Assert-True $factoryStateChecks.ContextSnapshotHasInitialized 'an inherited command resolved Resolve-HardeningState and returned its context'

    $runnerCommand = Get-Command -Name Invoke-WindowsHardening -CommandType Function
    $expectedParameters = @(
        'SkipPasswordChange', 'SkipRDP', 'DisableRDP', 'SkipWinRM', 'DisableWinRM',
        'SkipFirewall', 'FirewallPorts', 'AdditionalPorts', 'NoPrompt', 'SaltPhrase',
        'LogPath', 'PreserveManagementPort', 'SplunkIP', 'SkipSplunk'
    )
    $missingParameters = @($expectedParameters | Where-Object { -not $runnerCommand.Parameters.ContainsKey($_) })
    Assert-True ($missingParameters.Count -eq 0) "replacement runner keeps the upstream parameters: $($missingParameters -join ', ')"
    Assert-True (-not $runnerCommand.Parameters.ContainsKey('RecoveryDirectory')) 'loader recovery configuration does not change the upstream runner contract'
    Assert-True (@($runnerCommand.Parameters['SkipPasswordChange'].Aliases) -contains 'sp') 'replacement runner preserves the short password-skip alias'
    Assert-True (@($runnerCommand.Parameters['SkipRDP'].Aliases) -contains 'srdp') 'replacement runner preserves the short RDP-skip alias'

    & $replacementModule {
        $script:LoaderTestStatusMessages = @()
        $script:HardeningContext.TestMarker = 'shared module context'
    }

    $hostIsWindows = if (Test-Path -LiteralPath 'Variable:IsWindows') { [bool](Get-Variable -Name IsWindows -ValueOnly) } else { $env:OS -eq 'Windows_NT' }
    $directError = $null
    if ($hostIsWindows) {
        # Windows branch: the real entry would proceed into prerequisite checks
        # and could download LGPO. Stub host validation and acquisition inside
        # the module scope so the call stops at a deterministic, asserted
        # point, and trap network/mutation entry points to prove none is hit.
        $windowsStubState = & $replacementModule {
            $script:LoaderNetworkTrapHits = @()
            $saved = @{}
            foreach ($name in @('Assert-LocalGpoOperationEntry', 'Install-LGPO', 'Invoke-WebRequest', 'Start-BitsTransfer')) {
                $existing = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
                $saved[$name] = if ($existing) { $existing.ScriptBlock } else { $null }
            }
            Set-Item Function:script:Assert-LocalGpoOperationEntry -Value { throw 'LOCAL_GPO_TEST_PREFLIGHT_SENTINEL' }
            Set-Item Function:script:Install-LGPO -Value { $script:LoaderNetworkTrapHits += 'Install-LGPO'; throw 'LOCAL_GPO_TEST_TRAP: Install-LGPO reached' }
            Set-Item Function:script:Invoke-WebRequest -Value { $script:LoaderNetworkTrapHits += 'Invoke-WebRequest'; throw 'LOCAL_GPO_TEST_TRAP: Invoke-WebRequest reached' }
            Set-Item Function:script:Start-BitsTransfer -Value { $script:LoaderNetworkTrapHits += 'Start-BitsTransfer'; throw 'LOCAL_GPO_TEST_TRAP: Start-BitsTransfer reached' }
            $saved
        }
        try {
            Invoke-WindowsHardening -SkipFirewall -SkipSplunk -NoPrompt
        } catch {
            $directError = $_.Exception.Message
        } finally {
            $trapHits = @(& $replacementModule {
                @($script:LoaderNetworkTrapHits)
            } | Where-Object { $_ })
            & $replacementModule {
                param($Saved)
                foreach ($name in @($Saved.Keys)) {
                    if ($null -ne $Saved[$name]) {
                        Set-Item -Path ('Function:script:' + $name) -Value $Saved[$name]
                    } else {
                        Remove-Item -Path ('Function:script:' + $name) -ErrorAction SilentlyContinue
                    }
                }
                Remove-Variable -Name LoaderNetworkTrapHits -Scope Script -ErrorAction SilentlyContinue
            } $windowsStubState
        }
        Assert-True (@($trapHits).Count -eq 0) ('no LGPO acquisition or network path was reached: ' + (@($trapHits) -join ', '))
        Assert-Contains -Actual $directError -Expected 'LOCAL_GPO_TEST_PREFLIGHT_SENTINEL' -Message 'Windows direct invocation stops at the stubbed host-validation entry'
        Assert-Contains -Actual $directError -Expected 'preflight failed' -Message 'Windows direct invocation fails loudly in the replacement preflight before any mutation'
    } else {
        try {
            Invoke-WindowsHardening -SkipFirewall -SkipSplunk -NoPrompt
        } catch {
            $directError = $_.Exception.Message
        }
        Assert-Contains -Actual $directError -Expected 'can run only on Windows' -Message 'direct invocation rejects this non-Windows host before running hardening'
    }
    Assert-True ($directError -ne 'UPSTREAM RUNNER WAS CALLED') 'direct invocation did not call the upstream runner'

    $moduleStateAfterDirect = & $replacementModule {
        [pscustomobject]@{
            Marker      = $script:HardeningContext.TestMarker
            StatusCount = $script:LoaderTestStatusMessages.Count
            StatusWrites = $script:HardeningContext.StatusWrites
        }
    }
    Assert-True ($moduleStateAfterDirect.StatusCount -eq 1) 'direct invocation wrote through the replacement module status function'
    Assert-True ($moduleStateAfterDirect.StatusWrites -eq 1) 'direct invocation updated the replacement module context'

    & $replacementModule {
        $script:LoaderMenuDispatchWasCalled = $false
        $script:LoaderMenuDispatchReceivedState = $null
        $script:LocalGpoReplacementRunnerScriptBlock = {
            param($FirewallPorts, $AdditionalPorts, $PreserveManagementPort, $SplunkIP, $SaltPhrase, $State)
            $script:LoaderMenuDispatchWasCalled = $true
            $script:LoaderMenuDispatchReceivedState = $State
            throw 'LOCAL_GPO_MENU_RUNNER_SENTINEL'
        }
    }
    Invoke-HardeningMenu -Force -Selection 1
    $moduleStateAfterMenu = & $replacementModule {
        [pscustomobject]@{
            Marker        = $script:HardeningContext.TestMarker
            StatusCount   = $script:LoaderTestStatusMessages.Count
            StatusWrites  = $script:HardeningContext.StatusWrites
            StatusMessage = $script:LoaderTestStatusMessages -join "`n"
            MenuDispatchWasCalled = $script:LoaderMenuDispatchWasCalled
            MenuDispatchReceivedState = $null -ne $script:LoaderMenuDispatchReceivedState
        }
    }
    Assert-True ($moduleStateAfterMenu.Marker -eq 'shared module context') 'menu and runner share the script-scoped hardening context'
    Assert-True ($moduleStateAfterMenu.StatusCount -ge ($moduleStateAfterDirect.StatusCount + 1)) 'menu dispatch wrote into the same script-scoped status state'
    Assert-True ($moduleStateAfterMenu.StatusWrites -ge ($moduleStateAfterDirect.StatusWrites + 1)) 'menu dispatch updated the same script-scoped context state'
    Assert-True $moduleStateAfterMenu.MenuDispatchWasCalled 'menu dispatch invoked the captured Local-GPO runner in its module scope'
    Assert-True $moduleStateAfterMenu.MenuDispatchReceivedState 'menu dispatch forwarded its resolved run state'
    Assert-Contains -Actual $moduleStateAfterMenu.StatusMessage -Expected 'LOCAL_GPO_MENU_RUNNER_SENTINEL' -Message 'menu dispatch recorded the controlled replacement-runner result'
    Assert-True ($moduleStateAfterMenu.StatusMessage -notmatch 'UPSTREAM RUNNER WAS CALLED') 'menu dispatch did not call the original runner'

    $statusCountBeforeRepeat = $moduleStateAfterMenu.StatusCount
    $recoveryDirectory = Join-Path ([IO.Path]::GetTempPath()) 'Configured Local GPO Recovery'
    $secondLoad = & $loaderPath -UpstreamModulePath $fixtureRoot -RecoveryDirectory $recoveryDirectory
    Assert-True (@(Get-Module -Name LocalGpoHardening).Count -eq 1) 'repeated loading does not create a second replacement module'
    Assert-True ((& $replacementModule { $script:LoaderTestStatusMessages.Count }) -eq $statusCountBeforeRepeat) 'repeated loading preserves shared module state'
    Assert-True ($secondLoad.Name -eq 'LocalGpoHardening') 'repeated loading returns the existing replacement module'
    $configuredRecovery = & $replacementModule { $script:ConfiguredRecoveryDirectory }
    Assert-True ([IO.Path]::GetFullPath($configuredRecovery) -eq [IO.Path]::GetFullPath($recoveryDirectory)) 'loader-level recovery directory is retained in package scope'
    $runPath = & $replacementModule { Get-LocalGpoBackupRunPath -LogPath (Join-Path ([IO.Path]::GetTempPath()) 'Ignored LogPath') }
    Assert-True ($runPath.StartsWith([IO.Path]::GetFullPath($recoveryDirectory), [StringComparison]::OrdinalIgnoreCase)) 'configured recovery parent takes precedence over LogPath'

    Remove-Module -Name LocalGpoHardening -Force -ErrorAction Stop
    Import-Module -ModuleInfo $upstreamMockModule -Global -Force -ErrorAction Stop
    $fallbackCommand = Get-Command -Name Invoke-WindowsHardening -CommandType Function -ErrorAction Stop
    Assert-True ($fallbackCommand.Source -eq 'WindowsHardening') 're-importing the upstream module restores the fallback command'

    $fallbackError = $null
    try {
        Invoke-WindowsHardening
    } catch {
        $fallbackError = $_.Exception.Message
    }
    Assert-True ($fallbackError -eq 'UPSTREAM RUNNER WAS CALLED') 'the documented fallback command is the original upstream runner'

    $fixtureFingerprintAfter = @(Get-TreeFingerprint -Path $fixtureRoot)
    Assert-True (($fixtureFingerprintBefore -join "`n") -eq ($fixtureFingerprintAfter -join "`n")) 'loading and testing did not modify the staged upstream source files'
    Write-Output 'PASS: upstream-first loading, replacement provenance, direct dispatch, menu dispatch, shared state, idempotent loading, fallback, and source-tree immutability'
} finally {
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
    Remove-Module -Name WindowsHardening -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $missingFactoryRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $unsupportedFactoryRoot -Recurse -Force -ErrorAction SilentlyContinue
}

$upstreamFingerprintAfter = @(Get-TreeFingerprint -Path $upstreamRoot)
Assert-True (($upstreamFingerprintBefore -join "`n") -eq ($upstreamFingerprintAfter -join "`n")) 'loading and testing did not modify upstream disk files'
Write-Output 'PASS: the temporary upstream fixture was unchanged during loading'
