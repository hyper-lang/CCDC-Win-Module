#Requires -Version 5.1

$upstreamModuleRoot = [Environment]::GetEnvironmentVariable('LOCAL_GPO_HARDENING_UPSTREAM', 'Process')
if ([string]::IsNullOrWhiteSpace($upstreamModuleRoot)) {
    throw 'Load this package with Import-LocalGpoHardening.ps1 so the upstream WindowsHardening module path is supplied.'
}

$upstreamModuleRoot = [IO.Path]::GetFullPath($upstreamModuleRoot)
$upstreamManifestPath = Join-Path $upstreamModuleRoot 'WindowsHardening.psd1'
$upstreamPublicPath = Join-Path $upstreamModuleRoot 'Public'
$upstreamDevPath = Join-Path $upstreamModuleRoot 'Dev'
$script:UpstreamPublicPath = $upstreamPublicPath

if (-not (Test-Path -LiteralPath $upstreamManifestPath -PathType Leaf)) {
    throw "Upstream WindowsHardening manifest was not found: $upstreamManifestPath"
}
if (-not (Test-Path -LiteralPath $upstreamPublicPath -PathType Container)) {
    throw "Upstream WindowsHardening Public folder was not found: $upstreamPublicPath"
}

$upstreamManifest = Import-PowerShellDataFile -Path $upstreamManifestPath -ErrorAction Stop
$script:UpstreamModuleRoot = $upstreamModuleRoot
$script:UpstreamExportNames = @($upstreamManifest.FunctionsToExport)
$script:ConfiguredLGPOPath = [Environment]::GetEnvironmentVariable('LOCAL_GPO_HARDENING_LGPO', 'Process')
$script:ConfiguredLGPOCachePath = [Environment]::GetEnvironmentVariable('LOCAL_GPO_HARDENING_LGPO_CACHE', 'Process')
$script:ConfiguredRecoveryDirectory = [Environment]::GetEnvironmentVariable('LOCAL_GPO_HARDENING_RECOVERY_DIR', 'Process')
if ($script:UpstreamExportNames.Count -eq 0) {
    throw "The upstream module manifest exports no functions: $upstreamManifestPath"
}

# Match the upstream module's script-scoped state. Keep its data cache under
# this package so loading or running this module never writes into the source
# module tree.
$script:DataPath = Join-Path $PSScriptRoot 'Data'
$script:ImportOsInfo = $null
$script:DefaultLogPath = 'C:\Windows\Logs\Hardening'
$script:HardeningContext = @{
    OS          = $null
    LogPath     = $null
    CurrentUser = $null
    Ports       = $null
    Initialized = $false
}
$script:LogFile = $null
$script:log = @{}
$script:OperationResults = @{
    Total      = 0
    Successful = 0
    Failed     = 0
    Skipped    = 0
    Warnings   = @()
}
$script:NextStepLabel = $null
$script:LocalGpoOwnershipSession = $null
$script:LocalGpoOperationPrerequisiteOptions = @{}
$script:LocalGpoIntegratedOperationImplementations = @{}
$script:LocalGpoIntegratedOperationPreparers = @{}
$script:LocalGpoOperationIntentStack = New-Object 'System.Collections.Generic.List[object]'

# Only the upstream run-state factory definitions are needed from its root
# module. Parse and validate their narrow dependency contract, then dot-source
# those definitions into this replacement module scope. Never execute the
# upstream loader, which performs an import-time OS probe and sets its own
# source-tree DataPath.
$runStateFactoryHelperPath = Join-Path $PSScriptRoot 'Private/RunStateFactories.ps1'
if (-not (Test-Path -LiteralPath $runStateFactoryHelperPath -PathType Leaf)) {
    throw "The package run-state factory bootstrap was not found: $runStateFactoryHelperPath"
}
. $runStateFactoryHelperPath
$upstreamRootModuleName = [string]$upstreamManifest.RootModule
if ([string]::IsNullOrWhiteSpace($upstreamRootModuleName)) {
    throw "Unsupported upstream run-state dependency contract: the manifest has no RootModule: $upstreamManifestPath"
}
$upstreamRootModulePath = Join-Path $upstreamModuleRoot $upstreamRootModuleName
$runStateFactoryBootstrap = Get-LocalGpoRunStateFactoryBootstrap -UpstreamModulePath $upstreamRootModulePath
. ([scriptblock]::Create($runStateFactoryBootstrap.Source))
$factoryProbe = Resolve-HardeningState -State $null
Assert-LocalGpoRunStateFactoryOutput -State $factoryProbe -ExpectedDataPath $script:DataPath

function Set-LocalGpoOperationContextField {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][string]$Name,
        [AllowNull()][object]$Value
    )

    if ($OperationContext -is [System.Collections.IDictionary]) {
        $OperationContext[$Name] = $Value
        return
    }
    $property = $OperationContext.PSObject.Properties[$Name]
    if ($null -eq $property) {
        Add-Member -InputObject $OperationContext -MemberType NoteProperty -Name $Name -Value $Value -Force | Out-Null
    } else {
        $property.Value = $Value
    }
}

# Dot-source upstream public and developer scripts into this module scope.
# This is the same scope as the menu below. The menu's full-run dispatch is
# explicitly bound to the replacement runner after these files are loaded.
# The upstream .psm1 is deliberately not dot-sourced: its import-time OS probe
# is unnecessary here, and its data path would point back into the source tree.
$publicScripts = @(Get-ChildItem -LiteralPath $upstreamPublicPath -Filter '*.ps1' -File -Recurse -ErrorAction Stop | Sort-Object FullName)
if ($publicScripts.Count -eq 0) {
    throw "No upstream public PowerShell scripts were found under: $upstreamPublicPath"
}
$loadedFunctionNames = New-Object 'System.Collections.Generic.List[string]'
function Add-LocalGpoSourceFunctions {
    param([string]$Path)

    $tokens = $null
    $parseErrors = $null
    $fileAst = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        throw "Could not parse upstream script '$Path': $($parseErrors[0].Message)"
    }
    foreach ($functionAst in $fileAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $loadedFunctionNames.Add($functionAst.Name)
    }
}

foreach ($sourceFile in $publicScripts) {
    Add-LocalGpoSourceFunctions -Path $sourceFile.FullName
    if ($sourceFile.Name -eq 'Invoke-HardeningMenu.ps1') {
        # A module-qualified function loaded from upstream can still resolve
        # the caller's pre-existing WindowsHardening command. Rewrite only the
        # menu's single full-run dispatch to a scriptblock captured from this
        # module's replacement runner below; all other menu behavior stays
        # supplied by the supported upstream source.
        $menuSource = Get-Content -LiteralPath $sourceFile.FullName -Raw -ErrorAction Stop
        $upstreamMenuDispatch = 'Invoke-WindowsHardening -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -SplunkIP $SplunkIP -SaltPhrase $SaltPhrase -State $State'
        $menuDispatchCount = [regex]::Matches($menuSource, [regex]::Escape($upstreamMenuDispatch)).Count
        if ($menuDispatchCount -ne 1) {
            throw "Unsupported upstream menu dependency contract in '$($sourceFile.FullName)': expected one full-run dispatch to Invoke-WindowsHardening, found $menuDispatchCount."
        }
        $replacementMenuDispatch = '& $script:LocalGpoReplacementRunnerScriptBlock -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -SplunkIP $SplunkIP -SaltPhrase $SaltPhrase -State $State -StepLabel $StepLabel'
        $menuSource = $menuSource.Replace($upstreamMenuDispatch, $replacementMenuDispatch)
        # This menu is parsed into a new scriptblock so PSScriptRoot no longer
        # points at the original Public folder. Bind the folder browser to the
        # same resolved upstream Public directory used to load its functions.
        $menuPublicPathLiteral = "'" + $upstreamPublicPath.Replace("'", "''") + "'"
        $menuSource = $menuSource.Replace('$PSScriptRoot', $menuPublicPathLiteral)
        . ([scriptblock]::Create($menuSource))
    } else {
        . $sourceFile.FullName
    }
}

# Acquisition helpers are owned by this package, not copied into the upstream
# module. Keep them in module scope so policy callers can use private native
# execution and validation functions without expanding the upstream surface.
$lgpoHelperPath = Join-Path $PSScriptRoot 'Private/LGPO.ps1'
if (-not (Test-Path -LiteralPath $lgpoHelperPath -PathType Leaf)) {
    throw "The package LGPO acquisition helper was not found: $lgpoHelperPath"
}
. $lgpoHelperPath

$registryPolicyHelperPath = Join-Path $PSScriptRoot 'Private/RegistryPolicy.ps1'
if (-not (Test-Path -LiteralPath $registryPolicyHelperPath -PathType Leaf)) {
    throw "The package machine registry-policy helper was not found: $registryPolicyHelperPath"
}
. $registryPolicyHelperPath

$backupPreparationPath = Join-Path $PSScriptRoot 'Private/Backup.ps1'
if (-not (Test-Path -LiteralPath $backupPreparationPath -PathType Leaf)) {
    throw "The package backup preparation helper was not found: $backupPreparationPath"
}
. $backupPreparationPath

$servicePolicyPath = Join-Path $PSScriptRoot 'Private/ServicePolicy.ps1'
if (-not (Test-Path -LiteralPath $servicePolicyPath -PathType Leaf)) {
    throw "The package service-policy helper was not found: $servicePolicyPath"
}
. $servicePolicyPath

$remoteManagementPath = Join-Path $PSScriptRoot 'Private/RemoteManagement.ps1'
if (-not (Test-Path -LiteralPath $remoteManagementPath -PathType Leaf)) {
    throw "The package remote-management integration was not found: $remoteManagementPath"
}
. $remoteManagementPath

$networkProtocolPath = Join-Path $PSScriptRoot 'Private/NetworkProtocols.ps1'
if (-not (Test-Path -LiteralPath $networkProtocolPath -PathType Leaf)) {
    throw "The package network-protocol integration was not found: $networkProtocolPath"
}
. $networkProtocolPath

$vssSnapshotPath = Join-Path $PSScriptRoot 'Private/VssSnapshot.ps1'
if (-not (Test-Path -LiteralPath $vssSnapshotPath -PathType Leaf)) {
    throw "The package VSS snapshot integration was not found: $vssSnapshotPath"
}
. $vssSnapshotPath

$registryPolicyRecoveryPath = Join-Path $PSScriptRoot 'Private/RegistryPolicyRecovery.ps1'
if (-not (Test-Path -LiteralPath $registryPolicyRecoveryPath -PathType Leaf)) {
    throw "The package registry-policy recovery helper was not found: $registryPolicyRecoveryPath"
}
. $registryPolicyRecoveryPath

$recoveryPath = Join-Path $PSScriptRoot 'Private/Recovery.ps1'
if (-not (Test-Path -LiteralPath $recoveryPath -PathType Leaf)) {
    throw "The package aggregate recovery helper was not found: $recoveryPath"
}
. $recoveryPath

$hostValidationPath = Join-Path $PSScriptRoot 'Private/HostValidation.ps1'
if (-not (Test-Path -LiteralPath $hostValidationPath -PathType Leaf)) {
    throw "The package host validation helper was not found: $hostValidationPath"
}
. $hostValidationPath

$verificationPath = Join-Path $PSScriptRoot 'Private/Verification.ps1'
if (-not (Test-Path -LiteralPath $verificationPath -PathType Leaf)) {
    throw "The package read-only verification helper was not found: $verificationPath"
}
. $verificationPath

if (Test-Path -LiteralPath $upstreamDevPath -PathType Container) {
    $devScripts = @(Get-ChildItem -LiteralPath $upstreamDevPath -Filter '*.ps1' -File -ErrorAction Stop | Sort-Object Name)
    foreach ($sourceFile in $devScripts) {
        Add-LocalGpoSourceFunctions -Path $sourceFile.FullName
        . $sourceFile.FullName
    }
}

# The upstream operation wrapper is retained for non-epic operations. Every
# inherited mutation in the standalone/member epic is intercepted here until
# its Local-GPO replacement is integrated. The durable ownership gate runs
# before its ScriptBlock can execute.
$script:LocalGpoInheritedInvokeHardeningOperation = (Get-Command -Name Invoke-HardeningOperation -CommandType Function -ErrorAction Stop).ScriptBlock
function Register-LocalGpoIntegratedOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][scriptblock]$Implementation
    )

    if ($OperationName -notin (Get-LocalGpoEpicMutationDefinitions).Keys) {
        throw "Cannot integrate unsupported hardening operation '$OperationName'."
    }
    if ($script:LocalGpoIntegratedOperationImplementations.ContainsKey($OperationName)) {
        throw "Hardening operation '$OperationName' already has an integrated implementation."
    }
    $script:LocalGpoIntegratedOperationImplementations[$OperationName] = $Implementation
}

function Register-LocalGpoIntegratedOperationPreparer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][scriptblock]$Preparer
    )

    if ($OperationName -notin (Get-LocalGpoEpicMutationDefinitions).Keys) {
        throw "Cannot register a preparer for unsupported hardening operation '$OperationName'."
    }
    if ($script:LocalGpoIntegratedOperationPreparers.ContainsKey($OperationName)) {
        throw "A preparer for hardening operation '$OperationName' is already registered."
    }
    $script:LocalGpoIntegratedOperationPreparers[$OperationName] = $Preparer
}

Register-LocalGpoIntegratedOperation -OperationName 'Create VSS Snapshot' -Implementation {
    param($OperationContext)
    Invoke-LocalGpoVssSnapshot -OperationContext $OperationContext
}

Register-LocalGpoIntegratedOperation -OperationName 'Disable Unused Network Protocols' -Implementation {
    param($OperationContext)
    Invoke-LocalGpoDisableUnusedNetworkProtocols -OperationContext $OperationContext
}

Register-LocalGpoIntegratedOperation -OperationName 'Remove Remote Management' -Implementation {
    param($OperationContext)
    Invoke-LocalGpoRemoteManagementComponents -OperationContext $OperationContext
}

# Preserve the public component name and controlled-operation wrapper while
# replacing the inherited operation body in this module's own scope.
function Disable-UnusedNetworkProtocols {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Disable Unused Network Protocols' -ScriptBlock {} -StepLabel $StepLabel -State $State
}

function Invoke-HardeningOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OperationName,

        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [string[]]$OSCompatibility = @(),

        [string]$ProgressMessage = "",

        [string[]]$TargetComputerName = @(),

        # StepLabel is provided by the caller (e.g., the full runner) so each
        # operation can display its step without relying on another run's context.
        [string]$StepLabel,

        # The per-invocation run state. When supplied, all counters, results,
        # warnings, and log events are recorded on this state object instead of
        # module-scoped variables. This enables the upstream State contract.
        [object]$State = $null,

        # Runtime-only inputs for package-owned integrations. This is kept
        # separate from the journal-safe OperationOptions selection metadata.
        [hashtable]$ComponentArguments = @{}
    )

    # Resolve the run state: direct callers without State get a fresh upstream
    # state, while a runner or menu call keeps the state it supplied.
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $stepLabel = $StepLabel
    if ([string]::IsNullOrWhiteSpace($stepLabel) -and $null -ne $State -and
        -not [string]::IsNullOrWhiteSpace([string]$State.NextStepLabel)) {
        $stepLabel = [string]$State.NextStepLabel
    }

    $mutationDefinitions = Get-LocalGpoEpicMutationDefinitions
    if ($OperationName -notin $mutationDefinitions.Keys) {
        $inheritedParameters = @{}
        foreach ($parameterName in $PSBoundParameters.Keys) {
            # ComponentArguments is package-internal; forward State and StepLabel
            # so the upstream operation wrapper can use the per-invocation run state.
            if ($parameterName -ne 'ComponentArguments') {
                $inheritedParameters[$parameterName] = $PSBoundParameters[$parameterName]
            }
        }
        # Explicitly ensure State and StepLabel are forwarded after state resolution,
        # preserving the per-invocation run state contract for non-epic operations.
        $inheritedParameters['State'] = $State
        $inheritedParameters['StepLabel'] = $stepLabel
        return & $script:LocalGpoInheritedInvokeHardeningOperation @inheritedParameters
    }

    $header = if ($stepLabel) { "[$stepLabel] $OperationName" } else { "[EXECUTING] $OperationName..." }
    $ownershipToken = $null
    $intent = $null
    $ownershipOutcomeUncertain = $false
    $operationCounted = $false
    $operationPushed = $false
    try {
        # A direct component call validates and prepares recovery before
        # Initialize-System changes logging/context state. A full-run call
        # already has a session and only takes a nested session token here.
        $operationOptions = @{}
        if ($script:LocalGpoOperationPrerequisiteOptions.ContainsKey($OperationName)) {
            $operationOptions = $script:LocalGpoOperationPrerequisiteOptions[$OperationName]
        }
        $ownershipToken = Enter-LocalGpoOwnershipOperation -OperationName $OperationName -OperationOptions $operationOptions -State $State
        Initialize-System -State $State

        # Always use state's mechanisms.
        Update-HardeningCounter -State $State -Counter Total
        $operationCounted = $true

        if ($OSCompatibility.Count -gt 0 -and $State.Context.OS.OSFamily -notin $OSCompatibility) {
            $message = "Operation '$OperationName' is not compatible with $($State.Context.OS.OSVersion) (OS Family: $($State.Context.OS.OSFamily))"
            Write-Host "`n$header" -ForegroundColor Cyan
            Write-Status -Level Skip $message -State $State
            Update-HardeningCounter -State $State -Counter Skipped
            Add-HardeningWarning -State $State -Warning "[SKIPPED] $message"
            Set-OperationStatus $OperationName "Skipped - OS incompatible ($($State.Context.OS.OSFamily))" -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = $OperationName; Status = 'Skipped'; Message = $message; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
            Flush-HardeningLog -State $State
            return
        }

        Write-Host "`n$header" -ForegroundColor Cyan
        Write-Status -LogOnly "Starting operation: $OperationName$(if ($stepLabel) { " ($stepLabel)" })" -State $State
        if ($ProgressMessage) { Write-Status $ProgressMessage -State $State }
        if ($TargetComputerName.Count -gt 0) {
            Write-Status "Applying configuration for $($TargetComputerName -join ', ')..." -NoLog -State $State
        } elseif ($State.Context.OS) {
            Write-Status "Applying configuration for $($State.Context.OS.OSVersion)..." -NoLog -State $State
        }

        $componentArguments = $ComponentArguments
        if ($script:LocalGpoIntegratedOperationPreparers.ContainsKey($OperationName)) {
            $preparedComponent = & $script:LocalGpoIntegratedOperationPreparers[$OperationName] $operationOptions $componentArguments $State
            if ($null -eq $preparedComponent -or $null -eq $preparedComponent.PSObject.Properties['OperationOptions'] -or
                $null -eq $preparedComponent.PSObject.Properties['ComponentArguments']) {
                throw "The package preparer for '$OperationName' returned an invalid selection result."
            }
            $operationOptions = $preparedComponent.OperationOptions
            $componentArguments = $preparedComponent.ComponentArguments
            Assert-LocalGpoMutationJournalValueSafe -Value $operationOptions -Path 'OperationOptions'
        }

        $intent = Start-LocalGpoOwnershipIntent -OperationName $OperationName -StepLabel $stepLabel -OperationOptions $operationOptions
        $operationOptions = $intent.OperationOptions
        if (-not $script:LocalGpoIntegratedOperationImplementations.ContainsKey($OperationName)) {
            $refusalMessage = "Inherited implementation for '$OperationName' is temporarily blocked until its Local-GPO replacement is integrated."
            try {
                Complete-LocalGpoOwnershipIntent -Intent $intent -Status Failed -Outcome 'InheritedImplementationRefused' -ErrorMessage $refusalMessage
            } catch {
                $ownershipToken.Session.Faulted = $true
                $ownershipOutcomeUncertain = $true
                throw "The inherited implementation was refused, but its durable failure record could not be written. Operation state is uncertain: $($_.Exception.Message)"
            }
            throw $refusalMessage
        }

        $operationContext = [pscustomobject]@{
            OperationName = $OperationName
            OperationId = [string]$intent.OperationId
            StepLabel = $stepLabel
            OperationOptions = $operationOptions
            State = $State
        }
        $script:LocalGpoOperationIntentStack.Add($operationContext)
        $operationPushed = $true
        $null = & $script:LocalGpoIntegratedOperationImplementations[$OperationName] $operationContext $componentArguments
        Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome 'IntegratedImplementationCompleted'
        Update-HardeningCounter -State $State -Counter Successful
        Set-OperationStatus $OperationName 'Completed' -State $State
        $State.Results.Enqueue([pscustomobject]@{ Operation = $OperationName; Status = 'Succeeded'; Message = ''; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
    } catch [System.OperationCanceledException] {
        if (-not $operationCounted) { Update-HardeningCounter -State $State -Counter Total; $operationCounted = $true }
        Write-Status -Level Skip "$OperationName : $($_.Exception.Message)" -State $State
        Update-HardeningCounter -State $State -Counter Skipped
        Set-OperationStatus $OperationName "Skipped - $($_.Exception.Message)" -State $State
        $State.Results.Enqueue([pscustomobject]@{ Operation = $OperationName; Status = 'Skipped'; Message = $_.Exception.Message; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
    } catch {
        if (-not $operationCounted) { Update-HardeningCounter -State $State -Counter Total; $operationCounted = $true }
        if ($null -ne $intent -and $null -ne $ownershipToken -and -not $ownershipOutcomeUncertain) {
            try {
                $journalState = Assert-LocalGpoOwnershipJournalState -Manifest (Get-Content -LiteralPath $ownershipToken.Session.ManifestPath -Raw | ConvertFrom-Json) -AllowPending
                $operationState = $journalState.Operations[[string]$intent.OperationId]
                if ($null -eq $operationState.Terminal) {
                    Complete-LocalGpoOwnershipIntent -Intent $intent -Status Failed -Outcome 'OperationGateFailure' -ErrorMessage $_.Exception.Message
                }
            } catch {
                $ownershipToken.Session.Faulted = $true
            }
        }
        Write-Status -Level Error "$OperationName : $($_.Exception.Message)" -State $State
        Write-Status -Level Error -Tag 'ERROR DETAILS' "Exception Type: $($_.Exception.GetType().FullName)" -State $State
        if ($_.Exception.InnerException) {
            Write-Status -Level Error -Tag 'ERROR DETAILS' "Inner Exception: $($_.Exception.InnerException.Message)" -State $State
        }
        Update-HardeningCounter -State $State -Counter Failed
        Set-OperationStatus $OperationName "Failed with error: $($_.Exception.Message)" -State $State
        $State.Results.Enqueue([pscustomobject]@{ Operation = $OperationName; Status = 'Failed'; Message = $_.Exception.Message; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
    } finally {
        if ($operationPushed) {
            for ($intentIndex = $script:LocalGpoOperationIntentStack.Count - 1; $intentIndex -ge 0; $intentIndex--) {
                if ([string]$script:LocalGpoOperationIntentStack[$intentIndex].OperationId -eq [string]$intent.OperationId) {
                    $script:LocalGpoOperationIntentStack.RemoveAt($intentIndex)
                    break
                }
            }
        }
        try {
            if ($null -ne $ownershipToken) { Exit-LocalGpoOwnershipSession -SessionToken $ownershipToken -State $State }
        } finally {
            Flush-HardeningLog -State $State
        }
    }
}

$firewallIntegrationPath = Join-Path $PSScriptRoot 'Private/Firewall.ps1'
if (-not (Test-Path -LiteralPath $firewallIntegrationPath -PathType Leaf)) {
    throw "The package firewall integration was not found: $firewallIntegrationPath"
}
. $firewallIntegrationPath

$firewallRecoveryPath = Join-Path $PSScriptRoot 'Private/FirewallRecovery.ps1'
if (-not (Test-Path -LiteralPath $firewallRecoveryPath -PathType Leaf)) {
    throw "The package firewall recovery helper was not found: $firewallRecoveryPath"
}
. $firewallRecoveryPath

$passwordOperationsPath = Join-Path $PSScriptRoot 'Private/PasswordOperations.ps1'
if (-not (Test-Path -LiteralPath $passwordOperationsPath -PathType Leaf)) {
    throw "The package password-operation integration was not found: $passwordOperationsPath"
}
. $passwordOperationsPath

$groupMembershipPath = Join-Path $PSScriptRoot 'Private/GroupMembership.ps1'
if (-not (Test-Path -LiteralPath $groupMembershipPath -PathType Leaf)) {
    throw "The package group-membership integration was not found: $groupMembershipPath"
}
. $groupMembershipPath

$ccdcAccountsPath = Join-Path $PSScriptRoot 'Private/CCDCAccounts.ps1'
if (-not (Test-Path -LiteralPath $ccdcAccountsPath -PathType Leaf)) {
    throw "The package CCDC-account integration was not found: $ccdcAccountsPath"
}
. $ccdcAccountsPath

$splunkPath = Join-Path $PSScriptRoot 'Private/Splunk.ps1'
if (-not (Test-Path -LiteralPath $splunkPath -PathType Leaf)) {
    throw "The package Splunk installation integration was not found: $splunkPath"
}
. $splunkPath

Register-LocalGpoIntegratedOperation -OperationName 'Configure Splunk' -Implementation {
    param($OperationContext, $ComponentArguments)
    Invoke-LocalGpoSplunkInstallation -OperationContext $OperationContext -ComponentArguments $ComponentArguments
}

# Replace the upstream direct SMB cmdlet changes with four owned machine
# Registry.pol entries. The same Invoke-HardeningOperation boundary is used by
# direct callers and the upstream menu, so preparation, labels, status counts,
# and durable mutation evidence remain in the normal operation path.
function Mitigate-EternalBlue {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    $eternalBlueMitigationCompatible = @('Client8', 'Client10', 'Client11', 'Server2012', 'Server2012R2', 'Server2016', 'Server2019', 'Server2022', 'Server2025')
    Invoke-HardeningOperation -OperationName 'Mitigate EternalBlue' -OSCompatibility $eternalBlueMitigationCompatible -ProgressMessage 'Disabling SMBv1, enabling SMBv2/v3, and requiring SMB signing' -ScriptBlock {} -StepLabel $StepLabel -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Mitigate EternalBlue' -Implementation {
    param($OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $values = @(
        [pscustomobject]@{ EntryId = 'SMB.SMB1'; Name = 'SMB1'; Value = [uint32]0 },
        [pscustomobject]@{ EntryId = 'SMB.SMB2'; Name = 'SMB2'; Value = [uint32]1 },
        [pscustomobject]@{ EntryId = 'SMB.EnableSecuritySignature'; Name = 'EnableSecuritySignature'; Value = [uint32]1 },
        [pscustomobject]@{ EntryId = 'SMB.RequireSecuritySignature'; Name = 'RequireSecuritySignature'; Value = [uint32]1 }
    )
    $storedPolicySummary = New-Object 'System.Collections.Generic.List[string]'
    $liveRegistrySummary = New-Object 'System.Collections.Generic.List[string]'
    $lgpoPath = if ($null -ne $OperationContext.State -and $null -ne $OperationContext.State.Context -and $null -ne $OperationContext.State.Context.LGPOPath) { [string]$OperationContext.State.Context.LGPOPath } elseif ($null -ne $script:LocalGpoOwnershipSession) { [string]$script:LocalGpoOwnershipSession.LGPOPath } else { $null }

    foreach ($entry in $values) {
        Write-Status -State $State "Applying machine SMB policy: $($entry.Name)=$($entry.Value)..."
        $mutation = Invoke-LocalGpoMachineRegistryPolicyMutation `
            -Stage SMB `
            -OperationName $OperationContext.OperationName `
            -EntryId $entry.EntryId `
            -RegistryPath $registryPath `
            -ValueName $entry.Name `
            -Type DWord `
            -Value $entry.Value `
            -LGPOPath $lgpoPath

        # The production boundary wraps observations in ObservedState. Accept
        # the direct observation shape as well so private helper callers can
        # still exercise this registered component with a test boundary.
        $observed = $mutation
        if ($null -ne $mutation -and $null -ne $mutation.PSObject.Properties['ObservedState']) {
            $observed = $mutation.ObservedState
        }
        $definition = if ($null -ne $observed) { $observed.Definition } else { $null }
        if ($null -eq $definition -or -not [bool]$definition.Present -or
            -not [string]::Equals([string]$definition.Type, 'DWord', [StringComparison]::OrdinalIgnoreCase) -or
            [uint32]$definition.Value -ne [uint32]$entry.Value) {
            throw "Machine Registry.pol did not verify the required SMB definition '$($entry.Name)' as REG_DWORD $($entry.Value)."
        }
        if ($null -eq $observed.Refresh -or [string]$observed.Refresh.RefreshStatus -ne 'Succeeded') {
            throw "Machine policy refresh did not verify for SMB definition '$($entry.Name)'."
        }

        $storedPolicySummary.Add("$($entry.Name)=$($definition.Value)")
        if ($null -ne $observed.LiveValue -and [bool]$observed.LiveValue.Present) {
            $liveRegistrySummary.Add("$($entry.Name)=$($observed.LiveValue.Value)")
        } else {
            $liveRegistrySummary.Add("$($entry.Name)=unavailable")
        }
        Write-Status -Level Success -State $State "Stored policy verified for $($entry.Name)=$($entry.Value); machine policy refresh succeeded." -LogMessage "Verified machine Registry.pol value $($entry.Name)=$($entry.Value)."
    }

    Write-Status -Level Success -State $State "Stored machine policy (Machine\Registry.pol): $($storedPolicySummary -join ', ')."
    Write-Status -State $State "Live machine registry after policy refresh: $($liveRegistrySummary -join ', ')."

    $serverConfiguration = Get-SmbServerConfiguration -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $serverConfiguration) {
        throw 'Get-SmbServerConfiguration returned no SMB Server configuration; live SMB state could not be verified.'
    }
    $liveProperties = @{}
    foreach ($propertyName in @('EnableSMB1Protocol', 'EnableSMB2Protocol', 'EnableSMB3Protocol', 'EnableSecuritySignature', 'RequireSecuritySignature')) {
        $property = $serverConfiguration.PSObject.Properties[$propertyName]
        if ($null -ne $property -and $null -ne $property.Value) {
            $liveProperties[$propertyName] = [bool]$property.Value
        }
    }
    $formatState = {
        param([string]$Name, [string]$Label)
        if (-not $liveProperties.ContainsKey($Name)) { return "$Label=unavailable" }
        return "$Label=$(if ($liveProperties[$Name]) { 'Enabled' } else { 'Disabled' })"
    }

    $liveConfiguration = @(
        (& $formatState 'EnableSMB1Protocol' 'SMBv1'),
        (& $formatState 'EnableSMB2Protocol' 'SMBv2'),
        (& $formatState 'EnableSMB3Protocol' 'SMBv3'),
        (& $formatState 'EnableSecuritySignature' 'Signing enabled'),
        (& $formatState 'RequireSecuritySignature' 'Signing required')
    ) -join '; '
    $protocolMatches = $liveProperties.ContainsKey('EnableSMB1Protocol') -and -not $liveProperties.EnableSMB1Protocol -and
        $liveProperties.ContainsKey('EnableSMB2Protocol') -and $liveProperties.EnableSMB2Protocol
    $signingMatches = $liveProperties.ContainsKey('EnableSecuritySignature') -and $liveProperties.EnableSecuritySignature -and
        $liveProperties.ContainsKey('RequireSecuritySignature') -and $liveProperties.RequireSecuritySignature
    Write-Status -Level $(if ($protocolMatches -and $signingMatches) { 'Success' } else { 'Warning' }) -State $State "Live SMB Server configuration: $liveConfiguration."

    if ($protocolMatches) {
        Write-Status -Level Success -State $State 'Restart requirement: no SMBv1/SMBv2 protocol restart is indicated by the observed live configuration.'
    } else {
        Write-Status -Level Warning -State $State 'Restart requirement: live SMBv1/SMBv2 settings do not yet match policy; a system restart may be required. If they remain different afterward, check effective policy precedence.' -LogMessage 'SMB protocol configuration may require a restart to match the stored local policy.'
    }
    if (-not $signingMatches) {
        Write-Status -Level Warning -State $State 'SMB signing is stored in machine policy, but the live server configuration does not yet show both signing settings enabled; verify the effective policy. No restart is inferred from signing alone.'
    }
}

# Preserve the original component name and Step 13/13 operation wrapper while
# applying only the package-owned LocalMachine Registry.pol entry. This keeps
# execution policy last in the upstream hardening sequence and does not create
# a native EnableScripts or MachinePolicy policy.
function Set-RestrictedExecutionPolicy {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    Invoke-HardeningOperation -OperationName 'Set Execution Policy' `
        -ProgressMessage 'Setting LocalMachine execution policy to Restricted' `
        -ScriptBlock {} `
        -StepLabel $StepLabel `
        -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Set Execution Policy' -Implementation {
    param($OperationContext)
    Invoke-LocalGpoSetRestrictedExecutionPolicy -OperationContext $OperationContext
}

# Keep the upstream component contract and operation logger, but store only
# the owned WDigest value in machine Registry.pol. The audit remains a distinct
# operation and runs even when the policy operation records a failure.
function Protect-Mimikatz {
    [CmdletBinding()]
    param(
        [string]$StepLabel,
        [object]$State = $null
    )

    $mimikatzCompatible = @(
        'Client7', 'Client8', 'Client10', 'Client11',
        'Server2008', 'Server2008R2', 'Server2012', 'Server2012R2',
        'Server2016', 'Server2019', 'Server2022', 'Server2025'
    )

    Invoke-HardeningOperation -OperationName 'Patch Mimikatz' -OSCompatibility $mimikatzCompatible -ProgressMessage 'Disabling WDigest credential storage to prevent Mimikatz credential extraction' -ScriptBlock {} -StepLabel $StepLabel -State $State
    Invoke-HardeningOperation -OperationName 'Audit SeDebugPrivilege' -ProgressMessage 'Checking which users have the SeDebugPrivilege right' -ScriptBlock {
        Assert-LocalGpoSelectedOperationPrerequisites -OperationName 'Audit SeDebugPrivilege' | Out-Null
        check-SeDebugPrivilege
    } -StepLabel $StepLabel -State $State
}

Register-LocalGpoIntegratedOperation -OperationName 'Patch Mimikatz' -Implementation {
    param($OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    Write-Status -State $State 'This patch disables WDigest credential storage (UseLogonCredential = 0)'
    Write-Status -State $State 'This prevents Mimikatz from extracting plaintext credentials from memory'

    $lgpoPath = if ($null -ne $OperationContext.State -and $null -ne $OperationContext.State.Context -and $null -ne $OperationContext.State.Context.LGPOPath) { [string]$OperationContext.State.Context.LGPOPath } elseif ($null -ne $script:LocalGpoOwnershipSession) { [string]$script:LocalGpoOwnershipSession.LGPOPath } else { $null }
    $mutation = Invoke-LocalGpoMachineRegistryPolicyMutation `
        -Stage WDigest `
        -OperationName $OperationContext.OperationName `
        -EntryId 'WDigest.UseLogonCredential' `
        -RegistryPath $registryPath `
        -ValueName 'UseLogonCredential' `
        -Type DWord `
        -Value ([uint32]0) `
        -LGPOPath $lgpoPath

    $observed = $mutation
    if ($null -ne $mutation -and $null -ne $mutation.PSObject.Properties['ObservedState']) {
        $observed = $mutation.ObservedState
    }
    $definition = if ($null -ne $observed) { $observed.Definition } else { $null }
    if ($null -eq $definition -or -not [bool]$definition.Present -or
        -not [string]::Equals([string]$definition.Type, 'DWord', [StringComparison]::OrdinalIgnoreCase) -or
        [uint32]$definition.Value -ne [uint32]0) {
        throw "Machine Registry.pol did not verify 'WDigest\UseLogonCredential' as REG_DWORD 0."
    }
    if ($null -eq $observed.Refresh -or [string]$observed.Refresh.RefreshStatus -ne 'Succeeded') {
        throw "Machine policy refresh did not verify for 'WDigest\UseLogonCredential'."
    }

    Write-Status -Level Success -State $State 'Stored policy verified for WDigest UseLogonCredential=0; machine policy refresh succeeded.' -LogMessage 'Verified machine Registry.pol value WDigest UseLogonCredential=0.'
    Write-Status -Level Warning -State $State 'System restart recommended for changes to take full effect' -LogMessage 'Mimikatz patch (WDigest) applied - UseLogonCredential set to 0'
}

# Carry Remove-RemoteManagement's actual switches into the operation gate.
# The upstream function performs several independently guarded mutations from
# one Invoke-HardeningOperation call, so relying on its OperationName alone
# would incorrectly require commands for preserved channels.
$script:LocalGpoInheritedRemoveRemoteManagement = (Get-Command -Name Remove-RemoteManagement -CommandType Function -ErrorAction Stop).ScriptBlock
function Remove-RemoteManagement {
    [CmdletBinding()]
    param(
        [switch]$SkipRDP,
        [switch]$SkipSSH,
        [switch]$SkipWinRM,
        [switch]$SkipFirewallRules,
        [switch]$SkipFirewall,
        [string]$StepLabel,
        [object]$State = $null
    )

    $script:LocalGpoOperationPrerequisiteOptions['Remove Remote Management'] = @{
        SkipRDP = [bool]$SkipRDP
        SkipSSH = [bool]$SkipSSH
        SkipWinRM = [bool]$SkipWinRM
        SkipFirewallRules = [bool]$SkipFirewallRules
        SkipFirewall = [bool]$SkipFirewall
    }
    try {
        $forwardParameters = @{}
        foreach ($parameterName in $PSBoundParameters.Keys) {
            if ($parameterName -ne 'SkipFirewall') { $forwardParameters[$parameterName] = $PSBoundParameters[$parameterName] }
        }
        $forwardParameters['State'] = $State
        $forwardParameters['StepLabel'] = $StepLabel
        & $script:LocalGpoInheritedRemoveRemoteManagement @forwardParameters
    } finally {
        $script:LocalGpoOperationPrerequisiteOptions.Remove('Remove Remote Management')
    }
}

# VSS is called directly between hardening steps, so it owns the same backup,
# operation-intent, and failure-accounting boundaries without routing through
# the upstream helper that would bypass this package's snapshot contract.
function New-HardeningVssSnapshot {
    [CmdletBinding()]
    param(
        [object]$State = $null
    )

    # Resolve the run state: use the supplied state or create a fresh one.
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $ownershipToken = $null
    $intent = $null
    $operationPushed = $false
    $operationCounted = $false
    $operationResultRecorded = $false
    $snapshotResults = @()
    $stepLabel = 'Pre-hardening VSS snapshot'
    try {
        $ownershipToken = Enter-LocalGpoOwnershipOperation -OperationName 'Create VSS Snapshot' -State $State
        Initialize-System -State $State
        Update-HardeningCounter -State $State -Counter Total
        $operationCounted = $true
        Write-Host "`n[$stepLabel] Create VSS Snapshot" -ForegroundColor Cyan
        Write-Status -LogOnly "Starting operation: Create VSS Snapshot ($stepLabel)" -State $State
        Write-Status 'Creating pre-hardening snapshots for local fixed NTFS/ReFS volumes.' -State $State

        $intent = Start-LocalGpoOwnershipIntent -OperationName 'Create VSS Snapshot' -StepLabel $stepLabel
        if (-not $script:LocalGpoIntegratedOperationImplementations.ContainsKey('Create VSS Snapshot')) {
            throw 'The registered Local-GPO VSS snapshot implementation is unavailable.'
        }

        $operationContext = [pscustomobject]@{
            OperationName = 'Create VSS Snapshot'
            OperationId = [string]$intent.OperationId
            StepLabel = $stepLabel
            OperationOptions = @{}
            State = $State
        }
        $script:LocalGpoOperationIntentStack.Add($operationContext)
        $operationPushed = $true
        $summary = & $script:LocalGpoIntegratedOperationImplementations['Create VSS Snapshot'] $operationContext
        if ($null -eq $summary -or $null -eq $summary.PSObject.Properties['Results'] -or
            [string]$summary.ActionStatus -notin @('Completed', 'Partial', 'Failed', 'Uncertain')) {
            throw 'The registered Local-GPO VSS snapshot implementation returned an invalid action result.'
        }
        $snapshotResults = @($summary.Results)

        if ([string]$summary.ActionStatus -eq 'Completed') {
            Complete-LocalGpoOwnershipIntent -Intent $intent -Status Completed -Outcome ([string]$summary.Outcome)
            Update-HardeningCounter -State $State -Counter Successful
            Set-OperationStatus 'Create VSS Snapshot' 'Completed' -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = 'Create VSS Snapshot'; Status = 'Succeeded'; Message = ''; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
            $operationResultRecorded = $true
        } elseif ([string]$summary.ActionStatus -in @('Partial', 'Failed')) {
            $failureMessage = if ([string]::IsNullOrWhiteSpace([string]$summary.ErrorMessage)) {
                "VSS snapshot action ended with status $($summary.ActionStatus): $($summary.Outcome)."
            } else {
                [string]$summary.ErrorMessage
            }
            Complete-LocalGpoOwnershipIntent -Intent $intent -Status Failed -Outcome ([string]$summary.Outcome) -ErrorMessage $failureMessage
            Write-Status -Level Warning "Create VSS Snapshot : $failureMessage" -State $State
            Update-HardeningCounter -State $State -Counter Failed
            Set-OperationStatus 'Create VSS Snapshot' "Failed - $failureMessage" -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = 'Create VSS Snapshot'; Status = 'Failed'; Message = $failureMessage; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
            $operationResultRecorded = $true
        } else {
            throw "VSS snapshot action outcome is uncertain: $($summary.ErrorMessage)"
        }
    } catch {
        if (-not $operationCounted) {
            Update-HardeningCounter -State $State -Counter Total
            $operationCounted = $true
        }
        if ($null -ne $intent -and $null -ne $ownershipToken) {
            try {
                $journalState = Assert-LocalGpoOwnershipJournalState -Manifest (Get-Content -LiteralPath $ownershipToken.Session.ManifestPath -Raw | ConvertFrom-Json) -AllowPending
                if ($journalState.Operations.ContainsKey([string]$intent.OperationId) -and
                    $null -eq $journalState.Operations[[string]$intent.OperationId].Terminal) {
                    Complete-LocalGpoOwnershipIntent -Intent $intent -Status Failed -Outcome 'OperationGateFailure' -ErrorMessage $_.Exception.Message
                }
            } catch {
                $ownershipToken.Session.Faulted = $true
                Write-Status -Level Error "VSS ownership result could not be durably closed: $($_.Exception.Message)" -State $State
            }
        }
        Write-Status -Level Error "VSS snapshot was not run: $($_.Exception.Message)" -State $State
        if (-not $operationResultRecorded) {
            Update-HardeningCounter -State $State -Counter Failed
            Set-OperationStatus 'Create VSS Snapshot' "Failed with error: $($_.Exception.Message)" -State $State
            $State.Results.Enqueue([pscustomobject]@{ Operation = 'Create VSS Snapshot'; Status = 'Failed'; Message = $_.Exception.Message; StartedAt = [datetime]::UtcNow; EndedAt = [datetime]::UtcNow })
            $operationResultRecorded = $true
        }
    } finally {
        if ($operationPushed) {
            for ($intentIndex = $script:LocalGpoOperationIntentStack.Count - 1; $intentIndex -ge 0; $intentIndex--) {
                if ([string]$script:LocalGpoOperationIntentStack[$intentIndex].OperationId -eq [string]$intent.OperationId) {
                    $script:LocalGpoOperationIntentStack.RemoveAt($intentIndex)
                    break
                }
            }
        }
        try {
            if ($null -ne $ownershipToken) { Exit-LocalGpoOwnershipSession -SessionToken $ownershipToken -State $State }
        } finally {
            Flush-HardeningLog -State $State
        }
    }
    return $snapshotResults
}

function Assert-LocalGpoRunnerOwnershipSessionHealthy {
    if ($null -eq $script:LocalGpoOwnershipSession) {
        throw 'The durable Local-GPO ownership session is no longer active; hardening cannot continue safely.'
    }
    if ([bool]$script:LocalGpoOwnershipSession.Faulted) {
        throw 'The durable Local-GPO ownership session is faulted; hardening stopped before the next step.'
    }
}

function Invoke-WindowsHardening {
    [CmdletBinding()]
    param(
        [Alias('sp')]
        [switch]$SkipPasswordChange,

        [Alias('srdp')]
        [switch]$SkipRDP,

        [Alias('drdp')]
        [switch]$DisableRDP,

        [Alias('swrm')]
        [switch]$SkipWinRM,

        [Alias('dwrm')]
        [switch]$DisableWinRM,

        [switch]$SkipFirewall,

        [Alias('f')]
        [string[]]$FirewallPorts,

        [Alias('ap')]
        [string[]]$AdditionalPorts,

        [switch]$NoPrompt,

        [Alias('s')]
        [string]$SaltPhrase,

        [string]$LogPath,

        [switch]$PreserveManagementPort,

        [string]$SplunkIP,

        [switch]$SkipSplunk,

        # Invoke-HardeningMenu forwards its per-run state to the replacement.
        [object]$State = $null,

        # StepLabel is provided by the upstream menu when it dispatches the full
        # run; it propagates into each operation so the wrapper can display the
        # current step without relying on module-scoped run state.
        [string]$StepLabel
    )

    if ($SkipRDP -and $DisableRDP) {
        throw '-SkipRDP and -DisableRDP cannot be used together'
    }
    if (($SkipWinRM -and $DisableWinRM) -or ($DisableWinRM -and $PreserveManagementPort)) {
        throw '-SkipWinRM/-PreserveManagementPort and -DisableWinRM cannot be used together'
    }
    if ($PreserveManagementPort) { $SkipWinRM = $true }

    # Resolve the run state: use the supplied state or create a fresh one.
    # This ensures one state per invocation and enables the upstream contract.
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $errorCountAtStart = $global:Error.Count
    $ownershipToken = $null
    $sequenceStoppedForOwnershipFault = $false
    try {
    # SkipFirewall deliberately bypasses parsing too: a caller may reuse a
    # firewall-port value that is irrelevant to this run without blocking it.
    if ($SkipFirewall) {
        $ports = @()
        $extraPorts = @()
    } else {
        try {
            $ports = ConvertTo-PortList -Ports $FirewallPorts
            $extraPorts = ConvertTo-PortList -Ports $AdditionalPorts
        } catch {
            Write-Status -Level Error "Failed to parse FirewallPorts parameter: $($_.Exception.Message)" -State $State
            throw "Invalid FirewallPorts parameter: $($_.Exception.Message)"
        }
    }
    if ($ports.Count -gt 0) {
        Write-Status "Firewall ports provided via parameter: $($ports -join ', ')" -State $State
    }
    if ($extraPorts.Count -gt 0) {
        Write-Status "Additional firewall ports: $($extraPorts -join ', ')" -State $State
    }

    # Validate the optional endpoint before backup preparation or any hardening
    # step, matching the upstream runner's fail-fast behavior.
    if ($SplunkIP -and -not (Test-HostAddress ($SplunkIP -replace ':\d+$', ''))) {
        throw "Invalid -SplunkIP '$SplunkIP': not an IP address or host name"
    }

        try {
            $script:LocalGpoPreflight = Assert-LocalGpoOperationEntry `
                -SkipFirewall:$SkipFirewall `
                -BackupOnly
        } catch {
            $preflightMessage = $_.Exception.Message
            $lgpoFailure = $_.Exception.Data.Contains('LocalGpoLgpoAcquisitionFailure')
            $lgpoCause = if ($lgpoFailure) { [string]$_.Exception.Data['LocalGpoLgpoAcquisitionCause'] } else { '' }
            if ($lgpoFailure) {
                # Install-LGPO already ran once in preflight. Record the dependent
                # policy operations as failed (or skipped) before stopping.
                try {
                    $null = Write-LocalGpoLgpoUnavailableReport `
                        -Cause $lgpoCause `
                        -SelectedOperations @(Get-LocalGpoFullRunSelectedOperations `
                            -SkipFirewall:$SkipFirewall -SkipPasswordChange:$SkipPasswordChange `
                            -SkipRDP:$SkipRDP -SkipSplunk:$SkipSplunk) `
                        -ChannelSelections (Get-LocalGpoRunChannelSelections `
                            -SkipRDP:$SkipRDP -DisableRDP:$DisableRDP -SkipWinRM:$SkipWinRM -DisableWinRM:$DisableWinRM) `
                        -LogPath $LogPath -State $State
                } catch {
                    Write-Status -Level Error "Could not record the LGPO-dependent operation failures: $($_.Exception.Message)" -State $State
                }
            } else {
                Write-Status -Level Error "Local-GPO host/prerequisite validation failed: $preflightMessage" -State $State
            }
            throw "Local-GPO hardening preflight failed: $preflightMessage"
        }

        Write-Banner 'Windows Hardening MODULE v1.0' -State $State
        Initialize-System -Force -LogPath $LogPath -State $State

        $osInfo = $State.Context.OS
        if ($osInfo) {
            Write-Banner 'Detected Operating System' -Color Yellow -Body @(
                "OS Version: $($osInfo.OSVersion)"
                "Build Number: $($osInfo.BuildNumber)"
                "Edition: $($osInfo.Edition)"
                "Is Server: $($osInfo.IsServer)"
                "Is Server Core: $($osInfo.IsServerCore)"
            ) -State $State
        } else {
            Write-Host ''
            Write-Status -Level Error 'Failed to detect operating system.' -State $State
            if ((Read-YesNo -Message 'The script may not function correctly. Continue anyway? (y/n) ' -State $State) -ne 'y') {
                throw 'OS detection failed. Script aborted by user.'
            }
        }

        if ($osInfo) {
            if ($osInfo.IsDomainJoined) {
                Write-Banner "Active Directory Status: DOMAIN JOINED$(if ($osInfo.IsDomainController) { ' (Domain Controller)' })" -Body "Domain: $($osInfo.Domain)" -State $State
            } else {
                Write-Banner 'Active Directory Status: NOT DOMAIN JOINED' -Body "Workgroup: $($osInfo.Workgroup)" -Color Yellow -State $State
            }
            Write-Host ''
        }

        try {
            Test-Prerequisites -State $State
        } catch {
            Write-Host ''
            Write-Status -Level Error "Pre-flight checks failed: $($_.Exception.Message)" -State $State
            throw "Pre-flight checks failed: $($_.Exception.Message)"
        }

        foreach ($optionalFeature in $script:LocalGpoPreflight.OptionalFeatures) {
            if (-not $optionalFeature.Available) {
                Write-Status -Level Warning "Optional feature '$($optionalFeature.Feature)' is unavailable; missing commands: $($optionalFeature.MissingCommands -join ', ')." -State $State
            }
        }

        try {
            $backupRoot = Get-LocalGpoBackupRunPath -LogPath $LogPath -State $State
            $selectedOperations = Get-LocalGpoFullRunSelectedOperations `
                -SkipFirewall:$SkipFirewall `
                -SkipPasswordChange:$SkipPasswordChange `
                -SkipRDP:$SkipRDP `
                -SkipSplunk:$SkipSplunk
            $channelSelections = Get-LocalGpoRunChannelSelections `
                -SkipRDP:$SkipRDP -DisableRDP:$DisableRDP -SkipWinRM:($SkipWinRM -or $PreserveManagementPort) -DisableWinRM:$DisableWinRM
            Write-Status -Level Info "Preparing pre-hardening backups in '$backupRoot'" -State $State
            $ownershipToken = Start-LocalGpoOwnershipSession `
                -SelectedOperations $selectedOperations `
                -BackupPath $backupRoot `
                -ChannelSelections $channelSelections `
                -SkipFirewall:$SkipFirewall `
                -Preflight $script:LocalGpoPreflight `
                -State $State
            $script:LocalGpoBackupPreparation = [pscustomobject]@{
                Status = 'Ready'
                BackupPath = $ownershipToken.Session.BackupPath
                ManifestPath = $ownershipToken.Session.ManifestPath
            }
            Write-Status -Level Success "Pre-hardening backup preparation completed: $($script:LocalGpoBackupPreparation.BackupPath)" -State $State
        } catch {
            $backupMessage = $_.Exception.Message
            Write-Status -Level Error "Pre-hardening backup preparation failed: $backupMessage" -State $State
            throw "Local-GPO hardening stopped before any changes because backup preparation failed: $backupMessage"
        }

        if ($SkipPasswordChange) {
            Write-Status 'Administrator password change, password rotation, and CCDC account creation will be skipped (-sp)' -State $State
        }
        if ($SkipRDP) {
            Write-Status 'RDP group reset and RDP disable will be skipped (RDP stays enabled)' -State $State
        }
        if ($SkipWinRM) {
            if ($SkipFirewall) {
                Write-Status 'WinRM will be kept enabled; firewall rules will remain unchanged (-SkipFirewall)' -State $State
            } else {
                Write-Status 'WinRM will be kept enabled and TCP 5985/5986 will be allowed' -State $State
            }
        }
        if ($SkipFirewall) {
            Write-Status -Level Skip 'Firewall configuration and firewall rule changes will be skipped (-SkipFirewall)' -State $State
        }

        try {
            Write-Banner 'Step 1/13: Change Administrator password' -Style Inline -Log -State $State
            if ($SkipPasswordChange) {
                Write-Status -Level Skip 'Administrator password change skipped (-SkipPasswordChange)' -State $State
            } else {
                Set-AdministratorPassword -SaltPhrase $SaltPhrase -StepLabel 'Full Run 1/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Step 2/13: Remove unauthorized administrators' -Style Inline -Log -State $State
            Remove-AdminUsers -StepLabel 'Full Run 2/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            Write-Banner 'Step 3/13: Rotate existing user passwords' -Style Inline -Log -State $State
            if ($SkipPasswordChange) {
                Write-Status -Level Skip 'Existing-user password rotation skipped (-SkipPasswordChange)' -State $State
            } else {
                Set-ZuluPassword -SaltPhrase $SaltPhrase -StepLabel 'Full Run 3/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Pre-hardening VSS snapshot' -Style Inline -Log -State $State
            $null = New-HardeningVssSnapshot -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            # Resolve WinRM before firewall policy is calculated so the actual
            # service choice controls the TCP 5985/5986 exceptions.
            if (-not $SkipWinRM -and -not $DisableWinRM) {
                if ($NoPrompt) {
                    Write-Status 'WinRM will be disabled (-NoPrompt; pass -SkipWinRM or -PreserveManagementPort to keep it)' -State $State
                } else {
                    Write-Host ''
                    Write-Status -Level Warning 'Disabling WinRM can end a WinRM session to this machine.' -NoLog -State $State
                    try {
                        $winrmChoice = Read-YesNo -Message 'Is WinRM needed on this machine? Yes keeps WinRM enabled and allows TCP 5985/5986 unless -SkipFirewall; No disables WinRM without preserving its firewall ports. (y/n) ' -State $State
                        $SkipWinRM = $winrmChoice -eq 'y'
                    } catch {
                        Write-Status -Level Warning 'Cannot ask in this session; WinRM will be disabled (pass -SkipWinRM to keep it)' `
                            -LogMessage "WinRM prompt unavailable: $($_.Exception.Message)" -State $State
                        $SkipWinRM = $false
                    }
                    Write-Status "WinRM will be $(if ($SkipWinRM) { 'kept' } else { 'disabled' }) (answered at the prompt)" -LogOnly -State $State
                }
            }
            $winrmSelection = if ($SkipWinRM) { 'Preserved' } else { 'TeardownSelected' }
            Resolve-LocalGpoOwnershipChannelSelection -Channel WinRM -Selection $winrmSelection

            Write-Banner 'Step 4/13: Configure firewall' -Style Inline -Log -State $State
            if ($SkipFirewall) {
                Write-Status -Level Skip 'Firewall configuration skipped (-SkipFirewall)' -State $State
            } else {
                Set-FirewallConfiguration -NonInteractive -Prompt:(-not $NoPrompt) `
                    -FirewallPorts $ports -AdditionalPorts $extraPorts -PreserveManagementPort:$SkipWinRM -StepLabel 'Full Run 4/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Step 5/13: Mitigate ZeroLogon' -Style Inline -Log -State $State
            if ($SkipFirewall) {
                Write-Status -Level Skip 'ZeroLogon firewall rule changes skipped (-SkipFirewall)' -State $State
            } else {
                Mitigate-ZeroLogon -StepLabel 'Full Run 5/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Step 6/13: Mitigate EternalBlue (SMBv1)' -Style Inline -Log -State $State
            Mitigate-EternalBlue -StepLabel 'Full Run 6/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            # The RDP decision remains after firewall and SMB hardening.
            if (-not $SkipRDP -and -not $DisableRDP) {
                if ($NoPrompt) {
                    Write-Status 'RDP will be disabled (-NoPrompt; pass -SkipRDP to keep it)' -State $State
                } else {
                    Write-Host ''
                    Write-Status -Level Warning 'Disabling RDP ends any RDP session to this machine, including yours.' -NoLog -State $State
                    try {
                        $rdpChoice = Read-YesNo -Message 'Is RDP needed on this machine? Yes keeps RDP enabled and leaves the Remote Desktop Users group as is (same as -SkipRDP); No disables RDP and resets that group. (y/n) ' -State $State
                        $SkipRDP = $rdpChoice -eq 'y'
                    } catch {
                        Write-Status -Level Warning 'Cannot ask in this session; RDP will be disabled (pass -SkipRDP to keep it)' `
                            -LogMessage "RDP prompt unavailable: $($_.Exception.Message)" -State $State
                        $SkipRDP = $false
                    }
                    Write-Status "RDP will be $(if ($SkipRDP) { 'kept' } else { 'disabled' }) (answered at the prompt)" -LogOnly -State $State
                }
            }
            $rdpSelection = if ($SkipRDP) { 'Preserved' } else { 'TeardownSelected' }
            Resolve-LocalGpoOwnershipChannelSelection -Channel RDP -Selection $rdpSelection

            Write-Banner 'Step 7/13: Apply RDP user choice' -Style Inline -Log -State $State
            if ($SkipRDP) {
                Write-Status -Level Skip 'RDP group reset skipped (-SkipRDP); RDP stays enabled' -State $State
            } else {
                Remove-RDPUsers -StepLabel 'Full Run 7/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Step 8/13: Protect credentials from Mimikatz' -Style Inline -Log -State $State
            Protect-Mimikatz -StepLabel 'Full Run 8/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            Write-Banner 'Step 9/13: Remove remote management services' -Style Inline -Log -State $State
            Remove-RemoteManagement -SkipRDP:$SkipRDP -SkipWinRM:$SkipWinRM `
                -SkipFirewallRules:$SkipFirewall -SkipFirewall:$SkipFirewall -StepLabel 'Full Run 9/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            Write-Banner 'Step 10/13: Disable unused network protocols' -Style Inline -Log -State $State
            Disable-UnusedNetworkProtocols -StepLabel 'Full Run 10/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy

            Write-Banner 'Step 11/13: Configuring Splunk' -Style Inline -Log -State $State
            if ($SkipSplunk) {
                Write-Status -Level Skip 'Splunk configuration skipped (-SkipSplunk)' -LogMessage 'Splunk configuration skipped per -SkipSplunk' -State $State
            } else {
                if ([string]::IsNullOrEmpty($SplunkIP)) {
                    $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State
                }
                Install-Splunk -IP $SplunkIP -StepLabel 'Full Run 11/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            }

            Write-Banner 'Step 12/13: Creating CCDC competition accounts' -Style Inline -Log -State $State
            if (-not $SkipPasswordChange) {
                Create-CCDCUsers -SaltPhrase $SaltPhrase -StepLabel 'Full Run 12/13' -State $State
                Assert-LocalGpoRunnerOwnershipSessionHealthy
            } else {
                Write-Status -Level Skip 'CCDC account creation skipped (-SkipPasswordChange)' -State $State
            }

            Write-Banner 'Step 13/13: Setting Execution Policy to Restricted' -Style Inline -Log -State $State
            Set-RestrictedExecutionPolicy -StepLabel 'Full Run 13/13' -State $State
            Assert-LocalGpoRunnerOwnershipSessionHealthy
        } catch {
            if ($null -ne $ownershipToken -and [bool]$ownershipToken.Session.Faulted) {
                $sequenceStoppedForOwnershipFault = $true
                Write-Status -Level Error "Hardening stopped because the durable ownership session is faulted: $($_.Exception.Message)" -State $State
            } else {
                throw
            }
        }

        Write-Host ''
        if ($sequenceStoppedForOwnershipFault) {
            Write-Status -Level Error 'The run stopped before all steps completed because the recovery journal could not safely authorize further changes.' -State $State
        } else {
            Write-Status -Level Warning 'All sections applied. Next: enable Windows Defender, then run Windows Updates.' -State $State
        }

        Write-Banner 'Script Completed' -Style Inline -Color Green -Log -State $State
        Show-OperationSummary -State $State

        $newErrorCount = $global:Error.Count - $errorCountAtStart
        if ($newErrorCount -gt 0) {
            try {
                $errorFile = "$env:USERPROFILE\Desktop\hard.txt"
                $global:Error[0..($newErrorCount - 1)] | Out-File $errorFile -Append -Encoding utf8
                Write-Status "Errors written to $errorFile" -LogOnly -State $State
            } catch {
                Write-Status -Level Warning "Could not write errors to file: $($_.Exception.Message)" -State $State
            }
        }

        Write-Status -LogOnly '=== Script Execution Completed ===' -State $State
        Write-Status "Log file location: $($State.LogFile)" -State $State

        Write-Host "`n" -NoNewline
        Write-Host ('=' * 60) -ForegroundColor Cyan
        if ($State.OperationResults.Failed -eq 0 -and $State.OperationResults.Skipped -eq 0) {
            Write-Status -Level Success "Hardening completed successfully! All $($State.OperationResults.Total) operation(s) completed without errors." -LogMessage '=== Hardening completed successfully ===' -State $State
        } elseif ($State.OperationResults.Failed -eq 0) {
            Write-Status -Level Warning "Hardening completed with warnings! All operations completed, but $($State.OperationResults.Skipped) operation(s) were skipped (see details above)." -LogMessage '=== Hardening completed with warnings ===' -State $State
        } else {
            Write-Status -Level Error "Hardening completed with errors - review the summary above. Failed Operations: $($State.OperationResults.Failed)" -LogMessage '=== Hardening completed with errors ===' -State $State
        }
        Write-Host ('=' * 60) -ForegroundColor Cyan
    } finally {
        try {
            if ($null -ne $ownershipToken) {
                Exit-LocalGpoOwnershipSession -SessionToken $ownershipToken -State $State
            }
        } finally {
            try {
                Flush-HardeningLog -State $State
            } finally {
                $script:LocalGpoOperationPrerequisiteOptions = @{}
                $script:LocalGpoPreflight = $null
                $script:LocalGpoBackupPreparation = $null
            }
        }
    }
}

$replacementRunnerCommand = Get-Command -Name Invoke-WindowsHardening -CommandType Function -ErrorAction Stop
$replacementRunnerDefinition = $replacementRunnerCommand.ScriptBlock.Ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-WindowsHardening'
}, $true)
if ($null -eq $replacementRunnerDefinition) {
    throw 'The Local-GPO replacement runner definition could not be captured for menu dispatch.'
}
$script:LocalGpoReplacementRunnerScriptBlock = $replacementRunnerDefinition.Body.GetScriptBlock()
$loadedFunctionNames.Add('Invoke-WindowsHardening')
$availableFunctionNames = @($loadedFunctionNames | Sort-Object -Unique)
$resolvedExportNames = New-Object 'System.Collections.Generic.List[string]'
foreach ($exportPattern in $script:UpstreamExportNames) {
    $matches = @($availableFunctionNames | Where-Object { $_ -like $exportPattern })
    foreach ($functionName in $matches) {
        if (-not $resolvedExportNames.Contains($functionName)) {
            $resolvedExportNames.Add($functionName)
        }
    }
}
$script:UpstreamExportNames = @($resolvedExportNames)

if (-not $script:UpstreamExportNames.Contains('Install-LGPO')) {
    $script:UpstreamExportNames += 'Install-LGPO'
}
if (-not $script:UpstreamExportNames.Contains('Restore-LocalGpoOwnedRegistryPolicy')) {
    $script:UpstreamExportNames += 'Restore-LocalGpoOwnedRegistryPolicy'
}
if (-not $script:UpstreamExportNames.Contains('Restore-LocalGpoHardening')) {
    $script:UpstreamExportNames += 'Restore-LocalGpoHardening'
}

if (-not $script:UpstreamExportNames.Contains('Test-LocalGpoHardening')) {
    $script:UpstreamExportNames += 'Test-LocalGpoHardening'
}

foreach ($requiredFunction in @('Invoke-WindowsHardening', 'Invoke-HardeningMenu')) {
    if ($requiredFunction -notin $script:UpstreamExportNames) {
        throw "The upstream package must define and export $requiredFunction. Check: $upstreamManifestPath"
    }
}

Export-ModuleMember -Function $script:UpstreamExportNames
