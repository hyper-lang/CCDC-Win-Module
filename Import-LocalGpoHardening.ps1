#Requires -Version 5.1

<#
.SYNOPSIS
    Loads the external Local-GPO replacement alongside the upstream functions.
.PARAMETER UpstreamModulePath
    Path to the upstream WindowsHardening folder, WindowsHardening.psd1, or
    WindowsHardening.psm1. When omitted, the loader checks the environment,
    an already loaded WindowsHardening module, then the sibling transfer folder.
.PARAMETER Force
    Reload the LocalGpoHardening module and rebuild its shared module scope.
.PARAMETER LGPOPath
    Optional operator-supplied LGPO.exe path. It is stored as package
    configuration and used by Install-LGPO without changing the upstream
    Invoke-WindowsHardening parameter contract. InstallerPath is an alias.
.PARAMETER LGPOCachePath
    Optional directory used to cache LGPO.exe downloaded by Install-LGPO.
.PARAMETER RecoveryDirectory
    Optional parent directory for unique, access-restricted recovery runs. When
    omitted, backups remain under LogPath\LocalGpoBackups.
#>
[CmdletBinding()]
param(
    [string]$UpstreamModulePath,

    [switch]$Force,

    [Alias('InstallerPath')]
    [string]$LGPOPath,

    [string]$LGPOCachePath,

    [string]$RecoveryDirectory
)

function Resolve-UpstreamModuleRoot {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $null
    }

    try {
        $resolvedPath = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    } catch {
        if ($Path -like '*:*' -and (Test-Path -Path $Path -ErrorAction SilentlyContinue)) {
            $resolvedPath = $Path
        } else {
            throw "UpstreamModulePath cannot be resolved: $Path"
        }
    }
    if (Test-Path -LiteralPath $resolvedPath -PathType Container) {
        return [IO.Path]::GetFullPath($resolvedPath)
    }

    $leaf = [IO.Path]::GetFileName($resolvedPath)
    if ($leaf -in @('WindowsHardening.psd1', 'WindowsHardening.psm1')) {
        return [IO.Path]::GetDirectoryName($resolvedPath)
    }

    throw "UpstreamModulePath must identify a WindowsHardening module folder or its .psd1/.psm1 file: $resolvedPath"
}

if ([string]::IsNullOrWhiteSpace($UpstreamModulePath)) {
    $environmentPath = [Environment]::GetEnvironmentVariable('LOCAL_GPO_HARDENING_UPSTREAM', 'Process')
    if (-not [string]::IsNullOrWhiteSpace($environmentPath)) {
        $UpstreamModulePath = $environmentPath
    }
}

if ([string]::IsNullOrWhiteSpace($UpstreamModulePath)) {
    $loadedUpstream = Get-Module -Name WindowsHardening -ErrorAction SilentlyContinue |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_.Path) } |
        Select-Object -First 1
    if ($loadedUpstream) {
        $UpstreamModulePath = $loadedUpstream.Path
    }
}

if ([string]::IsNullOrWhiteSpace($UpstreamModulePath)) {
    $UpstreamModulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'transfer/CCDC-Win-Module/WindowsHardening'
}

$upstreamRoot = Resolve-UpstreamModuleRoot -Path $UpstreamModulePath
$upstreamManifest = Join-Path $upstreamRoot 'WindowsHardening.psd1'
if (-not (Test-Path -LiteralPath $upstreamManifest -PathType Leaf)) {
    throw "WindowsHardening.psd1 was not found in upstream module folder: $upstreamRoot"
}

# Reject upstream dependency changes before replacing an already-loaded
# package or entering Import-Module. This reads only the module AST; it does
# not execute WindowsHardening.psm1 or its import-time OS probe.
$upstreamManifestData = Import-PowerShellDataFile -Path $upstreamManifest -ErrorAction Stop
$upstreamRootModuleName = [string]$upstreamManifestData.RootModule
if ([string]::IsNullOrWhiteSpace($upstreamRootModuleName)) {
    throw "Unsupported upstream run-state dependency contract: the manifest has no RootModule: $upstreamManifest"
}
$upstreamRootModulePath = Join-Path $upstreamRoot $upstreamRootModuleName
$factoryHelperPath = Join-Path $PSScriptRoot 'Private/RunStateFactories.ps1'
if (-not (Test-Path -LiteralPath $factoryHelperPath -PathType Leaf)) {
    throw "The package run-state factory bootstrap was not found: $factoryHelperPath"
}
. $factoryHelperPath
$null = Get-LocalGpoRunStateFactoryBootstrap -UpstreamModulePath $upstreamRootModulePath

$packageManifest = Join-Path $PSScriptRoot 'LocalGpoHardening.psd1'
if (-not (Test-Path -LiteralPath $packageManifest -PathType Leaf)) {
    throw "Local-GPO package manifest was not found: $packageManifest"
}

$existing = Get-Module -Name LocalGpoHardening -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing -and -not $Force) {
    $existingRoot = & $existing { $script:UpstreamModuleRoot }
    if ([IO.Path]::GetFullPath([string]$existingRoot) -ne [IO.Path]::GetFullPath($upstreamRoot)) {
        throw 'LocalGpoHardening is already loaded from a different upstream path. Use -Force to reload it.'
    }
    if ($PSBoundParameters.ContainsKey('LGPOPath')) {
        & $existing {
            param($ConfiguredPath)
            $script:ConfiguredLGPOPath = $ConfiguredPath
        } $LGPOPath
    }
    if ($PSBoundParameters.ContainsKey('LGPOCachePath')) {
        & $existing {
            param($ConfiguredPath)
            $script:ConfiguredLGPOCachePath = $ConfiguredPath
        } $LGPOCachePath
    }
    if ($PSBoundParameters.ContainsKey('RecoveryDirectory')) {
        & $existing {
            param($ConfiguredPath)
            $script:ConfiguredRecoveryDirectory = $ConfiguredPath
        } $RecoveryDirectory
    }
    return $existing
}

if ($existing -and $Force) {
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction Stop
}

$environmentVariableName = 'LOCAL_GPO_HARDENING_UPSTREAM'
$lgpoEnvironmentVariableName = 'LOCAL_GPO_HARDENING_LGPO'
$lgpoCacheEnvironmentVariableName = 'LOCAL_GPO_HARDENING_LGPO_CACHE'
$recoveryEnvironmentVariableName = 'LOCAL_GPO_HARDENING_RECOVERY_DIR'
$previousEnvironmentValue = [Environment]::GetEnvironmentVariable($environmentVariableName, 'Process')
$previousLGPOEnvironmentValue = [Environment]::GetEnvironmentVariable($lgpoEnvironmentVariableName, 'Process')
$previousLGPOCacheEnvironmentValue = [Environment]::GetEnvironmentVariable($lgpoCacheEnvironmentVariableName, 'Process')
$previousRecoveryEnvironmentValue = [Environment]::GetEnvironmentVariable($recoveryEnvironmentVariableName, 'Process')
try {
    [Environment]::SetEnvironmentVariable($environmentVariableName, $upstreamRoot, 'Process')
    if ($PSBoundParameters.ContainsKey('LGPOPath')) {
        [Environment]::SetEnvironmentVariable($lgpoEnvironmentVariableName, $LGPOPath, 'Process')
    }
    if ($PSBoundParameters.ContainsKey('LGPOCachePath')) {
        [Environment]::SetEnvironmentVariable($lgpoCacheEnvironmentVariableName, $LGPOCachePath, 'Process')
    }
    if ($PSBoundParameters.ContainsKey('RecoveryDirectory')) {
        [Environment]::SetEnvironmentVariable($recoveryEnvironmentVariableName, $RecoveryDirectory, 'Process')
    }
    $module = Import-Module -Name $packageManifest -Global -PassThru -DisableNameChecking -ErrorAction Stop
} catch {
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
    throw "Failed to load LocalGpoHardening from '$packageManifest': $($_.Exception.Message)"
} finally {
    [Environment]::SetEnvironmentVariable($environmentVariableName, $previousEnvironmentValue, 'Process')
    [Environment]::SetEnvironmentVariable($lgpoEnvironmentVariableName, $previousLGPOEnvironmentValue, 'Process')
    [Environment]::SetEnvironmentVariable($lgpoCacheEnvironmentVariableName, $previousLGPOCacheEnvironmentValue, 'Process')
    [Environment]::SetEnvironmentVariable($recoveryEnvironmentVariableName, $previousRecoveryEnvironmentValue, 'Process')
}

$module = Get-Module -Name LocalGpoHardening -ErrorAction Stop | Select-Object -First 1
Write-Verbose "Loaded LocalGpoHardening with upstream sources from $upstreamRoot"
return $module
