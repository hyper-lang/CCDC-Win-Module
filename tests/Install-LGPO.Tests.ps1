#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoHardening LGPO tests ' + [guid]::NewGuid().ToString('N'))

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-Throws {
    param(
        [scriptblock]$Action,
        [string]$ExpectedText,
        [string]$Message
    )
    $caught = $null
    try { & $Action } catch { $caught = $_.Exception.Message }
    Assert-True ($null -ne $caught) "$Message throws"
    Assert-True ($caught -match [regex]::Escape($ExpectedText)) "$Message includes '$ExpectedText'; actual: $caught"
}

function Set-LGPOMocks {
    param([string]$InvalidVersion = '')

    & $module {
        param($Version)
        $script:LGPOTestState = @{
            DownloadCount = 0
            DownloadFailure = $false
            ExtractionFailure = $false
            NativeExitCode = 0
            InvalidVersion = $Version
            InvalidIdentity = $false
            LastNativePath = $null
            LastNativeArguments = @()
            LastDownloadUri = $null
        }

        Set-Item -Path Function:script:Get-LGPOExecutableMetadata -Value {
            param([string]$ExecutablePath)
            $fileVersion = '3.0.2004.13001'
            if (-not [string]::IsNullOrWhiteSpace($script:LGPOTestState.InvalidVersion)) {
                $fileVersion = $script:LGPOTestState.InvalidVersion
            }
            $companyName = 'Microsoft Corporation'
            $signerSubject = 'CN=Microsoft Corporation, O=Microsoft Corporation, C=US'
            if ($script:LGPOTestState.InvalidIdentity) {
                $companyName = 'Untrusted Publisher'
                $signerSubject = 'CN=Untrusted Publisher'
            }
            [pscustomobject]@{
                CompanyName = $companyName
                OriginalFilename = 'LGPO.exe'
                ProductName = 'Local Group Policy Object Utility'
                FileVersion = $fileVersion
                SignatureStatus = 'Valid'
                SignerSubject = $signerSubject
            }
        }

        Set-Item -Path Function:script:Invoke-LGPONativeCommand -Value {
            param([string]$ExecutablePath, [string[]]$ArgumentList)
            $script:LGPOTestState.LastNativePath = $ExecutablePath
            $script:LGPOTestState.LastNativeArguments = @($ArgumentList)
            [pscustomobject]@{
                ExitCode = $script:LGPOTestState.NativeExitCode
                Output = 'LGPO.exe - Local Group Policy Object Utility' + [Environment]::NewLine + 'Version 3.0.2004.13001'
            }
        }

        Set-Item -Path Function:script:Save-LGPOArchive -Value {
            param([string]$Uri, [string]$DestinationPath)
            $script:LGPOTestState.DownloadCount++
            $script:LGPOTestState.LastDownloadUri = $Uri
            if ($script:LGPOTestState.DownloadFailure) { throw 'mock download unavailable' }
            [IO.File]::WriteAllText($DestinationPath, 'mock archive')
        }

        Set-Item -Path Function:script:Expand-LGPOArchive -Value {
            param([string]$ArchivePath, [string]$DestinationPath)
            if ($script:LGPOTestState.ExtractionFailure) { throw 'mock extraction failed' }
            $payload = Join-Path $DestinationPath 'LGPO_30'
            New-Item -ItemType Directory -Path $payload -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $payload 'LGPO.exe'), 'mock executable')
        }
    } $InvalidVersion
}

function Get-LGPOTestState {
    & $module { $script:LGPOTestState }
}

if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
    throw "Upstream WindowsHardening module was not found: $upstreamRoot"
}

$module = $null
try {
    New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
    $module = & $loaderPath -UpstreamModulePath $upstreamRoot -LGPOCachePath (Join-Path $temporaryRoot 'configured-cache')
    Assert-True ((Get-Command Install-LGPO -ErrorAction Stop).Source -eq 'LocalGpoHardening') 'Install-LGPO is explicitly exported from the replacement module'

    $configuredPath = Join-Path $temporaryRoot 'configured operator copy LGPO.exe'
    $cachePath = Join-Path $temporaryRoot 'configured-cache'
    $configuredState = & $module {
        [pscustomobject]@{
            LGPOPath = $script:ConfiguredLGPOPath
            CachePath = $script:ConfiguredLGPOCachePath
        }
    }
    Assert-True ([string]::IsNullOrEmpty($configuredState.LGPOPath)) 'loader leaves an unspecified executable path unset'
    Assert-True ([IO.Path]::GetFullPath($configuredState.CachePath) -eq [IO.Path]::GetFullPath($cachePath)) 'loader stores the configured cache directory'

    # Updating an already-loaded module changes acquisition configuration but
    # does not alter Invoke-WindowsHardening's parameter contract.
    & $loaderPath -UpstreamModulePath $upstreamRoot -LGPOPath $configuredPath -LGPOCachePath $cachePath
    $configuredState = & $module { $script:ConfiguredLGPOPath }
    Assert-True ([IO.Path]::GetFullPath($configuredState) -eq [IO.Path]::GetFullPath($configuredPath)) 'loader-level LGPOPath is retained in package scope'
    Assert-True (-not (Get-Command Invoke-WindowsHardening).Parameters.ContainsKey('LGPOPath')) 'LGPO loader configuration does not change the upstream runner contract'
    $null = & $loaderPath -UpstreamModulePath $upstreamRoot -LGPOPath '' -LGPOCachePath $cachePath

    # Supplied executable override, including an executable path containing
    # spaces. The executable/native boundary is mocked so these tests run on
    # non-Windows hosts and do not contact Microsoft.
    Set-LGPOMocks
    $suppliedDirectory = Join-Path $temporaryRoot 'operator tools with spaces'
    New-Item -ItemType Directory -Path $suppliedDirectory -Force | Out-Null
    $suppliedPath = Join-Path $suppliedDirectory 'LGPO.exe'
    [IO.File]::WriteAllText($suppliedPath, 'mock executable')
    $resolved = Install-LGPO -LGPOPath $suppliedPath
    Assert-True ([IO.Path]::GetFullPath($resolved) -eq [IO.Path]::GetFullPath($suppliedPath)) 'supplied executable path is returned'
    $state = Get-LGPOTestState
    Assert-True ($state.DownloadCount -eq 0) 'supplied copy prevents a download'
    Assert-True ($state.LastNativePath.Contains('operator tools with spaces')) 'native validation receives the spaced executable path as one token'
    Assert-True ($state.LastNativeArguments.Count -eq 1 -and $state.LastNativeArguments[0] -eq '/?') 'native validation passes the help argument separately'

    # The InstallerPath alias behaves like LGPOPath.
    $aliasPath = Join-Path $suppliedDirectory 'LGPO alias.exe'
    [IO.File]::WriteAllText($aliasPath, 'mock executable')
    $resolvedAlias = Install-LGPO -InstallerPath $aliasPath
    Assert-True ([IO.Path]::GetFullPath($resolvedAlias) -eq [IO.Path]::GetFullPath($aliasPath)) 'InstallerPath is accepted as an executable override alias'

    # A valid cached copy is reused without calling the download boundary.
    Set-LGPOMocks
    $reuseCache = Join-Path $temporaryRoot 'reuse cache'
    New-Item -ItemType Directory -Path $reuseCache -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $reuseCache 'LGPO.exe'), 'mock cached executable')
    $resolvedCache = Install-LGPO -CachePath $reuseCache
    $state = Get-LGPOTestState
    Assert-True ([IO.Path]::GetFullPath($resolvedCache) -eq [IO.Path]::GetFullPath((Join-Path $reuseCache 'LGPO.exe'))) 'valid cache path is reused'
    Assert-True ($state.DownloadCount -eq 0) 'valid cache reuse performs no network request'

    Set-LGPOMocks
    $whatIfCache = Join-Path $temporaryRoot 'whatif empty cache'
    $previousWhatIfPreference = $WhatIfPreference
    try {
        $WhatIfPreference = $true
        Assert-Throws { Install-LGPO -CachePath $whatIfCache } 'WhatIf prevents downloading or installing' 'WhatIf without an existing executable'
    } finally { $WhatIfPreference = $previousWhatIfPreference }
    $state = Get-LGPOTestState
    Assert-True ($state.DownloadCount -eq 0 -and -not (Test-Path -LiteralPath $whatIfCache)) 'WhatIf without an existing executable creates no cache or download files'

    # First acquisition writes a validated executable into cache and removes
    # the transient archive, extracted tree, and staging executable.
    Set-LGPOMocks
    $downloadCache = Join-Path $temporaryRoot 'first download cache'
    $resolvedDownload = Install-LGPO -CachePath $downloadCache
    $state = Get-LGPOTestState
    Assert-True ([IO.Path]::GetFullPath($resolvedDownload) -eq [IO.Path]::GetFullPath((Join-Path $downloadCache 'LGPO.exe'))) 'downloaded executable is placed at the stable cache path'
    Assert-True ($state.DownloadCount -eq 1) 'first acquisition downloads exactly once'
    Assert-True ($state.LastDownloadUri -eq 'https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip') 'download uses the current direct Microsoft distribution URL'
    $resolvedDownloadAgain = Install-LGPO -CachePath $downloadCache
    $state = Get-LGPOTestState
    Assert-True ([IO.Path]::GetFullPath($resolvedDownloadAgain) -eq [IO.Path]::GetFullPath($resolvedDownload)) 'a second resolution reuses the downloaded cache entry'
    Assert-True ($state.DownloadCount -eq 1) 'repeated resolution does not download again'
    Assert-True (@(Get-ChildItem -LiteralPath $downloadCache -Force | Where-Object { $_.Name -like 'LGPO-download-*' -or $_.Name -like 'LGPO-extract-*' -or $_.Name -like 'LGPO-*.exe' }).Count -eq 0) 'successful acquisition removes all transient files'

    # An incompatible operator executable fails before native execution or a
    # network fallback, so an explicit typo/version cannot be hidden.
    Set-LGPOMocks -InvalidVersion '2.2.0.0'
    $invalidPath = Join-Path $suppliedDirectory 'old LGPO.exe'
    [IO.File]::WriteAllText($invalidPath, 'old mock executable')
    Assert-Throws { Install-LGPO -LGPOPath $invalidPath } 'requires LGPO 3.0' 'incompatible explicit executable'
    $state = Get-LGPOTestState
    Assert-True ($state.DownloadCount -eq 0) 'invalid explicit executable does not silently fall back to a download'
    Assert-True ($null -eq $state.LastNativePath) 'file version rejection occurs before execution'

    Set-LGPOMocks
    & $module { $script:LGPOTestState.InvalidIdentity = $true }
    Assert-Throws { Install-LGPO -LGPOPath $suppliedPath } 'not signed by Microsoft Corporation' 'untrusted executable identity'

    # An extraction failure is terminating and leaves no partial download.
    Set-LGPOMocks
    & $module { $script:LGPOTestState.ExtractionFailure = $true }
    $extractCache = Join-Path $temporaryRoot 'extraction failure cache'
    Assert-Throws { Install-LGPO -CachePath $extractCache } 'mock extraction failed' 'archive extraction failure'
    Assert-True (@(Get-ChildItem -LiteralPath $extractCache -Force | Where-Object { $_.Name -like 'LGPO-download-*' -or $_.Name -like 'LGPO-extract-*' -or $_.Name -like 'LGPO-*.exe' }).Count -eq 0) 'extraction failure cleans incomplete files'

    # Download and native execution failures both surface terminating,
    # actionable errors to policy-step callers.
    Set-LGPOMocks
    & $module { $script:LGPOTestState.DownloadFailure = $true }
    $downloadFailureCache = Join-Path $temporaryRoot 'download failure cache'
    Assert-Throws { Install-LGPO -CachePath $downloadFailureCache } 'mock download unavailable' 'download failure'

    Set-LGPOMocks
    & $module { $script:LGPOTestState.NativeExitCode = 5 }
    Assert-Throws { Install-LGPO -LGPOPath $suppliedPath } 'exit code 5' 'native help command failure'

    Write-Output 'PASS: supplied paths, cache reuse, Microsoft download and extraction, metadata/version/native validation, actionable failures, and transient-file cleanup'
} finally {
    Remove-Module -Name LocalGpoHardening -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
}
