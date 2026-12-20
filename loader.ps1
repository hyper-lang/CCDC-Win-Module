<#
.SYNOPSIS
    Downloads and imports the WindowsHardening module ZIP from the hyper-lang/CCDC-Win-Module repository.
.DESCRIPTION
    Downloads WindowsHardening.zip from this repository, validates the archive contains the
    WindowsHardening module, and replaces only that module under -Destination.
    Requires an elevated Windows PowerShell 5.1 session. Unsigned scripts are
    allowed for this session only (Process scope).
.PARAMETER ModuleZipUri
    Direct URL to the module ZIP. Defaults to WindowsHardening.zip in this repository.
.PARAMETER Destination
    Parent folder for the WindowsHardening module. Default is the all-users
    Windows PowerShell module directory under Program Files.
.PARAMETER LocalPolicyZipUri
    Direct URL to LocalPolicy.zip, the pre-rendered local policy bundle that Invoke-LocalHardening
    imports by default. Defaults to LocalPolicy.zip in this repository.
.PARAMETER LocalPolicyPath
    Where LocalPolicy.zip is placed. Default: LocalPolicy.zip directly under -Destination, BESIDE (not inside)
    the WindowsHardening module folder, so reinstalling the module never deletes it. The module's shared
    resolver finds it there as its local-copy fallback.
.PARAMETER SkipLocalPolicy
    Do not fetch LocalPolicy.zip.
.NOTES
    LocalPolicy.zip is fetched through the shared resolver (URL first, local repo copy as offline fallback,
    source and SHA-256 logged, copies older than 14 days flagged stale) when this loader runs from a local
    repo copy. When piped from the web there is no local resolver: the file is downloaded directly. A
    LocalPolicy.zip fetch failure only WARNS and the module install continues (the module is the primary
    job; Invoke-LocalHardening -DownloadBundle can pull the bundle itself later).
.EXAMPLE
    irm https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/loader.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$ModuleZipUri,
    [string]$Destination = (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'),
    [string]$LocalPolicyZipUri,
    [string]$LocalPolicyPath = (Join-Path $Destination 'LocalPolicy.zip'),
    [switch]$SkipLocalPolicy
)

# Run in a child scope so helper variables do not leak into the caller when piped to iex.
& {
    # Download base URL. Only here and in WindowsHardening/Data/Distribution.psd1 (tests keep the two equal).
    $CcdcBaseUrl = 'https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main'
    if (-not $ModuleZipUri) { $ModuleZipUri = "$CcdcBaseUrl/WindowsHardening.zip" }
    if (-not $LocalPolicyZipUri) { $LocalPolicyZipUri = "$CcdcBaseUrl/LocalPolicy.zip" }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this loader from an elevated Windows PowerShell 5.1 session to install WindowsHardening for all users.'
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    try { Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop }
    catch { Write-Warning "Could not set Process execution policy: $($_.Exception.Message)" }

    $work = Join-Path ([IO.Path]::GetTempPath()) "CCDC-Win-Module-$([guid]::NewGuid().ToString('N'))"
    $zip = Join-Path $work 'WindowsHardening.zip'
    $stagedModule = Join-Path $work 'WindowsHardening'
    $moduleDestination = Join-Path $Destination 'WindowsHardening'
    $previousModule = Join-Path $Destination "WindowsHardening.previous-$([guid]::NewGuid().ToString('N'))"

    try {
        New-Item -ItemType Directory -Path $work -Force -ErrorAction Stop | Out-Null
        Write-Host "Downloading WindowsHardening from $ModuleZipUri" -ForegroundColor Cyan
        # Offline fallback: when this loader runs from a local repo copy, the shared resolver (also used by
        # the GPO and local-bundle paths) tries the URL first, then WindowsHardening.zip from the repo copy.
        $resolverPath = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'WindowsHardening/Private/ArtifactResolver.ps1' } else { $null }
        if ($resolverPath -and (Test-Path -LiteralPath $resolverPath -PathType Leaf)) {
            . $resolverPath
            $roots = @($PSScriptRoot)
            $resolved = Resolve-CcdcArtifact -Name 'WindowsHardening.zip' -Uri $ModuleZipUri -DestinationPath $zip -PackageLabel 'WindowsHardening module' -LocalRoot $roots
            $ModuleZipUri = if ($resolved.Source -eq 'Local') { $resolved.Origin } else { $ModuleZipUri }
        } else {
            try { Invoke-WebRequest -Uri $ModuleZipUri -OutFile $zip -UserAgent 'WindowsHardening-loader' -UseBasicParsing -ErrorAction Stop }
            catch {
                throw "Could not download WindowsHardening.zip from '$ModuleZipUri': $($_.Exception.Message). No offline fallback is available when the loader is piped from the web; run loader.ps1 from a local copy of the BYU-CCDC repo."
            }
        }
        if ((Get-Item -LiteralPath $zip -ErrorAction Stop).Length -eq 0) { throw 'The downloaded module ZIP is empty.' }

        Expand-Archive -LiteralPath $zip -DestinationPath $work -Force -ErrorAction Stop
        if (-not (Test-Path -LiteralPath (Join-Path $stagedModule 'WindowsHardening.psd1') -PathType Leaf)) {
            throw 'The archive must contain WindowsHardening/WindowsHardening.psd1 at its root.'
        }
        Test-ModuleManifest -Path (Join-Path $stagedModule 'WindowsHardening.psd1') -ErrorAction Stop | Out-Null

        New-Item -ItemType Directory -Path $Destination -Force -ErrorAction Stop | Out-Null
        if (Test-Path -LiteralPath $moduleDestination) {
            Move-Item -LiteralPath $moduleDestination -Destination $previousModule -ErrorAction Stop
        }
        try {
            Move-Item -LiteralPath $stagedModule -Destination $moduleDestination -ErrorAction Stop
        } catch {
            if (Test-Path -LiteralPath $previousModule) {
                Move-Item -LiteralPath $previousModule -Destination $moduleDestination -ErrorAction Stop
            }
            throw
        }

        try {
            if ($env:OS -eq 'Windows_NT') {
                Get-ChildItem -LiteralPath $moduleDestination -Recurse -File | Unblock-File
            }
            Import-Module (Join-Path $moduleDestination 'WindowsHardening.psd1') -Force -Global -ErrorAction Stop
        } catch {
            Remove-Module -Name WindowsHardening -Force -ErrorAction Ignore
            Remove-Item -LiteralPath $moduleDestination -Recurse -Force -ErrorAction Ignore
            if (Test-Path -LiteralPath $previousModule) {
                Move-Item -LiteralPath $previousModule -Destination $moduleDestination -ErrorAction Stop
            }
            throw
        }
        Remove-Item -LiteralPath $previousModule -Recurse -Force -ErrorAction Ignore

        # Pre-rendered local policy bundle, placed beside the module folder. Never fails the module install.
        if ($SkipLocalPolicy) {
            Write-Host 'Skipping LocalPolicy.zip (-SkipLocalPolicy).' -ForegroundColor Yellow
        } else {
            try {
                Write-Host "Fetching LocalPolicy.zip from $LocalPolicyZipUri" -ForegroundColor Cyan
                if ($resolverPath -and (Test-Path -LiteralPath $resolverPath -PathType Leaf)) {
                    # Resolver already dot-sourced above: URL first, local repo copy fallback, source + SHA-256 + age logged.
                    $policy = Resolve-CcdcArtifact -Name 'LocalPolicy.zip' -Uri $LocalPolicyZipUri -DestinationPath $LocalPolicyPath -PackageLabel 'local policy bundle' -LocalRoot @($PSScriptRoot)
                    Write-Host "LocalPolicy.zip: $($policy.Source) $($policy.Origin) -> $LocalPolicyPath (SHA-256 $($policy.Sha256))" -ForegroundColor Green
                } else {
                    $policyDir = Split-Path -Path $LocalPolicyPath -Parent
                    if ($policyDir) { New-Item -ItemType Directory -Path $policyDir -Force -ErrorAction Stop | Out-Null }
                    $policyTmp = "$LocalPolicyPath.download"
                    try {
                        Invoke-WebRequest -Uri $LocalPolicyZipUri -OutFile $policyTmp -UserAgent 'WindowsHardening-loader' -UseBasicParsing -ErrorAction Stop
                        if ((Get-Item -LiteralPath $policyTmp -ErrorAction Stop).Length -eq 0) { throw 'The downloaded file is empty.' }
                        Move-Item -LiteralPath $policyTmp -Destination $LocalPolicyPath -Force -ErrorAction Stop
                    } finally { Remove-Item -LiteralPath $policyTmp -Force -ErrorAction Ignore }
                    $policyHash = (Get-FileHash -LiteralPath $LocalPolicyPath -Algorithm SHA256 -ErrorAction Stop).Hash
                    Write-Host "LocalPolicy.zip: URL $LocalPolicyZipUri -> $LocalPolicyPath (SHA-256 $policyHash)" -ForegroundColor Green
                }
            } catch {
                Write-Warning "Could not obtain LocalPolicy.zip ($($_.Exception.Message)). The module is installed; run Invoke-LocalHardening -DownloadBundle later, or pass -BundlePath, or -RenderFromCatalog."
            }
        }
        $module = Get-Module WindowsHardening
        Write-Host "Loaded WindowsHardening $($module.Version) from $ModuleZipUri" -ForegroundColor Green
        Write-Host 'Run Invoke-WindowsHardening to start, or Get-Command -Module WindowsHardening to list commands.' -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $zip -Force -ErrorAction Ignore
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Ignore
    }
}
