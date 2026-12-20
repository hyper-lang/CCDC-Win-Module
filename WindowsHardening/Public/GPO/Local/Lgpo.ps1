#Requires -Version 5.1

<#
.SYNOPSIS
    Acquires and validates Microsoft's LGPO.exe without bundling it.
.NOTES
    LGPO is distributed separately under the Microsoft Security Compliance
    Toolkit terms. This package downloads it only when no usable local copy is
    found. Invoke-LgpoProcess preserves separate whole stdout/stderr streams
    and process exit status across Windows PowerShell 5.1 and PowerShell 7.
#>

$script:LGPODownloadUri = 'https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip'
$script:ValidatedLGPOHashes = @{}

function Get-LGPOExecutableSha256 {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ExecutablePath)

    return (Get-FileHash -LiteralPath $ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

function Assert-LGPOExecutableIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ExecutablePath)

    $fullPath = [IO.Path]::GetFullPath($ExecutablePath)
    $key = $fullPath.ToUpperInvariant()
    if (-not $script:ValidatedLGPOHashes.ContainsKey($key)) {
        throw "LGPO executable '$fullPath' has no trusted validated byte identity. Validate it with Install-LGPO first."
    }

    $actualHash = Get-LGPOExecutableSha256 -ExecutablePath $fullPath
    if ($actualHash -ne [string]$script:ValidatedLGPOHashes[$key]) {
        throw "LGPO executable '$fullPath' failed its validated SHA-256 identity check (expected '$($script:ValidatedLGPOHashes[$key])'; observed '$actualHash'); refusing native execution. Validate an unchanged Microsoft-signed copy with Install-LGPO."
    }
}

function Get-LGPOExecutableMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath
    )

    $versionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($ExecutablePath)
    $signature = Get-AuthenticodeSignature -FilePath $ExecutablePath -ErrorAction Stop
    $signerSubject = $null
    if ($null -ne $signature.SignerCertificate) {
        $signerSubject = [string]$signature.SignerCertificate.Subject
    }

    return [pscustomobject]@{
        CompanyName      = [string]$versionInfo.CompanyName
        OriginalFilename = [string]$versionInfo.OriginalFilename
        ProductName      = [string]$versionInfo.ProductName
        FileDescription  = [string]$versionInfo.FileDescription
        FileVersion      = [string]$versionInfo.FileVersion
        SignatureStatus  = [string]$signature.Status
        SignerSubject    = $signerSubject
    }
}

function Invoke-LgpoProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath,

        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList
    )

    # Bind execution to the bytes validated for this LGPO path.
    $nativePathKey = [IO.Path]::GetFullPath($ExecutablePath).ToUpperInvariant()
    if ($script:ValidatedLGPOHashes.ContainsKey($nativePathKey) -or [IO.Path]::GetFileName($ExecutablePath) -ieq 'LGPO.exe') {
        Assert-LGPOExecutableIdentity -ExecutablePath $ExecutablePath
    }

    # Run through System.Diagnostics.Process with redirected streams. The call
    # operator with 2>&1 in Windows PowerShell 5.1 turns each stderr write into a
    # separate ErrorRecord; real LGPO.exe writes its banner in small chunks, which
    # fragmented the text and broke identity/version matching on a real host.
    # Whole-stream capture keeps each stream intact for banners and diagnostics.
    $quoteArgument = {
        param([string]$Value)
        if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
        $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
        $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
        return '"' + $escaped + '"'
    }
    $nativeExitCode = $null
    $stdoutText = ''
    $stderrText = ''
    try {
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = $ExecutablePath
        $startInfo.Arguments = (@($ArgumentList | ForEach-Object { & $quoteArgument ([string]$_) }) -join ' ')
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.CreateNoWindow = $true
        $process = [System.Diagnostics.Process]::Start($startInfo)
        try {
            $process.StandardInput.Close()
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            $process.WaitForExit()
            $stdoutText = $stdoutTask.GetAwaiter().GetResult()
            $stderrText = $stderrTask.GetAwaiter().GetResult()
            $nativeExitCode = $process.ExitCode
        } finally {
            $process.Dispose()
        }
    } catch {
        throw "Could not start LGPO executable '$ExecutablePath': $($_.Exception.Message)"
    }

    if ($null -eq $nativeExitCode) {
        throw "LGPO executable '$ExecutablePath' did not return a native process exit code."
    }

    return [pscustomobject]@{
        ExitCode = [int]$nativeExitCode
        StdOut   = [string]$stdoutText
        StdErr   = [string]$stderrText
    }
}

function Save-LGPOArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    Invoke-WebRequest -Uri $Uri -OutFile $DestinationPath -UseBasicParsing -ErrorAction Stop
}

function Expand-LGPOArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ArchivePath,

        [Parameter(Mandatory = $true)]
        [string]$DestinationPath
    )

    Expand-Archive -LiteralPath $ArchivePath -DestinationPath $DestinationPath -Force -ErrorAction Stop
}

function Assert-LGPOExecutable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath
    )

    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
        throw "LGPO executable was not found: $ExecutablePath"
    }

    # Hash before metadata checks and again afterwards. This prevents a file
    # replacement during Authenticode/version inspection from becoming trusted.
    $fullPath = [IO.Path]::GetFullPath($ExecutablePath)
    $identityKey = $fullPath.ToUpperInvariant()
    $initialHash = Get-LGPOExecutableSha256 -ExecutablePath $fullPath
    $metadata = Get-LGPOExecutableMetadata -ExecutablePath $ExecutablePath
    if ($metadata.SignatureStatus -ne 'Valid') {
        throw "LGPO executable '$ExecutablePath' does not have a valid Authenticode signature (status: $($metadata.SignatureStatus)). Obtain LGPO.exe from Microsoft or provide a valid operator copy."
    }
    if ($metadata.SignerSubject -notmatch '(?i)(^|,\s*)CN\s*=\s*Microsoft Corporation(?:,|$)') {
        throw "LGPO executable '$ExecutablePath' failed Microsoft signer identity check (observed signer subject: '$($metadata.SignerSubject)')."
    }
    if ($metadata.CompanyName -notmatch '(?i)^Microsoft Corporation$' -or
        $metadata.OriginalFilename -notmatch '(?i)^LGPO\.exe$' -or
        $metadata.FileDescription -notmatch '(?i)^\s*Local Group Policy Object Utility\s*$') {
        throw "LGPO executable '$ExecutablePath' failed metadata identity checks (CompanyName='$($metadata.CompanyName)'; OriginalFilename='$($metadata.OriginalFilename)'; FileDescription='$($metadata.FileDescription)'). Expected Microsoft Corporation, LGPO.exe, and Local Group Policy Object Utility."
    }

    $versionMatch = [regex]::Match([string]$metadata.FileVersion, '^\s*(\d+\.\d+(?:\.\d+){0,2})')
    if (-not $versionMatch.Success) {
        throw "LGPO executable '$ExecutablePath' failed file version check (observed FileVersion='$($metadata.FileVersion)'). LGPO 3.0 or later is required."
    }
    $fileVersion = [version]$versionMatch.Groups[1].Value
    if ($fileVersion.Major -ne 3) {
        throw "LGPO executable '$ExecutablePath' reports file version '$fileVersion'; this package requires LGPO 3.0."
    }

    $validatedHash = Get-LGPOExecutableSha256 -ExecutablePath $fullPath
    if ($validatedHash -ne $initialHash) {
        throw "LGPO executable '$fullPath' changed during validation; refusing native execution."
    }
    # Bootstrap identity before /?: the helper enforces this same binding for
    # every LGPO process, including Assert-LGPOExecutable's own help check.
    $script:ValidatedLGPOHashes[$identityKey] = $validatedHash

    try {
        $helpResult = Invoke-LgpoProcess -ExecutablePath $fullPath -ArgumentList @('/?')
        Assert-LGPOExecutableIdentity -ExecutablePath $fullPath
    } catch {
        $script:ValidatedLGPOHashes.Remove($identityKey)
        throw
    }
    # Real Microsoft LGPO.exe 3.0 prints its help/version banner and exits -1 for
    # '/?'. Accept 0 or -1 only; the banner identity/version check below stays strict.
    if ($helpResult.ExitCode -ne 0 -and $helpResult.ExitCode -ne -1) {
        $script:ValidatedLGPOHashes.Remove($identityKey) | Out-Null
        throw "LGPO executable '$ExecutablePath' failed its help/version check (exit code observed: $($helpResult.ExitCode)). StdOut: $($helpResult.StdOut) StdErr: $($helpResult.StdErr)"
    }
    $helpOutput = @($helpResult.StdOut, $helpResult.StdErr) -join [Environment]::NewLine
    if ($helpOutput -notmatch '(?i)LGPO\.exe\s*-\s*Local Group Policy Object Utility' -or
        $helpOutput -notmatch '(?im)^\s*Version\s+3\.0(?:\.\d+){0,2}\s*$') {
        $script:ValidatedLGPOHashes.Remove($identityKey) | Out-Null
        throw "LGPO executable '$ExecutablePath' did not report the expected LGPO 3.0 identity and version from '/?'. Observed exit code: $($helpResult.ExitCode). StdOut: $($helpResult.StdOut) StdErr: $($helpResult.StdErr)"
    }

    return $fileVersion
}

function Get-LocalGpoLocalAppDataPath {
    return [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
}

function Get-LGPOCacheDirectory {
    [CmdletBinding()]
    param([string]$CachePath)

    if ([string]::IsNullOrWhiteSpace($CachePath)) {
        $CachePath = $script:ConfiguredLGPOCachePath
    }
    if ([string]::IsNullOrWhiteSpace($CachePath)) {
        $localAppData = Get-LocalGpoLocalAppDataPath
        if ([string]::IsNullOrWhiteSpace($localAppData)) {
            throw 'Could not determine a per-user cache location. Supply -CachePath to Install-LGPO.'
        }
        $CachePath = Join-Path $localAppData 'LocalHardening/LGPO'
    }

    return [IO.Path]::GetFullPath($CachePath)
}

function Install-LGPO {
    <#
    .SYNOPSIS
        Resolves a validated operator copy or cached LGPO.exe, downloading it
        from Microsoft's Security Compliance Toolkit only when needed.
    .PARAMETER LGPOPath
        Optional path to an operator-supplied LGPO.exe. InstallerPath is an
        alias for compatibility with installer-style helper naming.
    .PARAMETER CachePath
        Optional directory for the cached executable. The default is the
        current user's LocalAppData\LocalHardening\LGPO directory.
    .OUTPUTS
        System.String. The absolute path of the validated LGPO.exe.
    #>
    [CmdletBinding()]
    param(
        [Alias('InstallerPath')]
        [string]$LGPOPath,

        [string]$CachePath,

        [switch]$NoDownload
    )

    $explicitPath = $LGPOPath
    if ([string]::IsNullOrWhiteSpace($explicitPath)) {
        $explicitPath = $script:ConfiguredLGPOPath
    }

    if (-not [string]::IsNullOrWhiteSpace($explicitPath)) {
        $resolvedExplicitPath = [IO.Path]::GetFullPath($explicitPath)
        try {
            Assert-LGPOExecutable -ExecutablePath $resolvedExplicitPath | Out-Null
        } catch {
            throw "The configured LGPO executable '$resolvedExplicitPath' could not be validated: $($_.Exception.Message)"
        }
        return $resolvedExplicitPath
    }

    $cacheDirectory = Get-LGPOCacheDirectory -CachePath $CachePath
    $cacheExecutable = Join-Path $cacheDirectory 'LGPO.exe'
    $operatorExecutable = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'LGPO.exe'
    # Cache and package directory permissions are operator-managed. The module
    # binds each successful validation to bytes and rechecks immediately before
    # execution; a replacement in the final check-to-launch interval remains possible.
    $candidatePaths = @($cacheExecutable, [IO.Path]::GetFullPath($operatorExecutable))
    $candidateErrors = New-Object 'System.Collections.Generic.List[string]'

    foreach ($candidatePath in $candidatePaths) {
        if (-not (Test-Path -LiteralPath $candidatePath -PathType Leaf)) {
            continue
        }
        try {
            Assert-LGPOExecutable -ExecutablePath $candidatePath | Out-Null
            return [IO.Path]::GetFullPath($candidatePath)
        } catch {
            $candidateErrors.Add("$candidatePath : $($_.Exception.Message)")
        }
    }

    if ($WhatIfPreference -or $NoDownload) {
        $candidateSummary = if ($candidateErrors.Count -gt 0) { ' Invalid existing candidates: ' + ($candidateErrors -join '; ') } else { '' }
        $reason = if ($NoDownload) { 'NoDownload prevents downloading or installing it.' } else { 'WhatIf prevents downloading or installing it.' }
        throw "LGPO.exe is not available in the explicit, module, package, or cache locations. $reason$candidateSummary"
    }

    $downloadId = [guid]::NewGuid().ToString('N')
    $archivePath = Join-Path $cacheDirectory ("LGPO-download-$downloadId.zip")
    $extractPath = Join-Path $cacheDirectory ("LGPO-extract-$downloadId")
    $publishPath = Join-Path $cacheDirectory ("LGPO-$downloadId.exe")

    try {
        New-Item -ItemType Directory -Path $cacheDirectory -Force -ErrorAction Stop | Out-Null
        Save-LGPOArchive -Uri $script:LGPODownloadUri -DestinationPath $archivePath
        if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf) -or (Get-Item -LiteralPath $archivePath).Length -le 0) {
            throw "The Microsoft LGPO download did not create a non-empty archive at '$archivePath'."
        }

        New-Item -ItemType Directory -Path $extractPath -Force -ErrorAction Stop | Out-Null
        Expand-LGPOArchive -ArchivePath $archivePath -DestinationPath $extractPath
        $executableCandidates = @(Get-ChildItem -LiteralPath $extractPath -Filter 'LGPO.exe' -File -Recurse -ErrorAction Stop)
        if ($executableCandidates.Count -ne 1) {
            throw "Expected one LGPO.exe in Microsoft's archive; found $($executableCandidates.Count)."
        }

        $downloadedExecutable = $executableCandidates[0].FullName
        Assert-LGPOExecutable -ExecutablePath $downloadedExecutable | Out-Null

        Copy-Item -LiteralPath $downloadedExecutable -Destination $publishPath -ErrorAction Stop
        # Validate the exact file that will be published into the cache.
        Assert-LGPOExecutable -ExecutablePath $publishPath | Out-Null
        Move-Item -LiteralPath $publishPath -Destination $cacheExecutable -Force -ErrorAction Stop
        # The identity binding is keyed by path: the staging binding does not cover
        # the published cache path, so validate and bind the returned path itself.
        $script:ValidatedLGPOHashes.Remove([IO.Path]::GetFullPath($publishPath).ToUpperInvariant()) | Out-Null
        $script:ValidatedLGPOHashes.Remove([IO.Path]::GetFullPath($downloadedExecutable).ToUpperInvariant()) | Out-Null
        Assert-LGPOExecutable -ExecutablePath $cacheExecutable | Out-Null
        return [IO.Path]::GetFullPath($cacheExecutable)
    } catch {
        $failure = $_.Exception.Message
        if ($candidateErrors.Count -gt 0) {
            $failure = "No usable local LGPO.exe was found. Local candidate validation: $($candidateErrors -join ' | '). Acquisition failed: $failure"
        }
        throw "Could not acquire LGPO.exe from Microsoft's Security Compliance Toolkit: $failure"
    } finally {
        # Only remove what exists. After a successful acquisition $publishPath
        # was moved to the cache, so it is already absent here; a missing path
        # still records an error even with SilentlyContinue.
        if (Test-Path -LiteralPath $archivePath) { Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $extractPath) { Remove-Item -LiteralPath $extractPath -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $publishPath) { Remove-Item -LiteralPath $publishPath -Force -ErrorAction SilentlyContinue }
    }
}
