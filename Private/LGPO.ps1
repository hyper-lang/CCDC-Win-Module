#Requires -Version 5.1

<#
.SYNOPSIS
    Acquires and validates Microsoft's LGPO.exe without bundling it.
.NOTES
    LGPO is distributed separately under the Microsoft Security Compliance
    Toolkit terms. This package downloads it only when no usable local copy is
    found. Keep native execution in Invoke-LGPONativeCommand so output and
    process exit status are handled consistently in Windows PowerShell 5.1.
#>

$script:LGPODownloadUri = 'https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip'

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
        FileVersion      = [string]$versionInfo.FileVersion
        SignatureStatus  = [string]$signature.Status
        SignerSubject    = $signerSubject
    }
}

function Invoke-LGPONativeCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath,

        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList
    )

    # The call operator treats the path as one command token, even when it
    # contains spaces. Pass each argument as a separate array item; avoid
    # building a quoted command-line string (which differs across PS 5.1 and
    # newer PowerShell native argument modes).
    try {
        $nativeOutput = @(& $ExecutablePath @ArgumentList 2>&1)
        $nativeExitCode = $LASTEXITCODE
    } catch {
        throw "Could not start LGPO executable '$ExecutablePath': $($_.Exception.Message)"
    }

    $outputText = ''
    if ($nativeOutput.Count -gt 0) {
        $outputText = ($nativeOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
    }

    if ($null -eq $nativeExitCode) {
        throw "LGPO executable '$ExecutablePath' did not return a native process exit code."
    }

    return [pscustomobject]@{
        ExitCode = [int]$nativeExitCode
        Output   = $outputText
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

    $metadata = Get-LGPOExecutableMetadata -ExecutablePath $ExecutablePath
    if ($metadata.SignatureStatus -ne 'Valid') {
        throw "LGPO executable '$ExecutablePath' does not have a valid Authenticode signature (status: $($metadata.SignatureStatus)). Obtain LGPO.exe from Microsoft or provide a valid operator copy."
    }
    if ($metadata.SignerSubject -notmatch '(?i)(^|,\s*)CN\s*=\s*Microsoft Corporation(?:,|$)') {
        throw "LGPO executable '$ExecutablePath' is not signed by Microsoft Corporation."
    }
    if ($metadata.CompanyName -notmatch '(?i)^Microsoft Corporation$' -or
        $metadata.OriginalFilename -notmatch '(?i)^LGPO\.exe$' -or
        $metadata.ProductName -notmatch '(?i)Local Group Policy Object Utility') {
        throw "File metadata does not identify '$ExecutablePath' as Microsoft's LGPO.exe."
    }

    $versionMatch = [regex]::Match([string]$metadata.FileVersion, '^\s*(\d+\.\d+(?:\.\d+){0,2})')
    if (-not $versionMatch.Success) {
        throw "LGPO executable '$ExecutablePath' has no readable file version. LGPO 3.0 or later is required."
    }
    $fileVersion = [version]$versionMatch.Groups[1].Value
    if ($fileVersion.Major -ne 3) {
        throw "LGPO executable '$ExecutablePath' reports file version '$fileVersion'; this package requires LGPO 3.0."
    }

    $helpResult = Invoke-LGPONativeCommand -ExecutablePath $ExecutablePath -ArgumentList @('/?')
    if ($helpResult.ExitCode -ne 0) {
        throw "LGPO executable '$ExecutablePath' failed its help/version check with exit code $($helpResult.ExitCode). Output: $($helpResult.Output)"
    }
    if ($helpResult.Output -notmatch '(?i)LGPO\.exe\s*-\s*Local Group Policy Object Utility' -or
        $helpResult.Output -notmatch '(?im)^\s*Version\s+3\.0(?:\.\d+){0,2}\s*$') {
        throw "LGPO executable '$ExecutablePath' did not report the expected LGPO 3.0 identity and version from '/?'. Output: $($helpResult.Output)"
    }

    return $fileVersion
}

function Get-LGPOCacheDirectory {
    [CmdletBinding()]
    param([string]$CachePath)

    if ([string]::IsNullOrWhiteSpace($CachePath)) {
        $CachePath = $script:ConfiguredLGPOCachePath
    }
    if ([string]::IsNullOrWhiteSpace($CachePath)) {
        $localAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
        if ([string]::IsNullOrWhiteSpace($localAppData)) {
            throw 'Could not determine a per-user cache location. Supply -CachePath to Install-LGPO.'
        }
        $CachePath = Join-Path $localAppData 'LocalGpoHardening/LGPO'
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
        current user's LocalAppData\LocalGpoHardening\LGPO directory.
    .OUTPUTS
        System.String. The absolute path of the validated LGPO.exe.
    #>
    [CmdletBinding()]
    param(
        [Alias('InstallerPath')]
        [string]$LGPOPath,

        [string]$CachePath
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
    $operatorExecutable = Join-Path (Split-Path -Parent $PSScriptRoot) 'LGPO.exe'
    $candidatePaths = @([IO.Path]::GetFullPath($operatorExecutable), $cacheExecutable)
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

    if ($WhatIfPreference) {
        $candidateSummary = if ($candidateErrors.Count -gt 0) { ' Invalid existing candidates: ' + ($candidateErrors -join '; ') } else { '' }
        throw "LGPO.exe is not available in the operator or cache locations, and WhatIf prevents downloading or installing it.$candidateSummary"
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
        return [IO.Path]::GetFullPath($cacheExecutable)
    } catch {
        $failure = $_.Exception.Message
        if ($candidateErrors.Count -gt 0) {
            $failure = "No usable local LGPO.exe was found. Local candidate validation: $($candidateErrors -join ' | '). Acquisition failed: $failure"
        }
        throw "Could not acquire LGPO.exe from Microsoft's Security Compliance Toolkit: $failure"
    } finally {
        Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $extractPath -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $publishPath -Force -ErrorAction SilentlyContinue
    }
}
