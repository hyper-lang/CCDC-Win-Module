#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateRange(60, 86400)]
    [int]$TimeoutSeconds = 1200,
    [string]$PowerShellPath,
    [string]$UpstreamModulePath,
    [string[]]$Suite
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$harnessModulePath = Join-Path $PSScriptRoot 'StandaloneHarness.psm1'
$allSuiteNames = @(
    'Loader.Tests.ps1',
    'Install-LGPO.Tests.ps1',
    'HostValidation.Tests.ps1',
    'RegistryPolicy.Tests.ps1',
    'ServicePolicy.Tests.ps1',
    'Runner.Tests.ps1',
    'RegistryPolicyRecovery.Tests.ps1',
    'FirewallRecovery.Tests.ps1',
    'Firewall.Rerun.Tests.ps1',
    'BackupPreparation.Tests.ps1',
    'Verification.Tests.ps1'
)

$suiteNames = $allSuiteNames
$sourceResult = $null
$timings = New-Object 'System.Collections.Generic.List[object]'
$harnessResult = $null
$upstreamRoot = $null
$upstreamFailure = $null
$runtimeFailure = $null
$harnessPassed = $false
$suitePassed = 0
$suiteFailed = 0
$suiteNotRun = 0
$failures = New-Object 'System.Collections.Generic.List[string]'

try {
    Import-Module -Name $harnessModulePath -Force -ErrorAction Stop
} catch {
    Write-Host "FAIL: could not load the standalone test harness: $($_.Exception.Message)"
    Write-Host "SUMMARY: source screen=not run; harness tests=not run; standalone suites=0 passed, $($suiteNames.Count) not run; result=FAIL (exit 1)."
    exit 1
}

try {
    $suiteNames = @(Select-StandaloneSuiteName -AllSuiteNames $allSuiteNames -Suite $Suite)
} catch {
    Write-Host "FAIL: $($_.Exception.Message)"
    Write-Host 'SUMMARY: nothing was run; invalid -Suite selection; result=FAIL (exit 1).'
    exit 1
}
if ($suiteNames.Count -ne $allSuiteNames.Count) {
    Write-Host "SUBSET: running $($suiteNames.Count) of $($allSuiteNames.Count) suites: $($suiteNames -join ', ')"
}

if ([string]::IsNullOrWhiteSpace($PowerShellPath)) {
    $runtimeCommand = Get-Command -Name pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $runtimeCommand) {
        $runtimeCommand = Get-Command -Name powershell -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    if ($null -eq $runtimeCommand) {
        $runtimeFailure = 'Neither pwsh nor powershell.exe is available to run the standalone suites.'
    } else {
        $PowerShellPath = $runtimeCommand.Source
    }
} elseif (-not (Test-Path -LiteralPath $PowerShellPath -PathType Leaf)) {
    $runtimeFailure = "The selected PowerShell executable was not found: $PowerShellPath"
} else {
    $PowerShellPath = [IO.Path]::GetFullPath($PowerShellPath)
}

try {
    $sourcePaths = @(Get-StandalonePowerShellSourcePaths -RepositoryRoot $repositoryRoot)
    $sourceResult = Test-StandalonePowerShellSources -Path $sourcePaths
    Write-Host "SCREEN: parsed $($sourceResult.FilesParsed) PowerShell sources with PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)); parser errors=$($sourceResult.ParserFailures.Count); PowerShell 7-only syntax findings=$($sourceResult.CompatibilityFindings.Count); Windows PowerShell 5.1 API findings=$($sourceResult.Api51Findings.Count)."
    foreach ($parserFailure in $sourceResult.ParserFailures) {
        $location = if ($parserFailure.Line -gt 0) { '{0}:{1}:{2}' -f $parserFailure.File, $parserFailure.Line, $parserFailure.Column } else { [string]$parserFailure.File }
        Write-Host "PARSER FAIL: ${location}: $($parserFailure.Message)"
    }
    foreach ($finding in $sourceResult.CompatibilityFindings) {
        Write-Host "COMPATIBILITY FAIL: $($finding.File):$($finding.Line): $($finding.Syntax): $($finding.Text)"
    }
    foreach ($apiFinding in $sourceResult.Api51Findings) {
        Write-Host "API 5.1 FAIL: $($apiFinding.File):$($apiFinding.Line): $($apiFinding.Rule): $($apiFinding.Text)"
    }
    if (-not $sourceResult.Passed) { $failures.Add('source screen failed (parser errors, PowerShell 7-only syntax, or Windows PowerShell 5.1 API hazards)') }
} catch {
    Write-Host "SCREEN FAIL: $($_.Exception.Message)"
    $failures.Add('source screen could not complete')
}

if ([string]::IsNullOrWhiteSpace($runtimeFailure)) {
    $harnessTestPath = Join-Path $PSScriptRoot 'Run-StandaloneSuites.Tests.ps1'
    Write-Host "RUN: Run-StandaloneSuites.Tests.ps1 (harness regression tests)"
    $harnessTimer = [System.Diagnostics.Stopwatch]::StartNew()
    $harnessResult = Invoke-StandaloneSuiteProcess -PowerShellPath $PowerShellPath -SuitePath $harnessTestPath `
        -TimeoutSeconds 300 -HarnessPowerShellPath $PowerShellPath
    $harnessTimer.Stop()
    $harnessElapsed = Format-StandaloneSuiteElapsed -Seconds $harnessTimer.Elapsed.TotalSeconds
    $harnessStatusText = if ($harnessResult.Status -eq 'Passed') { 'PASS' } else { 'FAIL' }
    $timings.Add([pscustomobject]@{ Name = 'Run-StandaloneSuites.Tests.ps1 (harness)'; Seconds = $harnessTimer.Elapsed.TotalSeconds; Status = $harnessStatusText })
    if ($harnessResult.Status -eq 'Passed') {
        $harnessPassed = $true
        Write-Host "PASS: harness regression tests ($harnessElapsed)"
    } else {
        Write-Host "FAIL: harness regression tests ($harnessElapsed; $($harnessResult.FailureKind); exit=$($harnessResult.ExitCode); timeout=$($harnessResult.TimedOut); cleanup=$($harnessResult.CleanupSucceeded))"
        if (-not [string]::IsNullOrWhiteSpace($harnessResult.Diagnostics)) { Write-Host $harnessResult.Diagnostics }
        $failures.Add('harness regression tests failed')
    }
} else {
    Write-Host "RUNTIME FAIL: $runtimeFailure"
    $failures.Add('suite runtime unavailable')
}

try {
    $upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repositoryRoot
    Write-Host "DEPENDENCY: upstream module resolved to $upstreamRoot"
} catch {
    $upstreamFailure = $_.Exception.Message
    Write-Host "DEPENDENCY FAIL: $upstreamFailure"
    $failures.Add('upstream dependency missing')
}

if ([string]::IsNullOrWhiteSpace($runtimeFailure) -and $null -ne $upstreamRoot) {
    foreach ($suiteName in $suiteNames) {
        $suitePath = Join-Path $PSScriptRoot $suiteName
        if (-not (Test-Path -LiteralPath $suitePath -PathType Leaf)) {
            $suiteFailed++
            $failures.Add("$suiteName is missing")
            Write-Host "FAIL: $suiteName (suite file missing)"
            continue
        }

        Write-Host "RUN: $suiteName (timeout ${TimeoutSeconds}s)"
        $suiteTimer = [System.Diagnostics.Stopwatch]::StartNew()
        $suiteResult = Invoke-StandaloneSuiteProcess -PowerShellPath $PowerShellPath -SuitePath $suitePath `
            -TimeoutSeconds $TimeoutSeconds -UpstreamModulePath $upstreamRoot
        $suiteTimer.Stop()
        $elapsedText = Format-StandaloneSuiteElapsed -Seconds $suiteTimer.Elapsed.TotalSeconds
        if ($suiteResult.Status -eq 'Passed') {
            $suitePassed++
            $timings.Add([pscustomobject]@{ Name = $suiteName; Seconds = $suiteTimer.Elapsed.TotalSeconds; Status = 'PASS' })
            Write-Host "PASS: $suiteName ($elapsedText)"
            continue
        }

        $suiteFailed++
        $timings.Add([pscustomobject]@{ Name = $suiteName; Seconds = $suiteTimer.Elapsed.TotalSeconds; Status = 'FAIL' })
        $failures.Add("$suiteName ($($suiteResult.FailureKind))")
        if ($suiteResult.TimedOut) {
            Write-Host "FAIL: $suiteName timed out after ${TimeoutSeconds}s ($elapsedText); process-tree cleanup=$($suiteResult.CleanupSucceeded)."
        } else {
            Write-Host "FAIL: $suiteName ($($suiteResult.FailureKind); exit=$($suiteResult.ExitCode); $elapsedText)."
        }
        if (-not [string]::IsNullOrWhiteSpace($suiteResult.Diagnostics)) { Write-Host $suiteResult.Diagnostics }
    }
} else {
    $suiteNotRun = $suiteNames.Count
    Write-Host "SUITES NOT RUN: $suiteNotRun standalone suites require a valid upstream dependency and PowerShell runtime."
}

$childRuntimeName = 'PowerShell at ' + $PowerShellPath
$nativeWindowsPowerShellStatus = 'NOT RUN'
if (-not [string]::IsNullOrWhiteSpace($PowerShellPath)) {
    $runtimeFileName = [IO.Path]::GetFileName($PowerShellPath)
    if ($env:OS -eq 'Windows_NT' -and $runtimeFileName -ieq 'powershell.exe') {
        $childRuntimeName = 'native Windows PowerShell 5.1 at ' + $PowerShellPath
        $nativeWindowsPowerShellStatus = 'RUN in child suite processes'
    } elseif ([IO.Path]::GetFileNameWithoutExtension($runtimeFileName) -ieq 'pwsh') {
        $childRuntimeName = 'pwsh (PowerShell 7 screening/runtime) at ' + $PowerShellPath
    }
}

$sourceSummary = 'not completed'
if ($null -ne $sourceResult) {
    $sourceSummary = "$($sourceResult.FilesParsed) parsed, $($sourceResult.ParserFailures.Count) parser errors, $($sourceResult.CompatibilityFindings.Count) PowerShell 7-only syntax findings"
}
$harnessSummary = if ($harnessPassed) { 'PASS' } elseif ($null -eq $harnessResult -and [string]::IsNullOrWhiteSpace($runtimeFailure)) { 'FAIL' } elseif ($null -eq $harnessResult) { 'NOT RUN' } else { 'FAIL' }

foreach ($timingLine in @(Format-StandaloneSuiteTimingTable -Timing $timings.ToArray())) { Write-Host $timingLine }

Write-Host "SUMMARY: source screen=$sourceSummary; harness tests=$harnessSummary; standalone suites=$suitePassed passed, $suiteFailed failed, $suiteNotRun not run; timeout per suite=${TimeoutSeconds}s."
Write-Host "EXECUTION: suite child runtime=$childRuntimeName; parser/syntax screen host=PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)); native Windows PowerShell 5.1=$nativeWindowsPowerShellStatus."

if ($failures.Count -gt 0 -or $suitePassed -ne $suiteNames.Count -or -not $harnessPassed -or $null -eq $sourceResult -or -not $sourceResult.Passed) {
    Write-Host "RESULT: FAIL (exit 1); failures=$($failures -join '; ')"
    exit 1
}

Write-Host "RESULT: PASS (exit 0); all source checks, harness tests, and $($suiteNames.Count) standalone suites completed."
exit 0
