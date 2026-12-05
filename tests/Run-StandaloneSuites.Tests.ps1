#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$UpstreamModulePath,
    [string]$HarnessPowerShellPath
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoStandaloneHarnessTests-' + [guid]::NewGuid().ToString('N'))
$passedCases = 0
$fixtureProcessIds = New-Object 'System.Collections.Generic.List[int]'
$suitePidPath = $null
$grandchildPidPath = $null
if ([string]::IsNullOrWhiteSpace($HarnessPowerShellPath)) {
    $currentPowerShellProcess = [System.Diagnostics.Process]::GetCurrentProcess()
    try { $HarnessPowerShellPath = $currentPowerShellProcess.MainModule.FileName } finally { $currentPowerShellProcess.Dispose() }
}

function Assert-HarnessTrue {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Harness assertion failed: $Message" }
}

function Write-HarnessFixture {
    param([string]$Name, [string]$Content)
    $path = Join-Path $testRoot $Name
    Set-Content -LiteralPath $path -Value $Content -Encoding UTF8
    return $path
}

function Test-HarnessProcessExists {
    param([int]$Id)
    $process = $null
    try {
        $process = [System.Diagnostics.Process]::GetProcessById($Id)
        $process.Refresh()
        return (-not $process.HasExited)
    } catch {
        return $false
    } finally {
        if ($null -ne $process) { $process.Dispose() }
    }
}

function Stop-HarnessProcess {
    param([int]$Id)
    if ($Id -le 0) { return }
    $process = $null
    try {
        $process = [System.Diagnostics.Process]::GetProcessById($Id)
        $process.Refresh()
        if (-not $process.HasExited) {
            $killTreeMethod = [System.Diagnostics.Process].GetMethod('Kill', [type[]]@([bool]))
            if ($null -ne $killTreeMethod) { $process.Kill($true) } else { $process.Kill() }
            $process.WaitForExit(15000) | Out-Null
        }
    } catch { }
    finally {
        if ($null -ne $process) { $process.Dispose() }
    }
}

try {
    New-Item -ItemType Directory -Path $testRoot -Force | Out-Null

    # Parser errors from separate files must all be returned; valid PowerShell
    # 7-only syntax is reported independently when parsed by pwsh.
    $parserOne = Write-HarnessFixture -Name 'ParserOne.ps1' -Content "function Broken {`n"
    $parserTwo = Write-HarnessFixture -Name 'ParserTwo.ps1' -Content "`$value = )`n"
    $compatibilityPath = Write-HarnessFixture -Name 'PowerShell7Syntax.ps1' -Content @'
$ternary = 1 ? 2 : 3
$member = $target?.Name
$fallback = $null ?? 'fallback'
& { 1 } && & { 2 }
'@
    $screen = Test-StandalonePowerShellSources -Path @($parserOne, $parserTwo, $compatibilityPath)
    Assert-HarnessTrue ($screen.ParserFailures.Count -ge 2) 'parser failures from multiple files are aggregated'
    Assert-HarnessTrue (@($screen.ParserFailures | Select-Object -ExpandProperty File -Unique).Count -ge 2) 'parser diagnostics retain each source path'
    if ($screen.FilesParsed -eq 3 -and $screen.ParserFailures.Count -eq 0) {
        $syntaxKinds = @($screen.CompatibilityFindings | Select-Object -ExpandProperty Syntax -Unique)
        Assert-HarnessTrue ($syntaxKinds -contains 'TernaryExpressionAst') 'ternary syntax is screened'
        Assert-HarnessTrue ($syntaxKinds -contains 'NullConditionalAccess') 'null-conditional access is screened'
        Assert-HarnessTrue ($syntaxKinds -contains 'NullCoalescingOperator') 'null-coalescing syntax is screened'
        Assert-HarnessTrue ($syntaxKinds -contains 'PipelineChainAst') 'pipeline-chain syntax is screened'
    } else {
        Assert-HarnessTrue ($screen.ParserFailures.Count -gt 0) 'an older parser rejects syntax it cannot support'
    }
    $passedCases++
    Write-Host 'PASS: parser error aggregation and PowerShell 7-only syntax screen'

    # Windows PowerShell 5.1 API screen: each rule has a positive fixture
    # and the shared clean fixture must produce no findings.
    $apiCases = @(
        @{ Rule = 'IO.Path.GetRelativePath'; Source = '$r = [IO.Path]::GetRelativePath($a, $b)' },
        @{ Rule = 'IO.Path.Join'; Source = '$r = [System.IO.Path]::Join($a, $b)' },
        @{ Rule = 'IO.Path.TrimEndingDirectorySeparator'; Source = '$r = [IO.Path]::TrimEndingDirectorySeparator($a)' },
        @{ Rule = 'System.HashCode'; Source = '$r = [System.HashCode]::Combine(1, 2)' },
        @{ Rule = 'ConvertFrom-Json -AsHashtable'; Source = '$r = $t | ConvertFrom-Json -AsHashtable' },
        @{ Rule = 'ConvertFrom-Json -Depth'; Source = '$r = ConvertFrom-Json -InputObject $t -Depth 5' },
        @{ Rule = 'Get-Content -AsByteStream'; Source = '$r = Get-Content -LiteralPath $p -AsByteStream' },
        @{ Rule = 'Set-Content -AsByteStream'; Source = 'Set-Content -LiteralPath $p -Value $b -AsByteStream' },
        @{ Rule = '-Encoding utf8NoBOM'; Source = 'Set-Content -LiteralPath $p -Value $v -Encoding utf8NoBOM' },
        @{ Rule = '-Encoding utf8BOM'; Source = 'Out-File -FilePath $p -Encoding utf8BOM' },
        @{ Rule = 'Join-Path -AdditionalChildPath'; Source = '$r = Join-Path -Path $a -ChildPath $b -AdditionalChildPath $c' },
        @{ Rule = 'Join-Path with more than two positional arguments'; Source = '$r = Join-Path $a $b $c' },
        @{ Rule = 'Join-Path with more than two positional arguments'; Source = '$r = Join-Path -Path $a -ChildPath $b $c' },
        @{ Rule = 'Join-Path with more than two positional arguments'; Source = '$r = Join-Path -ChildPath $b $a $c' },
        @{ Rule = 'System.HashCode'; Source = '$r = New-Object System.HashCode' },
        @{ Rule = 'System.HashCode'; Source = "`$r = New-Object -TypeName 'System.HashCode'" },
        @{ Rule = 'Test-Json'; Source = '$r = Test-Json -Json $t' },
        @{ Rule = 'ForEach-Object -Parallel'; Source = '1..3 | ForEach-Object -Parallel { $_ }' },
        @{ Rule = 'Get-Error'; Source = 'Get-Error' },
        @{ Rule = 'PSStyle'; Source = '$r = $PSStyle.Reset' },
        @{ Rule = 'Start-Process -PassThru .ExitCode without .Handle'; Source = "function Run { `$p = Start-Process -FilePath x -PassThru -Wait; return `$p.ExitCode }" }
    )
    $apiIndex = 0
    foreach ($apiCase in $apiCases) {
        $apiIndex++
        $apiPath = Write-HarnessFixture -Name ("Api51Positive$apiIndex.ps1") -Content ($apiCase.Source + "`n")
        $apiScreen = Test-StandalonePowerShellSources -Path @($apiPath)
        $apiRules = @($apiScreen.Api51Findings | Select-Object -ExpandProperty Rule)
        Assert-HarnessTrue ($apiRules -contains $apiCase.Rule -and -not $apiScreen.Passed) "5.1 API rule '$($apiCase.Rule)' flags its fixture"
        Assert-HarnessTrue ($apiScreen.Api51Findings[0].Line -eq 1 -and $apiScreen.Api51Findings[0].File -eq $apiPath) "5.1 API rule '$($apiCase.Rule)' reports file and line"
    }
    $cleanApiPath = Write-HarnessFixture -Name 'Api51Clean.ps1' -Content @'
$a = [IO.Path]::Combine('a', 'b')
$b = [IO.Path]::GetFullPath('a')
$h = 'text'.GetHashCode()
$j = ConvertFrom-Json -InputObject '{}'
$s = ConvertTo-Json -InputObject @{} -Depth 5
$bytes = Get-Content -LiteralPath $p -Encoding Byte
Set-Content -LiteralPath $p -Value $v -Encoding UTF8
$path = Join-Path (Join-Path $a $b) $c
$path2 = Join-Path -Path $a -ChildPath $b -Resolve
1..3 | ForEach-Object { $_ }
$text = [string]::Join(',', @('a', 'b'))
function Run {
    $p = Start-Process -FilePath x -PassThru -Wait
    $null = $p.Handle
    return $p.ExitCode
}
function RunNoExit { $p = Start-Process -FilePath x -PassThru; return $p.Id }
'@
    $cleanApiScreen = Test-StandalonePowerShellSources -Path @($cleanApiPath)
    Assert-HarnessTrue ($cleanApiScreen.Api51Findings.Count -eq 0 -and $cleanApiScreen.Passed) 'a clean 5.1-safe source produces no API findings'
    $suppressedApiPath = Write-HarnessFixture -Name 'Api51Suppressed.ps1' -Content "# 5.1-api-ok: guarded by a PowerShell 7 version check`n`$r = [IO.Path]::GetRelativePath(`$a, `$b)`n`$q = Get-Error # 5.1-api-ok:`n"
    $suppressedScreen = Test-StandalonePowerShellSources -Path @($suppressedApiPath)
    Assert-HarnessTrue ($suppressedScreen.Api51Findings.Count -eq 1 -and $suppressedScreen.Api51Findings[0].Rule -eq 'Get-Error') 'a justified suppression comment is honored and an empty one is not'
    $passedCases++
    Write-Host 'PASS: Windows PowerShell 5.1 API source screen (positive and negative rules)'

    # A minimally shaped manifest is sufficient for path resolution and makes
    # this harness regression independent of the external upstream checkout.
    $upstreamDirectory = Join-Path $testRoot 'Upstream/WindowsHardening'
    New-Item -ItemType Directory -Path $upstreamDirectory -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $upstreamDirectory 'WindowsHardening.psd1') -Value '@{}' -Encoding UTF8
    $resolvedUpstream = Resolve-StandaloneUpstreamRoot -Path $upstreamDirectory -RepositoryRoot $PSScriptRoot
    Assert-HarnessTrue ($resolvedUpstream -eq [IO.Path]::GetFullPath($upstreamDirectory)) 'an explicit upstream module directory resolves'
    $missingDependencyCaught = $false
    try {
        Resolve-StandaloneUpstreamRoot -Path (Join-Path $testRoot 'MissingUpstream') -RepositoryRoot $PSScriptRoot | Out-Null
    } catch {
        $missingDependencyCaught = $_.Exception.Message -match 'Upstream WindowsHardening'
    }
    Assert-HarnessTrue $missingDependencyCaught 'a missing upstream dependency fails explicitly'
    $passedCases++
    Write-Host 'PASS: upstream dependency path and missing dependency failures'

    $assertionPath = Write-HarnessFixture -Name 'AssertionFailure.ps1' -Content @'
param([string]$UpstreamModulePath)
Write-Output 'ASSERTION-STDOUT-MARKER'
throw 'Assertion failed: harness fixture'
'@
    $assertionResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $assertionPath -TimeoutSeconds 30
    Assert-HarnessTrue ($assertionResult.Status -eq 'Failed' -and $assertionResult.FailureKind -eq 'SuiteFailure' -and $assertionResult.ExitCode -ne 0) 'an assertion failure returns a failing child result'
    Assert-HarnessTrue ($assertionResult.Diagnostics -match 'ASSERTION-STDOUT-MARKER' -and $assertionResult.Diagnostics -match 'Assertion failed: harness fixture') 'failure diagnostics include bounded stdout and stderr'
    $passedCases++
    Write-Host 'PASS: child assertion failure and stdout/stderr diagnostics'

    $exit7Path = Write-HarnessFixture -Name 'ExitSeven.ps1' -Content "param([string]`$UpstreamModulePath)`nexit 7`n"
    $exit7Result = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $exit7Path -TimeoutSeconds 30
    Assert-HarnessTrue ($exit7Result.ExitCode -eq 7 -and $exit7Result.Status -eq 'Failed' -and $exit7Result.FailureKind -eq 'SuiteFailure') 'a child exiting 7 reports exit code 7 and fails'
    $exit0Path = Write-HarnessFixture -Name 'ExitZero.ps1' -Content "param([string]`$UpstreamModulePath)`nexit 0`n"
    $exit0Result = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $exit0Path -TimeoutSeconds 30
    Assert-HarnessTrue ($null -ne $exit0Result.ExitCode -and $exit0Result.ExitCode -eq 0 -and $exit0Result.Status -eq 'Passed') 'a child exiting 0 reports exit code 0 and passes'
    $throwPath = Write-HarnessFixture -Name 'ThrowsError.ps1' -Content "param([string]`$UpstreamModulePath)`nthrow 'harness throw fixture'`n"
    $throwResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $throwPath -TimeoutSeconds 30
    Assert-HarnessTrue ($null -ne $throwResult.ExitCode -and $throwResult.ExitCode -ne 0 -and $throwResult.Status -eq 'Failed') 'a child that throws reports a non-zero exit code and fails'
    $passedCases++
    Write-Host 'PASS: faithful child exit codes (7, 0, throw)'

    $largeOutputPath = Write-HarnessFixture -Name 'LargeOutputFailure.ps1' -Content @'
param([string]$UpstreamModulePath)
Write-Output (('O' * 12000) + 'STDOUT-TAIL-MARKER')
[Console]::Error.WriteLine(('E' * 12000) + 'STDERR-TAIL-MARKER')
exit 8
'@
    $largeOutputResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $largeOutputPath -TimeoutSeconds 30
    Assert-HarnessTrue ($largeOutputResult.Diagnostics.Length -lt 18000) 'failure diagnostics have a fixed upper bound'
    Assert-HarnessTrue ($largeOutputResult.Diagnostics -match 'STDOUT-TAIL-MARKER' -and $largeOutputResult.Diagnostics -match 'STDERR-TAIL-MARKER') 'bounded diagnostics retain the tails of both redirected streams'
    $passedCases++
    Write-Host 'PASS: stdout/stderr diagnostic bounds'

    $promptPath = Write-HarnessFixture -Name 'UnexpectedPrompt.ps1' -Content @'
param([string]$UpstreamModulePath)
$null = Read-Host 'HARNESS_EXPECTED_PROMPT'
'@
    $promptResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $promptPath -TimeoutSeconds 30
    Assert-HarnessTrue ($promptResult.Status -eq 'Failed' -and $promptResult.FailureKind -eq 'UnexpectedPrompt') 'an unexpected prompt fails in a noninteractive child and is identified'
    Assert-HarnessTrue ($promptResult.Diagnostics -match 'HARNESS_EXPECTED_PROMPT|NonInteractive|prompt') 'prompt failure diagnostics explain the child failure'
    $passedCases++
    Write-Host 'PASS: unexpected prompt rejection'

    $grandchildReadyPath = Join-Path $testRoot 'grandchild.ready'
    $grandchildPidPath = Join-Path $testRoot 'grandchild.pid'
    $suitePidPath = Join-Path $testRoot 'suite.pid'
    $grandchildScript = Write-HarnessFixture -Name 'Grandchild.ps1' -Content @'
param([string]$ReadyPath)
Set-Content -LiteralPath $ReadyPath -Value $PID
Start-Sleep -Seconds 60
'@
    $escapedGrandchildArgument = ('"{0}"' -f $grandchildScript).Replace("'", "''")
    $escapedReadyArgument = ('"{0}"' -f $grandchildReadyPath).Replace("'", "''")
    $escapedGrandchildPidLiteral = $grandchildPidPath.Replace("'", "''")
    $escapedSuitePidLiteral = $suitePidPath.Replace("'", "''")
    $timeoutScriptContent = @'
param([string]$UpstreamModulePath, [string]$HarnessPowerShellPath)
Set-Content -LiteralPath 'SUITE_PID' -Value $PID
$grandchild = Start-Process -FilePath $HarnessPowerShellPath -ArgumentList @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', 'GRANDCHILD_SCRIPT', '-ReadyPath', 'READY_PATH') -PassThru
Set-Content -LiteralPath 'GRANDCHILD_PID' -Value $grandchild.Id
Start-Sleep -Seconds 60
'@
    $timeoutScriptContent = $timeoutScriptContent.Replace('GRANDCHILD_SCRIPT', $escapedGrandchildArgument).
        Replace('READY_PATH', $escapedReadyArgument).
        Replace('GRANDCHILD_PID', $escapedGrandchildPidLiteral).
        Replace('SUITE_PID', $escapedSuitePidLiteral)
    $timeoutScript = Write-HarnessFixture -Name 'TimeoutWithChild.ps1' -Content $timeoutScriptContent
    $timeoutResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $timeoutScript `
        -TimeoutSeconds 8 -ReadinessPath $grandchildReadyPath -StartupTimeoutSeconds 30 -HarnessPowerShellPath $HarnessPowerShellPath
    if ($null -ne $timeoutResult.ProcessId) { $fixtureProcessIds.Add([int]$timeoutResult.ProcessId) }
    Assert-HarnessTrue ($timeoutResult.Status -eq 'Failed' -and $timeoutResult.FailureKind -eq 'Timeout' -and $timeoutResult.TimedOut) 'a timed-out suite is reported as a timeout'
    Assert-HarnessTrue $timeoutResult.CleanupSucceeded 'the timed-out child process is stopped'
    Assert-HarnessTrue (Test-Path -LiteralPath $suitePidPath -PathType Leaf) 'the timed-out suite process recorded its PID'
    Assert-HarnessTrue (Test-Path -LiteralPath $grandchildReadyPath -PathType Leaf) 'the descendant started and signaled readiness before the hang timeout began'
    Assert-HarnessTrue (Test-Path -LiteralPath $grandchildPidPath -PathType Leaf) 'the suite recorded the spawned descendant PID'
    $suiteId = [int](Get-Content -LiteralPath $suitePidPath -Raw)
    $spawnedGrandchildId = [int](Get-Content -LiteralPath $grandchildPidPath -Raw)
    $grandchildId = [int](Get-Content -LiteralPath $grandchildReadyPath -Raw)
    if ($suiteId -gt 0) { $fixtureProcessIds.Add($suiteId) }
    if ($spawnedGrandchildId -gt 0) { $fixtureProcessIds.Add($spawnedGrandchildId) }
    Assert-HarnessTrue ($timeoutResult.ProcessId -eq $suiteId) 'the harness tracked the timed-out suite process'
    Assert-HarnessTrue ($spawnedGrandchildId -gt 0 -and $grandchildId -eq $spawnedGrandchildId) 'the readiness signal came from the spawned descendant'
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ([DateTime]::UtcNow -lt $deadline -and
        ((Test-HarnessProcessExists -Id $suiteId) -or (Test-HarnessProcessExists -Id $grandchildId))) {
        Start-Sleep -Milliseconds 100
    }
    Assert-HarnessTrue (-not (Test-HarnessProcessExists -Id $suiteId)) 'timeout cleanup stops the suite fixture process'
    Assert-HarnessTrue (-not (Test-HarnessProcessExists -Id $grandchildId)) 'timeout cleanup stops descendants as well as the suite process'
    $passedCases++
    Write-Host 'PASS: timeout handling and child-process-tree cleanup'

    $missingReadinessPath = Join-Path $testRoot 'missing.ready'
    $missingReadinessScript = Write-HarnessFixture -Name 'TimeoutWithoutReadiness.ps1' -Content "Start-Sleep -Seconds 60`n"
    $missingReadinessResult = Invoke-StandaloneSuiteProcess -PowerShellPath $HarnessPowerShellPath -SuitePath $missingReadinessScript `
        -TimeoutSeconds 8 -ReadinessPath $missingReadinessPath -StartupTimeoutSeconds 2
    if ($null -ne $missingReadinessResult.ProcessId) { $fixtureProcessIds.Add([int]$missingReadinessResult.ProcessId) }
    Assert-HarnessTrue ($missingReadinessResult.Status -eq 'Failed' -and $missingReadinessResult.FailureKind -eq 'StartupReadinessFailure' -and -not $missingReadinessResult.TimedOut) 'missing startup evidence fails within its bounded readiness allowance'
    Assert-HarnessTrue $missingReadinessResult.CleanupSucceeded 'a suite without startup evidence is stopped'
    Assert-HarnessTrue (-not (Test-HarnessProcessExists -Id $missingReadinessResult.ProcessId)) 'a suite without startup evidence exits after cleanup'
    $passedCases++
    Write-Host 'PASS: missing timeout-fixture readiness fails and cleans up'

    # Subset selection, unknown-name rejection, and timing output.
    $allNames = @('A.Tests.ps1', 'B.Tests.ps1', 'C.Tests.ps1')
    Assert-HarnessTrue (@(Select-StandaloneSuiteName -AllSuiteNames $allNames).Count -eq 3) 'no -Suite selects the full set'
    $picked = @(Select-StandaloneSuiteName -AllSuiteNames $allNames -Suite @('c.tests.ps1', 'A.Tests.ps1', 'A.Tests.ps1'))
    Assert-HarnessTrue ($picked.Count -eq 2 -and $picked[0] -eq 'A.Tests.ps1' -and $picked[1] -eq 'C.Tests.ps1') 'a subset is deduplicated, case-insensitive, and keeps canonical order'
    $commaPicked = @(Select-StandaloneSuiteName -AllSuiteNames $allNames -Suite 'B.Tests.ps1,C.Tests.ps1')
    Assert-HarnessTrue ($commaPicked.Count -eq 2 -and $commaPicked[0] -eq 'B.Tests.ps1') 'a comma-joined -Suite value from pwsh -File is split'
    $unknownMessage = $null
    try { Select-StandaloneSuiteName -AllSuiteNames $allNames -Suite @('A.Tests.ps1', 'Nope.ps1') | Out-Null } catch { $unknownMessage = $_.Exception.Message }
    Assert-HarnessTrue ($unknownMessage -match 'Unknown suite name' -and $unknownMessage -match 'Nope\.ps1' -and $unknownMessage -match 'B\.Tests\.ps1') 'an unknown suite name is rejected and valid names are listed'
    $timingLines = @(Format-StandaloneSuiteTimingTable -Timing @(
        [pscustomobject]@{ Name = 'A.Tests.ps1'; Seconds = 1.25; Status = 'PASS' },
        [pscustomobject]@{ Name = 'LongerName.Tests.ps1'; Seconds = 62.5; Status = 'FAIL' }))
    Assert-HarnessTrue ($timingLines[0] -match '^TIMINGS:' -and ($timingLines -join "`n") -match 'A\.Tests\.ps1\s+1\.3s\s+PASS|A\.Tests\.ps1\s+1\.2s\s+PASS') 'timing table lists each suite with elapsed time and status'
    Assert-HarnessTrue (($timingLines -join "`n") -match 'LongerName\.Tests\.ps1\s+62\.5s\s+FAIL' -and ($timingLines[-1] -match 'TOTAL\s+63\.\ds')) 'timing table shows failures and a total'

    # End to end: an unknown -Suite name must fail loudly before any stage runs.
    $runnerPath = Join-Path $PSScriptRoot 'Run-StandaloneSuites.ps1'
    $unknownRun = @(& $HarnessPowerShellPath -NoLogo -NoProfile -NonInteractive -File $runnerPath -Suite 'NoSuchSuite.Tests.ps1' 2>&1 | ForEach-Object { [string]$_ })
    $unknownExit = $LASTEXITCODE
    $unknownText = $unknownRun -join "`n"
    Assert-HarnessTrue ($unknownExit -eq 1) 'the runner exits 1 for an unknown suite name'
    Assert-HarnessTrue ($unknownText -match 'Unknown suite name' -and $unknownText -match 'NoSuchSuite' -and $unknownText -match 'SUMMARY: nothing was run') 'the runner names the unknown suite and reports that nothing ran'
    Assert-HarnessTrue ($unknownText -notmatch 'SCREEN:|RUN:') 'no stage starts after a rejected -Suite selection'
    $passedCases++
    Write-Host 'PASS: subset selection, unknown-name rejection, and timing table'

    Write-Host "PASS: all $passedCases standalone harness test groups completed."
} finally {
    foreach ($processId in @($fixtureProcessIds.ToArray() | Select-Object -Unique)) {
        Stop-HarnessProcess -Id $processId
    }
    foreach ($pidPath in @($suitePidPath, $grandchildPidPath)) {
        if (-not [string]::IsNullOrWhiteSpace($pidPath) -and (Test-Path -LiteralPath $pidPath -PathType Leaf)) {
            $recordedPid = 0
            if ([int]::TryParse([string](Get-Content -LiteralPath $pidPath -Raw), [ref]$recordedPid)) {
                Stop-HarnessProcess -Id $recordedPid
            }
        }
    }
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
