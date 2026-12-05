#Requires -Version 5.1

Set-StrictMode -Version 2.0

function Resolve-StandaloneUpstreamRoot {
    [CmdletBinding()]
    param(
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$RepositoryRoot
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $Path = [string]$env:LOCAL_GPO_HARDENING_UPSTREAM
    }
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $Path = Join-Path (Split-Path -Parent $RepositoryRoot) 'transfer/CCDC-Win-Module/WindowsHardening'
    }

    try {
        $resolvedPath = [IO.Path]::GetFullPath($Path)
    } catch {
        throw "Upstream module path is invalid: '$Path'. Use -UpstreamModulePath or LOCAL_GPO_HARDENING_UPSTREAM."
    }

    if (-not (Test-Path -LiteralPath $resolvedPath)) {
        throw "Upstream WindowsHardening module was not found at '$resolvedPath'. Use -UpstreamModulePath or LOCAL_GPO_HARDENING_UPSTREAM."
    }

    $item = Get-Item -LiteralPath $resolvedPath -ErrorAction Stop
    if (-not $item.PSIsContainer) {
        if ($item.Name -notin @('WindowsHardening.psd1', 'WindowsHardening.psm1')) {
            throw "Upstream module path must be a WindowsHardening folder, WindowsHardening.psd1, or WindowsHardening.psm1: '$resolvedPath'."
        }
        $resolvedPath = $item.DirectoryName
    } elseif (-not (Test-Path -LiteralPath (Join-Path $resolvedPath 'WindowsHardening.psd1') -PathType Leaf)) {
        $nestedModule = Join-Path $resolvedPath 'WindowsHardening'
        if (Test-Path -LiteralPath (Join-Path $nestedModule 'WindowsHardening.psd1') -PathType Leaf) {
            $resolvedPath = $nestedModule
        } else {
            throw "Upstream WindowsHardening.psd1 was not found in '$resolvedPath'. Use the module folder or its parent CCDC-Win-Module folder."
        }
    }

    if (-not (Test-Path -LiteralPath (Join-Path $resolvedPath 'WindowsHardening.psd1') -PathType Leaf)) {
        throw "Upstream WindowsHardening.psd1 was not found in '$resolvedPath'."
    }

    return [IO.Path]::GetFullPath($resolvedPath)
}

function Get-StandalonePowerShellSourcePaths {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepositoryRoot
    )

    $paths = New-Object 'System.Collections.Generic.List[string]'
    foreach ($fileName in @('LocalGpoHardening.psm1', 'LocalGpoHardening.psd1', 'Import-LocalGpoHardening.ps1')) {
        $path = Join-Path $RepositoryRoot $fileName
        if (Test-Path -LiteralPath $path -PathType Leaf) { $paths.Add([IO.Path]::GetFullPath($path)) }
    }

    foreach ($directoryName in @('Private', 'tests')) {
        $directoryPath = Join-Path $RepositoryRoot $directoryName
        if (-not (Test-Path -LiteralPath $directoryPath -PathType Container)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $directoryPath -File -Recurse -ErrorAction SilentlyContinue)) {
            if ($file.Extension -notin @('.ps1', '.psm1', '.psd1')) { continue }
            if ($file.Name -like '*.bak') { continue }
            $paths.Add([IO.Path]::GetFullPath($file.FullName))
        }
    }

    return @($paths.ToArray() | Sort-Object -Unique)
}

function Get-StandaloneCommandParameterValue {
    param($Command, [int]$Index)
    $element = $Command.CommandElements[$Index]
    if ($null -ne $element.Argument) { return $element.Argument }
    if ($Index + 1 -lt $Command.CommandElements.Count -and $Command.CommandElements[$Index + 1] -isnot [System.Management.Automation.Language.CommandParameterAst]) {
        return $Command.CommandElements[$Index + 1]
    }
    return $null
}

function Test-StandaloneParameterName {
    param([string]$Name, [string]$Full, [int]$MinimumLength = 1)
    return ($Name.Length -ge $MinimumLength -and $Full.StartsWith($Name, [StringComparison]::OrdinalIgnoreCase))
}

function Get-StandaloneWindowsPowerShell51ApiFindings {
    <#
    Screens a parsed AST for APIs and parameters that do not exist in Windows
    PowerShell 5.1. A finding is suppressed only by a comment on the same line
    or the line above of the form: # 5.1-api-ok: <justification>
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SourcePath,
        [Parameter(Mandatory = $true)]
        $Ast,
        $Tokens
    )

    $findings = New-Object 'System.Collections.Generic.List[object]'
    $suppressedLines = @{}
    foreach ($token in @($Tokens)) {
        if ([string]$token.Kind -eq 'Comment' -and [string]$token.Text -match '5\.1-api-ok:\s*\S') {
            $suppressedLines[[int]$token.Extent.StartLineNumber] = $true
        }
    }
    $add = {
        param($Node, [string]$Rule)
        $line = [int]$Node.Extent.StartLineNumber
        if ($suppressedLines.ContainsKey($line) -or $suppressedLines.ContainsKey($line - 1)) { return }
        $findings.Add([pscustomobject]@{ File = $SourcePath; Line = $line; Rule = $Rule; Text = [string]$Node.Extent.Text })
    }

    $pathMembers = @('GetRelativePath', 'Join', 'TrimEndingDirectorySeparator')
    foreach ($node in @($Ast.FindAll({ param($candidate) $true }, $true))) {
        if ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Static -and
            $node.Expression -is [System.Management.Automation.Language.TypeExpressionAst] -and
            [string]$node.Expression.TypeName.FullName -match '^(System\.)?IO\.Path$' -and
            $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
            $pathMembers -contains [string]$node.Member.Value) {
            & $add $node ('IO.Path.' + [string]$node.Member.Value)
            continue
        }
        if ($node -is [System.Management.Automation.Language.TypeExpressionAst] -and [string]$node.TypeName.FullName -match '^(System\.)?HashCode$') {
            & $add $node 'System.HashCode'
            continue
        }
        if ($node -is [System.Management.Automation.Language.CommandAst] -and [string]$node.GetCommandName() -ieq 'New-Object' -and
            [string]$node.Extent.Text -match "(?i)['""\s(]+(System\.)?HashCode\b") {
            & $add $node 'System.HashCode'
            continue
        }
        if ($node -is [System.Management.Automation.Language.VariableExpressionAst] -and [string]$node.VariablePath.UserPath -ieq 'PSStyle') {
            & $add $node 'PSStyle'
            continue
        }
        if ($node -isnot [System.Management.Automation.Language.CommandAst]) { continue }

        $commandName = [string]$node.GetCommandName()
        if ([string]::IsNullOrWhiteSpace($commandName)) { continue }
        $elements = $node.CommandElements
        switch -Regex ($commandName) {
            '^(Test-Json|Get-Error)$' { & $add $node $commandName }
            '^(ConvertFrom-Json)$' {
                for ($i = 1; $i -lt $elements.Count; $i++) {
                    if ($elements[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
                    $name = [string]$elements[$i].ParameterName
                    if (Test-StandaloneParameterName -Name $name -Full 'AsHashtable' -MinimumLength 2) { & $add $node 'ConvertFrom-Json -AsHashtable' }
                    elseif (Test-StandaloneParameterName -Name $name -Full 'Depth' -MinimumLength 1) { & $add $node 'ConvertFrom-Json -Depth' }
                }
            }
            '^(ForEach-Object|foreach|%)$' {
                for ($i = 1; $i -lt $elements.Count; $i++) {
                    if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
                        (Test-StandaloneParameterName -Name ([string]$elements[$i].ParameterName) -Full 'Parallel' -MinimumLength 3)) {
                        & $add $node 'ForEach-Object -Parallel'
                    }
                }
            }
            '^(Join-Path|Join-Path)$' {
                $positional = 0
                $namedSlots = 0
                for ($i = 1; $i -lt $elements.Count; $i++) {
                    $element = $elements[$i]
                    if ($element -is [System.Management.Automation.Language.CommandParameterAst]) {
                        $name = [string]$element.ParameterName
                        if ((Test-StandaloneParameterName -Name $name -Full 'Path' -MinimumLength 1) -or (Test-StandaloneParameterName -Name $name -Full 'ChildPath' -MinimumLength 1)) { $namedSlots++ }
                        if (Test-StandaloneParameterName -Name $name -Full 'AdditionalChildPath' -MinimumLength 1) { & $add $node 'Join-Path -AdditionalChildPath'; continue }
                        if ($null -eq $element.Argument -and -not (Test-StandaloneParameterName -Name $name -Full 'Resolve' -MinimumLength 3)) { $i++ }
                        continue
                    }
                    $positional++
                }
                if (($positional + $namedSlots) -gt 2) { & $add $node 'Join-Path with more than two positional arguments' }
            }
        }
        if ($commandName -match '^(Get-Content|Set-Content|Add-Content|gc|sc)$') {
            for ($i = 1; $i -lt $elements.Count; $i++) {
                if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
                    (Test-StandaloneParameterName -Name ([string]$elements[$i].ParameterName) -Full 'AsByteStream' -MinimumLength 2)) {
                    & $add $node ($commandName + ' -AsByteStream')
                }
            }
        }
        for ($i = 1; $i -lt $elements.Count; $i++) {
            if ($elements[$i] -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
            if (-not (Test-StandaloneParameterName -Name ([string]$elements[$i].ParameterName) -Full 'Encoding' -MinimumLength 2)) { continue }
            $value = Get-StandaloneCommandParameterValue -Command $node -Index $i
            if ($value -is [System.Management.Automation.Language.StringConstantExpressionAst] -and [string]$value.Value -match '^utf8(NoBOM|BOM)$') {
                & $add $node ('-Encoding ' + [string]$value.Value)
            }
        }
        if ($commandName -match '^(Start-Process|saps|start)$') {
            $passThru = $false
            foreach ($element in $elements) {
                if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and
                    (Test-StandaloneParameterName -Name ([string]$element.ParameterName) -Full 'PassThru' -MinimumLength 2)) { $passThru = $true }
            }
            if ($passThru) {
                $scope = $node.Parent
                while ($null -ne $scope -and $scope -isnot [System.Management.Automation.Language.FunctionDefinitionAst] -and $null -ne $scope.Parent) { $scope = $scope.Parent }
                $members = @($scope.FindAll({ param($c) $c -is [System.Management.Automation.Language.MemberExpressionAst] -and $c.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))
                $usesExitCode = @($members | Where-Object { [string]$_.Member.Value -eq 'ExitCode' }).Count -gt 0
                $touchesHandle = @($members | Where-Object { [string]$_.Member.Value -eq 'Handle' }).Count -gt 0
                if ($usesExitCode -and -not $touchesHandle) { & $add $node 'Start-Process -PassThru .ExitCode without .Handle' }
            }
        }
    }
    return @($findings.ToArray())
}

function Test-StandalonePowerShellSources {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Path
    )

    $parserFailures = New-Object 'System.Collections.Generic.List[object]'
    $compatibilityFindings = New-Object 'System.Collections.Generic.List[object]'
    $apiFindings = New-Object 'System.Collections.Generic.List[object]'
    $parsedCount = 0

    foreach ($sourcePath in $Path) {
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            $parserFailures.Add([pscustomobject]@{
                File = $sourcePath
                Line = 0
                Column = 0
                Message = 'Source file is missing.'
            })
            continue
        }

        $tokens = $null
        $parseErrors = $null
        try {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$tokens, [ref]$parseErrors)
            $parsedCount++
        } catch {
            $parserFailures.Add([pscustomobject]@{
                File = $sourcePath
                Line = 0
                Column = 0
                Message = "Parser threw: $($_.Exception.Message)"
            })
            continue
        }

        foreach ($parseError in @($parseErrors)) {
            $parserFailures.Add([pscustomobject]@{
                File = $sourcePath
                Line = [int]$parseError.Extent.StartLineNumber
                Column = [int]$parseError.Extent.StartColumnNumber
                Message = [string]$parseError.Message
            })
        }

        foreach ($apiFinding in @(Get-StandaloneWindowsPowerShell51ApiFindings -SourcePath $sourcePath -Ast $ast -Tokens $tokens)) { $apiFindings.Add($apiFinding) }

        foreach ($node in @($ast.FindAll({ param($candidate) $true }, $true))) {
            $nodeType = $node.GetType().Name
            if ($nodeType -in @('TernaryExpressionAst', 'PipelineChainAst')) {
                $compatibilityFindings.Add([pscustomobject]@{
                    File = $sourcePath
                    Line = [int]$node.Extent.StartLineNumber
                    Syntax = $nodeType
                    Text = [string]$node.Extent.Text
                })
                continue
            }

            if ($nodeType -eq 'VariableExpressionAst' -and [string]$node.VariablePath.UserPath -match '\?$' -and
                $null -ne $node.Parent -and $node.Parent.GetType().Name -in @('MemberExpressionAst', 'IndexExpressionAst')) {
                $compatibilityFindings.Add([pscustomobject]@{
                    File = $sourcePath
                    Line = [int]$node.Parent.Extent.StartLineNumber
                    Syntax = 'NullConditionalAccess'
                    Text = [string]$node.Parent.Extent.Text
                })
            }
        }

        foreach ($token in @($tokens)) {
            $tokenKind = [string]$token.Kind
            if ($tokenKind -in @('QuestionQuestion', 'QuestionQuestionEquals')) {
                $compatibilityFindings.Add([pscustomobject]@{
                    File = $sourcePath
                    Line = [int]$token.Extent.StartLineNumber
                    Syntax = if ($tokenKind -eq 'QuestionQuestionEquals') { 'NullCoalescingAssignment' } else { 'NullCoalescingOperator' }
                    Text = [string]$token.Text
                })
            }
        }
    }

    return [pscustomobject]@{
        FilesParsed = $parsedCount
        ParserFailures = @($parserFailures.ToArray())
        CompatibilityFindings = @($compatibilityFindings.ToArray())
        Api51Findings = @($apiFindings.ToArray())
        Passed = ($parserFailures.Count -eq 0 -and $compatibilityFindings.Count -eq 0 -and $apiFindings.Count -eq 0)
    }
}

function Read-StandaloneDiagnosticTail {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [ValidateRange(256, 65536)]
        [int]$MaximumBytes = 8192
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $stream = $null
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $length = [long]$stream.Length
        $offset = [Math]::Max([long]0, $length - $MaximumBytes)
        if ($offset -gt 0) { $stream.Seek($offset, [IO.SeekOrigin]::Begin) | Out-Null }
        $count = [int][Math]::Min([long]$MaximumBytes, $length - $offset)
        if ($count -le 0) { return '' }
        $bytes = New-Object byte[] $count
        $read = $stream.Read($bytes, 0, $count)
        $encoding = New-Object System.Text.UTF8Encoding($false, $false)
        $value = $encoding.GetString($bytes, 0, $read).TrimStart([char]0xFEFF)
        if ($offset -gt 0) { return "[showing final $MaximumBytes bytes]`n$value" }
        return $value
    } catch {
        return "[could not read diagnostic output: $($_.Exception.Message)]"
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Stop-StandaloneProcessTree {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Diagnostics.Process]$Process
    )

    try {
        $killTreeMethod = [System.Diagnostics.Process].GetMethod('Kill', [type[]]@([bool]))
        if ($null -ne $killTreeMethod) {
            $Process.Kill($true)
        } elseif ($env:OS -eq 'Windows_NT') {
            & taskkill.exe /PID $Process.Id /T /F 2>$null | Out-Null
        } else {
            $Process.Kill()
        }
    } catch {
        try { $Process.Kill() } catch { }
    }

    try { return [bool]$Process.WaitForExit(15000) } catch { return $false }
}

function Invoke-StandaloneSuiteProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PowerShellPath,
        [Parameter(Mandatory = $true)]
        [string]$SuitePath,
        [ValidateRange(1, 86400)]
        [int]$TimeoutSeconds = 1800,
        [string]$ReadinessPath,
        [ValidateRange(1, 300)]
        [int]$StartupTimeoutSeconds = 30,
        [string]$UpstreamModulePath,
        [string]$HarnessPowerShellPath
    )

    if (-not [string]::IsNullOrWhiteSpace($ReadinessPath) -and (Test-Path -LiteralPath $ReadinessPath)) {
        throw "Readiness path already exists: '$ReadinessPath'. Use a unique path for each suite process."
    }

    $stdoutPath = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoSuite-' + [guid]::NewGuid().ToString('N') + '.stdout.log')
    $stderrPath = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoSuite-' + [guid]::NewGuid().ToString('N') + '.stderr.log')
    $arguments = New-Object 'System.Collections.Generic.List[string]'
    foreach ($fixedArgument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File')) { $arguments.Add($fixedArgument) }
    $arguments.Add(('"{0}"' -f $SuitePath))
    if ($PSBoundParameters.ContainsKey('UpstreamModulePath') -and -not [string]::IsNullOrWhiteSpace($UpstreamModulePath)) {
        $arguments.Add('-UpstreamModulePath')
        $arguments.Add(('"{0}"' -f $UpstreamModulePath))
    }
    if (-not [string]::IsNullOrWhiteSpace($HarnessPowerShellPath)) {
        $arguments.Add('-HarnessPowerShellPath')
        $arguments.Add(('"{0}"' -f $HarnessPowerShellPath))
    }

    $process = $null
    $timedOut = $false
    $cleanupSucceeded = $true
    $exitCode = $null
    $processId = $null
    $startFailure = $null
    $readinessFailure = $null
    $missingExitCode = $false
    try {
        $process = Start-Process -FilePath $PowerShellPath -ArgumentList @($arguments.ToArray()) -PassThru `
            -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -ErrorAction Stop
        # Windows PowerShell 5.1 (.NET Framework) returns a $null ExitCode unless the
        # process handle was opened before the process exited; cache it immediately.
        $null = $process.Handle
        $processId = [int]$process.Id

        if (-not [string]::IsNullOrWhiteSpace($ReadinessPath)) {
            $readinessDeadline = [DateTime]::UtcNow.AddSeconds($StartupTimeoutSeconds)
            $readinessObserved = $false
            while ([DateTime]::UtcNow -lt $readinessDeadline) {
                if (Test-Path -LiteralPath $ReadinessPath -PathType Leaf) {
                    $readinessObserved = $true
                    break
                }
                if ($process.HasExited) { break }
                Start-Sleep -Milliseconds 100
            }

            if (-not $readinessObserved) {
                if ($process.HasExited) {
                    $readinessFailure = "Suite process exited before creating readiness file '$ReadinessPath'."
                } else {
                    $readinessFailure = "Suite process did not create readiness file '$ReadinessPath' within $StartupTimeoutSeconds seconds."
                }
                $cleanupSucceeded = Stop-StandaloneProcessTree -Process $process
            }
        }

        if ([string]::IsNullOrWhiteSpace($readinessFailure) -and -not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $timedOut = $true
            $cleanupSucceeded = Stop-StandaloneProcessTree -Process $process
        }
        if (-not $timedOut -and [string]::IsNullOrWhiteSpace($readinessFailure) -and $process.HasExited) {
            # Flush redirected output before reading the exit code.
            $process.WaitForExit()
            if ($null -eq $process.ExitCode) {
                $missingExitCode = $true
            } else {
                $exitCode = [int]$process.ExitCode
            }
        }
    } catch {
        $startFailure = $_.Exception.Message
        if ($null -ne $process) {
            $cleanupSucceeded = Stop-StandaloneProcessTree -Process $process
        }
    }

    $stdout = Read-StandaloneDiagnosticTail -Path $stdoutPath
    $stderr = Read-StandaloneDiagnosticTail -Path $stderrPath
    $diagnostics = New-Object 'System.Collections.Generic.List[string]'
    if (-not [string]::IsNullOrWhiteSpace($startFailure)) { $diagnostics.Add("PROCESS START ERROR: $startFailure") }
    if (-not [string]::IsNullOrWhiteSpace($readinessFailure)) { $diagnostics.Add("STARTUP READINESS ERROR: $readinessFailure") }
    if ($missingExitCode) { $diagnostics.Add('HARNESS ERROR: the suite process exited but its exit code was not available.') }
    if (-not [string]::IsNullOrWhiteSpace($stdout)) { $diagnostics.Add("STDOUT:`n$stdout") }
    if (-not [string]::IsNullOrWhiteSpace($stderr)) { $diagnostics.Add("STDERR:`n$stderr") }
    $diagnosticText = $diagnostics -join "`n"

    $status = 'Passed'
    $failureKind = $null
    if (-not [string]::IsNullOrWhiteSpace($readinessFailure)) {
        $status = 'Failed'
        $failureKind = 'StartupReadinessFailure'
    } elseif ($timedOut) {
        $status = 'Failed'
        $failureKind = 'Timeout'
    } elseif (-not [string]::IsNullOrWhiteSpace($startFailure)) {
        $status = 'Failed'
        $failureKind = 'ProcessStartFailure'
    } elseif ($diagnosticText -match '(?i)(PowerShell is in NonInteractive mode|Read-Host|prompt functionality is not available|cannot prompt|host does not support prompting|prompting is not supported)') {
        $status = 'Failed'
        $failureKind = 'UnexpectedPrompt'
    } elseif ($missingExitCode) {
        $status = 'Failed'
        $failureKind = 'MissingExitCode'
    } elseif ($exitCode -ne 0) {
        $status = 'Failed'
        if ($diagnosticText -match '(?i)upstream WindowsHardening(?:\.psd1)? (?:module )?(?:was not found|is missing)|Upstream WindowsHardening\.psd1 was not found') {
            $failureKind = 'MissingDependency'
        } else {
            $failureKind = 'SuiteFailure'
        }
    }

    if ($null -ne $process) { $process.Dispose() }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue

    return [pscustomobject]@{
        Status = $status
        FailureKind = $failureKind
        ExitCode = $exitCode
        ProcessId = $processId
        TimedOut = $timedOut
        CleanupSucceeded = $cleanupSucceeded
        Diagnostics = $diagnosticText
    }
}

function Select-StandaloneSuiteName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$AllSuiteNames,
        [string[]]$Suite
    )
    if ($null -eq $Suite -or @($Suite).Count -eq 0) { return @($AllSuiteNames) }
    # pwsh -File passes 'a,b' as one string, so split on commas as well.
    $requested = @($Suite | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $unknown = @($requested | Where-Object { $name = $_; -not (@($AllSuiteNames | Where-Object { $_ -ieq $name }).Count -gt 0) } | Select-Object -Unique)
    if ($unknown.Count -gt 0 -or $requested.Count -eq 0) {
        throw "Unknown suite name(s): $($unknown -join ', '). Valid suites: $($AllSuiteNames -join ', ')"
    }
    # Keep canonical order and spelling; each suite runs once.
    return @($AllSuiteNames | Where-Object { $name = $_; @($requested | Where-Object { $_ -ieq $name }).Count -gt 0 })
}

function Format-StandaloneSuiteElapsed {
    [CmdletBinding()]
    param([Parameter(Mandatory)][double]$Seconds)
    return ('{0:N1}s' -f $Seconds)
}

function Format-StandaloneSuiteTimingTable {
    [CmdletBinding()]
    param([object[]]$Timing)
    $rows = @($Timing)
    if ($rows.Count -eq 0) { return @('TIMINGS: no suites were timed.') }
    $width = ($rows | ForEach-Object { ([string]$_.Name).Length } | Measure-Object -Maximum).Maximum
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('TIMINGS: per-suite elapsed time')
    $total = 0.0
    foreach ($row in $rows) {
        $total += [double]$row.Seconds
        $lines.Add(('  {0}  {1,9}  {2}' -f ([string]$row.Name).PadRight($width), (Format-StandaloneSuiteElapsed -Seconds $row.Seconds), $row.Status))
    }
    $lines.Add(('  {0}  {1,9}' -f 'TOTAL'.PadRight($width), (Format-StandaloneSuiteElapsed -Seconds $total)))
    return $lines.ToArray()
}

Export-ModuleMember -Function Resolve-StandaloneUpstreamRoot, Get-StandalonePowerShellSourcePaths,
    Test-StandalonePowerShellSources, Read-StandaloneDiagnosticTail, Stop-StandaloneProcessTree,
    Invoke-StandaloneSuiteProcess,
    Select-StandaloneSuiteName, Format-StandaloneSuiteElapsed, Format-StandaloneSuiteTimingTable
