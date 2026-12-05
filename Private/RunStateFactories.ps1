#Requires -Version 5.1

function Get-LocalGpoRunStateFactoryBootstrap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$UpstreamModulePath
    )

    $modulePath = [IO.Path]::GetFullPath($UpstreamModulePath)
    if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
        throw "Unsupported upstream run-state dependency contract: WindowsHardening module file was not found: $modulePath"
    }

    $tokens = $null
    $parseErrors = $null
    $moduleAst = [System.Management.Automation.Language.Parser]::ParseFile($modulePath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        throw "Unsupported upstream run-state dependency contract: could not parse '$modulePath': $($parseErrors[0].Message)"
    }

    $requiredNames = @('New-HardeningContext', 'New-HardeningRunState', 'Resolve-HardeningState')
    $topLevelFunctions = @($moduleAst.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst]
    })
    $factoryAsts = @{}
    foreach ($name in $requiredNames) {
        $matches = @($topLevelFunctions | Where-Object { $_.Name -eq $name })
        if ($matches.Count -ne 1) {
            throw "Unsupported upstream run-state dependency contract in '$modulePath': expected one top-level '$name' definition, found $($matches.Count)."
        }
        $factoryAsts[$name] = $matches[0]
    }

    # These small factories must remain independent of the upstream module
    # loader. In particular, they may not acquire OS information, read other
    # upstream script variables, or invoke additional upstream helpers.
    $expectedContract = @{
        'New-HardeningContext' = @{
            Parameters = @()
            Commands = @('Add-Member')
            ScriptVariables = @('ImportOsInfo')
        }
        'New-HardeningRunState' = @{
            Parameters = @()
            Commands = @('New-HardeningContext')
            ScriptVariables = @('DataPath')
        }
        'Resolve-HardeningState' = @{
            Parameters = @('State')
            Commands = @('New-HardeningRunState')
            ScriptVariables = @()
        }
    }

    foreach ($name in $requiredNames) {
        $factoryAst = $factoryAsts[$name]
        $parameters = @()
        if ($factoryAst.Body.ParamBlock) {
            $parameters = @($factoryAst.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        }
        $commands = @($factoryAst.Body.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst]
        }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
        $scriptVariables = @($factoryAst.Body.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.VariableExpressionAst]
        }, $true) | ForEach-Object {
            $path = $_.VariablePath.UserPath
            if ($path -match '^(script|global|local|private|using):(.+)$') {
                if ($Matches[1] -eq 'script') { $Matches[2] } else { $path }
            }
        } | Where-Object { $_ } | Sort-Object -Unique)

        $expected = $expectedContract[$name]
        $parametersMatch = (($parameters | Sort-Object -Unique) -join '|') -eq (($expected.Parameters | Sort-Object -Unique) -join '|') -and $parameters.Count -eq $expected.Parameters.Count
        $commandsMatch = (($commands | Sort-Object -Unique) -join '|') -eq (($expected.Commands | Sort-Object -Unique) -join '|')
        $variablesMatch = (($scriptVariables | Sort-Object -Unique) -join '|') -eq (($expected.ScriptVariables | Sort-Object -Unique) -join '|')
        if (-not ($parametersMatch -and $commandsMatch -and $variablesMatch)) {
            throw "Unsupported upstream run-state dependency contract in '$modulePath': '$name' has unsupported parameters, helper calls, or scoped variables."
        }
    }

    $source = @($requiredNames | ForEach-Object { $factoryAsts[$_].Extent.Text }) -join "`n`n"
    return [pscustomobject]@{
        ModulePath = $modulePath
        FunctionNames = $requiredNames
        Source = $source
    }
}

function Assert-LocalGpoRunStateFactoryOutput {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$State,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedDataPath
    )

    $requiredStateProperties = @(
        'RunId', 'StartedAt', 'Context', 'DataPath', 'Results', 'LogEvents',
        'OperationResults', 'LogFile', 'Log', 'NextStepLabel', 'SyncRoot'
    )
    $missingStateProperties = @($requiredStateProperties | Where-Object { $null -eq $State.PSObject.Properties[$_] })
    if ($missingStateProperties.Count -gt 0) {
        throw "Unsupported upstream run-state dependency contract: New-HardeningRunState is missing fields: $($missingStateProperties -join ', ')."
    }

    $requiredContextProperties = @('OS', 'LogPath', 'CurrentUser', 'Ports', 'Initialized')
    if ($null -eq $State.Context) {
        throw 'Unsupported upstream run-state dependency contract: New-HardeningRunState returned a null Context.'
    }
    if ($State.Context -is [System.Collections.IDictionary]) {
        $missingContextProperties = @($requiredContextProperties | Where-Object { -not $State.Context.Contains($_) })
    } else {
        $missingContextProperties = @($requiredContextProperties | Where-Object { $null -eq $State.Context.PSObject.Properties[$_] })
    }
    if ($missingContextProperties.Count -gt 0) {
        throw "Unsupported upstream run-state dependency contract: New-HardeningContext is missing fields: $($missingContextProperties -join ', ')."
    }

    $actualDataPath = [IO.Path]::GetFullPath([string]$State.DataPath)
    $expectedPath = [IO.Path]::GetFullPath($ExpectedDataPath)
    if (-not [string]::Equals($actualDataPath, $expectedPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Unsupported upstream run-state dependency contract: run state DataPath '$actualDataPath' is not package-owned ('$expectedPath')."
    }
}
