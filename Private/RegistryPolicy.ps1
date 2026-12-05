#Requires -Version 5.1

function ConvertTo-LocalGpoMachineRegistryPath {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    $normalized = $Path.Trim()
    $normalized = $normalized -replace '^(?i:HKEY_LOCAL_MACHINE):?\\', ''
    $normalized = $normalized -replace '^(?i:HKLM):?\\', ''
    if ([string]::IsNullOrWhiteSpace($normalized) -or $normalized.StartsWith('\') -or
        $normalized -match '[\r\n;\x00]' -or $normalized -match '^(?i:HKEY_CURRENT_USER|HKCU)(:)?\\') {
        throw "Invalid machine registry policy path: '$Path'."
    }
    return $normalized.TrimEnd('\')
}

function ConvertTo-LocalGpoPolicyPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('DWord', 'REG_DWORD', 'String', 'REG_SZ')][string]$Type,
        [Parameter(Mandatory = $true)]$Value
    )

    if ($Type -in @('DWord', 'REG_DWORD')) {
        try { $integerValue = [uint64]$Value }
        catch { throw "DWORD policy values must be unsigned 32-bit integers: '$Value'." }
        if ($integerValue -gt [uint32]::MaxValue) { throw "DWORD policy values must be unsigned 32-bit integers: '$Value'." }
        return [pscustomobject]@{ Type = 'DWord'; Value = [uint32]$integerValue; Text = ('DWORD:0x{0:X8}' -f [uint32]$integerValue) }
    }
    if ($Value -isnot [string]) { throw 'REG_SZ policy values must be strings.' }
    if ($Value -match '[\r\n\x00]') { throw 'REG_SZ policy values cannot contain line breaks or NUL characters.' }
    return [pscustomobject]@{ Type = 'String'; Value = [string]$Value; Text = ('SZ:' + [string]$Value) }
}

function New-LocalGpoMachineRegistryPolicyText {
    [CmdletBinding(DefaultParameterSetName = 'Set')]
    param(
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
        [Parameter(Mandatory = $true, ParameterSetName = 'Set')][ValidateSet('DWord', 'REG_DWORD', 'String', 'REG_SZ')][string]$Type,
        [Parameter(Mandatory = $true, ParameterSetName = 'Set')][AllowNull()]$Value,
        [Parameter(Mandatory = $true, ParameterSetName = 'Clear')][switch]$Clear
    )
    if ($ValueName -match '[\r\n\x00]' -or $ValueName -match '^[ \t]+$') { throw 'Registry policy value names cannot contain line breaks or be whitespace only.' }
    $path = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
    $data = if ($PSCmdlet.ParameterSetName -eq 'Clear') { 'CLEAR' } else { (ConvertTo-LocalGpoPolicyPayload -Type $Type -Value $Value).Text }
    return [string]::Join([Environment]::NewLine, @('Computer', $path, $ValueName, $data)) + [Environment]::NewLine
}

function ConvertFrom-LocalGpoMachineRegistryPolicyText {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    if ($Text.Length -gt 0 -and $Text[0] -eq [char]0xFEFF) { $Text = $Text.Substring(1) }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($line in [regex]::Split($Text, "\r?\n")) {
        if ($line -match '^\s*;' -or [string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^\s*(?i:Computer|User)\s*$' -or $line -match '^\s*(?i:PARSING|Source file:|PARSING COMPLETED)') { continue }
        $lines.Add(([string]$line).TrimEnd([char]13))
    }
    if (($lines.Count % 3) -ne 0) { throw 'LGPO machine Registry.pol text is malformed: expected key, value name, and data records.' }
    $definitions = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    for ($index = 0; $index -lt $lines.Count; $index += 3) {
        $path = ConvertTo-LocalGpoMachineRegistryPath -Path $lines[$index]
        $name = [string]$lines[$index + 1]
        $data = [string]$lines[$index + 2]
        if ($name -match '[\r\n\x00]' -or [string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace($data)) {
            throw "LGPO machine Registry.pol text has an invalid definition for '$path'."
        }
        $type = $null
        $value = $null
        if ($data -match '^(?i:DWORD):(?<Value>.+)$') {
            $rawValue = $Matches.Value.Trim()
            try {
                if ($rawValue -match '^0[xX]([0-9a-fA-F]{1,8})$') { $value = [uint32]([Convert]::ToUInt64($Matches[1], 16)) }
                elseif ($rawValue -match '^\d+$') {
                    $number = [uint64]$rawValue
                    if ($number -gt [uint32]::MaxValue) { throw 'overflow' }
                    $value = [uint32]$number
                } else { throw 'invalid' }
            } catch { throw "LGPO machine Registry.pol text has an invalid DWORD for '$path\$name': '$rawValue'." }
            $type = 'DWord'
        } elseif ($data -match '^(?i:SZ):(?<Value>.*)$') {
            $type = 'String'; $value = [string]$Matches.Value
        } elseif ($data -match '^(?i:(DELETE|DELETEALLVALUES|DELETEKEYS|CREATEKEY|CLEAR))$') {
            $type = $data.ToUpperInvariant()
        } elseif ($data -match '^(?<Type>[A-Za-z0-9_]+):(?<Value>.*)$') {
            $type = [string]$Matches.Type.ToUpperInvariant(); $value = [string]$Matches.Value
        } else { throw "LGPO machine Registry.pol text has an unsupported data record for '$path\$name': '$data'." }
        $identity = ('{0}|{1}' -f $path.ToUpperInvariant(), $name.ToUpperInvariant())
        if ($seen.ContainsKey($identity)) { throw "LGPO machine Registry.pol text contains duplicate definitions for '$path\$name'." }
        $seen[$identity] = $true
        $definitions.Add([pscustomobject]@{ Path = $path; Name = $name; Present = $true; Type = $type; Value = $value; Status = 'Captured' })
    }
    return $definitions.ToArray()
}

function Get-LocalGpoMachineRegistryPolicyDefinition {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
        [string]$RegistryPolicyPath,
        [string]$LGPOPath
    )
    $normalizedPath = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
    if ([string]::IsNullOrWhiteSpace($RegistryPolicyPath)) {
        if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; a machine Registry.pol path must be supplied.' }
        $RegistryPolicyPath = Join-Path $env:windir 'System32/GroupPolicy/Machine/Registry.pol'
    }
    if (-not (Test-Path -LiteralPath $RegistryPolicyPath -PathType Leaf)) {
        return [pscustomobject]@{ Path = $normalizedPath; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' }
    }
    $resolvedLGPO = Install-LGPO -LGPOPath $LGPOPath
    $parsed = Invoke-LGPONativeCommand -ExecutablePath $resolvedLGPO -ArgumentList @('/parse', '/q', '/m', $RegistryPolicyPath)
    if ($parsed.ExitCode -ne 0) { throw "LGPO could not parse machine Registry.pol '$RegistryPolicyPath' (exit code $($parsed.ExitCode)): $($parsed.Output)" }
    $definitions = @(ConvertFrom-LocalGpoMachineRegistryPolicyText -Text $parsed.Output)
    $matches = @($definitions | Where-Object {
        [string]::Equals([string]$_.Path, $normalizedPath, [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals([string]$_.Name, $ValueName, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($matches.Count -gt 1) { throw "Machine Registry.pol contains duplicate definitions for '$normalizedPath\$ValueName'." }
    if ($matches.Count -eq 0) { return [pscustomobject]@{ Path = $normalizedPath; Name = $ValueName; Present = $false; Type = $null; Value = $null; Status = 'Absent' } }
    return $matches[0]
}

function Get-LocalGpoExecutionPolicyObservation {
    [CmdletBinding()]
    param()

    # Read each precedence scope explicitly. LocalMachine is also returned as
    # its own field because it is the setting this operation owns; the
    # effective policy is a separate no-argument observation.
    $scopeNames = @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser', 'LocalMachine')
    $scopeValues = [ordered]@{}
    foreach ($scopeName in $scopeNames) {
        $scopeValue = Get-ExecutionPolicy -Scope $scopeName -ErrorAction Stop
        if ($null -eq $scopeValue -or [string]::IsNullOrWhiteSpace([string]$scopeValue)) {
            throw "PowerShell returned no execution policy for scope '$scopeName'."
        }
        $scopeValues[$scopeName] = [string]$scopeValue
    }

    $effectivePolicy = Get-ExecutionPolicy -ErrorAction Stop
    if ($null -eq $effectivePolicy -or [string]::IsNullOrWhiteSpace([string]$effectivePolicy)) {
        throw 'PowerShell returned no effective execution policy.'
    }

    $controllingScope = $null
    foreach ($scopeName in @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser')) {
        if (-not [string]::Equals([string]$scopeValues[$scopeName], 'Undefined', [StringComparison]::OrdinalIgnoreCase)) {
            if ([string]::Equals([string]$scopeValues[$scopeName], [string]$effectivePolicy, [StringComparison]::OrdinalIgnoreCase)) {
                $controllingScope = $scopeName
            }
            break
        }
    }

    return [pscustomobject]@{
        LocalMachineScope = [string]$scopeValues['LocalMachine']
        HigherPrecedenceScopes = [pscustomobject][ordered]@{
            MachinePolicy = [string]$scopeValues['MachinePolicy']
            UserPolicy = [string]$scopeValues['UserPolicy']
            Process = [string]$scopeValues['Process']
            CurrentUser = [string]$scopeValues['CurrentUser']
        }
        EffectivePolicy = [string]$effectivePolicy
        ControllingScope = $controllingScope
        ControllingPolicy = if ($null -eq $controllingScope) { $null } else { [string]$scopeValues[$controllingScope] }
    }
}

function Get-LocalGpoRegistryPolicyStageEntryIds {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][ValidateSet('SMB', 'WDigest', 'RDP', 'WinRM', 'ExecutionPolicy')][string]$Stage)
    switch ($Stage) {
        'SMB' { return @('SMB.SMB1', 'SMB.SMB2', 'SMB.EnableSecuritySignature', 'SMB.RequireSecuritySignature') }
        'WDigest' { return @('WDigest.UseLogonCredential') }
        'RDP' { return @('RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication') }
        'WinRM' { return @('WinRM.Policy.AllowAutoConfig') }
        'ExecutionPolicy' { return @('PowerShell.ExecutionPolicy') }
    }
}

function Assert-LocalGpoRegistryPolicyStageEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('SMB', 'WDigest', 'RDP', 'WinRM', 'ExecutionPolicy')][string]$Stage,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName
    )
    $operationByStage = @{ SMB = 'Mitigate EternalBlue'; WDigest = 'Patch Mimikatz'; RDP = 'Remove Remote Management'; WinRM = 'Remove Remote Management'; ExecutionPolicy = 'Set Execution Policy' }
    if ($OperationName -ne $operationByStage[$Stage] -or $EntryId -notin (Get-LocalGpoRegistryPolicyStageEntryIds -Stage $Stage)) {
        throw "Registry policy entry '$EntryId' is not permitted in the '$Stage' stage."
    }
    $expectedStep = @{ SMB = 6; WDigest = 8; RDP = 9; WinRM = 9; ExecutionPolicy = 13 }[$Stage]
    for ($index = $script:LocalGpoOperationIntentStack.Count - 1; $index -ge 0; $index--) {
        $activeIntent = $script:LocalGpoOperationIntentStack[$index]
        if ([string]$activeIntent.OperationName -ne $OperationName) { continue }
        $activeLabel = [string]$activeIntent.StepLabel
        if (-not [string]::IsNullOrWhiteSpace($activeLabel) -and
            $activeLabel -notmatch ("(?i)(?:Step|Full Run)\s+" + $expectedStep + '/13')) {
            throw "Registry policy stage '$Stage' is not permitted at operation label '$activeLabel'."
        }
        break
    }
    $catalog = @(Get-LocalGpoOperationMutationDefinitions -OperationName $OperationName | Where-Object EntryId -eq $EntryId)
    if ($catalog.Count -ne 1 -or $catalog[0].Type -ne 'MachineRegistryPolValue' -or $catalog[0].Store -ne 'Machine\Registry.pol') {
        throw "Registry policy entry '$EntryId' is not a machine Registry.pol entry in the ownership catalog."
    }
    $targetPath = ConvertTo-LocalGpoMachineRegistryPath -Path $RegistryPath
    $identity = [string]$catalog[0].Identity -replace '^(?i:MachineRegistryPol):', ''
    $lastSeparator = $identity.LastIndexOf('\')
    if ($lastSeparator -lt 1 -or $lastSeparator -eq ($identity.Length - 1)) {
        throw "Registry policy catalog identity for '$EntryId' is malformed."
    }
    $identityName = $identity.Substring($lastSeparator + 1)
    $identityPath = ConvertTo-LocalGpoMachineRegistryPath -Path ($identity.Substring(0, $lastSeparator))
    if (-not [string]::Equals($targetPath, $identityPath, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals($ValueName, $identityName, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Registry policy target '$targetPath\$ValueName' does not match catalog entry '$EntryId'."
    }
    return $catalog[0]
}

function Get-LocalGpoMachinePolicyVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$GPTPath)
    if (-not (Test-Path -LiteralPath $GPTPath -PathType Leaf)) { return $null }
    $matches = [regex]::Matches([IO.File]::ReadAllText($GPTPath), '(?im)^\s*Version\s*=\s*(\d+)\s*$')
    if ($matches.Count -ne 1) { throw "Local Group Policy version file '$GPTPath' must contain exactly one numeric Version value." }
    try { $version = [uint64]$matches[0].Groups[1].Value }
    catch { throw "Local Group Policy version in '$GPTPath' is invalid." }
    if ($version -gt [uint32]::MaxValue) { throw "Local Group Policy version in '$GPTPath' exceeds the 32-bit range." }
    return [uint32]$version
}

function Test-LocalGpoMachineRegistryPolicyDefinitionEqual {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Left, [Parameter(Mandatory = $true)]$Right)

    if ([bool]$Left.Present -ne [bool]$Right.Present) { return $false }
    if (-not [bool]$Left.Present) { return $true }
    if (-not [string]::Equals([string]$Left.Type, [string]$Right.Type, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ([string]$Left.Type -ieq 'DWord') { return ([uint32]$Left.Value -eq [uint32]$Right.Value) }
    return [string]::Equals([string]$Left.Value, [string]$Right.Value, [StringComparison]::Ordinal)
}

function Get-LocalGpoIniTextEncoding {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)

    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254) { return New-Object System.Text.UnicodeEncoding($false, $true) }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255) { return New-Object System.Text.UnicodeEncoding($true, $true) }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) { return New-Object System.Text.UTF8Encoding($true) }
    return [Text.Encoding]::Default
}

function Update-LocalGpoMachinePolicyVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$GPTPath, [AllowNull()][object]$PriorVersion)
    $exists = Test-Path -LiteralPath $GPTPath -PathType Leaf
    $content = if ($exists) { [IO.File]::ReadAllText($GPTPath) } else { '[General]' + [Environment]::NewLine + 'Version=0' + [Environment]::NewLine }
    $matches = [regex]::Matches($content, '(?im)^\s*Version\s*=\s*(\d+)\s*$')
    if ($matches.Count -gt 1) { throw "Local Group Policy version file '$GPTPath' contains multiple Version values." }
    $current = [uint32]0
    if ($matches.Count -eq 1) {
        try { $wideCurrent = [uint64]$matches[0].Groups[1].Value; if ($wideCurrent -gt [uint32]::MaxValue) { throw 'overflow' }; $current = [uint32]$wideCurrent }
        catch { throw "Local Group Policy version in '$GPTPath' is invalid or out of range." }
    }
    $machine = [uint32]($current -band 0xFFFF)
    if ($null -eq $PriorVersion -and $exists -and $current -ne 0) { return $current }
    if ($null -ne $PriorVersion -and $machine -ne [uint32](([uint32]$PriorVersion) -band 0xFFFF)) { return $current }
    $nextMachine = [uint32](($machine + 1) -band 0xFFFF)
    $next = [uint32](($current -band 0xFFFF0000) -bor $nextMachine)
    if ($matches.Count -eq 1) {
        $content = $content.Substring(0, $matches[0].Index) + ('Version=' + $next) + $content.Substring($matches[0].Index + $matches[0].Length)
    } else {
        if ($content.Length -gt 0 -and -not $content.EndsWith([Environment]::NewLine)) { $content += [Environment]::NewLine }
        if ($content -notmatch '(?im)^\s*\[General\]\s*$') { $content += '[General]' + [Environment]::NewLine }
        $content += 'Version=' + $next + [Environment]::NewLine
    }
    $directory = Split-Path -Parent $GPTPath
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null }
    $temporary = Join-Path $directory ('.gpt.ini.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $encoding = if ($exists) { Get-LocalGpoIniTextEncoding -Path $GPTPath } else { New-Object System.Text.UTF8Encoding($false) }
        [IO.File]::WriteAllText($temporary, $content, $encoding)
        if ($exists) {
            $backup = Join-Path $directory ('.gpt.ini.' + [guid]::NewGuid().ToString('N') + '.bak')
            try { [IO.File]::Replace($temporary, $GPTPath, $backup) }
            finally { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue }
        } else { Move-Item -LiteralPath $temporary -Destination $GPTPath -ErrorAction Stop }
    } finally { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }
    return $next
}

function Invoke-LocalGpoBoundedPolicyRefresh {
    [CmdletBinding()]
    param([ValidateRange(1, 600)][int]$TimeoutSeconds = 60)
    if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; Group Policy refresh cannot run.' }
    $executable = Join-Path $env:windir 'System32/gpupdate.exe'
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw "Group Policy refresh executable was not found: $executable" }
    $process = New-Object System.Diagnostics.Process
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $executable
    $info.Arguments = '/target:computer /force'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw 'Could not start gpupdate.exe.' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            $stopped = $false
            try { $stopped = $process.WaitForExit(5000) } catch { }
            $stopDetail = if ($stopped) { 'The refresh process was stopped.' } else { 'The refresh process did not exit during the 5 second cleanup window.' }
            throw "Group Policy refresh exceeded the $TimeoutSeconds second timeout. $stopDetail"
        }
        $process.WaitForExit()
        $stdout = [string]$stdoutTask.Result
        $stderr = [string]$stderrTask.Result
        if ($process.ExitCode -ne 0) { throw "Group Policy refresh failed with exit code $($process.ExitCode). Output: $stdout $stderr" }
        return [pscustomobject]@{ ExitCode = [int]$process.ExitCode; Output = ($stdout + [Environment]::NewLine + $stderr).Trim() }
    } finally { $process.Dispose() }
}

function Invoke-LocalGpoMachineRegistryPolicyImport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
        [ValidateSet('DWord', 'REG_DWORD', 'String', 'REG_SZ')][string]$Type,
        [AllowNull()]$Value,
        [switch]$Clear,
        [string]$LGPOPath,
        [hashtable]$Progress,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )
    if ($null -eq $Progress) { $Progress = @{} }
    $Progress.ImportStatus = 'Started'
    $Progress.ImportExitCode = $null
    $Progress.RefreshStatus = 'NotStarted'
    $Progress.RefreshExitCode = $null
    $textArgs = @{ RegistryPath = $RegistryPath; ValueName = $ValueName }
    if ($Clear) { $text = New-LocalGpoMachineRegistryPolicyText @textArgs -Clear }
    else {
        if ([string]::IsNullOrWhiteSpace($Type)) { throw 'A registry policy import requires Type unless -Clear is used.' }
        $text = New-LocalGpoMachineRegistryPolicyText @textArgs -Type $Type -Value $Value
    }
    $resolvedLGPO = Install-LGPO -LGPOPath $LGPOPath
    if ([string]::IsNullOrWhiteSpace($env:windir)) { throw 'The Windows directory is unavailable; machine local policy cannot be imported.' }
    $temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('LocalGpoHardening-' + [guid]::NewGuid().ToString('N'))
    $textPath = Join-Path $temporaryRoot 'selected-registry-policy.txt'
    $gptPath = Join-Path $env:windir 'System32/GroupPolicy/gpt.ini'
    $priorVersion = Get-LocalGpoMachinePolicyVersion -GPTPath $gptPath
    try {
        New-Item -ItemType Directory -Path $temporaryRoot -Force -ErrorAction Stop | Out-Null
        [IO.File]::WriteAllText($textPath, $text, (New-Object System.Text.UnicodeEncoding($false, $true)))
        $priorDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $RegistryPath -ValueName $ValueName -LGPOPath $resolvedLGPO
        $import = Invoke-LGPONativeCommand -ExecutablePath $resolvedLGPO -ArgumentList @('/t', $textPath)
        $Progress.ImportExitCode = [int]$import.ExitCode
        if ($import.ExitCode -ne 0) {
            $Progress.ImportStatus = 'Failed'
            $failure = "LGPO registry policy import failed with exit code $($import.ExitCode): $($import.Output)"
            try {
                $partialDefinition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $RegistryPath -ValueName $ValueName -LGPOPath $resolvedLGPO
                if (-not (Test-LocalGpoMachineRegistryPolicyDefinitionEqual -Left $priorDefinition -Right $partialDefinition)) {
                    $null = Update-LocalGpoMachinePolicyVersion -GPTPath $gptPath -PriorVersion $priorVersion
                }
            } catch {
                $failure += " Partial import inspection failed: $($_.Exception.Message)"
            }
            throw $failure
        }
        $Progress.ImportStatus = 'Succeeded'
        $null = Update-LocalGpoMachinePolicyVersion -GPTPath $gptPath -PriorVersion $priorVersion
        $Progress.RefreshStatus = 'Started'
        try {
            $refresh = Invoke-LocalGpoBoundedPolicyRefresh -TimeoutSeconds $RefreshTimeoutSeconds
            $Progress.RefreshStatus = 'Succeeded'
            $Progress.RefreshExitCode = [int]$refresh.ExitCode
        } catch {
            $Progress.RefreshStatus = 'Failed'
            throw
        }
        $definition = Get-LocalGpoMachineRegistryPolicyDefinition -RegistryPath $RegistryPath -ValueName $ValueName -LGPOPath $resolvedLGPO
        $expectedDefinition = if ($Clear) {
            [pscustomobject]@{ Present = $false; Type = $null; Value = $null }
        } else {
            $expectedPayload = ConvertTo-LocalGpoPolicyPayload -Type $Type -Value $Value
            [pscustomobject]@{ Present = $true; Type = $expectedPayload.Type; Value = $expectedPayload.Value }
        }
        if (-not (Test-LocalGpoMachineRegistryPolicyDefinitionEqual -Left $expectedDefinition -Right $definition)) {
            throw "LGPO returned success, but machine Registry.pol does not contain the requested definition for '$RegistryPath\$ValueName'."
        }
        return [pscustomobject]@{
            ImportExitCode = [int]$import.ExitCode
            ImportOutput = [string]$import.Output
            RefreshExitCode = [int]$refresh.ExitCode
            RefreshOutput = [string]$refresh.Output
            Definition = $definition
        }
    } finally { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

function Invoke-LocalGpoMachineRegistryPolicyMutation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('SMB', 'WDigest', 'RDP', 'WinRM', 'ExecutionPolicy')][string]$Stage,
        [Parameter(Mandatory = $true)][string]$OperationName,
        [Parameter(Mandatory = $true)][string]$EntryId,
        [Parameter(Mandatory = $true)][string]$RegistryPath,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
        [ValidateSet('DWord', 'REG_DWORD', 'String', 'REG_SZ')][string]$Type,
        [AllowNull()]$Value,
        [switch]$Clear,
        [string]$LGPOPath,
        [ValidateRange(1, 600)][int]$RefreshTimeoutSeconds = 60
    )
    $null = Assert-LocalGpoRegistryPolicyStageEntry -Stage $Stage -OperationName $OperationName -EntryId $EntryId -RegistryPath $RegistryPath -ValueName $ValueName
    if (-not $Clear) {
        if (-not $PSBoundParameters.ContainsKey('Type') -or -not $PSBoundParameters.ContainsKey('Value')) { throw 'A registry policy set operation requires both Type and Value.' }
        $payload = ConvertTo-LocalGpoPolicyPayload -Type $Type -Value $Value
        $expectedType = if ($Stage -eq 'ExecutionPolicy') { 'String' } else { 'DWord' }
        if ($payload.Type -ne $expectedType) {
            throw "Registry policy entry '$EntryId' requires the '$expectedType' registry type."
        }
        $fixedValues = @{
            'SMB.SMB1' = [uint32]0
            'SMB.SMB2' = [uint32]1
            'SMB.EnableSecuritySignature' = [uint32]1
            'SMB.RequireSecuritySignature' = [uint32]1
            'WDigest.UseLogonCredential' = [uint32]0
            'RDP.Policy.fDenyTSConnections' = [uint32]1
            'RDP.Policy.UserAuthentication' = [uint32]1
            'WinRM.Policy.AllowAutoConfig' = [uint32]0
            'PowerShell.ExecutionPolicy' = 'Restricted'
        }
        if ($fixedValues.ContainsKey($EntryId) -and $payload.Value -cne $fixedValues[$EntryId]) {
            throw "Registry policy entry '$EntryId' has a fixed required value and rejected the supplied payload."
        }
        $intended = [pscustomobject]@{ Present = $true; Type = $payload.Type; Value = $payload.Value }
    } else {
        if ($PSBoundParameters.ContainsKey('Type') -or $PSBoundParameters.ContainsKey('Value')) { throw 'A registry policy clear operation cannot include Type or Value.' }
        if ($Stage -in @('RDP', 'WinRM')) {
            throw "Registry policy stage '$Stage' has fixed forward values and cannot clear an owned entry."
        }
        $intended = [pscustomobject]@{ Present = $false; Type = $null; Value = $null }
    }
    $importCommand = (Get-Command -Name Invoke-LocalGpoMachineRegistryPolicyImport -CommandType Function -ErrorAction Stop).ScriptBlock
    $definitionCommand = (Get-Command -Name Get-LocalGpoMachineRegistryPolicyDefinition -CommandType Function -ErrorAction Stop).ScriptBlock
    $liveValueCommand = (Get-Command -Name Get-LocalGpoRegistryValueState -CommandType Function -ErrorAction Stop).ScriptBlock
    $normalizePathCommand = (Get-Command -Name ConvertTo-LocalGpoMachineRegistryPath -CommandType Function -ErrorAction Stop).ScriptBlock
    $executionPolicyObservationCommand = if ($Stage -eq 'ExecutionPolicy') {
        (Get-Command -Name Get-LocalGpoExecutionPolicyObservation -CommandType Function -ErrorAction Stop).ScriptBlock
    } else { $null }
    $progress = @{ ImportStatus = 'NotStarted'; ImportExitCode = $null; RefreshStatus = 'NotStarted'; RefreshExitCode = $null }
    $mutation = {
        if ($Clear) {
            & $importCommand -RegistryPath $RegistryPath -ValueName $ValueName -Clear -LGPOPath $LGPOPath -Progress $progress -RefreshTimeoutSeconds $RefreshTimeoutSeconds | Out-Null
        } else {
            & $importCommand -RegistryPath $RegistryPath -ValueName $ValueName -Type $Type -Value $Value -LGPOPath $LGPOPath -Progress $progress -RefreshTimeoutSeconds $RefreshTimeoutSeconds | Out-Null
        }
    }
    $observe = {
        $normalizedPath = & $normalizePathCommand -Path $RegistryPath
        return [pscustomobject]@{
            Definition = (& $definitionCommand -RegistryPath $RegistryPath -ValueName $ValueName -LGPOPath $LGPOPath)
            LiveValue = (& $liveValueCommand -Path ('HKLM:\' + $normalizedPath) -Name $ValueName)
            ExecutionPolicy = if ($null -ne $executionPolicyObservationCommand) { & $executionPolicyObservationCommand } else { $null }
            Refresh = [pscustomobject]@{
                ImportStatus = [string]$progress.ImportStatus
                ImportExitCode = $progress.ImportExitCode
                RefreshStatus = [string]$progress.RefreshStatus
                RefreshExitCode = $progress.RefreshExitCode
            }
        }
    }
    return Invoke-LocalGpoOwnedMutation -OperationName $OperationName -EntryId $EntryId -IntendedState $intended -Mutation $mutation -Observe $observe
}

function Invoke-LocalGpoSetRestrictedExecutionPolicy {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    if ([string]$OperationContext.OperationName -ne 'Set Execution Policy') {
        throw "The LocalMachine Restricted execution-policy component cannot run under operation '$($OperationContext.OperationName)'."
    }

    $registryPath = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
    Write-Status 'Applying LocalMachine execution policy through machine Registry.pol...' -State $State
    $lgpoPath = if ($null -ne $script:LocalGpoOwnershipSession) { [string]$script:LocalGpoOwnershipSession.LGPOPath } else { $null }
    $mutation = Invoke-LocalGpoMachineRegistryPolicyMutation `
        -Stage ExecutionPolicy `
        -OperationName $OperationContext.OperationName `
        -EntryId 'PowerShell.ExecutionPolicy' `
        -RegistryPath $registryPath `
        -ValueName 'ExecutionPolicy' `
        -Type REG_SZ `
        -Value 'Restricted' `
        -LGPOPath $lgpoPath

    $observed = $mutation
    if ($null -ne $mutation -and $null -ne $mutation.PSObject.Properties['ObservedState']) {
        $observed = $mutation.ObservedState
    }
    $definition = if ($null -ne $observed) { $observed.Definition } else { $null }
    if ($null -eq $definition -or -not [bool]$definition.Present -or
        -not [string]::Equals([string]$definition.Path, 'SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell', [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$definition.Name, 'ExecutionPolicy', [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$definition.Type, 'String', [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$definition.Value, 'Restricted', [StringComparison]::Ordinal)) {
        throw 'Machine Registry.pol did not verify the LocalMachine ExecutionPolicy REG_SZ Restricted definition.'
    }
    if ($null -eq $observed.LiveValue -or -not [bool]$observed.LiveValue.Present -or
        -not [string]::Equals([string]$observed.LiveValue.Type, 'String', [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$observed.LiveValue.Value, 'Restricted', [StringComparison]::Ordinal)) {
        throw 'The live LocalMachine execution-policy registry value is not REG_SZ Restricted after refresh.'
    }
    if ($null -eq $observed.Refresh -or [string]$observed.Refresh.ImportStatus -ne 'Succeeded' -or
        [string]$observed.Refresh.RefreshStatus -ne 'Succeeded') {
        throw 'Machine policy import and refresh were not both verified for LocalMachine execution policy.'
    }

    $policy = $observed.ExecutionPolicy
    if ($null -eq $policy -or
        -not [string]::Equals([string]$policy.LocalMachineScope, 'Restricted', [StringComparison]::OrdinalIgnoreCase) -or
        [string]::IsNullOrWhiteSpace([string]$policy.EffectivePolicy) -or
        $null -eq $policy.HigherPrecedenceScopes) {
        throw 'PowerShell did not verify LocalMachine scope, higher-precedence scopes, and effective execution policy separately.'
    }
    foreach ($scopeName in @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser')) {
        if ($null -eq $policy.HigherPrecedenceScopes.PSObject.Properties[$scopeName] -or
            [string]::IsNullOrWhiteSpace([string]$policy.HigherPrecedenceScopes.$scopeName)) {
            throw "PowerShell did not return a read-only execution-policy observation for '$scopeName'."
        }
    }

    Write-Status -Level Success 'Stored machine policy, live registry value, and LocalMachine execution policy are Restricted; policy refresh succeeded.' `
        -LogMessage 'Verified LocalMachine execution policy REG_SZ Restricted in machine Registry.pol, the live registry value, and PowerShell scope.' -State $State

    if (-not [string]::Equals([string]$policy.EffectivePolicy, 'Restricted', [StringComparison]::OrdinalIgnoreCase)) {
        $scopeName = [string]$policy.ControllingScope
        $scopeValue = [string]$policy.ControllingPolicy
        if ($scopeName -in @('MachinePolicy', 'UserPolicy', 'Process', 'CurrentUser') -and
            -not [string]::IsNullOrWhiteSpace($scopeValue)) {
            $message = "Execution policy '$($policy.EffectivePolicy)' is effective at scope $scopeName (scope value '$scopeValue'), so that higher-precedence scope overrides LocalMachine Restricted."
        } else {
            $message = "Effective execution policy is '$($policy.EffectivePolicy)' while LocalMachine scope is Restricted; the observed scopes do not establish which higher-precedence setting, if any, accounts for the difference."
        }
        Write-Status -Level Warning $message -LogMessage $message -State $State
    } else {
        Write-Status -Level Success 'Effective execution policy is Restricted.' -State $State
    }
}
