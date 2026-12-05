#Requires -Version 5.1

$script:LocalGpoSplunkScriptUrl = 'https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/splunk/splunk.ps1'
$script:LocalGpoSplunkRecoveryLimitation = 'Splunk installation can change files, services, registry, firewall, and system state; automatic rollback is unsupported.'

function ConvertTo-LocalGpoSplunkIndexerHost {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$IP)

    $address = $IP.Trim()
    if ($address -match '^\[(?<Host>[^\]]+)\](?::\d+)?$') {
        $address = $Matches.Host
    } else {
        $parsedAddress = $null
        if (-not [ipaddress]::TryParse($address, [ref]$parsedAddress) -and $address -match '^(?<Host>.+):\d+$') {
            $address = $Matches.Host
        }
    }
    $address = $address.Trim()
    if (-not (Test-HostAddress -Address $address)) {
        throw "Invalid -IP '$IP': not an IP address or host name"
    }
    return $address
}

function ConvertTo-LocalGpoSplunkWindowsVersion {
    [CmdletBinding()]
    param([AllowNull()][string]$Version)

    if ([string]::IsNullOrEmpty($Version)) { return $null }
    $trimmedVersion = $Version.Trim()
    switch -Regex ($trimmedVersion) {
        '^Windows '        { return $trimmedVersion }
        '^(7|8|10|11)$'    { return "Windows $trimmedVersion" }
        '^(20\d\d)\s*R2$' { return "Windows Server $($Matches[1]) R2" }
        '^20\d\d$'        { return "Windows Server $trimmedVersion" }
        default { throw "Unrecognized -Version '$Version' (use e.g. 10, 2019, 2012R2)" }
    }
}

function Install-Splunk {
    <#
    .SYNOPSIS
        Downloads and runs the CCDC Splunk Universal Forwarder installer script.
    .DESCRIPTION
        The child script detects the Windows version when -Version is omitted,
        appends port 9997 to the target, and prompts for its own admin password.
        Installation is journaled as a nonrestorable action.
    .PARAMETER IP
        Splunk indexer IP address or host name, optionally including its port.
    .PARAMETER Version
        Override the detected Windows version. Short forms (10, 2019, 2012R2)
        and the child script's full Windows names are accepted.
    #>
    [CmdletBinding()]
    param(
        [string]$Version,

        [Parameter(Mandatory = $true)]
        [string]$IP,
        [string]$StepLabel,
        [object]$State = $null
    )

    $arguments = @{ IP = $IP }
    if ($PSBoundParameters.ContainsKey('Version')) { $arguments.Version = $Version }
    Invoke-HardeningOperation -OperationName 'Configure Splunk' -ScriptBlock {} -ComponentArguments $arguments -StepLabel $StepLabel -State $State
}

function Invoke-LocalGpoSplunkInstallation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$OperationContext,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$ComponentArguments
    )

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $ip = if ($ComponentArguments.Contains('IP')) { [string]$ComponentArguments['IP'] } else { '' }
    $normalizedHost = ConvertTo-LocalGpoSplunkIndexerHost -IP $ip
    $normalizedVersion = $null
    if ($ComponentArguments.Contains('Version')) {
        $normalizedVersion = ConvertTo-LocalGpoSplunkWindowsVersion -Version ([string]$ComponentArguments['Version'])
    }
    $downloadUrl = $script:LocalGpoSplunkScriptUrl

    $intendedState = [pscustomobject]@{
        Action = 'Install'
        Product = 'SplunkUniversalForwarder'
        IndexerHost = $normalizedHost
        ForwardingPort = 9997
        WindowsVersion = $normalizedVersion
        RecoveryMode = 'NotRestorable'
        RecoveryLimitation = $script:LocalGpoSplunkRecoveryLimitation
    }
    $progress = [pscustomobject]@{
        Phase = 'Prepared'
        Downloaded = $false
        ChildInvoked = $false
        ExitCode = $null
        FailureType = $null
    }

    $mutation = {
        $downloadPath = Join-Path $env:TEMP 'splunk.ps1'
        try {
            $progress.Phase = 'Downloading'
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $downloadUrl -OutFile $downloadPath -UseBasicParsing -ErrorAction Stop
            $progress.Downloaded = $true
            $progress.Phase = 'Downloaded'
            Write-Status -Level Success 'Downloaded Splunk installation script' -LogOnly -State $State

            # splunk.ps1 references the intended Server 2016 package URL but
            # does not declare this variable. Dynamic script scope lets the
            # downloaded child resolve it while retaining its own password
            # prompt and process exit handling.
            Set-Variable -Name '10_0_2_x64' -Scope Local -Value 'https://download.splunk.com/products/universalforwarder/releases/10.0.2/windows/splunkforwarder-10.0.2-e2d18b4767e9-windows-x64.msi'

            $splunkArguments = @{ ip = $normalizedHost }
            if ($null -ne $normalizedVersion) { $splunkArguments.WindowsVersion = $normalizedVersion }
            Write-Status "Running splunk.ps1 (forwarding to ${normalizedHost}:9997)$(if ($normalizedVersion) { " for $normalizedVersion" })" -State $State
            $global:LASTEXITCODE = 0
            $progress.Phase = 'InstallerRunning'
            $progress.ChildInvoked = $true
            & $downloadPath @splunkArguments
            $progress.ExitCode = [int]$LASTEXITCODE
            if ($progress.ExitCode -ne 0) {
                $progress.Phase = 'InstallerFailed'
                throw "splunk.ps1 failed with exit code $($progress.ExitCode)"
            }
            $progress.Phase = 'Installed'
            Write-Status -Level Success 'Splunk installation completed' -LogOnly -State $State
        } catch {
            if ($progress.Phase -eq 'Downloading') { $progress.Phase = 'DownloadFailed' }
            elseif ($progress.Phase -eq 'InstallerRunning') { $progress.Phase = 'ChildFailed' }
            $progress.FailureType = $_.Exception.GetType().FullName
            Write-Status -Level Error "Splunk installation failed: $($_.Exception.Message)" -State $State
            throw
        }
    }

    $observe = {
        [pscustomobject]@{
            Action = 'Install'
            Product = 'SplunkUniversalForwarder'
            RecoveryMode = 'NotRestorable'
            Phase = [string]$progress.Phase
            Downloaded = [bool]$progress.Downloaded
            ChildInvoked = [bool]$progress.ChildInvoked
            ExitCode = $progress.ExitCode
            FailureType = $progress.FailureType
        }
    }

    Write-Status "Preparing Splunk Universal Forwarder installation for ${normalizedHost}:9997." -State $State
    Invoke-LocalGpoOwnedMutation -OperationName 'Configure Splunk' -EntryId 'Splunk.Forwarder' `
        -IntendedState $intendedState -Mutation $mutation -Observe $observe | Out-Null
}
