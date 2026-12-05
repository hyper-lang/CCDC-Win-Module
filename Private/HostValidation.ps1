#Requires -Version 5.1

<#
.SYNOPSIS
    Validates the Windows host and operation prerequisites before any hardening work.
.NOTES
    This file only defines functions at module import time. Windows-only host
    discovery happens when Invoke-WindowsHardening enters its operation path,
    so importing the package remains safe on Linux for development and tests.
#>

function Get-LocalGpoHostFacts {
    [CmdletBinding()]
    param()

    $platform = [Environment]::OSVersion.Platform
    if ($platform -ne [PlatformID]::Win32NT) {
        return [pscustomobject]@{
            IsWindows             = $false
            ProductType           = $null
            DomainRole            = $null
            Caption               = [Environment]::OSVersion.VersionString
            Version               = $null
            Edition               = $null
            EditionId             = $null
            Is64BitOperatingSystem = [Environment]::Is64BitOperatingSystem
            Is64BitProcess        = [Environment]::Is64BitProcess
            ProcessArchitecture   = $null
            OSArchitecture        = $null
        }
    }

    try {
        $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $currentVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    } catch {
        throw "Could not read Windows host details needed for Local-GPO validation. Verify that CimCmdlets and the Windows registry provider are available, then retry. Details: $($_.Exception.Message)"
    }

    $processArchitecture = $null
    $osArchitecture = $null
    try {
        $processArchitecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
        $osArchitecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        # RuntimeInformation is absent on some .NET Framework builds. The
        # bitness/WOW64 checks below still distinguish native from x86-hosted PS.
        if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
            $processArchitecture = $env:PROCESSOR_ARCHITECTURE
            $osArchitecture = $env:PROCESSOR_ARCHITEW6432
        } else {
            $processArchitecture = $env:PROCESSOR_ARCHITECTURE
            $osArchitecture = $env:PROCESSOR_ARCHITECTURE
        }
    }

    return [pscustomobject]@{
        IsWindows              = $true
        ProductType            = [int]$operatingSystem.ProductType
        DomainRole             = [int]$computerSystem.DomainRole
        Caption                = [string]$operatingSystem.Caption
        Version                = [version]$operatingSystem.Version
        Edition                = [string]$currentVersion.ProductName
        EditionId              = [string]$currentVersion.EditionID
        Is64BitOperatingSystem = [Environment]::Is64BitOperatingSystem
        Is64BitProcess         = [Environment]::Is64BitProcess
        ProcessArchitecture    = [string]$processArchitecture
        OSArchitecture         = [string]$osArchitecture
    }
}

function Get-LocalGpoAvailableCommandNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Name
    )

    $available = New-Object 'System.Collections.Generic.List[string]'
    foreach ($commandName in $Name) {
        if (Get-Command -Name $commandName -ErrorAction SilentlyContinue) {
            $available.Add($commandName)
        }
    }
    return @($available.ToArray() | Sort-Object -Unique)
}

function Get-LocalGpoAvailableModuleNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Name
    )

    $available = @(Get-Module -ListAvailable | Select-Object -ExpandProperty Name -Unique)
    return @($Name | Where-Object { $_ -in $available } | Sort-Object -Unique)
}

function Get-LocalGpoOperationCommandRequirements {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OperationName,

        [hashtable]$OperationOptions = @{}
    )

    $requirements = New-Object 'System.Collections.Generic.List[object]'

    $skipRdp = [bool]$OperationOptions.SkipRDP
    $skipSsh = [bool]$OperationOptions.SkipSSH
    $skipWinRm = [bool]$OperationOptions.SkipWinRM -or [bool]$OperationOptions.PreserveManagementPort
    $skipFirewallRules = [bool]$OperationOptions.SkipFirewallRules -or [bool]$OperationOptions.SkipFirewall

    switch ($OperationName) {
        { $_ -in @('Change Administrator Password', 'Zulu Passwords') } {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('Microsoft.PowerShell.LocalAccounts')
                Commands  = @('Get-LocalUser', 'Set-LocalUser')
            })
            break
        }
        { $_ -in @('Remove Admin Users', 'Remove RDP Users') } {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('Microsoft.PowerShell.LocalAccounts')
                Commands  = @('Get-LocalGroup', 'Get-LocalGroupMember', 'Remove-LocalGroupMember')
            })
            break
        }
        'Create VSS Snapshot' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Commands  = @('Get-CimInstance', 'Invoke-CimMethod')
            })
            break
        }
        { $_ -in @('Configure Firewall', 'Add Firewall Ports') } {
            $firewallCommands = @(
                'Get-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule',
                'Set-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Set-NetFirewallPortFilter',
                'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter',
                'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter',
                'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter'
            )
            if ($OperationName -eq 'Configure Firewall') {
                $firewallCommands += @('Get-NetFirewallProfile', 'Set-NetFirewallProfile')
            }
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('NetSecurity')
                Commands  = @($firewallCommands | Sort-Object -Unique)
            })
            break
        }
        'Mitigate ZeroLogon' {
            if (-not $skipFirewallRules) {
                $requirements.Add([pscustomobject]@{
                    Operation = $OperationName
                    Modules   = @('NetSecurity')
                    Commands  = @(
                        'Get-NetFirewallRule', 'Get-NetFirewallPortFilter',
                        'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter',
                        'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter',
                        'Get-NetFirewallSecurityFilter', 'New-NetFirewallRule', 'Remove-NetFirewallRule'
                    )
                })
            }
            break
        }
        'Mitigate EternalBlue' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('SmbShare')
                # The replacement writes only the four owned values through
                # machine Registry.pol. SMB Server configuration is observed
                # after policy refresh, never mutated through SmbShare.
                Commands  = @('Get-SmbServerConfiguration')
            })
            break
        }
        'Patch Mimikatz' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                # WDigest is applied through machine Registry.pol and then
                # verified after a bounded computer-policy refresh.
                Commands  = @('gpupdate.exe')
            })
            break
        }
        'Audit SeDebugPrivilege' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                # Protect-Mimikatz invokes this separately after the WDigest
                # step; missing audit tools should fail only this report.
                Commands  = @('secedit.exe', 'Select-String')
            })
            break
        }
        'Remove Remote Management' {
            # Remote-management tools are validated immediately before each
            # selected channel or policy action. A missing optional firewall,
            # endpoint, or service command must not gate unrelated actions.
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @()
                Commands  = @()
            })
            break
        }
        'Disable Unused Network Protocols' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('NetAdapter')
                Commands  = @('Get-NetAdapter', 'Get-NetAdapterBinding', 'Disable-NetAdapterBinding', 'Get-WmiObject')
            })
            break
        }
        'Configure Splunk' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Commands  = @('Invoke-WebRequest')
            })
            break
        }
        'Add Competition Users' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('Microsoft.PowerShell.LocalAccounts')
                Commands  = @('Get-LocalUser', 'Set-LocalUser', 'New-LocalUser', 'Add-LocalGroupMember')
            })
            break
        }
        'Set Execution Policy' {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                # LGPO is obtained and validated by Install-LGPO during
                # operation-entry preflight. The selected import then requires
                # computer-policy refresh and read-only scope/effective
                # observations; no Set-ExecutionPolicy mutation is used.
                Commands  = @('gpupdate.exe', 'Get-ExecutionPolicy')
            })
            break
        }
        { $_ -in @('Add RDP Users') } {
            $requirements.Add([pscustomobject]@{
                Operation = $OperationName
                Modules   = @('Microsoft.PowerShell.LocalAccounts')
                Commands  = @('Get-LocalGroupMember', 'Add-LocalGroupMember')
            })
            break
        }
        default {
            throw "No prerequisite requirements are defined for selected operation '$OperationName'."
        }
    }

    return $requirements.ToArray()
}

function Get-LocalGpoRemoteManagementActionRequirements {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'WinRM.Direct', 'WinRM.PSRemoting', 'WinRM.Policy', 'WinRM.ServicePolicy', 'Firewall.WinRM',
            'RemoteRegistry.Direct', 'RemoteRegistry.ServicePolicy',
            'RDP.Direct', 'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication', 'Firewall.RDP',
            'SSH.Direct', 'SSH.ServicePolicy', 'Firewall.SSH'
        )]
        [string]$ActionName,

        [hashtable]$OperationOptions = @{}
    )

    $skipRdp = [bool]$OperationOptions.SkipRDP
    $skipSsh = [bool]$OperationOptions.SkipSSH
    $skipWinRm = [bool]$OperationOptions.SkipWinRM -or [bool]$OperationOptions.PreserveManagementPort
    $skipFirewall = [bool]$OperationOptions.SkipFirewallRules -or [bool]$OperationOptions.SkipFirewall
    $commands = @()
    $modules = @()

    switch ($ActionName) {
        'WinRM.Direct' {
            if (-not $skipWinRm) { $commands = @('Get-CimInstance', 'Get-ChildItem', 'Remove-Item', 'Get-Service', 'Set-Service', 'sc.exe') }
        }
        'WinRM.PSRemoting' {
            if (-not $skipWinRm -and -not $skipFirewall) { $commands = @('Get-CimInstance', 'Disable-PSRemoting', 'Get-PSSessionConfiguration') }
        }
        'WinRM.Policy' {
            if (-not $skipWinRm) { $commands = @('Get-ItemProperty', 'gpupdate.exe') }
        }
        'WinRM.ServicePolicy' {
            if (-not $skipWinRm) { $commands = @('Get-CimInstance', 'Get-ItemProperty', 'sc.exe', 'gpupdate.exe') }
        }
        { $_ -in @('RemoteRegistry.Direct', 'SSH.Direct') } {
            if ($_ -eq 'RemoteRegistry.Direct' -or -not $skipSsh) {
                $commands = @('Get-CimInstance', 'Get-ItemProperty', 'Get-Service', 'Set-Service', 'sc.exe')
            }
        }
        { $_ -in @('RemoteRegistry.ServicePolicy', 'SSH.ServicePolicy') } {
            if ($_ -eq 'RemoteRegistry.ServicePolicy' -or -not $skipSsh) {
                $commands = @('Get-CimInstance', 'Get-ItemProperty', 'sc.exe', 'gpupdate.exe')
            }
        }
        'RDP.Direct' {
            if (-not $skipRdp) { $commands = @('Get-CimInstance', 'Get-ItemProperty', 'New-ItemProperty', 'Get-Service') }
        }
        { $_ -in @('RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication') } {
            if (-not $skipRdp) { $commands = @('Get-ItemProperty', 'gpupdate.exe') }
        }
        { $_ -in @('Firewall.WinRM', 'Firewall.RDP', 'Firewall.SSH') } {
            $channelSelected = switch ($ActionName) {
                'Firewall.WinRM' { -not $skipWinRm }
                'Firewall.RDP' { -not $skipRdp }
                'Firewall.SSH' { -not $skipSsh }
            }
            if ($channelSelected -and -not $skipFirewall) {
                $modules = @('NetSecurity')
                $commands = @(
                    'Get-NetFirewallRule', 'Remove-NetFirewallRule', 'Get-NetFirewallPortFilter',
                    'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter',
                    'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter',
                    'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter'
                )
            }
        }
    }

    if ($commands.Count -eq 0 -and $modules.Count -eq 0) { return @() }
    return ,([pscustomobject]@{
        Operation = "remote-management action '$ActionName'"
        Modules = @($modules | Sort-Object -Unique)
        Commands = @($commands | Sort-Object -Unique)
    })
}

function Assert-LocalGpoRemoteManagementActionPrerequisites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'WinRM.Direct', 'WinRM.PSRemoting', 'WinRM.Policy', 'WinRM.ServicePolicy', 'Firewall.WinRM',
            'RemoteRegistry.Direct', 'RemoteRegistry.ServicePolicy',
            'RDP.Direct', 'RDP.Policy.fDenyTSConnections', 'RDP.Policy.UserAuthentication', 'Firewall.RDP',
            'SSH.Direct', 'SSH.ServicePolicy', 'Firewall.SSH'
        )]
        [string]$ActionName,

        [hashtable]$OperationOptions = @{}
    )

    $requirements = @(Get-LocalGpoRemoteManagementActionRequirements -ActionName $ActionName -OperationOptions $OperationOptions)
    if ($requirements.Count -eq 0) { return $requirements }
    try {
        Assert-LocalGpoRequirementGroups -Requirements $requirements -RequirementKind "selected action '$ActionName'"
    } catch {
        $message = [string]$_.Exception.Message -replace ' No hardening changes were made\.', ' This selected action was not run; earlier independent actions may have completed.'
        throw $message
    }
    return $requirements
}

function Get-LocalGpoBackupInventoryRequirements {
    [CmdletBinding()]
    param([switch]$SkipFirewall)

    $requirements = New-Object 'System.Collections.Generic.List[object]'
    $requirements.Add([pscustomobject]@{
        Operation = 'mandatory backup and inventory preparation'
        Modules   = @('NetAdapter')
        Commands  = @(
            'Get-CimInstance', 'Get-ItemProperty', 'Get-ExecutionPolicy',
            'Get-NetAdapter', 'Get-NetAdapterBinding', 'Get-WmiObject'
        )
    })
    if (-not $SkipFirewall) {
        $requirements.Add([pscustomobject]@{
            Operation = 'firewall backup and inventory (omit with -SkipFirewall)'
            Modules   = @('NetSecurity')
            Commands  = @(
                'Get-NetFirewallProfile', 'Get-NetFirewallRule',
                'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter',
                'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter',
                'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter'
            )
        })
    }
    return $requirements.ToArray()
}

function Get-LocalGpoOptionalFeatureAvailability {
    [CmdletBinding()]
    param()

    $commandName = 'Get-WindowsOptionalFeature'
    $available = @(Get-LocalGpoAvailableCommandNames -Name @($commandName))
    $missing = @($commandName | Where-Object { $_ -notin $available })

    return [pscustomobject]@{
        Feature = 'TelnetClient Windows optional feature'
        Available = ($missing.Count -eq 0)
        MissingCommands = $missing
    }
}

function Get-LocalGpoTelnetFeatureState {
    [CmdletBinding()]
    param()

    $availability = Get-LocalGpoOptionalFeatureAvailability
    if (-not $availability.Available) {
        return [pscustomobject]@{ QueryAvailable = $false; Enabled = $false; State = 'Unavailable' }
    }

    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName 'TelnetClient' -ErrorAction Stop |
            Select-Object -First 1
    } catch {
        throw "Could not inspect the TelnetClient optional feature before remote-management cleanup: $($_.Exception.Message)"
    }

    return [pscustomobject]@{
        QueryAvailable = $true
        Enabled = ($null -ne $feature -and [string]$feature.State -eq 'Enabled')
        State = if ($null -eq $feature) { 'Absent' } else { [string]$feature.State }
    }
}

function Assert-LocalGpoSupportedHost {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$HostFacts
    )

    if (-not $HostFacts.IsWindows) {
        throw "Local-GPO hardening can run only on Windows. Detected platform: '$($HostFacts.Caption)'. Importing the package on non-Windows systems is supported, but invoking hardening is not."
    }

    if (-not $HostFacts.Is64BitOperatingSystem -or -not $HostFacts.Is64BitProcess -or
        (-not [string]::IsNullOrWhiteSpace([string]$HostFacts.ProcessArchitecture) -and
         -not [string]::IsNullOrWhiteSpace([string]$HostFacts.OSArchitecture) -and
         [string]$HostFacts.ProcessArchitecture -ne [string]$HostFacts.OSArchitecture)) {
        throw "Local-GPO hardening requires a native 64-bit PowerShell process. Current process architecture: '$($HostFacts.ProcessArchitecture)'; operating-system architecture: '$($HostFacts.OSArchitecture)'. Start native 64-bit Windows PowerShell and retry."
    }

    if ($HostFacts.ProductType -eq 2 -or $HostFacts.DomainRole -in 4, 5) {
        throw 'Domain controllers are not supported by the standalone/member Local-GPO package. Use the domain-controller hardening workflow instead.'
    }

    $caption = [string]$HostFacts.Caption
    $edition = [string]$HostFacts.Edition
    $editionId = [string]$HostFacts.EditionId
    if ($HostFacts.ProductType -eq 1) {
        if ($edition -match '(?i)\bHome\b' -or $editionId -match '(?i)^Core(?:$|N$|SingleLanguage|CountrySpecific|Connected)') {
            throw "Windows Client Home editions do not provide the supported Local Group Policy capability required by this package. Detected edition: '$edition' ($editionId). Use Windows Pro, Enterprise, or Education."
        }
        if ($caption -notmatch '(?i)Windows\s+(10|11)\b') {
            throw "Unsupported Windows client family '$caption'. Supported clients are Windows 10 and Windows 11 Pro, Enterprise, or Education editions."
        }
        if ([string]::IsNullOrWhiteSpace($edition) -or [string]::IsNullOrWhiteSpace($editionId)) {
            throw 'Could not determine the Windows client edition. Verify Windows edition detection and retry; supported editions are Pro, Enterprise, and Education.'
        }
        $supportedClientEditionIds = @(
            'Professional', 'ProfessionalN',
            'ProfessionalWorkstation', 'ProfessionalWorkstationN',
            'ProfessionalEducation', 'ProfessionalEducationN',
            'Enterprise', 'EnterpriseN', 'EnterpriseS', 'EnterpriseSN',
            'Education', 'EducationN'
        )
        if ($editionId -notin $supportedClientEditionIds) {
            throw "Unsupported Windows client edition '$edition' (EditionID '$editionId'). Supported editions are Pro, Enterprise, and Education; detected EditionID is not one of the supported SKUs."
        }
    } elseif ($HostFacts.ProductType -eq 3) {
        if ($caption -notmatch '(?i)Windows\s+Server\s+(2016|2019|2022|2025)\b') {
            throw "Unsupported Windows Server family '$caption'. Supported server releases are Windows Server 2016, 2019, 2022, and 2025."
        }
        if ([string]::IsNullOrWhiteSpace($edition) -or [string]::IsNullOrWhiteSpace($editionId)) {
            throw 'Could not determine the Windows Server edition. Verify Windows edition detection and retry.'
        }
    } else {
        throw "Unsupported Windows product type '$($HostFacts.ProductType)' for '$caption'. Only standalone or domain-member Windows clients and member servers are supported."
    }

    if (-not (Test-IsAdministrator)) {
        throw 'The hardening operation requires an elevated Administrator session. Start native 64-bit Windows PowerShell with Run as administrator and retry.'
    }
}

function Assert-LocalGpoRequirementGroups {
    [CmdletBinding()]
    param(
        [psobject[]]$Requirements = @(),
        [Parameter(Mandatory = $true)][string]$RequirementKind
    )

    $allRequiredCommands = @($Requirements | ForEach-Object { $_.Commands } | Sort-Object -Unique)
    $availableCommands = @(Get-LocalGpoAvailableCommandNames -Name $allRequiredCommands)
    $missingGroups = New-Object 'System.Collections.Generic.List[string]'
    foreach ($requirement in $Requirements) {
        $missing = @($requirement.Commands | Where-Object { $_ -notin $availableCommands })
        if ($missing.Count -gt 0) {
            $missingGroups.Add("$($requirement.Operation): $($missing -join ', ')")
        }
    }
    if ($missingGroups.Count -gt 0) {
        throw "Required Windows commands for $RequirementKind are unavailable: $($missingGroups -join '; '). Install or enable the listed Windows module/features, or use the applicable skip switch. No hardening changes were made."
    }

    $allRequiredModules = @($Requirements | ForEach-Object { $_.Modules } |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | Sort-Object -Unique)
    $availableModules = @(Get-LocalGpoAvailableModuleNames -Name $allRequiredModules)
    $missingModuleGroups = New-Object 'System.Collections.Generic.List[string]'
    foreach ($requirement in $Requirements) {
        $missing = @($requirement.Modules | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$_) -and $_ -notin $availableModules
        })
        if ($missing.Count -gt 0) {
            $missingModuleGroups.Add("$($requirement.Operation): $($missing -join ', ')")
        }
    }
    if ($missingModuleGroups.Count -gt 0) {
        throw "Required Windows PowerShell modules for $RequirementKind are unavailable: $($missingModuleGroups -join '; '). Install or enable the listed Windows modules, or use the applicable skip switch. No hardening changes were made."
    }
}

function Assert-LocalGpoSelectedOperationPrerequisites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$OperationName,
        [hashtable]$OperationOptions = @{}
    )

    $requirements = @(Get-LocalGpoOperationCommandRequirements -OperationName $OperationName -OperationOptions $OperationOptions)
    Assert-LocalGpoRequirementGroups -Requirements $requirements -RequirementKind "selected operation '$OperationName'"
    return $requirements
}

function New-LocalGpoLgpoAcquisitionException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $true)][string]$Cause
    )

    # The marker lets the runner tell an LGPO acquisition failure apart from
    # other preflight failures without parsing message text.
    $exception = [System.InvalidOperationException]::new($Message)
    $exception.Data['LocalGpoLgpoAcquisitionFailure'] = $true
    $exception.Data['LocalGpoLgpoAcquisitionCause'] = $Cause
    return $exception
}

function Get-LocalGpoRunChannelSelections {
    [CmdletBinding()]
    param(
        [switch]$SkipRDP,
        [switch]$DisableRDP,
        [switch]$SkipWinRM,
        [switch]$DisableWinRM
    )

    $selections = @{ RDP = 'Unresolved'; WinRM = 'Unresolved' }
    if ($SkipRDP) { $selections.RDP = 'Preserved' }
    elseif ($DisableRDP) { $selections.RDP = 'TeardownSelected' }
    if ($SkipWinRM) { $selections.WinRM = 'Preserved' }
    elseif ($DisableWinRM) { $selections.WinRM = 'TeardownSelected' }
    return $selections
}

function Get-LocalGpoLgpoDependentOperationPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SelectedOperations,
        [Parameter(Mandatory = $true)][hashtable]$ChannelSelections,
        [Parameter(Mandatory = $true)][string]$Cause
    )

    $catalog = @(
        @{ Operation = 'Mitigate EternalBlue'; Label = 'Full Run 6/13'; Policy = 'step 6 SMB registry policy (SMB1/SMB2/signing)' }
        @{ Operation = 'Patch Mimikatz'; Label = 'Full Run 8/13'; Policy = 'step 8 WDigest registry policy' }
        @{ Operation = 'Remove Remote Management'; Label = 'Full Run 9/13'; Policy = "step 9 remote-access policy and service-template imports (RDP channel $($ChannelSelections.RDP), WinRM channel $($ChannelSelections.WinRM); no prompt was shown)" }
        @{ Operation = 'Set Execution Policy'; Label = 'Full Run 13/13'; Policy = 'step 13 execution policy registry policy' }
    )
    $plan = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in $catalog) {
        if ($entry.Operation -in $SelectedOperations) {
            $plan.Add([pscustomobject]@{
                Operation = $entry.Operation
                StepLabel = $entry.Label
                Status = 'Failed'
                Message = "LGPO.exe is unavailable, so the $($entry.Policy) was not applied and its mutation block was not run. Cause: $Cause"
            })
        } else {
            $plan.Add([pscustomobject]@{
                Operation = $entry.Operation
                StepLabel = $entry.Label
                Status = 'Skipped'
                Message = "Not selected for this run; no LGPO-dependent change was needed ($($entry.Policy))."
            })
        }
    }
    return $plan.ToArray()
}

function Write-LocalGpoLgpoUnavailableReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Cause,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SelectedOperations,
        [Parameter(Mandatory = $true)][hashtable]$ChannelSelections,
        [string]$LogPath,
        [Parameter(Mandatory = $true)][object]$State
    )

    # Called once, after the single Install-LGPO attempt failed. It records the
    # dependent policy operations through the standard wrapper (Failed) or the
    # same Skipped bookkeeping, never runs a mutation block, and never claims
    # that backups are ready or that policy was applied.
    Initialize-System -Force -LogPath $LogPath -State $State
    try {
        Write-Status -Level Error "LGPO.exe could not be obtained or validated: $Cause" -State $State
        Write-Status -Level Error 'Mandatory pre-hardening backup is NOT ready: LGPO /b cannot run. No backup readiness is claimed, and direct hardening (passwords, administrators, VSS snapshot, firewall, network protocols, Splunk, accounts) was NOT run.' -State $State

        $plan = @(Get-LocalGpoLgpoDependentOperationPlan -SelectedOperations $SelectedOperations -ChannelSelections $ChannelSelections -Cause $Cause)
        foreach ($item in $plan) {
            if ($item.Status -eq 'Failed') {
                $failureMessage = [string]$item.Message
                # The package wrapper would re-enter the ownership/preflight gate (and
                # Install-LGPO again). The inherited wrapper keeps the same counter,
                # result, and flush contract without a second acquisition attempt.
                $failingBlock = { throw $failureMessage }.GetNewClosure()
                & $script:LocalGpoInheritedInvokeHardeningOperation -OperationName $item.Operation -StepLabel $item.StepLabel -State $State -ScriptBlock $failingBlock
            } else {
                $startedAt = [datetime]::UtcNow
                Write-Host "`n[$($item.StepLabel)] $($item.Operation)" -ForegroundColor Cyan
                Write-Status -Level Skip "$($item.Operation) : $($item.Message)" -State $State
                Update-HardeningCounter -State $State -Counter Total
                Update-HardeningCounter -State $State -Counter Skipped
                Set-OperationStatus $item.Operation "Skipped - $($item.Message)" -State $State
                $State.Results.Enqueue([pscustomobject]@{ Operation = $item.Operation; Status = 'Skipped'; Message = [string]$item.Message; StartedAt = $startedAt; EndedAt = [datetime]::UtcNow })
            }
        }

        Write-Status -Level Error "Hardening stopped before any changes: $(@($plan | Where-Object { $_.Status -eq 'Failed' }).Count) LGPO-dependent operation(s) recorded as failed; no policy was applied." -LogMessage '=== Hardening stopped: LGPO unavailable, no backup, no policy applied ===' -State $State
        Show-OperationSummary -State $State
    } finally {
        Flush-HardeningLog -State $State
    }
    return $plan
}

function Assert-LocalGpoOperationEntry {
    [CmdletBinding()]
    param(
        [switch]$SkipFirewall,
        [string]$OperationName,
        [hashtable]$OperationOptions = @{},
        [switch]$BackupOnly
    )

    $hostFacts = Get-LocalGpoHostFacts
    Assert-LocalGpoSupportedHost -HostFacts $hostFacts

    # LGPO /b, secedit /export, auditpol /backup, and netsh advfirewall export
    # are all required before the first mutation. A missing backup tool must
    # stop the operation instead of allowing a partial, unrollbackable run.
    $backupCommands = @('secedit.exe', 'auditpol.exe', 'netsh.exe')
    $availableBackupCommands = @(Get-LocalGpoAvailableCommandNames -Name $backupCommands)
    $missingBackupCommands = @($backupCommands | Where-Object { $_ -notin $availableBackupCommands })
    if ($missingBackupCommands.Count -gt 0) {
        throw "Required pre-hardening backup tools are missing: $($missingBackupCommands -join ', '). Restore or enable these built-in Windows tools before running; no hardening changes were made."
    }

    $backupInventoryRequirements = @(Get-LocalGpoBackupInventoryRequirements -SkipFirewall:$SkipFirewall)
    Assert-LocalGpoRequirementGroups -Requirements $backupInventoryRequirements -RequirementKind 'mandatory backup and inventory preparation'

    $requirements = @()
    if (-not $BackupOnly -and -not [string]::IsNullOrWhiteSpace($OperationName)) {
        $requirements = @(Get-LocalGpoOperationCommandRequirements -OperationName $OperationName -OperationOptions $OperationOptions)
        Assert-LocalGpoRequirementGroups -Requirements $requirements -RequirementKind "selected operation '$OperationName'"
    }

    # LGPO is mandatory for the backup and the GPO-backed steps. The helper
    # validates a supplied/cached copy first and otherwise obtains it directly
    # from Microsoft's Security Compliance Toolkit.
    try {
        $lgpoPath = Install-LGPO
    } catch {
        $lgpoCause = $_.Exception.Message
        throw (New-LocalGpoLgpoAcquisitionException -Cause $lgpoCause -Message "LGPO.exe is required for the pre-hardening backup and local policy steps, but could not be obtained: $lgpoCause. Supply a Microsoft LGPO 3.0 copy with the loader's -LGPOPath option or restore outbound access to Microsoft's Security Compliance Toolkit. No hardening changes were made.")
    }

    $optionalFeature = Get-LocalGpoOptionalFeatureAvailability
    return [pscustomobject]@{
        HostFacts = $hostFacts
        LGPOPath = [string]$lgpoPath
        BackupPrerequisites = [pscustomobject]@{
            Tools = $availableBackupCommands
            Commands = @($backupCommands + @($backupInventoryRequirements | ForEach-Object { $_.Commands }) | Sort-Object -Unique)
            Modules = @($backupInventoryRequirements | ForEach-Object { $_.Modules } | Where-Object { $_ } | Sort-Object -Unique)
            Requirements = $backupInventoryRequirements
            LGPO = [string]$lgpoPath
            Ready = $true
        }
        BackupInventoryRequirements = $backupInventoryRequirements
        OperationName = $OperationName
        RequiredOperations = $requirements
        OptionalFeatures = @($optionalFeature)
    }
}
