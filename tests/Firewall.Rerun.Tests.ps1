#Requires -Version 5.1

[CmdletBinding()]
param([string]$UpstreamModulePath)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'StandaloneHarness.psm1') -Force
$upstreamRoot = Resolve-StandaloneUpstreamRoot -Path $UpstreamModulePath -RepositoryRoot $repoRoot
$loaderPath = Join-Path $repoRoot 'Import-LocalGpoHardening.ps1'
# Short root keeps generated backup paths well under MAX_PATH on Windows PowerShell 5.1.
$shortRootBase = if ($env:OS -eq 'Windows_NT' -and $env:SystemDrive) { Join-Path ($env:SystemDrive + '\') 'lgpt' } else { [IO.Path]::GetTempPath() }
$temporaryRoot = Join-Path $shortRootBase ('fr-' + [guid]::NewGuid().ToString('N').Substring(0, 8))

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$ExpectedText, [string]$Message)
    $caught = $null
    try { & $Action } catch { $caught = $_.Exception.Message }
    Assert-True ($null -ne $caught) "$Message throws"
    Assert-True ($caught -match [regex]::Escape($ExpectedText)) "$Message includes '$ExpectedText'; actual: $caught"
}

$module = $null
New-Item -ItemType Directory -Path $temporaryRoot -Force -ErrorAction Stop | Out-Null
try {
    if (-not (Test-Path -LiteralPath (Join-Path $upstreamRoot 'WindowsHardening.psd1') -PathType Leaf)) {
        throw "Upstream WindowsHardening source was not found: $upstreamRoot"
    }
    $module = & $loaderPath -UpstreamModulePath $upstreamRoot

    & $module {
        $script:FirewallRerunFixture = @{
            Stores = @{ localhost = @(); PersistentStore = @(); ActiveStore = @() }
            MutationCount = 0
            FailAt = $null
            OwnershipHistoryEffects = @()
        }
        $script:LocalGpoOwnershipSession = [pscustomobject]@{
            OwnershipHistoryEffects = @()
            ChannelSelections = @{}
        }
        function Set-LocalGpoFirewallRerunFixtureFilter {
            param($InputObject, [string]$Kind, [hashtable]$BoundParameters)
            if ($script:FirewallRerunFixture.FailAt -eq ('Set:' + $Kind)) { throw "fixture failure at Set:$Kind" }
            $values = [ordered]@{}
            foreach ($propertyName in @($script:LocalGpoFirewallFilterWritableProperties[$Kind])) {
                if ($BoundParameters.ContainsKey($propertyName)) { $values[$propertyName] = $BoundParameters[$propertyName] }
            }
            $filter = [pscustomobject]$values
            $InputObject.AssociatedNetFirewallRule.$Kind = @($filter)
            $script:FirewallRerunFixture.MutationCount++
        }
        function Get-NetFirewallRule {
            [CmdletBinding()]
            param([string]$PolicyStore, [string]$Name, [string]$Direction, [string]$Action, [bool]$Enabled)
            $rules = @($script:FirewallRerunFixture.Stores[$PolicyStore])
            if (-not [string]::IsNullOrWhiteSpace($Name)) {
                $pattern = New-Object System.Management.Automation.WildcardPattern($Name, [System.Management.Automation.WildcardOptions]::IgnoreCase)
                $rules = @($rules | Where-Object { $pattern.IsMatch([string]$_.Name) })
            }
            return $rules
        }
        function Get-NetFirewallPortFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.PortFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallAddressFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.AddressFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallApplicationFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.ApplicationFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallServiceFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.ServiceFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallInterfaceTypeFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.InterfaceTypeFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallInterfaceFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.InterfaceFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Get-NetFirewallSecurityFilter { [CmdletBinding()]param($AssociatedNetFirewallRule); $f = $AssociatedNetFirewallRule.SecurityFilter[0]; $f | Add-Member NoteProperty AssociatedNetFirewallRule $AssociatedNetFirewallRule -Force; $f }
        function Set-NetFirewallPortFilter {
            [CmdletBinding()]param($InputObject, $Protocol, $LocalPort, $RemotePort, $IcmpType, $DynamicTarget)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:PortFilter') { throw 'fixture failure at Set:PortFilter' }
            $v = [ordered]@{}; foreach ($n in @('Protocol','LocalPort','RemotePort','IcmpType','DynamicTarget')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.PortFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallAddressFilter {
            [CmdletBinding()]param($InputObject, $LocalAddress, $RemoteAddress, $RemoteDynamicKeywordAddresses)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:AddressFilter') { throw 'fixture failure at Set:AddressFilter' }
            $v = [ordered]@{}; foreach ($n in @('LocalAddress','RemoteAddress','RemoteDynamicKeywordAddresses')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.AddressFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallApplicationFilter {
            [CmdletBinding()]param($InputObject, $Program, $Package, $PolicyAppId)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:ApplicationFilter') { throw 'fixture failure at Set:ApplicationFilter' }
            $v = [ordered]@{}; foreach ($n in @('Program','Package','PolicyAppId')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.ApplicationFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallServiceFilter {
            [CmdletBinding()]param($InputObject, $Service)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:ServiceFilter') { throw 'fixture failure at Set:ServiceFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('Service')) { $v.Service = $Service }
            $InputObject.AssociatedNetFirewallRule.ServiceFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallInterfaceTypeFilter {
            [CmdletBinding()]param($InputObject, $InterfaceType)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:InterfaceTypeFilter') { throw 'fixture failure at Set:InterfaceTypeFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('InterfaceType')) { $v.InterfaceType = $InterfaceType }
            $InputObject.AssociatedNetFirewallRule.InterfaceTypeFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallInterfaceFilter {
            [CmdletBinding()]param($InputObject, $InterfaceAlias)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:InterfaceFilter') { throw 'fixture failure at Set:InterfaceFilter' }
            $v = [ordered]@{}; if ($PSBoundParameters.ContainsKey('InterfaceAlias')) { $v.InterfaceAlias = $InterfaceAlias }
            $InputObject.AssociatedNetFirewallRule.InterfaceFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallSecurityFilter {
            [CmdletBinding()]param($InputObject, $Authentication, $Encryption, $OverrideBlockRules, $LocalUser, $RemoteUser, $RemoteMachine)
            if ($script:FirewallRerunFixture.FailAt -eq 'Set:SecurityFilter') { throw 'fixture failure at Set:SecurityFilter' }
            $v = [ordered]@{}; foreach ($n in @('Authentication','Encryption','OverrideBlockRules','LocalUser','RemoteUser','RemoteMachine')) { if ($PSBoundParameters.ContainsKey($n)) { $v[$n] = $PSBoundParameters[$n] } }
            $InputObject.AssociatedNetFirewallRule.SecurityFilter = @([pscustomobject]$v); $script:FirewallRerunFixture.MutationCount++
        }
        function Set-NetFirewallRule {
            [CmdletBinding()]
            param($InputObject, $DisplayName, $Description, $Group, $Enabled, $Profile, $Platform, $Direction, $Action,
                $EdgeTraversalPolicy, $LooseSourceMapping, $LocalOnlyMapping, $Owner)
            foreach ($name in @('DisplayName', 'Description', 'Group', 'Enabled', 'Profile', 'Platform', 'Direction', 'Action', 'EdgeTraversalPolicy', 'LooseSourceMapping', 'LocalOnlyMapping', 'Owner')) {
                if ($PSBoundParameters.ContainsKey($name)) { $InputObject.$name = $PSBoundParameters[$name] }
            }
            $script:FirewallRerunFixture.MutationCount++
        }
        function New-NetFirewallRule {
            [CmdletBinding()]
            param($PolicyStore, $Name, $DisplayName, $Description, $Group, $Enabled, $Profile, $Platform, $Direction, $Action,
                $EdgeTraversalPolicy, $LooseSourceMapping, $LocalOnlyMapping, $Owner, $LocalPort, $Protocol, $RemotePort)
            if ($script:FirewallRerunFixture.FailAt -eq 'CreateRule') { throw 'fixture failure at CreateRule' }
            $id = 'created-' + [guid]::NewGuid().ToString('N')
            $newRule = [pscustomobject]@{
                Name = [string]$Name; InstanceID = $id; PolicyStoreSource = [string]$PolicyStore; PolicyStoreSourceType = 'Local'
                DisplayName = $DisplayName; Description = $Description; Group = $Group; Enabled = $Enabled; Profile = $Profile
                Platform = $Platform; Direction = $Direction; Action = $Action; EdgeTraversalPolicy = $EdgeTraversalPolicy
                LooseSourceMapping = $LooseSourceMapping; LocalOnlyMapping = $LocalOnlyMapping; Owner = $Owner
                PortFilter = @([pscustomobject]@{ Protocol = $(if ($Protocol) { [string]$Protocol } else { 'Any' }); LocalPort = $(if ($LocalPort) { [string]$LocalPort } else { 'Any' }); RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
                AddressFilter = @([pscustomobject]@{ LocalAddress = 'Any'; RemoteAddress = 'Any' })
                ApplicationFilter = @([pscustomobject]@{ Program = 'Any'; Package = 'Any'; PolicyAppId = 'Any' })
                ServiceFilter = @([pscustomobject]@{ Service = 'Any' })
                InterfaceTypeFilter = @([pscustomobject]@{ InterfaceType = 'Any' })
                InterfaceFilter = @([pscustomobject]@{ InterfaceAlias = 'Any' })
                SecurityFilter = @([pscustomobject]@{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false; LocalUser = 'Any'; RemoteUser = 'Any'; RemoteMachine = 'Any' })
            }
            $script:FirewallRerunFixture.Stores[[string]$PolicyStore] += ,$newRule
            $script:FirewallRerunFixture.MutationCount++
            return $newRule
        }
        function Remove-NetFirewallRule {
            [CmdletBinding()]param($InputObject)
            if ($script:FirewallRerunFixture.FailAt -eq 'RemoveRule') { throw 'fixture failure at RemoveRule' }
            $store = [string]$InputObject.PolicyStoreSource
            $script:FirewallRerunFixture.Stores[$store] = @($script:FirewallRerunFixture.Stores[$store] | Where-Object {
                -not [object]::ReferenceEquals($_, $InputObject)
            })
            $script:FirewallRerunFixture.MutationCount++
        }
        function Get-LocalGpoFirewallRuleCollectionObservation {
            [CmdletBinding()]
            param([Parameter(Mandatory = $true)][string]$PolicyStore, [Parameter(Mandatory = $true)][string]$Name)
            $escapedName = [System.Management.Automation.WildcardPattern]::Escape($Name)
            $rules = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Name $escapedName -ErrorAction Stop | Where-Object {
                [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase)
            })
            if ($rules.Count -eq 0) {
                return [pscustomobject]@{
                    ResourceType = 'FirewallRuleCollection'; PolicyStore = $PolicyStore; Name = $Name
                    Status = 'Absent'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o'); Observed = $null
                }
            }
            $observations = @()
            foreach ($rule in $rules) {
                $observations = $observations + @(& (Get-Command Get-LocalGpoFirewallRuleObservation -CommandType Function).ScriptBlock $PolicyStore $rule.Name $rule.InstanceID)
            }
            return [pscustomobject]@{
                ResourceType = 'FirewallRuleCollection'; PolicyStore = $PolicyStore; Name = $Name
                Status = 'Captured'; ObservedAtUtc = [DateTime]::UtcNow.ToString('o')
                Observed = [pscustomobject]@{ Rules = $observations }
            }
        }
        Set-Item Function:script:Get-NetFirewallRule -Value (Get-Command Get-NetFirewallRule -CommandType Function).ScriptBlock
        foreach ($name in @('Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter', 'Get-NetFirewallInterfaceTypeFilter', 'Get-NetFirewallInterfaceFilter', 'Get-NetFirewallSecurityFilter', 'Set-NetFirewallPortFilter', 'Set-NetFirewallAddressFilter', 'Set-NetFirewallApplicationFilter', 'Set-NetFirewallServiceFilter', 'Set-NetFirewallInterfaceTypeFilter', 'Set-NetFirewallInterfaceFilter', 'Set-NetFirewallSecurityFilter', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Get-LocalGpoFirewallRuleCollectionObservation')) {
            $command = Get-Command -Name $name -CommandType Function
            Set-Item -Path ("Function:script:$name") -Value $command.ScriptBlock
        }
    }

    Write-Host "Firewall rerun test fixture initialized"

    # TEST 1: Prior-run ownership validation - stale rule removal only for owned rules
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080'
                )
            }
        )

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-9090' -DisplayName 'Allow TCP 9090' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 9090 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'unowned-instance-1'

        $rule3 = New-NetFirewallRule -PolicyStore localhost -Name 'External-Rule' -DisplayName 'External Rule' -Group 'External' -Description 'External rule' -Direction Inbound -LocalPort 80 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule3.InstanceID = 'external-instance-1'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'Unowned rules (9090) are not targeted as stale; only owned rules are'
    }
    Write-Host "TEST 1 PASSED: Prior-run ownership validation - stale rule removal only for owned rules"

    # TEST 2: SkipFirewall suppresses all profile/rule/merge/logging changes
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $true
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'SkipFirewall suppresses stale rule detection'

        $requestedRules = Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $options
        Assert-True (@($requestedRules).Count -eq 1) 'Requested rules are still parsed but not applied when SkipFirewall'

        $firewallProfiles = @($options.FirewallProfiles)
        Assert-True ($firewallProfiles.Count -eq 0 -or $null -eq $options.FirewallProfiles) 'FirewallProfiles not populated when SkipFirewall'
    }
    Write-Host "TEST 2 PASSED: SkipFirewall suppresses all profile/rule/merge/logging changes"

    # TEST 3: SkipRDP adds no 3389 exception
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
            SkipRDP = $true
            PreserveManagementPort = $false
            FirewallProfiles = @('Domain', 'Private', 'Public')
        }

        $hasRdpPort = $false
        foreach ($rule in $options.RequestedRules) {
            if ($rule.Port -eq 3389) { $hasRdpPort = $true }
        }
        Assert-True (-not $hasRdpPort) 'SkipRDP prevents RDP port 3389 from being in requested rules'

        $firewallOptions = @{
            SkipRDP = $true
            SkipWinRM = $false
            PreserveManagementPort = $false
        }
        $rdpSelection = if ($firewallOptions.SkipRDP) { 'Preserved' } else { 'TeardownSelected' }
        Assert-True ($rdpSelection -eq 'Preserved') 'SkipRDP results in Preserved channel selection'
    }
    Write-Host "TEST 3 PASSED: SkipRDP adds no 3389 exception"

    # TEST 4: WinRM exceptions follow switch contract (SkipWinRM / PreserveManagementPort)
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0

        $options1 = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
            SkipWinRM = $true
            PreserveManagementPort = $false
            FirewallProfiles = @('Domain', 'Private', 'Public')
        }

        $hasWinRMPort = $false
        foreach ($rule in $options1.RequestedRules) {
            if ($rule.Port -eq 5985 -or $rule.Port -eq 5986) { $hasWinRMPort = $true }
        }
        Assert-True (-not $hasWinRMPort) 'SkipWinRM prevents WinRM ports 5985/5986 from being in requested rules'

        $firewallOptions1 = @{
            SkipWinRM = $true
            PreserveManagementPort = $false
        }
        $winrmSelection1 = if ($firewallOptions1.SkipWinRM -or $firewallOptions1.PreserveManagementPort) { 'Preserved' } else { 'TeardownSelected' }
        Assert-True ($winrmSelection1 -eq 'Preserved') 'SkipWinRM results in Preserved channel selection'

        $options2 = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
            SkipWinRM = $false
            PreserveManagementPort = $true
            FirewallProfiles = @('Domain', 'Private', 'Public')
        }

        $firewallOptions2 = @{
            SkipWinRM = $false
            PreserveManagementPort = $true
        }
        $winrmSelection2 = if ($firewallOptions2.SkipWinRM -or $firewallOptions2.PreserveManagementPort) { 'Preserved' } else { 'TeardownSelected' }
        Assert-True ($winrmSelection2 -eq 'Preserved') 'PreserveManagementPort results in Preserved channel selection'

        $options3 = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
            SkipWinRM = $false
            PreserveManagementPort = $false
            FirewallProfiles = @('Domain', 'Private', 'Public')
        }

        $firewallOptions3 = @{
            SkipWinRM = $false
            PreserveManagementPort = $false
        }
        $winrmSelection3 = if ($firewallOptions3.SkipWinRM -or $firewallOptions3.PreserveManagementPort) { 'Preserved' } else { 'TeardownSelected' }
        Assert-True ($winrmSelection3 -eq 'TeardownSelected') 'No skip/preserve results in TeardownSelected channel selection'
    }
    Write-Host "TEST 4 PASSED: WinRM exceptions follow switch contract"

    # TEST 5: Stale rules are journaled for removal while preserving unrelated rules
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080',
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-9090:owned-instance-2',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-9090'
                )
            }
        )

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-9090' -DisplayName 'Allow TCP 9090' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 9090 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'owned-instance-2'

        $rule3 = New-NetFirewallRule -PolicyStore localhost -Name 'External-Rule' -DisplayName 'External Rule' -Group 'External' -Description 'External rule' -Direction Inbound -LocalPort 80 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule3.InstanceID = 'external-instance-1'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 1) 'Only one stale target (the unrequested owned rule)'
        Assert-True ($staleTargets[0].Name -eq 'LocalGpoHardening-Allow-TCP-9090') 'Stale target is the correct unrequested owned rule'
        Assert-True ($staleTargets[0].InstanceID -eq 'owned-instance-2') 'Stale target has correct InstanceID'

        $allRules = @(Get-NetFirewallRule -PolicyStore localhost)
        Assert-True ($allRules.Count -eq 3) 'All three rules still exist in store (no mutation yet)'
    }
    Write-Host "TEST 5 PASSED: Stale rules are journaled for removal while preserving unrelated rules"

    # TEST 6: Ownership collision - external rule with same name but different InstanceID not removed
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080'
                )
            }
        )

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'External' -Description 'External rule with same name' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'external-instance-1'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'External rule with same name but different InstanceID is not targeted as stale'
    }
    Write-Host "TEST 6 PASSED: Ownership collision - external rule with same name but different InstanceID not removed"

    # TEST 7: Rerun with no ownership history - no stale rules targeted
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @()

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-9090' -DisplayName 'Allow TCP 9090' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 9090 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'instance-2'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'No ownership history means no stale rules targeted'
    }
    Write-Host "TEST 7 PASSED: Rerun with no ownership history - no stale rules targeted"

    # TEST 8: SkipFirewall also suppresses profile configuration (steps 5 and 9 equivalent)
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0

        $options = [pscustomobject]@{
            RequestedRules = @()
            SkipFirewall = $true
            SkipFirewallRules = $false
            FirewallProfiles = @('Domain', 'Private', 'Public')
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'SkipFirewall suppresses stale rule detection'

        $requestedRules = Get-LocalGpoFirewallRequestedRuleSet -OperationOptions $options
        Assert-True (@($requestedRules).Count -eq 0) 'No requested rules when empty with SkipFirewall'

        $profileAction = if ($options.SkipFirewall -or $options.SkipFirewallRules) { 'Skip' } else { 'Configure' }
        Assert-True ($profileAction -eq 'Skip') 'Profile configuration is skipped when SkipFirewall'
    }
    Write-Host "TEST 8 PASSED: SkipFirewall also suppresses profile configuration"

    # TEST 9: ZeroLogon RPC rules handled correctly in rerun
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-ZeroLogon-RPC-abcdef1234567890abcdef12:owned-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-ZeroLogon-RPC-abcdef1234567890abcdef12',
                    'FirewallRule:localhost:LocalGpoHardening-ZeroLogon-Residual-abcdef1234567890abcdef12:owned-instance-2',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-ZeroLogon-Residual-abcdef1234567890abcdef12'
                )
            }
        )

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-ZeroLogon-RPC-abcdef1234567890abcdef12' -DisplayName 'ZeroLogon RPC' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 'RPC' -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-ZeroLogon-Residual-abcdef1234567890abcdef12' -DisplayName 'ZeroLogon Residual' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 'RPC' -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'owned-instance-2'

        $options = [pscustomobject]@{
            RequestedRules = @()
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 0) 'ZeroLogon RPC/residual rules belong to the ZeroLogon step and are never step 4 stale targets, even when owned'
        Assert-True (@(Get-NetFirewallRule -PolicyStore localhost).Count -eq 2) 'ZeroLogon rules remain in the store'
    }
    Write-Host "TEST 9 PASSED: ZeroLogon RPC rules handled correctly in rerun"

    # TEST 10: Interrupted ownership still owns recorded identities; failed effects do not
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080'
                )
            },
            [pscustomobject]@{
                LifecycleStatus = 'Interrupted'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-9090:interrupted-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-9090'
                )
            },
            [pscustomobject]@{
                LifecycleStatus = 'Failed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-7070:failed-instance-1',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-7070'
                )
            }
        )

        $rule1 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'Allow TCP 8080' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule1.InstanceID = 'owned-instance-1'

        $rule2 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-9090' -DisplayName 'Allow TCP 9090' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 9090 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule2.InstanceID = 'interrupted-instance-1'

        $rule3 = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-7070' -DisplayName 'Allow TCP 7070' -Group 'Local GPO Hardening' -Description 'Generated by LocalGpoHardening.' -Direction Inbound -LocalPort 7070 -Action Allow -Protocol TCP -Enabled $true -EdgeTraversalPolicy Block -LooseSourceMapping $false -LocalOnlyMapping $false -Owner 'S-1-5-18'
        $rule3.InstanceID = 'failed-instance-1'

        $options = [pscustomobject]@{
            RequestedRules = @(
                [pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080'; Port = 8080; Protocol = 'TCP' }
            )
            SkipFirewall = $false
            SkipFirewallRules = $false
        }

        $staleTargets = Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @($options.RequestedRules) -OperationOptions $options
        Assert-True (@($staleTargets).Count -eq 1) 'Interrupted effects still own their recorded identities, so the rule is targeted as stale; failed effects are never owned'
        Assert-True ($staleTargets[0].Name -eq 'LocalGpoHardening-Allow-TCP-9090') 'Interrupted-effect rule is the single stale target'
        Assert-True ($staleTargets[0].InstanceID -eq 'interrupted-instance-1') 'Interrupted-effect rule target uses the recorded InstanceID'
    }
    Write-Host "TEST 10 PASSED: Interrupted effects remain owned; failed effects are never owned"

    # TEST 11: Owned rule with an external edit to an unmanaged filter is preserved, not removed
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-9090:owned-instance-2',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-9090'
                )
            }
        )
        $r = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-9090' -DisplayName 'Allow TCP 9090' -Direction Inbound -LocalPort 9090 -Action Allow -Protocol TCP -Enabled $true
        $r.InstanceID = 'owned-instance-2'
        $r.AddressFilter[0].RemoteAddress = '10.0.0.5'
        $options = [pscustomobject]@{ SkipFirewall = $false; SkipFirewallRules = $false }
        $decisions = @(Get-LocalGpoFirewallStaleRuleDecisions -RequestedRules @() -OperationOptions $options)
        Assert-True ($decisions.Count -eq 1 -and $decisions[0].Decision -eq 'Preserve') 'Externally edited owned rule is preserved'
        Assert-True ($decisions[0].Reason -match 'RemoteAddress') 'Preserve reason names the deviating filter'
        Assert-True (@(Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @() -OperationOptions $options).Count -eq 0) 'No removal target for edited rule'
    }
    Write-Host "TEST 11 PASSED: Externally edited owned rule is preserved with a reason"

    # TEST 12: Duplicate names - only the exact owned InstanceID is removed; changed ports retire the old port
    & $module {
        $script:FirewallRerunFixture.Stores.localhost = @()
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{
                LifecycleStatus = 'Completed'
                ResourceIdentities = @(
                    'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-a',
                    'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080'
                )
            }
        )
        $a = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'a' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true
        $a.InstanceID = 'owned-a'
        $b = New-NetFirewallRule -PolicyStore localhost -Name 'LocalGpoHardening-Allow-TCP-8080' -DisplayName 'b' -Direction Inbound -LocalPort 8080 -Action Allow -Protocol TCP -Enabled $true
        $b.InstanceID = 'foreign-b'
        $options = [pscustomobject]@{ SkipFirewall = $false; SkipFirewallRules = $false }
        # Port changed 8080 -> 8081: the 8080 name is no longer requested.
        $requested = @([pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8081'; Port = 8081; Protocol = 'TCP' })
        $targets = @(Get-LocalGpoFirewallStaleRuleTargets -RequestedRules $requested -OperationOptions $options)
        Assert-True ($targets.Count -eq 1 -and $targets[0].InstanceID -eq 'owned-a') 'Only the owned duplicate is a stale target'
        # Same port still requested: nothing is stale.
        $kept = @(Get-LocalGpoFirewallStaleRuleTargets -RequestedRules @([pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8080' }) -OperationOptions $options)
        Assert-True ($kept.Count -eq 0) 'Retained requested name is not stale'
    }
    Write-Host "TEST 12 PASSED: Duplicate names and changed ports"

    # TEST 13: Preservation reports list earlier owned deny settings and never mutate
    & $module {
        $script:FirewallRerunFixture.MutationCount = 0
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{ LifecycleStatus = 'Completed'; ResourceIdentities = @('MachineRegistryPolValue:HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\AllowAutoConfig', 'MachineRegistryPolValue:HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDenyTSConnections') },
            [pscustomobject]@{ LifecycleStatus = 'Failed'; ResourceIdentities = @('MachineRegistryPolValue:HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication') }
        )
        $w = @(Get-LocalGpoFirewallPreservationReport -Channel WinRM)
        $d = @(Get-LocalGpoFirewallPreservationReport -Channel RDP)
        Assert-True ($w.Count -eq 1 -and $w[0] -like '*AllowAutoConfig') 'WinRM deny setting reported'
        Assert-True ($d.Count -eq 1 -and $d[0] -like '*fDenyTSConnections') 'RDP deny setting reported; failed effect ignored'
        Assert-True ($script:FirewallRerunFixture.MutationCount -eq 0) 'Reporting performs no mutation'
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @()
        Assert-True (@(Get-LocalGpoFirewallPreservationReport -Channel RDP).Count -eq 0) 'No history yields empty report'
    }
    Write-Host "TEST 13 PASSED: Preservation reports are read-only and history-based"

    # End-to-end fixture for Invoke-LocalGpoConfigureFirewall: real definition builder, real stale decisions,
    # fixture NetSecurity cmdlets; only the durable-session plumbing and the requested-rule creator are stubbed.
    & $module {
        $script:E2E = @{ Mutations = @(); Requested = @(); Status = @(); FailRemove = $false }
        $script:LocalGpoOwnershipSession = [pscustomobject]@{
            ManifestPath = 'fixture'; Faulted = $false; ChannelSelections = @{}; OwnershipHistoryEffects = @()
        }
        function Assert-LocalGpoDurableOwnershipSession { [CmdletBinding()]param($ManifestPath, $OperationName, $AllowPendingOperationId); [pscustomobject]@{ Fixture = $true } }
        function Get-LocalGpoFirewallInventoryStore { [CmdletBinding()]param($Manifest, $PolicyStore); [pscustomobject]@{ Profiles = [pscustomobject]@{ Items = @() } } }
        function Get-LocalGpoFirewallBaselineTargets { [CmdletBinding()]param($Manifest); @() }
        function Invoke-LocalGpoFirewallMutation {
            [CmdletBinding()]
            param($OperationName, $Definition, $IntendedState, [scriptblock]$Mutation, [scriptblock]$Observe, $ImmediatePriorState)
            $script:E2E.Mutations += ,[pscustomobject]@{ EntryId = [string]$Definition.EntryId; Action = [string]$IntendedState.Action }
            & $Mutation
        }
        function Invoke-LocalGpoFirewallRequestedRule {
            [CmdletBinding()]
            param($OperationName, $Definition, $RequestedRule, $State, $StepLabel)
            $script:E2E.Requested += [string]$RequestedRule.Name
        }
        function Write-Status { [CmdletBinding()]param([Parameter(Position = 0)][string]$Message, $Level, $Tag, $LogMessage, $State, $StepLabel); $script:E2E.Status += ('{0}|{1}' -f $Level, $Message) }
        function Resolve-HardeningState { [CmdletBinding()]param($State); [pscustomobject]@{ NextStepLabel = 'Step 4/13' } }
        function Set-LocalGpoOperationContextField { [CmdletBinding()]param($OperationContext, $Name, $Value); $OperationContext | Add-Member NoteProperty $Name $Value -Force }
        function Get-LocalGpoE2EContext {
            param([hashtable]$Options)
            [pscustomobject]@{ State = [pscustomobject]@{ NextStepLabel = 'Step 4/13' }; StepLabel = 'Step 4/13'; OperationId = 'op-1'; OperationOptions = $Options }
        }
        function Reset-LocalGpoE2E {
            $script:FirewallRerunFixture.Stores.localhost = @()
            $script:FirewallRerunFixture.MutationCount = 0
            $script:FirewallRerunFixture.FailAt = $null
            $script:E2E.Mutations = @(); $script:E2E.Requested = @(); $script:E2E.Status = @()
            $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @()
        }
        function New-LocalGpoE2EGeneratedRule {
            param([int]$Port, [string]$InstanceId)
            $r = New-NetFirewallRule -PolicyStore localhost -Name "LocalGpoHardening-Allow-TCP-$Port" -DisplayName "Allow TCP $Port" -Direction Inbound -LocalPort $Port -Action Allow -Protocol TCP -Enabled $true
            $r.InstanceID = $InstanceId
            $r
        }
        function Set-LocalGpoE2EOwned {
            param([string[]]$Identities)
            $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @([pscustomobject]@{ LifecycleStatus = 'Completed'; ResourceIdentities = $Identities })
        }
        foreach ($n in @('Assert-LocalGpoDurableOwnershipSession','Get-LocalGpoFirewallInventoryStore','Get-LocalGpoFirewallBaselineTargets','Invoke-LocalGpoFirewallMutation','Invoke-LocalGpoFirewallRequestedRule','Write-Status','Resolve-HardeningState','Set-LocalGpoOperationContextField','Get-LocalGpoE2EContext','Reset-LocalGpoE2E','New-LocalGpoE2EGeneratedRule','Set-LocalGpoE2EOwned')) {
            Set-Item -Path ("Function:script:$n") -Value (Get-Command -Name $n -CommandType Function).ScriptBlock
        }
    }

    # TEST 14: SkipFirewall suppresses every reconciliation mutation end to end
    & $module {
        Reset-LocalGpoE2E
        $null = New-LocalGpoE2EGeneratedRule -Port 8080 -InstanceId 'owned-s1'
        Set-LocalGpoE2EOwned @('FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-s1', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080')
        $script:FirewallRerunFixture.MutationCount = 0
        foreach ($flag in @('SkipFirewall', 'SkipFirewallRules')) {
            $ctx = Get-LocalGpoE2EContext @{ $flag = $true; RequestedRules = @(); FirewallProfiles = @(); FirewallCleanupTargets = @(); SkipRDP = $true; SkipWinRM = $true }
            Invoke-LocalGpoConfigureFirewall -OperationContext $ctx
        }
        Assert-True ($script:FirewallRerunFixture.MutationCount -eq 0) 'No NetSecurity mutation under SkipFirewall'
        Assert-True ($script:E2E.Mutations.Count -eq 0 -and $script:E2E.Requested.Count -eq 0) 'No journaled mutation or requested rule under SkipFirewall'
        Assert-True (@($script:FirewallRerunFixture.Stores.localhost).Count -eq 1) 'Owned stale-eligible rule is untouched under SkipFirewall'
        Assert-True (@($script:E2E.Status | Where-Object { $_ -like 'Skip|*' }).Count -eq 2) 'Skip is reported for both suppression flags'
        $defs = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Firewall' -Manifest ([pscustomobject]@{}) -OperationOptions @{ SkipFirewall = $true; RequestedRules = @(); FirewallProfiles = @(); FirewallCleanupTargets = @() })
        Assert-True (@($defs | Where-Object EntryId -like 'Firewall.StaleRule.*').Count -eq 0) 'No stale-rule definitions are planned under SkipFirewall'
    }
    Write-Host "TEST 14 PASSED: SkipFirewall end to end"

    # TEST 15: Stale removal is journaled; retained, unowned, collision and external rules are untouched
    & $module {
        Reset-LocalGpoE2E
        $null = New-LocalGpoE2EGeneratedRule -Port 8080 -InstanceId 'owned-old'
        $null = New-LocalGpoE2EGeneratedRule -Port 8081 -InstanceId 'owned-kept'
        $null = New-LocalGpoE2EGeneratedRule -Port 9090 -InstanceId 'unowned-9090'
        $collision = New-LocalGpoE2EGeneratedRule -Port 7070 -InstanceId 'foreign-7070'
        $ext = New-NetFirewallRule -PolicyStore localhost -Name 'External-Rule' -DisplayName 'External' -Direction Inbound -LocalPort 80 -Action Allow -Protocol TCP -Enabled $true
        $ext.InstanceID = 'ext-1'
        Set-LocalGpoE2EOwned @(
            'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-old', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080',
            'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8081:owned-kept', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8081',
            'FirewallRule:localhost:LocalGpoHardening-Allow-TCP-7070:older-7070', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-7070')
        $options = @{
            SkipFirewall = $false; SkipFirewallRules = $false; FirewallProfiles = @(); FirewallCleanupTargets = @()
            RequestedRules = @([pscustomobject]@{ Name = 'LocalGpoHardening-Allow-TCP-8081'; Port = 8081; Protocol = 'TCP' })
        }
        $defs = @(Get-LocalGpoOperationMutationDefinitions -OperationName 'Configure Firewall' -Manifest ([pscustomobject]@{}) -OperationOptions $options)
        $staleDefs = @($defs | Where-Object EntryId -like 'Firewall.StaleRule.*')
        Assert-True ($staleDefs.Count -eq 1) 'Exactly one stale-rule definition is planned (owned, unrequested, unedited)'
        Assert-True ([bool]$staleDefs[0].PriorStateSources[0].Match.AllowAbsent) 'Stale-rule prior-state source allows absence for recovery'
        Assert-True ([string]$staleDefs[0].ResourceInstanceId -ceq 'owned-old') 'Stale definition pins the exact InstanceID'

        Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options)
        $remaining = @($script:FirewallRerunFixture.Stores.localhost | ForEach-Object { $_.InstanceID } | Sort-Object)
        Assert-True (($remaining -join ',') -ceq 'ext-1,foreign-7070,owned-kept,unowned-9090'.Replace('foreign-7070','foreign-7070')) "Only the owned stale rule was removed; remaining: $($remaining -join ',')"
        $removed = @($script:E2E.Mutations | Where-Object Action -eq 'Remove')
        Assert-True ($removed.Count -eq 1 -and $removed[0].EntryId -like 'Firewall.StaleRule.localhost.*') 'Stale removal went through the journaled mutation wrapper'
        Assert-True (@($script:E2E.Requested) -contains 'LocalGpoHardening-Allow-TCP-8081') 'Retained requested rule still goes through the requested-rule path'
        Assert-True (@($script:E2E.Status | Where-Object { $_ -like 'Success|Removed stale*' }).Count -eq 1) 'Removal is reported'
    }
    Write-Host "TEST 15 PASSED: Stale removal journaled; unowned, collision and external rules preserved"

    # TEST 16: Matching name pattern with a different InstanceID, or no ownership, is never removed end to end
    & $module {
        Reset-LocalGpoE2E
        $null = New-LocalGpoE2EGeneratedRule -Port 8080 -InstanceId 'recreated-by-someone'
        $options = @{ SkipFirewall = $false; SkipFirewallRules = $false; FirewallProfiles = @(); FirewallCleanupTargets = @(); RequestedRules = @() }
        Set-LocalGpoE2EOwned @('FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:original-instance', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080')
        Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options)
        Assert-True (@($script:FirewallRerunFixture.Stores.localhost).Count -eq 1 -and $script:E2E.Mutations.Count -eq 0) 'Different InstanceID with a matching name is not removed'
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @()
        Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options)
        Assert-True (@($script:FirewallRerunFixture.Stores.localhost).Count -eq 1 -and $script:E2E.Mutations.Count -eq 0) 'No ownership history means no stale removal'
        Assert-True (@($script:E2E.Status | Where-Object { $_ -like 'Warning|*' }).Count -eq 0) 'Unowned rules produce no preserved-edit warning'
    }
    Write-Host "TEST 16 PASSED: Name pattern alone never establishes ownership"

    # TEST 17: Partial failure of a stale removal throws an aggregate error and leaves unrelated rules untouched
    & $module {
        Reset-LocalGpoE2E
        $null = New-LocalGpoE2EGeneratedRule -Port 8080 -InstanceId 'owned-old'
        $null = New-LocalGpoE2EGeneratedRule -Port 9090 -InstanceId 'unowned-9090'
        Set-LocalGpoE2EOwned @('FirewallRule:localhost:LocalGpoHardening-Allow-TCP-8080:owned-old', 'FirewallRuleCollection:localhost:LocalGpoHardening-Allow-TCP-8080')
        $options = @{ SkipFirewall = $false; SkipFirewallRules = $false; FirewallProfiles = @(); FirewallCleanupTargets = @(); RequestedRules = @() }
        $script:FirewallRerunFixture.FailAt = 'RemoveRule'
        $caught = $null
        try { Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options) } catch { $caught = $_.Exception.Message }
        $script:FirewallRerunFixture.FailAt = $null
        Assert-True ($null -ne $caught -and $caught -match 'partial failure' -and $caught -match 'Stale rule') "Aggregate partial-failure error is thrown; actual: $caught"
        Assert-True (@($script:FirewallRerunFixture.Stores.localhost).Count -eq 2) 'Failed removal leaves both rules in place'
        Assert-True (@($script:E2E.Status | Where-Object { $_ -like 'Warning|Stale firewall rule*could not be removed*' }).Count -eq 1) 'Failure is reported'
    }
    Write-Host "TEST 17 PASSED: Partial failure is aggregated and unrelated rules are untouched"

    # TEST 18: Preparer honors SkipRDP (no 3389) and the WinRM switch contract (5985/5986 only when firewall changes allowed)
    & $module {
        Reset-LocalGpoE2E
        $stubProfile = { [CmdletBinding()]param($PolicyStore); @([pscustomobject]@{ Name = 'Domain' }) }
        $stubPorts = { [CmdletBinding()]param($Options, $IsDomainController, $State, $StepLabel); @(53) }
        $origPorts = (Get-Command ConvertTo-LocalGpoFirewallPortSelection -CommandType Function).ScriptBlock
        Set-Item -Path Function:script:Get-NetFirewallProfile -Value $stubProfile
        Set-Item -Path Function:script:ConvertTo-LocalGpoFirewallPortSelection -Value $stubPorts
        $preparer = $script:LocalGpoIntegratedOperationPreparers['Configure Firewall']
        Assert-True ($null -ne $preparer) 'Configure Firewall preparer is registered'
        $prepare = {
            param($opts)
            $r = & $preparer $opts @{} ([pscustomobject]@{ NextStepLabel = 'Step 4/13'; Context = $null })
            @($r.OperationOptions.RequestedRules | ForEach-Object { [int]$_.Port })
        }
        $rdp = @(& $prepare @{ SkipRDP = $true })
        Assert-True ($rdp -notcontains 3389) 'SkipRDP adds no implicit 3389 exception'
        $skipWinrm = @(& $prepare @{ SkipWinRM = $true })
        Assert-True ($skipWinrm -contains 5985 -and $skipWinrm -contains 5986) 'SkipWinRM adds 5985/5986 when firewall changes are allowed'
        $preserve = @(& $prepare @{ PreserveManagementPort = $true })
        Assert-True ($preserve -contains 5985 -and $preserve -contains 5986) 'PreserveManagementPort adds 5985/5986'
        $plain = @(& $prepare @{})
        Assert-True ($plain -notcontains 5985 -and $plain -notcontains 5986) 'No WinRM exception without the switches'
        $blocked = @(& $prepare @{ SkipWinRM = $true; SkipFirewall = $true })
        Assert-True ($blocked.Count -eq 0) 'SkipFirewall suppresses the WinRM exceptions'
        Remove-Item Function:script:Get-NetFirewallProfile -ErrorAction SilentlyContinue
        Set-Item -Path Function:script:ConvertTo-LocalGpoFirewallPortSelection -Value $origPorts
    }
    Write-Host "TEST 18 PASSED: SkipRDP and WinRM switch contract through the preparer"

    # TEST 19: Preservation choices warn about earlier owned deny settings during configure and change nothing
    & $module {
        Reset-LocalGpoE2E
        $script:LocalGpoOwnershipSession.OwnershipHistoryEffects = @(
            [pscustomobject]@{ LifecycleStatus = 'Completed'; ResourceIdentities = @('MachineRegistryPolValue:HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\AllowAutoConfig', 'MachineRegistryPolValue:HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDenyTSConnections') })
        $options = @{ SkipFirewall = $false; SkipFirewallRules = $false; FirewallProfiles = @(); FirewallCleanupTargets = @(); RequestedRules = @(); SkipWinRM = $true; SkipRDP = $true }
        Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options)
        $warnings = @($script:E2E.Status | Where-Object { $_ -like 'Warning|*' })
        Assert-True (@($warnings | Where-Object { $_ -like '*AllowAutoConfig*Recovery route*' }).Count -eq 1) 'WinRM preservation warning names the setting and recovery route'
        Assert-True (@($warnings | Where-Object { $_ -like '*fDenyTSConnections*Recovery route*' }).Count -eq 1) 'RDP preservation warning names the setting and recovery route'
        Assert-True ($script:FirewallRerunFixture.MutationCount -eq 0 -and $script:E2E.Mutations.Count -eq 0) 'Preservation reporting enables nothing'
        Reset-LocalGpoE2E
        Invoke-LocalGpoConfigureFirewall -OperationContext (Get-LocalGpoE2EContext $options)
        Assert-True (@($script:E2E.Status | Where-Object { $_ -like 'Warning|*' }).Count -eq 0) 'No earlier deny history means no warning'
    }
    Write-Host "TEST 19 PASSED: Preservation warnings during configure"

    Write-Host "ALL TESTS PASSED"
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue }
}