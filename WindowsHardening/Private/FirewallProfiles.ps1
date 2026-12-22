#Requires -Version 5.1

# FirewallProfiles.ps1 - Loader and read helpers for Data/FirewallProfiles.psd1, the local
# firewall port catalog (baseline, management ports, service profiles, port labels).
# Private: not exported. The catalog ships inside the module and has no fallback; a
# missing or malformed file is a hard error because the baseline cannot be guessed.

$script:CcdcFirewallProfileCatalog = $null

function Get-FirewallProfileCatalog {
    <#
    .SYNOPSIS
        Returns the firewall catalog hashtable (Version, Baseline, Management, Profiles, Labels).
    .PARAMETER Path
        Alternate .psd1 (tests). An explicit path is validated and never cached.
    .PARAMETER Refresh
        Re-read the default file instead of using the cached copy.
    #>
    [CmdletBinding()]
    param(
        [string]$Path,
        [switch]$Refresh
    )

    if (-not $Path) {
        if ($script:CcdcFirewallProfileCatalog -and -not $Refresh) { return $script:CcdcFirewallProfileCatalog }
        $Path = Join-Path (Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'Data') 'FirewallProfiles.psd1'
        $useCache = $true
    }
    if (-not (Test-Path -LiteralPath $Path)) { throw "Firewall profile catalog is missing: $Path" }
    $catalog = Import-PowerShellDataFile -LiteralPath $Path
    foreach ($section in 'Version', 'Baseline', 'Management', 'Profiles', 'Labels') {
        if (-not $catalog.ContainsKey($section)) { throw "Firewall profile catalog $Path has no '$section' section." }
    }
    if ($useCache) { $script:CcdcFirewallProfileCatalog = $catalog }
    return $catalog
}

function ConvertTo-FirewallCatalogEntry {
    # Flattens one catalog entry into the public output shape (see Get-FirewallProfilePorts).
    param([string]$Source, [string]$Direction, [hashtable]$Entry, [hashtable]$Labels)
    $ports = @()
    if ($Entry.ContainsKey('Ports')) { $ports = @($Entry.Ports | ForEach-Object { [string]$_ }) }
    $portLabels = @($ports | ForEach-Object { if ($Labels.ContainsKey($_)) { $Labels[$_] } else { "Port-$_" } })
    [pscustomobject]@{
        Source    = $Source
        Direction = $Direction
        Name      = [string]$Entry.Name
        Protocol  = [string]$Entry.Protocol
        Ports     = [string[]]$ports
        IcmpType  = if ($Entry.ContainsKey('IcmpType')) { [int]$Entry.IcmpType } else { $null }
        Scope     = if ($Entry.ContainsKey('Scope')) { [string]$Entry.Scope } else { $null }
        Optional  = [bool]($Entry.ContainsKey('Optional') -and $Entry.Optional)
        Labels    = [string[]]$portLabels
    }
}

function Get-FirewallProfileNames {
    <#
    .SYNOPSIS
        Returns profile names in display order (the catalog's Order field).
    #>
    [CmdletBinding()]
    param()
    $profiles = (Get-FirewallProfileCatalog).Profiles
    return [string[]]@($profiles.Keys | Sort-Object { [int]$profiles[$_].Order }, { $_ })
}

function Get-FirewallProfileInfo {
    <#
    .SYNOPSIS
        Returns one object per profile: Name, Label, Scored, Order, in display order.
    #>
    [CmdletBinding()]
    param([string[]]$Name)
    $profiles = (Get-FirewallProfileCatalog).Profiles
    $names = if ($Name) { $Name } else { Get-FirewallProfileNames }
    foreach ($n in $names) {
        if (-not $profiles.ContainsKey($n)) { throw "Unknown firewall profile '$n'. Valid: $((Get-FirewallProfileNames) -join ', ')" }
        [pscustomobject]@{
            Name   = $n
            Label  = [string]$profiles[$n].Label
            Scored = [bool]$profiles[$n].Scored
            Order  = [int]$profiles[$n].Order
        }
    }
}

function Get-FirewallProfilePorts {
    <#
    .SYNOPSIS
        Lists the ports/protocols of one or more profiles as flat objects.
    .DESCRIPTION
        Output objects: Source (profile name), Direction (Inbound|Outbound), Name, Protocol
        (TCP|UDP|ICMPv4|ICMPv6), Ports ([string[]], ranges as 'low-high'; empty for ICMP),
        IcmpType ([int] or $null), Scope ($null for profiles), Optional ([bool]), Labels
        ([string[]], one per port). Optional entries are left out unless -IncludeOptional.
    .PARAMETER Name
        Profile names (case-insensitive match against the catalog). Unknown name = error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]]$Name,
        [ValidateSet('Inbound', 'Outbound', 'Both')][string]$Direction = 'Both',
        [switch]$IncludeOptional
    )
    $catalog = Get-FirewallProfileCatalog
    foreach ($n in $Name) {
        $key = @($catalog.Profiles.Keys | Where-Object { $_ -eq $n }) | Select-Object -First 1
        if (-not $key) { throw "Unknown firewall profile '$n'. Valid: $((Get-FirewallProfileNames) -join ', ')" }
        foreach ($dir in 'Inbound', 'Outbound') {
            if ($Direction -ne 'Both' -and $Direction -ne $dir) { continue }
            if (-not $catalog.Profiles[$key].ContainsKey($dir)) { continue }
            foreach ($entry in @($catalog.Profiles[$key][$dir])) {
                $row = ConvertTo-FirewallCatalogEntry -Source $key -Direction $dir -Entry $entry -Labels $catalog.Labels
                if ($row.Optional -and -not $IncludeOptional) { continue }
                $row
            }
        }
    }
}

function Get-FirewallBaselinePorts {
    <#
    .SYNOPSIS
        Lists the always-allowed baseline entries (same output shape as Get-FirewallProfilePorts,
        Source = 'Baseline', Scope set).
    .PARAMETER Scope
        Keep only these scopes: All, DomainJoined, DC, Splunk. Default: every scope.
        Typical use: -Scope All (+ DomainJoined when joined, + DC on a DC, + Splunk when an address is given).
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('All', 'DomainJoined', 'DC', 'Splunk')][string[]]$Scope,
        [ValidateSet('Inbound', 'Outbound', 'Both')][string]$Direction = 'Both'
    )
    $catalog = Get-FirewallProfileCatalog
    foreach ($dir in 'Inbound', 'Outbound') {
        if ($Direction -ne 'Both' -and $Direction -ne $dir) { continue }
        foreach ($entry in @($catalog.Baseline[$dir])) {
            if ($Scope -and $entry.Scope -notin $Scope) { continue }
            ConvertTo-FirewallCatalogEntry -Source 'Baseline' -Direction $dir -Entry $entry -Labels $catalog.Labels
        }
    }
}

function Get-FirewallManagementPorts {
    <#
    .SYNOPSIS
        Returns the remote-access ports: objects Name (SSH|RDP|WinRM), Protocol, Ports ([string[]]).
        Prompt-only, default none; never part of a profile.
    #>
    [CmdletBinding()]
    param()
    $management = (Get-FirewallProfileCatalog).Management
    foreach ($n in @($management.Keys | Sort-Object)) {
        [pscustomobject]@{ Name = $n; Protocol = [string]$management[$n].Protocol; Ports = [string[]]@($management[$n].Ports | ForEach-Object { [string]$_ }) }
    }
}

function Get-FirewallPortLabel {
    <#
    .SYNOPSIS
        Returns the catalog label for a port ('443') or range ('50000-50100'), or $null when the
        catalog has none (the caller then falls back to its own default, e.g. 'Port-<n>').
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Port)
    $labels = (Get-FirewallProfileCatalog).Labels
    if ($labels.ContainsKey($Port)) { return [string]$labels[$Port] }
    return $null
}
