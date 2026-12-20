#Requires -Version 5.1

# Initialize-Context.ps1 - Hardening context: data files and port definitions.

# -- Module constants ---------------------------------------------------------

# Missing Data files are pulled from the product repo's Data folder (base URL: Data/Distribution.psd1).
# No trailing slash: callers append "/<file>".
$script:CcdcRepoUrl = "$script:CcdcBaseUrl/WindowsHardening/Data"
$script:RequiredFiles = @('ports.json', 'patchURLs.json', 'wordlist.txt')
$script:FallbackPorts = @{
    ports = @{
        '53'   = @{ description = 'DNS' }
        '3389' = @{ description = 'RDP' }
        '80'   = @{ description = 'HTTP' }
        '445'  = @{ description = 'SMB' }
        '139'  = @{ description = 'NetBIOS Session' }
        '22'   = @{ description = 'SSH' }
        '88'   = @{ description = 'Kerberos' }
        '67'   = @{ description = 'DHCP Server' }
        '68'   = @{ description = 'DHCP Client' }
        '135'  = @{ description = 'RPC' }
        '389'  = @{ description = 'LDAP' }
        '636'  = @{ description = 'LDAPS' }
        '3268' = @{ description = 'Global Catalog' }
        '3269' = @{ description = 'Global Catalog SSL' }
        '464'  = @{ description = 'Kerberos Change/Set Password' }
    }
}

function Initialize-Context {
    [CmdletBinding()]
    param([object]$State = $null)

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName "Initialize Context" -ScriptBlock {
        # Data files ship in the module's Data folder; download only if one is missing
        if (-not (Test-Path $script:DataPath)) {
            New-Item -Path $script:DataPath -ItemType Directory -Force | Out-Null
        }
        foreach ($file in $script:RequiredFiles) {
            $filename = $(Split-Path -Path $file -Leaf)
            $target = Join-Path $script:DataPath $filename
            if (-not (Test-Path $target)) {
                Write-Status "Downloading $filename (missing from Data\)" -State $State
                try {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                    Invoke-WebRequest -Uri "$script:CcdcRepoUrl/$file" -OutFile $target
                    Write-Status -Level Success "Downloaded $filename" -LogOnly -State $State
                } catch {
                    # Non-fatal: each consumer checks for its own file (ports.json has a fallback).
                    Write-Status -Level Warning "Failed to download $filename : $($_.Exception.Message)" -State $State
                }
            } else {
                Write-Verbose "File already exists: $filename"
            }
        }

        # Load port data
        $portsFile = Join-Path $script:DataPath 'ports.json'
        if (Test-Path $portsFile) {
            $State.Context.Ports = Get-Content -Path $portsFile -Raw | ConvertFrom-Json
            Write-Status "Loaded ports configuration from ports.json" -LogOnly -State $State
        } else {
            # The fallback definition is shared module configuration. Copy the
            # nested hashtables so callers can adjust their run's port metadata
            # without mutating the defaults or another run state's context.
            $portsCopy = @{ ports = @{} }
            foreach ($port in $script:FallbackPorts.ports.GetEnumerator()) {
                $portsCopy.ports[$port.Key] = @{ description = $port.Value.description }
            }
            $State.Context.Ports = $portsCopy
            Write-Status -Level Warning "ports.json not found, using fallback port definitions" -State $State
        }

    }
}
