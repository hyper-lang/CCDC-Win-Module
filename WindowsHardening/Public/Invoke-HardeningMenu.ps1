function Invoke-HardeningMenu {
    <#
    .SYNOPSIS
        Interactive menu for running individual hardening steps or sections.
    .DESCRIPTION
        Loops until Q. The main screen lists the sections; a section letter (U, N, S, L, P)
        opens that section's options. Existing option numbers stay fixed and can be typed
        from any screen: 1 runs the full sequence (Invoke-WindowsHardening, which starts a new
        log), 2-4 run one section, 5-20 run single steps. Several options can be given at
        once (e.g. 9,10,13 or 13-15) and run in the order typed. With -Force and
        -Selection, runs one option and returns (no loop).
    #>
    [CmdletBinding()]
    param(
        [switch]$Force,

        [string]$Selection,

        [int[]]$FirewallPorts,

        [int[]]$AdditionalPorts,

        [switch]$PreserveManagementPort,

        [string]$SplunkIP,

        [string]$SaltPhrase,

        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # Primary menu actions. Folder contents are available through Browse.
    $menuOptions = @(
        @{ Key = '1';  Label = 'Harden Everything  - Invoke-WindowsHardening (all sections, new log)' }
        @{ Key = 'A';  Label = 'Re-run setup (new log file)' }
        @{ Key = 'B';  Label = 'Browse folders and run a function' }
        @{ Key = '0';  Label = 'Print Execution Summary' }
    )

    function Invoke-FolderBrowser {
        param([object]$State = $null)
        if (-not $State) { $State = Resolve-HardeningState -State $State }
        # This function is dot-sourced from Public/, so PSScriptRoot is that
        # directory; the module root is its parent.
        $moduleRoot = Split-Path -Parent $PSScriptRoot
        $publicPath = Join-Path $moduleRoot 'Public'
        $devPath = Join-Path $moduleRoot 'Dev'
        $folders = @(
            Get-ChildItem -Path $publicPath -Directory -ErrorAction SilentlyContinue |
                Where-Object Name -ne 'GPO' |
                Sort-Object Name |
                ForEach-Object { [pscustomobject]@{ Name = "Public/$($_.Name)"; Path = $_.FullName } }
        )
        if (Test-Path -LiteralPath $devPath -PathType Container) {
            $folders += [pscustomobject]@{ Name = 'Dev'; Path = $devPath }
        }
        if (-not $folders) {
            Write-Status -Level Error 'No browsable folders were found.' -NoLog -State $State
            return
        }

        $folderOptions = @()
        for ($i = 0; $i -lt $folders.Count; $i++) {
            $folderOptions += @{ Key = "$($i + 1)"; Label = $folders[$i].Name; Value = $folders[$i].Path }
        }
        $folderPath = Read-Choice -Title 'Browse folders' -Prompt 'Folder' -Options $folderOptions -AllowQuit -QuitLabel 'Back' -State $State
        if (-not $folderPath) { return }

        $files = @(Get-ChildItem -Path $folderPath -Filter '*.ps1' -File -ErrorAction SilentlyContinue | Sort-Object Name)
        if (-not $files) {
            Write-Status -Level Warning 'No PowerShell scripts found in this folder.' -NoLog -State $State
            return
        }
        $scriptOptions = @()
        for ($i = 0; $i -lt $files.Count; $i++) {
            $functionName = $files[$i].BaseName
            $scriptOptions += @{ Key = "$($i + 1)"; Label = $functionName; Value = $functionName }
        }
        $functionName = Read-Choice -Title (Split-Path $folderPath -Leaf) -Prompt 'Function' -Options $scriptOptions -AllowQuit -QuitLabel 'Back' -State $State
        if (-not $functionName) { return }

        $command = Get-Command -Name $functionName -CommandType Function -ErrorAction SilentlyContinue
        if (-not $command) {
            Write-Status -Level Error "Function '$functionName' is not loaded in this module." -NoLog -State $State
            return
        }

        $arguments = @{}
        foreach ($parameter in $command.Parameters.Values) {
            if (-not $parameter.Attributes.Mandatory -or $parameter.Name -in @('Force','Confirm','WhatIf')) { continue }
            if ($parameter.ParameterType -eq [switch]) {
                $answer = Read-YesNo -Message "Enable -$($parameter.Name)? (y/n) "
                if ($answer -eq 'y') { $arguments[$parameter.Name] = $true }
                continue
            }
            if ($parameter.ParameterType -eq [securestring]) {
                $arguments[$parameter.Name] = Read-Host "Enter -$($parameter.Name)" -AsSecureString
                continue
            }
            $value = Read-Host "Enter -$($parameter.Name)"
            if ($parameter.ParameterType.IsArray) {
                $elementType = $parameter.ParameterType.GetElementType()
                $arguments[$parameter.Name] = @($value -split '\s*,\s*' | ForEach-Object { [System.Management.Automation.LanguagePrimitives]::ConvertTo($_, $elementType) })
            } else {
                $arguments[$parameter.Name] = [System.Management.Automation.LanguagePrimitives]::ConvertTo($value, $parameter.ParameterType)
            }
        }
        if ($command.Parameters.ContainsKey('State')) { $arguments.State = $State }
        Write-Banner "Run $functionName" -Style Inline -Color Magenta -Log -State $State
        & $functionName @arguments
    }

    function Invoke-MenuAction {
        param(
            [string]$Choice,

            [object]$State = $null
        )
        if (-not $State) { $State = Resolve-HardeningState -State $State }

        # Header from the option's label, also written to the log, so the log shows which
        # menu option ran (not only the operations inside it).
        $option = $menuOptions | Where-Object { $_.Key -eq $Choice.ToUpper() } | Select-Object -First 1
        if ($option) {
            Write-Banner ("Menu {0}: {1}" -f $option.Key, ($option.Label -replace '\s{2,}', ' ')) -Style Inline -Color Magenta -Log -State $State
        }

        switch ($Choice.ToUpper()) {
            '0'  { Show-OperationSummary -State $State }
            'A'  { Initialize-System -Force -State $State }
            'B'  { Invoke-FolderBrowser -State $State }

            # -- Orchestrators ------------------------------------------------
            '1'  {
                Invoke-WindowsHardening -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -SplunkIP $SplunkIP -SaltPhrase $SaltPhrase -State $State
            }
            '2'  {
                Invoke-UserHardening -SaltPhrase $SaltPhrase -State $State
            }
            '3'  {
                Invoke-NetworkHardening -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -State $State
            }
            '4'  {
                Invoke-ServiceHardening -State $State
            }

            # -- Users & Credentials ------------------------------------------
            '5'  {
                Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State
            }
            '6'  {
                Set-AdministratorPassword -SaltPhrase $SaltPhrase -State $State
            }
            '7'  {
                Remove-RDPUsers -State $State
            }
            '8'  {
                Add-RDPUsers -State $State
            }
            '9'  {
                Remove-AdminUsers -State $State
            }
            '10' {
                Protect-Mimikatz -State $State
            }

            # -- Network & Remote Access --------------------------------------
            '11' {
                Set-FirewallConfiguration -FirewallPorts $FirewallPorts -AdditionalPorts $AdditionalPorts -PreserveManagementPort:$PreserveManagementPort -State $State
            }
            '12' {
                if ($PreserveManagementPort) {
                    Write-Host "This will disable RDP, Remote Registry, and SSH (WinRM kept: -PreserveManagementPort)." -ForegroundColor Yellow
                } else {
                    Write-Host "This will disable WinRM, RDP, Remote Registry, and SSH." -ForegroundColor Yellow
                }
                Write-Host "If you are connected via RDP or WinRM, your session may end." -ForegroundColor Yellow
                if ((Read-YesNo -Message "Continue? (y/n) " -State $State) -eq 'y') {
                    Remove-RemoteManagement -SkipWinRM:$PreserveManagementPort -State $State
                } else {
                    Write-Status -Level Skip "Cancelled" -State $State
                }
            }
            '19' {
                Initialize-System -State $State   # loads ports.json so the list shows port descriptions
                $isDC = $State.Context.OS.IsDomainController
                $portInput = if ($AdditionalPorts) { $AdditionalPorts } else {
                    Read-Choice -Title "Ports to open" -Prompt "Ports" -Options @(Get-FirewallPortOptions) -State $State `
                        -Multiple -AllowCustom -AllowQuit `
                        -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
                }
                if (-not $portInput) {
                    Write-Status -Level Skip "Cancelled" -State $State
                    return
                }
                $protocol = Read-Choice -Prompt "Protocol" -Default $(if ($isDC) { 'B' } else { 'T' }) -Options @(
                    @{ Key = 'T'; Label = 'TCP'; Value = 'TCP' }
                    @{ Key = 'U'; Label = 'UDP'; Value = 'UDP' }
                    @{ Key = 'B'; Label = 'Both'; Value = 'Both' }
                ) -State $State
                Add-FirewallPort -Ports $portInput -Protocol $protocol -State $State
            }
            '20' {
                Create-CCDCUsers -SaltPhrase $SaltPhrase -State $State
            }

            # -- Services -----------------------------------------------------
            '13' {
                Disable-UnusedNetworkProtocols -State $State
            }
            '14' {
                Mitigate-EternalBlue -State $State
            }

            # -- Monitoring & Patching -----------------------------------------
            '15' {
                Enable-AdvancedAuditing -State $State
                # Also set separately so logging is on even if auditing fails partway.
                try {
                    Set-NetFirewallProfile -Name Domain,Public,Private -LogAllowed True -LogBlocked True
                    Write-Status -Level Success "Firewall logging enabled (allowed + blocked)" -LogMessage "Enabled firewall logging" -State $State
                } catch {
                    Write-Status -Level Warning "Could not enable firewall logging: $($_.Exception.Message)" -State $State
                }
            }
            '16' {
                $ip = if ($SplunkIP) { $SplunkIP } else { Read-HostAddress -Prompt "Splunk server IP" -State $State }
                # splunk.ps1 detects the Windows version itself.
                Install-Splunk -IP $ip -State $State
            }
            '17' {
                Install-EternalBluePatch -State $State
            }
            '18' {
                Set-RestrictedExecutionPolicy -State $State
            }

            Default {
                Write-Status -Level Warning "Invalid selection: '$Choice'" -NoLog -State $State
            }
        }
    }

    # Every option changes system settings; check before showing anything.
    if (-not (Test-IsAdministrator)) {
        throw "Invoke-HardeningMenu must be run as Administrator (start PowerShell with 'Run as administrator')."
    }

    if ($Force) {
        if ([string]::IsNullOrEmpty($Selection)) {
            Write-Status -Level Error "-Force requires -Selection" -NoLog -State $State
            return
        }
        try {
            Invoke-MenuAction -Choice $Selection -State $State
        } catch {
            Write-Status -Level Error "Menu option $Selection failed: $($_.Exception.Message)" -State $State
        }
        return
    }

    while ($true) {
        Write-Banner "Windows Hardening Menu" -Style Inline -Color Green -State $State
        Write-Host "Setup runs automatically on the first task; (A) re-runs it (new log file)." -ForegroundColor Yellow
        $mainOptions = @($menuOptions | ForEach-Object { @{ Key = $_.Key; Label = $_.Label; Value = $_.Key } })
        $picked = Read-Choice -Prompt "Selection" -Options $mainOptions -Multiple -AllowQuit -QuitLabel 'Quit' `
            -Hint 'choose 1, A, B, or 0; multiple selections can be comma-separated' -State $State
        if ($null -eq $picked) { break }

        $choices = @($picked)
        if ($choices.Count -eq 0) { continue }

        foreach ($choice in $choices) {
            try {
                Invoke-MenuAction -Choice $choice -State $State
            } catch {
                Write-Status -Level Error "Menu option $choice failed: $($_.Exception.Message)" -State $State
            }
        }

        Write-Host "`nPress Enter to return to menu..." -ForegroundColor DarkGray
        Read-Host | Out-Null
    }
}
