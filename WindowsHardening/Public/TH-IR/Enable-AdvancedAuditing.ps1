function Enable-AdvancedAuditing {
    <#
    .SYNOPSIS
        Enables auditing for logon, account, object, policy, privilege, and process
        events, adds a file-system audit rule on each fixed drive, and turns on
        firewall logging for allowed and blocked connections.
    .DESCRIPTION
        Formerly Data\advancedAuditing.ps1 (menu option 15). Installs .NET Framework
        4.7+ features first if missing (Windows Server only).
    #>
    [CmdletBinding()]
    param([object]$State = $null, [string]$StepLabel)
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName "Enable Advanced Auditing" -ScriptBlock {
        $failedAuditWrites = New-Object System.Collections.Generic.List[string]
        $writeAuditSetting = {
            param($Path, $Name, $Value)
            $keyExists = Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue
            if (-not $keyExists -and $Path -like '*\Services\NTDS\*') {
                Write-Status -Level Warning -Tag Auditing "Skipped $Path [$Name]: registry key is not present on this system" -LogMessage "Skipped inapplicable audit setting $Path [$Name]: key absent"
                return
            }
            $writeError = $null
            try {
                Set-ItemProperty -Path $Path -Name $Name -Value $Value -ErrorAction Stop
            } catch {
                $writeError = $_.Exception.Message
            }
            try {
                $actualValue = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
                if ($actualValue -ne $Value) {
                    if (-not $writeError) { $writeError = "Read-back value was '$actualValue', expected '$Value'" }
                }
            } catch {
                if (-not $writeError) { $writeError = $_.Exception.Message }
            }
            if ($writeError) {
                $failure = "$Path [$Name]: $writeError"
                [void]$failedAuditWrites.Add($failure)
                Write-Status -Level Warning -Tag Auditing "Audit write failed: $failure" -LogMessage "Audit registry write failed: $failure"
            }
        }
        # Check if .NET Framework 4.7 or later is installed
        if ((Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" -ErrorAction SilentlyContinue).Release -ge 461808) {
            Write-Host ".NET Framework 4.7 or later is already installed."
        }
        else {
            # .NET Framework 4.7 or later is not installed; install it
            Write-Host "Installing .NET Framework 4.7 or later..."
            Install-WindowsFeature -Name "NET-Framework-45-Features" -IncludeAllSubFeature -Source "C:\sources\sxs"
            Write-Host ".NET Framework 4.7 or later has been installed."
        }

        #This script enables auditing for various event categories on a Windows system

        # Enable auditing of successful and failed logon events
        Write-Host "Enabling auditing of successful and failed logon events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditLogonEvents' 3

        # Enable auditing of successful and failed account logon events
        Write-Host "Enabling auditing of successful and failed account logon events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditAccountLogon' 3

        # Enable auditing of account management events
        Write-Host "Enabling auditing of account management events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditAccountManage' 3

        # Enable auditing of directory service access events
        Write-Host "Enabling auditing of directory service access events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\NTDS\Diagnostics' '16 Directory Service Access' 2

        # Enable auditing of object access events
        Write-Host "Enabling auditing of object access events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Object Access' 3

        # Enable auditing of detailed tracking events
        Write-Host "Enabling auditing of detailed tracking events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditDetailedTracking' 3

        # Enable auditing of kernel object events
        Write-Host "Enabling auditing of kernel object events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditKernelObject' 3

        # Enable auditing of changes to Active Directory objects
        Write-Host "Enabling auditing of changes to Active Directory objects..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\NTDS\Parameters' 'DSA Heuristics' 0000001000000000

        # Enable auditing of changes to registry keys
        Write-Host "Enabling auditing of changes to registry keys..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths' 'Machine' '@'

        # Enable auditing of changes to file system objects
        Write-Host "Enabling auditing of changes to file system objects..."
        $driveLetters = Get-WmiObject -Class Win32_LogicalDisk -Filter "DriveType=3" | Select-Object -ExpandProperty DeviceID
        ForEach ($driveLetter in $driveLetters) {
            $acl = Get-Acl -Path $driveLetter
            $rule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone","CreateFiles","Success")
            $acl.SetAuditRule($rule)
            Set-Acl -Path $driveLetter -AclObject $acl
        }

        # Enable auditing of policy change events
        Write-Host "Enabling auditing of policy change events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditPolicyChange' 3

        #Enable auditing of changes to the local security policy
        Write-Host "Enabling auditing of changes to the local security policy..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Security System Extension' 3

        #Enable auditing of changes to audit policies
        Write-Host "Enabling auditing of changes to audit policies..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Audit Policy Change' 3

        #Enable auditing of changes to user rights assignments
        Write-Host "Enabling auditing of changes to user rights assignments..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Security State Change' 3

        #Enable auditing of privilege use events
        Write-Host "Enabling auditing of privilege use events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Control\Lsa' 'AuditPrivilegeUse' 3

        #Enable auditing of process tracking events
        Write-Host "Enabling auditing of process tracking events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Process Creation' 3
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Process Termination' 3
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Detailed File Share' 3

        #Enable auditing of system integrity events
        Write-Host "Enabling auditing of system integrity events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Audit System Integrity' 3

        #Enable auditing of firewall events
        Write-Host "Enabling auditing of firewall events..."
        & $writeAuditSetting 'HKLM:\System\CurrentControlSet\Services\eventlog\Security' 'Audit Firewall Rule Changes' 3

        Write-Host "Enabling Firewall logging successful and blocked connections..."
        Set-NetFirewallProfile -Profile Domain,Public,Private -LogAllowed True -LogBlocked True
        if ($failedAuditWrites.Count -gt 0) {
            throw "Advanced auditing failed to apply registry setting(s): $($failedAuditWrites -join '; ')"
        }
    }
}
