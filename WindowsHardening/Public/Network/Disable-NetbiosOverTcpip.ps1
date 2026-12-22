#Requires -Version 5.1

function Disable-NetbiosOverTcpip {
    <#
    .SYNOPSIS
        Disables NetBIOS over TCP/IP on every network interface that exists now (task 059), with capture, readback and restore.
    .DESCRIPTION
        Sets NetbiosOptions = 2 (disable) under HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_*,
        one key per interface. This is in addition to the global NetBT NodeType = 2 (P-node) catalog entry
        NameResolution.NetbtNodeTypePNode; NodeType stops name-query broadcasts, while this closes NetBIOS over TCP/IP
        on the interface itself (UDP 137/138, TCP 139 listeners) and overrides a DHCP option 001 that would turn it on.
        Before any change the previous NetbiosOptions of every interface is written to netbios-interfaces.json under
        -BackupPath, and each value is read back afterwards; an interface that does not read back as 2 is an error.
        What it does not cover: an adapter created later (a new NIC, a re-created virtual adapter, a VPN adapter) gets
        the default (0, follow DHCP) until this runs again, and a reboot or adapter rebind may be needed before a
        listener that is already open goes away. -Restore puts the captured values back.
    .PARAMETER BackupPath
        Folder for netbios-interfaces.json (created if missing). With -Restore it is the folder holding that file.
    .PARAMETER Restore
        Restore the NetbiosOptions values captured by an earlier run instead of disabling.
    #>
    [CmdletBinding()]
    param(
        [string]$BackupPath,
        [switch]$Restore,
        [object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    $interfacesRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    $operation = if ($Restore) { 'Restore NetBIOS Over TCP/IP' } else { 'Disable NetBIOS Over TCP/IP' }

    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName $operation -ScriptBlock {
        if (-not $BackupPath) {
            $logDir = if ($State.LogFile) { Split-Path -Parent $State.LogFile } else { $script:DefaultLogPath }
            $BackupPath = Join-Path $logDir 'LocalBackup'
        }
        $backupFile = Join-Path $BackupPath 'netbios-interfaces.json'
        $keys = @(Get-ChildItem -LiteralPath $interfacesRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'Tcpip_*' })

        if ($Restore) {
            if (-not (Test-Path -LiteralPath $backupFile)) { throw "No NetBIOS backup found at $backupFile" }
            # Windows PowerShell 5.1 does not unroll a JSON array when ConvertFrom-Json sits inside @(): assign first, then wrap.
            $rawText = Get-Content -LiteralPath $backupFile -Raw -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($rawText)) { throw "NetBIOS backup $backupFile is empty; nothing to restore" }
            $parsed = $rawText | ConvertFrom-Json
            if ($null -eq $parsed) { throw "NetBIOS backup $backupFile parsed to nothing; nothing to restore" }
            $saved = @($parsed | ForEach-Object { $_ } | Where-Object { $null -ne $_ -and $_.Interface })
            if ($saved.Count -eq 0) { throw "NetBIOS backup $backupFile holds no interfaces" }
            $problems = New-Object System.Collections.Generic.List[string]
            $restored = 0
            foreach ($item in $saved) {
                $path = "$interfacesRoot\$($item.Interface)"
                if (-not (Test-Path -LiteralPath $path)) { Write-Status -Level Skip "$($item.Interface) no longer exists; skipped" -State $State; continue }
                try {
                    Set-ItemProperty -LiteralPath $path -Name 'NetbiosOptions' -Value ([int]$item.NetbiosOptions) -Type DWord -ErrorAction Stop
                    $restored++
                    Write-Status -Level Success "$($item.Interface) NetbiosOptions restored to $($item.NetbiosOptions)" -State $State
                } catch { [void]$problems.Add("$($item.Interface): $($_.Exception.Message)") }
            }
            if ($problems.Count -gt 0) { throw "NetBIOS restore incomplete: $($problems -join ' | ')" }
            if ($restored -eq 0) { throw "NetBIOS restore restored nothing: none of the $($saved.Count) captured interfaces exist now" }
            return
        }

        if ($keys.Count -eq 0) { Write-Status 'No Tcpip_* NetBT interfaces found; nothing to disable' -State $State; return }

        $captured = @(foreach ($k in $keys) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -Name 'NetbiosOptions' -ErrorAction SilentlyContinue
            [pscustomobject]@{ Interface = $k.PSChildName; NetbiosOptions = $(if ($p -and $null -ne $p.NetbiosOptions) { [int]$p.NetbiosOptions } else { 0 }) }
        })
        if (-not (Test-Path -LiteralPath $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null }
        # Never overwrite an earlier capture with already-disabled values: keep the first one.
        if (-not (Test-Path -LiteralPath $backupFile)) {
            ConvertTo-Json -InputObject @($captured) | Set-Content -LiteralPath $backupFile -Encoding UTF8 -ErrorAction Stop
            Write-Status "NetBIOS interface values captured: $backupFile" -State $State
        } else {
            Write-Status "NetBIOS backup already exists; keeping it: $backupFile" -State $State
        }

        $problems = New-Object System.Collections.Generic.List[string]
        foreach ($k in $keys) {
            try { Set-ItemProperty -LiteralPath $k.PSPath -Name 'NetbiosOptions' -Value 2 -Type DWord -ErrorAction Stop }
            catch { [void]$problems.Add("$($k.PSChildName): $($_.Exception.Message)"); continue }
            $now = (Get-ItemProperty -LiteralPath $k.PSPath -Name 'NetbiosOptions' -ErrorAction SilentlyContinue).NetbiosOptions
            if ($now -eq 2) { Write-Status -Level Success "$($k.PSChildName) NetBIOS over TCP/IP disabled" -State $State }
            else { [void]$problems.Add("$($k.PSChildName) reads back NetbiosOptions=$now, not 2") }
        }
        if ($problems.Count -gt 0) { throw "NetBIOS disable did not finish cleanly: $($problems -join ' | ')" }
    }
}
