[CmdletBinding()]
param([switch]$Restore, [switch]$NoRun, [string]$StateRoot)
$ErrorActionPreference = 'Stop'
$base = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $base 'AuditBaseline.ps1')
$specPath = Join-Path (Split-Path -Parent $base) 'AuditGpoSpec.psd1'
if (-not (Test-Path -LiteralPath $specPath -PathType Leaf)) { $specPath = Join-Path $base 'AuditGpoSpec.psd1' }
$spec = Import-PowerShellDataFile -LiteralPath $specPath
$root = if ($StateRoot) { Join-Path $StateRoot 'Baseline' } else { Get-AuditBaselineDefaultRoot }
$logRoot = if ($StateRoot) { $StateRoot } else { Join-Path $env:ProgramData 'CCDC\AuditGpo' }
$log = Join-Path $logRoot 'iis-w3c.log'
$attrs = @('logFormat', 'period', 'logExtFileFlags')
$wanted = @{
    logFormat = 'W3C'
    period = 'Daily'
    logExtFileFlags = 'Date,Time,ClientIP,UserName,SiteName,ComputerName,ServerIP,Method,UriStem,HttpStatus,HttpSubStatus,Win32Status,UserAgent'
}
function Write-IisAuditLog { param([string]$Level, [string]$Message)
    $line = '{0} [{1}] {2}' -f [datetime]::UtcNow.ToString('o'), $Level, $Message
    $dir = Split-Path -Parent $log; if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    Add-Content -LiteralPath $log -Value $line
}
function Invoke-AuditIisW3cLogging {
try {
    $feature = Get-WindowsFeature -Name Web-Server -ErrorAction Stop
    if (-not $feature -or $feature.InstallState -ne 'Installed') { Write-IisAuditLog 'NA' 'Web-Server role is absent; no IIS settings changed.'; return 0 }
    if (-not (Get-BaselineAppCmd)) { throw 'Web-Server role is present but appcmd.exe is unavailable.' }
    if (-not $Restore) {
        $capture = Invoke-AuditBaselineCapture -Spec $spec -Root $root -CapturePoint StartupScript -PostGpo
        if ($capture.Status -notin @('Captured', 'Existing')) { throw "Baseline capture failed: $($capture.Errors -join '; ')" }
    }
    $validation = Test-AuditBaseline -Root $root -Spec $spec
    if (-not $validation.Valid) { throw "Baseline validation failed: $($validation.Errors -join '; ')" }
    $manifest = Read-AuditBaseline -Root $root
    $entry = @($manifest.Items | Where-Object { $_.Id -eq 'RoleSetting:IIS' }) | Select-Object -First 1
    if (-not $entry -or -not $entry.Exists) { Write-IisAuditLog 'NA' 'IIS role baseline is not applicable; no sites configured.'; return 0 }
    $missingCoverage = @(Get-AuditBaselineMissingIisCoverage -Item $entry -Attribute $attrs)
    if ($missingCoverage.Count -gt 0) { throw "Baseline lacks required IIS default/site coverage ($($missingCoverage -join ', ')); refusing mutation." }
    if ($Restore) {
        $result = Restore-AuditBaseline -Spec $spec -Root $root -Kind RoleSetting
        if ($result.Failed -gt 0) { throw "Baseline IIS restore failed: $(($result.Results | Where-Object { -not $_.Ok } | ForEach-Object { $_.Id + ': ' + $_.Error }) -join '; ')" }
        Write-IisAuditLog 'RESTORED' 'Restored captured IIS siteDefaults and site-level logging attributes.'; return 0
    }
    $appcmd = Get-BaselineAppCmd
    if (-not $appcmd) { throw 'Web-Server role is present but appcmd.exe is unavailable.' }
    $query = Invoke-BaselineNative -File $appcmd -Arguments @('list', 'config', '-section:system.applicationHost/sites', '/xml')
    if ($query.ExitCode -ne 0) { throw "appcmd site inventory failed with exit code $($query.ExitCode)." }
    [xml]$xml = ($query.Output -join "`n")
    $sitesNode = $xml.SelectSingleNode('/configuration/system.applicationHost/sites')
    if (-not $sitesNode) { throw 'IIS site inventory XML is missing system.applicationHost/sites.' }
    $sites = @($sitesNode.SelectNodes('site') | ForEach-Object { [string]$_.GetAttribute('name') })
    if ($sites.Count -eq 0) { Write-IisAuditLog 'NA' 'Web-Server is installed but no IIS sites exist.'; return 0 }
    # Defaults configure inherited sites; explicit overrides are updated individually and remain explicit.
    Set-BaselineIisW3cLogging -Desired $wanted
    Write-IisAuditLog 'SET' "Configured W3C daily fields on $($sites.Count) existing sites and siteDefaults; URI query and Referer excluded."
    return 0
} catch {
    Write-IisAuditLog 'FAIL' $_.Exception.Message
    Write-Error $_
    return 1
}
}

if (-not $NoRun) { exit (Invoke-AuditIisW3cLogging) }
