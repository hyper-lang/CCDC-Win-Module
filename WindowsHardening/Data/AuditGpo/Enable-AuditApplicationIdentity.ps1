# CCDC domain auditing: make the Application Identity service (AppIDSvc) available for AppLocker audit-only evaluation.
# GPO startup script, Windows PowerShell 5.1. Idempotent. Acts ONLY when the audit AppLocker policy has been applied to this
# computer (HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2 has a collection with rules); otherwise it changes nothing.
# The prior start mode and running state are captured once (first change) to prior-appidsvc.json and never overwritten; the
# rollback (AuditBaseline) restores them. AppLocker stays AuditOnly: this script never enforces or blocks anything.
# Exit code 1 when the service could not be made automatic/running so Group Policy reports it; the next refresh retries.
$ErrorActionPreference = 'Continue'
$stateDir = Join-Path $env:ProgramData 'CCDC\AuditGpo'
$logPath = Join-Path $stateDir 'appidsvc.log'
$priorPath = Join-Path $stateDir 'prior-appidsvc.json'
$srpRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
$serviceName = 'AppIDSvc'

function Write-AppIdLog {
    param([string]$Message)
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    try { Add-Content -LiteralPath $logPath -Value $line -ErrorAction Stop } catch { }
}

function Get-AppIdState {
    $qc = & sc.exe qc $serviceName 2>&1
    if ($LASTEXITCODE -ne 0) { return $null }
    $mode = $null
    foreach ($line in $qc) { if ($line -match 'START_TYPE\s*:\s*(\d+)') { $mode = [int]$Matches[1] } }
    $q = & sc.exe query $serviceName 2>&1
    $running = $false
    foreach ($line in $q) { if ($line -match 'STATE\s*:\s*(\d+)') { $running = ([int]$Matches[1] -eq 4) } }
    return @{ StartType = $mode; Running = $running }
}

$null = New-Item -Path $stateDir -ItemType Directory -Force -ErrorAction SilentlyContinue

# Gate: only when an audit AppLocker policy with rules is present.
$hasRules = $false
if (Test-Path -LiteralPath $srpRoot) {
    foreach ($c in @(Get-ChildItem -LiteralPath $srpRoot -ErrorAction SilentlyContinue)) {
        if (@(Get-ChildItem -LiteralPath $c.PSPath -ErrorAction SilentlyContinue).Count -gt 0) { $hasRules = $true }
    }
}
if (-not $hasRules) { Write-AppIdLog 'NA no AppLocker policy with rules applied; AppIDSvc unchanged'; exit 0 }

$state = Get-AppIdState
if (-not $state) { Write-AppIdLog "NA service $serviceName not present"; exit 0 }
if (-not (Test-Path -LiteralPath $priorPath)) {
    try { [pscustomobject]@{ StartType = $state.StartType; Running = $state.Running } | ConvertTo-Json | Set-Content -LiteralPath $priorPath -Encoding ASCII }
    catch { Write-AppIdLog "WARN cannot save prior state: $($_.Exception.Message)" }
}

$failed = $false
if ($state.StartType -ne 2) {
    & sc.exe config $serviceName start= auto 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { $failed = $true; Write-AppIdLog "FAIL sc config start=auto exit=$LASTEXITCODE" } else { Write-AppIdLog 'SET start mode automatic' }
}
if (-not $state.Running) {
    & sc.exe start $serviceName 2>&1 | Out-Null
    $exit = $LASTEXITCODE
    if ($exit -ne 0 -and $exit -ne 1056) { $failed = $true; Write-AppIdLog "FAIL sc start exit=$exit" } else { Write-AppIdLog 'SET service started' }
}
if ($failed) { exit 1 }
Write-AppIdLog 'OK AppIDSvc automatic and running'
exit 0
