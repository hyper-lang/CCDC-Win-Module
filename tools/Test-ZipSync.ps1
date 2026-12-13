#Requires -Version 5.1
<#
.SYNOPSIS
    Fails when a shipped zip is out of sync with the working copy.
.DESCRIPTION
    The working copy is the source of truth, but the shipped zips are manual
    snapshots with no CI: WindowsHardening.zip (module), LocalPolicy.zip
    (pre-rendered local bundle), GPO-Core.zip / GPO-Additional.zip (domain GPO
    backups, mirrored from ../gpo-v1). This script checks all four and is run
    as a pre-commit hook (tools/hooks/pre-commit, installed in
    .git/hooks/pre-commit) and by hand any time.

    What each check compares:
      - WindowsHardening.zip: entries vs the tracked files under
        WindowsHardening/ (tools/Build-WindowsHardeningZip.ps1 -Check). This
        also covers WindowsHardening/Data/GpoBackups/DomainAsr and DomainAudit:
        those backups ship inside the module zip, not inside GPO-Core.zip or
        GPO-Additional.zip.
      - LocalPolicy.zip: re-rendered from the catalog (tools/
        Build-LocalPolicyBundle.ps1 -Check).
      - GPO-Core.zip / GPO-Additional.zip: entry-by-entry content hashes vs
        the gpo-v1 mirror (../gpo-v1/CCDC-GPO-v1-core.zip and
        ../gpo-v1/CCDC-GPO-v1-additional.zip). The mirror is the source: the
        repo zips are refreshed from it. If the mirror is absent (another
        clone without the sibling folder) the check is skipped, not failed.

    Hook mode (-Hook): a stale zip fails the commit only when files that feed
    that zip are staged in this commit. A zip that is stale for reasons
    unrelated to this commit only warns, so pre-existing staleness (e.g. a
    deferred WindowsHardening.zip rebuild) does not block unrelated work.
    Manual mode (no -Hook): any stale zip fails (exit 1).

    This script never rebuilds or commits anything; it only reports. Bypass a
    deliberate stale commit with ZIP_SYNC_CHECK_BYPASS=1 (handled by the hook)
    or git commit --no-verify.
.PARAMETER Hook
    Pre-commit mode: fail only on stale zips whose inputs are staged.
.PARAMETER RepoRoot
    Repo root. Default: the parent of this script's folder (tools/).
.PARAMETER MirrorRoot
    Folder holding CCDC-GPO-v1-core.zip / CCDC-GPO-v1-additional.zip.
    Default: ../gpo-v1 next to the repo root.
.EXAMPLE
    ./tools/Test-ZipSync.ps1
.EXAMPLE
    ./tools/Test-ZipSync.ps1 -Hook
#>
[CmdletBinding()]
param(
    [switch]$Hook,
    [string]$RepoRoot,
    [string]$MirrorRoot
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

if (-not $RepoRoot) { $RepoRoot = (Split-Path -Parent $PSScriptRoot) }
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
if (-not $MirrorRoot) { $MirrorRoot = (Join-Path (Split-Path -Parent $RepoRoot) 'gpo-v1') }

# Staged files (hook mode only). If git cannot tell us, treat every stale zip
# as blocking: failing closed beats silently passing a stale commit.
$staged = $null
if ($Hook) {
    try {
        $staged = @(git -C $RepoRoot diff --cached --name-only)
        if ($LASTEXITCODE -ne 0) { $staged = $null }
    }
    catch { $staged = $null }
}

function Test-Staged([string[]]$Patterns) {
    if ($null -eq $staged) { return $true }  # unknown: fail closed
    foreach ($f in $staged) {
        foreach ($p in $Patterns) { if ($f -like $p) { return $true } }
    }
    return $false
}

function Get-ZipContentMap([string]$Path) {
    $map = @{}
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/')) { continue }
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $stream = $entry.Open()
                try { $map[$entry.FullName] = ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '') }
                finally { $stream.Dispose() }
            }
            finally { $sha.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    return $map
}

function Compare-ZipMaps($Expected, $Actual) {
    $diffs = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $Actual.Keys) { if (-not $Expected.ContainsKey($name)) { $diffs.Add("extra: $name") } }
    foreach ($name in $Expected.Keys) {
        if (-not $Actual.ContainsKey($name)) { $diffs.Add("missing: $name") }
        elseif ($Expected[$name] -cne $Actual[$name]) { $diffs.Add("differs: $name") }
    }
    return $diffs
}

$results = [System.Collections.Generic.List[pscustomobject]]::new()
function Add-Result($Name, $Status, $Detail, $Rebuild, $InputsStaged) {
    $results.Add([pscustomobject]@{ Name = $Name; Status = $Status; Detail = $Detail; Rebuild = $Rebuild; InputsStaged = $InputsStaged })
}

# --- 1. WindowsHardening.zip: module tree vs archive -----------------------
$whZip = Join-Path $RepoRoot 'WindowsHardening.zip'
$whRebuild = 'pwsh -NoProfile -File tools/Build-WindowsHardeningZip.ps1 -OutputPath ./WindowsHardening.zip'
$whInputs = Test-Staged @('WindowsHardening/*')
try {
    if (-not (Test-Path -LiteralPath $whZip -PathType Leaf)) { throw "WindowsHardening.zip not found: $whZip" }
    & (Join-Path $RepoRoot 'tools/Build-WindowsHardeningZip.ps1') -Check $whZip -WarningAction SilentlyContinue | Out-Null
    Add-Result 'WindowsHardening.zip' 'OK' 'byte-identical to the tracked module tree' $whRebuild $whInputs
}
catch { Add-Result 'WindowsHardening.zip' 'STALE' $_.Exception.Message $whRebuild $whInputs }

# --- 2. LocalPolicy.zip: catalog re-render vs archive -----------------------
$lpZip = Join-Path $RepoRoot 'LocalPolicy.zip'
$lpRebuild = 'pwsh -NoProfile -File tools/Build-LocalPolicyBundle.ps1 -OutputPath ./LocalPolicy.zip'
$lpInputs = Test-Staged @('WindowsHardening/Data/LocalCatalog/*', 'WindowsHardening/Private/LocalCatalog/*', 'tools/Build-LocalPolicyBundle.ps1')
try {
    if (-not (Test-Path -LiteralPath $lpZip -PathType Leaf)) { throw "LocalPolicy.zip not found: $lpZip" }
    & (Join-Path $RepoRoot 'tools/Build-LocalPolicyBundle.ps1') -Check $lpZip -WarningAction SilentlyContinue | Out-Null
    Add-Result 'LocalPolicy.zip' 'OK' 'matches a fresh render from the catalog' $lpRebuild $lpInputs
}
catch { Add-Result 'LocalPolicy.zip' 'STALE' $_.Exception.Message $lpRebuild $lpInputs }

# --- 3. GPO-Core.zip / GPO-Additional.zip: repo zip vs gpo-v1 mirror --------
foreach ($pair in @(
    @{ Repo = 'GPO-Core.zip'; Mirror = 'CCDC-GPO-v1-core.zip' },
    @{ Repo = 'GPO-Additional.zip'; Mirror = 'CCDC-GPO-v1-additional.zip' }
)) {
    $repoZip = Join-Path $RepoRoot $pair.Repo
    $mirrorZip = Join-Path $MirrorRoot $pair.Mirror
    $rebuild = "pwsh -NoProfile -File ../gpo-v1/Build-Split-GpoPackages.ps1   # rebuilds the mirror from the draft package" +
        "`n    then Copy-Item ../gpo-v1/$($pair.Mirror) ./$($pair.Repo)"
    $inputs = Test-Staged @($pair.Repo)
    if (-not (Test-Path -LiteralPath $mirrorZip -PathType Leaf)) {
        Add-Result $pair.Repo 'SKIP' "mirror not present: $mirrorZip" $rebuild $inputs
        continue
    }
    if (-not (Test-Path -LiteralPath $repoZip -PathType Leaf)) {
        Add-Result $pair.Repo 'STALE' "$($pair.Repo) not found in the repo" $rebuild $inputs
        continue
    }
    $diffs = @(Compare-ZipMaps (Get-ZipContentMap $mirrorZip) (Get-ZipContentMap $repoZip))
    if ($diffs.Count -eq 0) {
        Add-Result $pair.Repo 'OK' "content-identical to the mirror $($pair.Mirror)" $rebuild $inputs
    }
    else {
        $shown = @($diffs | Select-Object -First 10)
        Add-Result $pair.Repo 'STALE' ("differs from the mirror $($pair.Mirror) ($($diffs.Count) difference(s)): " + ($shown -join '; ')) $rebuild $inputs
    }
}

# --- Verdict -----------------------------------------------------------------
$failures = @($results | Where-Object { $_.Status -eq 'STALE' -and (-not $Hook -or $_.InputsStaged) })
$warnings = @($results | Where-Object { $_.Status -eq 'STALE' -and $Hook -and -not $_.InputsStaged })
foreach ($r in $results) {
    $tag = switch ($r.Status) { 'OK' { '[OK]   ' } 'STALE' { '[STALE]' } 'SKIP' { '[SKIP] ' } }
    Write-Host "$tag $($r.Name): $($r.Detail)"
}
if ($warnings.Count -gt 0) {
    Write-Host ''
    Write-Host "WARNING: the following zip(s) are stale, but their inputs are not staged in this commit, so the commit is allowed:"
    foreach ($r in $warnings) { Write-Host "  - $($r.Name): rebuild with: $($r.Rebuild)" }
}
if ($failures.Count -gt 0) {
    Write-Host ''
    if ($Hook) { Write-Host 'ZIP-SYNC-CHECK FAILED: the commit stages changes whose shipped zip is stale.' }
    else { Write-Host 'ZIP-SYNC-CHECK FAILED: a shipped zip is stale.' }
    foreach ($r in $failures) {
        Write-Host "  - $($r.Name): rebuild with:"
        Write-Host "      $($r.Rebuild)"
    }
    Write-Host 'Rebuild the zip and stage it, or bypass deliberately with ZIP_SYNC_CHECK_BYPASS=1 (hook) — a bypass is a deliberate choice, not an accident.'
    exit 1
}
if ($warnings.Count -gt 0) { Write-Host 'ZIP-SYNC-CHECK PASSED (with stale-zip warning above).' }
else { Write-Host 'ZIP-SYNC-CHECK PASSED: all shipped zips are in sync.' }
exit 0
