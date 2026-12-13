#Requires -Version 5.1
<#
.SYNOPSIS
    Builds WindowsHardening.zip from the tracked module tree.
.DESCRIPTION
    The module archive is a manual snapshot of the working copy: there was no
    build script for it, so it went stale silently (see tools/Test-ZipSync.ps1).
    This script is the one canonical way to (re)build it.

    Layout contract, shared with tools/Test-ZipSync.ps1:
      - One entry per tracked file under WindowsHardening/ (git ls-files),
        named 'WindowsHardening/<relative path>'; untracked files are excluded.
      - No directory entries.
      - Entries sorted in git ls-files order, fixed 1980-01-01 timestamps, so
        two builds from the same tree are byte-identical.
    This script never commits, pushes, or touches any other archive.
.PARAMETER OutputPath
    Zip file to write (parent folder must exist). Required unless -Check is used.
.PARAMETER Check
    Path of an existing bundle to verify against the tracked tree; nothing is
    written. Fails (throws) when the archive is missing, has extra/missing
    entries, or any entry differs from the tracked file.
.PARAMETER RepoRoot
    Repo root. Default: the parent of this script's folder (tools/).
.EXAMPLE
    ./tools/Build-WindowsHardeningZip.ps1 -OutputPath ./WindowsHardening.zip
.EXAMPLE
    ./tools/Build-WindowsHardeningZip.ps1 -Check ./WindowsHardening.zip
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$Check,
    [string]$RepoRoot
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

if (-not $Check -and -not $OutputPath) { throw 'Pass -OutputPath (build) or -Check <bundle> (verify only).' }
if (-not $RepoRoot) { $RepoRoot = (Split-Path -Parent $PSScriptRoot) }
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
# Relative -OutputPath/-Check resolve against the caller's working directory.
if ($OutputPath -and -not [IO.Path]::IsPathRooted($OutputPath)) { $OutputPath = (Join-Path (Get-Location).Path $OutputPath) }
if ($Check -and -not [IO.Path]::IsPathRooted($Check)) { $Check = (Join-Path (Get-Location).Path $Check) }
$moduleRoot = Join-Path $RepoRoot 'WindowsHardening'
if (-not (Test-Path -LiteralPath $moduleRoot -PathType Container)) { throw "Module tree not found: $moduleRoot" }

function Get-TrackedModuleFiles {
    $files = @(git -C $RepoRoot ls-files 'WindowsHardening')
    if ($LASTEXITCODE -ne 0 -or $files.Count -eq 0) { throw "git ls-files returned no tracked files under WindowsHardening/ (is this a git checkout?)" }
    return $files
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Get-ZipEntrySha256([System.IO.Compression.ZipArchiveEntry]$Entry) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = $Entry.Open()
        try { return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '') }
        finally { $stream.Dispose() }
    }
    finally { $sha.Dispose() }
}

# Compares a zip against the tracked tree. Returns a list of differences
# ('missing: <entry>', 'extra: <entry>', 'differs: <entry>'); empty = in sync.
function Test-ArchiveAgainstTree([string]$ZipPath) {
    $differences = [System.Collections.Generic.List[string]]::new()
    $tree = @{}
    foreach ($relative in Get-TrackedModuleFiles) {
        $tree[$relative] = (Get-FileSha256 (Join-Path $RepoRoot $relative))
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $seen = @{}
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/')) { $differences.Add("extra: $($entry.FullName) (directory entry)") ; continue }
            $seen[$entry.FullName] = $true
            if (-not $tree.ContainsKey($entry.FullName)) { $differences.Add("extra: $($entry.FullName)") ; continue }
            if ((Get-ZipEntrySha256 $entry) -cne $tree[$entry.FullName]) { $differences.Add("differs: $($entry.FullName)") }
        }
        foreach ($name in $tree.Keys) {
            if (-not $seen.ContainsKey($name)) { $differences.Add("missing: $name") }
        }
    }
    finally { $zip.Dispose() }
    return $differences
}

if ($Check) {
    if (-not (Test-Path -LiteralPath $Check -PathType Leaf)) { throw "WindowsHardening.zip not found: $Check" }
    $differences = @(Test-ArchiveAgainstTree $Check)
    if ($differences.Count -gt 0) {
        $shown = @($differences | Select-Object -First 10)
        throw ("WindowsHardening.zip is stale ($($differences.Count) difference(s)): " + ($shown -join '; ') +
            $(if ($differences.Count -gt 10) { "; ... and $($differences.Count - 10) more" } else { '' }) +
            ". Rebuild it with: pwsh -NoProfile -File tools/Build-WindowsHardeningZip.ps1 -OutputPath ./WindowsHardening.zip")
    }
    Write-Host "WindowsHardening.zip: OK ($((Get-TrackedModuleFiles).Count) tracked files, byte-identical to the tree)"
    return
}

if (Test-Path -LiteralPath $OutputPath) { Remove-Item -LiteralPath $OutputPath -Force }
$fixedTime = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
$files = Get-TrackedModuleFiles
$zip = [System.IO.Compression.ZipFile]::Open($OutputPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($relative in $files) {
        $entry = $zip.CreateEntry($relative, [System.IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $fixedTime
        $source = [IO.File]::OpenRead((Join-Path $RepoRoot $relative))
        try {
            $dest = $entry.Open()
            try { $source.CopyTo($dest) } finally { $dest.Dispose() }
        }
        finally { $source.Dispose() }
    }
}
finally { $zip.Dispose() }

$differences = @(Test-ArchiveAgainstTree $OutputPath)
if ($differences.Count -gt 0) { throw "Freshly built archive failed self-check: $($differences -join '; ')" }
Write-Host "Built $OutputPath ($($files.Count) files, deterministic; self-check passed)"
