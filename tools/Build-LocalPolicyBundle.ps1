#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the generated local policy bundle (zip) from the local catalog.
.DESCRIPTION
    Lives outside WindowsHardening/Public, Private and Dev so the module never
    auto-loads it. The archive is generated from catalog data through the module's
    Render-LocalPolicy.ps1 serializers, never hand-edited, and rebuilt/committed
    manually like GPO-Core.zip / GPO-Additional.zip. This script does not commit,
    push, or touch any existing archive unless -OutputPath names it.
    -Check verifies an existing bundle against the catalog without writing anything.
.PARAMETER OutputPath
    Zip file to write (parent folder must exist). Required unless -Check is used.
.PARAMETER CatalogPath
    Alternate catalog folder. Default: the module's Data/LocalCatalog.
.PARAMETER Check
    Path of an existing bundle to verify (stale/altered check); nothing is written.
.EXAMPLE
    ./tools/Build-LocalPolicyBundle.ps1 -OutputPath ./LocalPolicy.zip
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$CatalogPath,
    [string]$Check
)
$ErrorActionPreference = 'Stop'
if (-not $Check -and -not $OutputPath) { throw 'Pass -OutputPath (build) or -Check <bundle> (verify only).' }
$manifest = Join-Path (Split-Path -Parent $PSScriptRoot) 'WindowsHardening/WindowsHardening.psd1'
$module = Import-Module -Name $manifest -Force -PassThru
if ($Check) {
    & $module { param($b, $c) Assert-LocalBundleCurrent -BundlePath $b -CatalogPath $c | Select-Object -Property * -ExcludeProperty Archive } $Check $CatalogPath
} else {
    & $module { param($o, $c) New-LocalPolicyBundle -OutputPath $o -CatalogPath $c } $OutputPath $CatalogPath
}
