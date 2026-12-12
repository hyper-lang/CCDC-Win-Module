# Catalog validation is a read-only preflight. Call before backup, rendering,
# prompts, or any policy mutation so absent/empty catalogues fail closed.
function Assert-LocalCatalogReady {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$CatalogPath)

    if (-not (Test-Path -LiteralPath $CatalogPath -PathType Container)) {
        throw "Local catalog folder is missing: '$CatalogPath'. No hardening changes were made."
    }

    $sections = @(Get-LocalCatalogSection -CatalogPath $CatalogPath)
    if ($sections.Count -eq 0) {
        throw "Local catalog folder '$CatalogPath' contains no sections. No hardening changes were made."
    }

    $validation = Test-LocalCatalog -CatalogPath $CatalogPath
    if (-not $validation.Valid) {
        throw ("Local catalog is invalid. No hardening changes were made: " + ($validation.Errors -join '; '))
    }
    return $sections
}
