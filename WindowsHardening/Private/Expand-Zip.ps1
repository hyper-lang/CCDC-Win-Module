#Requires -Version 5.1

# Removes a temp folder, retrying briefly because Defender or an indexer can hold freshly written files. Warns instead of throwing.
function Remove-TempFolder {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    for ($try = 1; Test-Path -LiteralPath $Path; $try++) {
        try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop }
        catch {
            if ($try -ge 5) { Write-Warning "Could not remove '$Path': $($_.Exception.Message)"; return }
            Start-Sleep -Milliseconds 300
        }
    }
}

# Extracts a zip into a fresh folder. Faster than Expand-Archive on Windows PowerShell 5.1.
# ZipFile cannot overwrite, so an existing Destination is removed first: never point it at a shared folder.
# Works for any file extension (Expand-Archive on 5.1 refuses names that do not end in .zip).
function Expand-Zip {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Path = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path); $Destination = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Destination)
    Remove-TempFolder -Path $Destination
    [IO.Compression.ZipFile]::ExtractToDirectory($Path, $Destination)
}
