#Requires -Version 5.1

function New-LocalGpoVssSnapshotSummary {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Results = @(),
        [Parameter(Mandatory = $true)][ValidateSet('Completed', 'Partial', 'Failed', 'Uncertain')][string]$ActionStatus,
        [string]$Outcome,
        [string]$ErrorMessage
    )

    return [pscustomobject]@{
        Results = @($Results)
        ActionStatus = $ActionStatus
        Outcome = $Outcome
        ErrorMessage = $ErrorMessage
    }
}

function Invoke-LocalGpoVssSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$OperationContext)

    $State = $OperationContext.State
    if (-not $State) { $State = Resolve-HardeningState -State $null }

    $volumes = @()
    try {
        $volumes = @(Get-CimInstance -ClassName Win32_Volume -Filter 'DriveType = 3' -ErrorAction Stop |
            Sort-Object DeviceID)
    } catch {
        $discoveryError = $_.Exception.Message
        $message = "Could not enumerate fixed volumes for VSS snapshots: $discoveryError"
        Write-Status -Level Warning -State $State $message
        $action = New-LocalGpoVssSnapshotActionIntent -OperationContext $OperationContext -DiscoveryStatus Failed -DiscoveryError $discoveryError
        try {
            $completion = Complete-LocalGpoVssSnapshotAction -Action $action -Results @()
            return New-LocalGpoVssSnapshotSummary -ActionStatus $completion.Status -Outcome $completion.Outcome
        } catch {
            Write-Status -Level Error -State $State "VSS volume discovery failed and its outcome could not be durably recorded: $($_.Exception.Message)"
            return New-LocalGpoVssSnapshotSummary -ActionStatus Uncertain -Outcome 'VolumeEnumerationOutcomeUncertain' -ErrorMessage $_.Exception.Message
        }
    }

    $action = New-LocalGpoVssSnapshotActionIntent -OperationContext $OperationContext `
        -Volumes $volumes -DiscoveryStatus Succeeded
    if ($volumes.Count -eq 0) {
        Write-Status -Level Warning -State $State 'No local fixed volumes were found for VSS snapshots'
        try {
            $completion = Complete-LocalGpoVssSnapshotAction -Action $action -Results @()
            return New-LocalGpoVssSnapshotSummary -ActionStatus $completion.Status -Outcome $completion.Outcome
        } catch {
            Write-Status -Level Error -State $State "No-volume VSS result could not be durably recorded: $($_.Exception.Message)"
            return New-LocalGpoVssSnapshotSummary -ActionStatus Uncertain -Outcome 'NoVolumeOutcomeUncertain' -ErrorMessage $_.Exception.Message
        }
    }

    $results = New-Object 'System.Collections.Generic.List[object]'
    foreach ($volume in $volumes) {
        $volumeId = [string]$volume.DeviceID
        $label = if ($volume.DriveLetter) { [string]$volume.DriveLetter } else { $volumeId }
        if ([string]$volume.FileSystem -notin @('NTFS', 'ReFS')) {
            Write-Status -Level Warning -State $State "Skipping VSS snapshot for $label; file system '$($volume.FileSystem)' is not supported by this helper"
            $results.Add([pscustomobject]@{ Volume = $volumeId; SnapshotId = $null; Status = 'Skipped'; ReturnValue = $null })
            continue
        }

        try {
            $result = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{
                Volume  = $volumeId
                Context = 'ClientAccessible'
            } -ErrorAction Stop

            if ($null -eq $result -or $result.ReturnValue -ne 0 -or -not $result.ShadowID) {
                $returnValue = if ($null -eq $result) { $null } else { $result.ReturnValue }
                $message = "VSS snapshot failed for $label (return code $returnValue)"
                Write-Status -Level Warning -State $State $message
                $results.Add([pscustomobject]@{ Volume = $volumeId; SnapshotId = $null; Status = 'Failed'; ReturnValue = $returnValue })
                continue
            }

            Write-Status -Level Success -State $State "VSS snapshot created for $label (ID $($result.ShadowID))"
            $results.Add([pscustomobject]@{
                Volume = $volumeId
                SnapshotId = [string]$result.ShadowID
                Status = 'Created'
                ReturnValue = 0
            })
        } catch {
            Write-Status -Level Warning -State $State "VSS snapshot failed for $label; continuing: $($_.Exception.Message)"
            $results.Add([pscustomobject]@{
                Volume = $volumeId
                SnapshotId = $null
                Status = 'Failed'
                ReturnValue = $null
                Error = $_.Exception.Message
            })
        }
    }

    $volumeResults = $results.ToArray()
    try {
        $completion = Complete-LocalGpoVssSnapshotAction -Action $action -Results $volumeResults
        return New-LocalGpoVssSnapshotSummary -Results $volumeResults -ActionStatus $completion.Status -Outcome $completion.Outcome
    } catch {
        Write-Status -Level Error -State $State "VSS snapshot outcomes could not be durably recorded: $($_.Exception.Message)"
        return New-LocalGpoVssSnapshotSummary -Results $volumeResults -ActionStatus Uncertain `
            -Outcome 'SnapshotOutcomeUncertain' -ErrorMessage $_.Exception.Message
    }
}