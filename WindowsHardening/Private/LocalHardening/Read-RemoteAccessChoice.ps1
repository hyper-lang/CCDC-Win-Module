#Requires -Version 5.1

# Read-RemoteAccessChoice.ps1 - Interactive remote-access prompt for the local path.
#
# Asks which remote access the box needs - SSH (TCP 22), RDP (TCP 3389), WinRM (TCP 5985/5986)
# - and returns the chosen channels. The default (Enter) is today's behavior: all three.
# Choosing "None of these" returns an empty array: the firewall keeps SSH only (empty
# -ManagementPorts) and the RDP/WinRM close-down sections apply.
#
# SSH is always preserved on the local path (-PreserveSsh keeps TCP 22 open whatever is
# chosen); it is listed so the choice reads as the operator thinks it, and its value is
# ignored by the mapping - there is no SSH catalog section to drive. "None" wins when
# combined with other keys: it means "none of these", not "none plus some".

function Read-RemoteAccessChoice {
    [CmdletBinding()]
    param(
        [object]$State = $null
    )

    $options = @(
        @{ Key = "1"; Label = "SSH (TCP 22) - always stays open on the local path"; Value = "SSH" }
        @{ Key = "2"; Label = "RDP (TCP 3389)"; Value = "RDP" }
        @{ Key = "3"; Label = "WinRM (TCP 5985/5986)"; Value = "WinRM" }
        @{ Key = "0"; Label = "None of these (SSH only)"; Value = "None" }
    )
    $chosen = Read-Choice -Title "Remote access" -Prompt "Remote access this box needs" `
        -Options $options -Multiple -Default @("1", "2", "3") -State $State
    if ($null -eq $chosen) { $chosen = @() }
    if (@($chosen) -contains "None") { return ,@() }
    return ,@($chosen)
}
