#Requires -Version 5.1

# Read-RemoteAccessChoice.ps1 - Interactive remote-access prompt for the local path.
#
# Asks which remote access the box needs - SSH (TCP 22), RDP (TCP 3389), WinRM (TCP 5985/5986) -
# and returns the chosen channels. Each is a separate choice with its own firewall rule; none is
# forced open and none is pre-selected (task 031b + SSH-as-a-choice): Enter, or "None of these",
# returns an empty array, so no remote-access port stays open and the RDP/WinRM close-down
# sections apply. SSH has no catalog close-down section (sshd is not touched); choosing it only
# keeps TCP 22 open in the firewall. "None" wins when combined with other keys. The prompt warns
# that closing a channel cuts off anyone connected over it (including this session).

function Read-RemoteAccessChoice {
    [CmdletBinding()]
    param(
        [object]$State = $null
    )

    $options = @(
        @{ Key = "1"; Label = "SSH (TCP 22)"; Value = "SSH" }
        @{ Key = "2"; Label = "RDP (TCP 3389)"; Value = "RDP" }
        @{ Key = "3"; Label = "WinRM (TCP 5985/5986)"; Value = "WinRM" }
        @{ Key = "0"; Label = "None of these (close all remote access)"; Value = "None" }
    )
    Write-Host "WARNING: any remote access you do not choose is closed. If you are connected over SSH, RDP or WinRM now, closing that channel disconnects you and you may not be able to get back in." -ForegroundColor Yellow
    $chosen = Read-Choice -Title "Remote access" -Prompt "Remote access this box needs" `
        -Options $options -Multiple -Default @("0") -State $State
    if ($null -eq $chosen) { $chosen = @() }
    if (@($chosen) -contains "None") { return ,@() }
    return ,@($chosen)
}
