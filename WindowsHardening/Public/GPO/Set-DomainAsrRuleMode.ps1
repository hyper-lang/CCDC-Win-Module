function Set-DomainAsrRuleMode {
    <#
    .SYNOPSIS
        Flips an audit-first ASR rule between Audit and Block in the 'CCDC v1 ASR Rules' GPO.
    .DESCRIPTION
        Edits the already-imported ASR GPO with Set-GPRegistryValue (value name = rule GUID,
        data '1' = Block, '2' = Audit) and verifies the change by reading it back with
        Get-GPRegistryValue; a mismatch throws.

        Only rules whose spec entry has FlipAllowed = true can be changed (the audit-first rules).
        Block rules, the audit-only prevalence rule and the Exchange Webshell rule are refused.
        Setting Block requires -AuditReviewed: review 1121/1122 evidence from a real hardening
        run first (Get-DomainAsrAuditEvent; see ASR-COVERAGE.md 'Flip audit-first rules to Block').

        Reverse a flip with -Mode Audit (no -AuditReviewed needed). Undo-DomainAsrGpo restores
        the pre-hardening GPO state. Clients pick the change up at the next group policy refresh.
    .PARAMETER Rule
        Rule GUID or exact spec Name.
    .PARAMETER Mode
        Block or Audit.
    .PARAMETER AuditReviewed
        Confirms audit events were reviewed. Mandatory for -Mode Block.
    .PARAMETER State
        Hardening state (optional; resolved automatically).
    .EXAMPLE
        Set-DomainAsrRuleMode -Rule 5beb7efe-fd9a-4556-801d-275e5ffc04cc -Mode Block -AuditReviewed -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('Block', 'Audit')][string]$Mode,
        [switch]$AuditReviewed,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $spec = Get-CcdcAsrSpec

    $key = $Rule.Trim().Trim('{}')
    $match = @(@($spec.Rules) | Where-Object { ([string]$_.Guid) -ieq $key -or ([string]$_.Name) -ieq $Rule.Trim() })
    if ($match.Count -ne 1) { throw "Rule '$Rule' is not a known ASR rule GUID or spec name." }
    $r = $match[0]

    if (-not $r.FlipAllowed) {
        throw "Rule $($r.Guid) ('$($r.Name)', category $($r.Category)) cannot be flipped: its spec entry has FlipAllowed = false. Only the audit-first rules may change mode; Block rules are already Block, prevalence is audit-only, and Webshell is Exchange-only."
    }
    if ($Mode -eq 'Block' -and -not $AuditReviewed) {
        throw "Refusing to set Block for $($r.Guid) ('$($r.Name)') without -AuditReviewed. Review 1121/1122 evidence from a real hardening run (Get-DomainAsrAuditEvent) first."
    }

    $value = if ($Mode -eq 'Block') { '1' } else { '2' }
    $gpoName = if ($r.TargetGpo) { [string]$r.TargetGpo } else { [string]$spec.Gpos.Main.Name }
    $regKey = [string]$spec.Registry.RulesKey

    if ($PSCmdlet.ShouldProcess("$gpoName : $($r.Guid)", "Set ASR rule '$($r.Name)' to $Mode ($value)")) {
        Set-GPRegistryValue -Name $gpoName -Key $regKey -ValueName ([string]$r.Guid) -Type String -Value $value -ErrorAction Stop | Out-Null
        $read = Get-GPRegistryValue -Name $gpoName -Key $regKey -ValueName ([string]$r.Guid) -ErrorAction Stop
        $actual = if ($null -ne $read) { [string]$read.Value } else { $null }
        if ($actual -ne $value) {
            throw "Read-back mismatch for $($r.Guid) in '$gpoName': expected '$value' but found '$actual'."
        }
        Write-Status -Level Success -Tag ASR "$($r.Name) ($($r.Guid)) set to $Mode in '$gpoName' (verified). Clients apply at next group policy refresh." -State $State
        Write-Status -Level Info -Tag ASR "Reverse with: Set-DomainAsrRuleMode -Rule $($r.Guid) -Mode Audit. Undo-DomainAsrGpo restores the pre-hardening GPO state." -State $State
    }
}
