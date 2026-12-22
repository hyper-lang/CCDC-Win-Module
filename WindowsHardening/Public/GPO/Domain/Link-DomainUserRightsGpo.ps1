function Link-DomainUserRightsGpo {
    [CmdletBinding()]
    param([object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName 'Link Domain User Rights GPO' -ScriptBlock {
        # User rights are not registry.pol values: they live in the GptTmpl.inf security template
        # ([Privilege Rights]). Windows-exported backups are not available for this policy, so the GPO is
        # created at run time (idempotent: an existing GPO is reused) and only the one right is written.
        $name = 'CCDC v1 User Rights'
        if (-not (Get-GPO -Name $name -ErrorAction SilentlyContinue)) {
            New-GPO -Name $name -Comment 'CCDC v1: user rights assignment (SeDebugPrivilege = Administrators only)' -ErrorAction Stop | Out-Null
        }
        # Debug programs: Administrators only (S-1-5-32-544). Set-CcdcGpoPrivilegeRight adds the leading '*'.
        Set-CcdcGpoPrivilegeRight -GpoName $name -RightName 'SeDebugPrivilege' -Sid @('S-1-5-32-544')
        # Domain root, enforced: reaches every domain computer including DCs (the Default Domain Controllers
        # Policy also grants SeDebugPrivilege to Administrators only, so there is no conflict on DCs).
        Add-CcdcGpoLink -Name $name -Target (Get-CcdcDomainRootDn) -Enforced
        Write-Status -Level Success "Linked '$name' to the domain root: SeDebugPrivilege = Administrators only" `
            -LogMessage "Created/updated GPO '$name' (SeDebugPrivilege = *S-1-5-32-544) and linked to the domain root" -State $State
    }
}
