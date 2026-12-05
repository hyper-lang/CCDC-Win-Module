@{
    RootModule        = 'LocalGpoHardening.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = 'a08fe77b-4d16-4bf7-ad60-4cb67d27a6f4'
    Author            = 'Local-GPO Hardening contributors'
    Description       = 'External loading package for the Local-GPO Invoke-WindowsHardening replacement.'
    PowerShellVersion = '5.1'

    # The root module exports only the command names exported by the selected
    # upstream WindowsHardening module, through Export-ModuleMember.
    FunctionsToExport = @('*')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
