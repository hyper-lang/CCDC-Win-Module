# Domain name-resolution GPO specification (data only; ASCII only; PowerShell 5.1 compatible; literal-only).
# Source of truth for the domain counterpart of the local NameResolution section
# (Data\LocalCatalog\NameResolution.psd1; candidates X6-X8). Consumed by the authoring and validation scripts in
# Tools\NameResolutionGpo\ and by GPO-CATALOG.md.
# STATUS: authored-but-unexported. No Backup-GPO export exists yet; it must be produced on a lab DC (see
# GPO-CATALOG.md). Nothing in the module imports or links these GPOs yet.
# Server 2016 scoping: the mDNS values live in their own GPO behind a WMI filter, so Server 2016 (build 14393,
# which has no mDNS resolver) never receives them. LLMNR and WPAD are honored on every supported OS and are not filtered.
@{
    SchemaVersion = 1
    # Written into the GPO description and backup comment of every authored GPO. Cleanup only touches GPOs carrying it.
    AuthoringMarker = 'CCDC-NAMERES-GPO-AUTHORED'
    # Expanded Windows-exported backups, relative to the module root (the WindowsHardening folder).
    BackupRootRelative = 'Data\GpoBackups\DomainNameResolution'
    # Local catalog section these GPOs mirror; every entry below must match one local entry exactly.
    LocalCatalogSection = 'NameResolution'

    Gpos = @(
        @{
            Key = 'Core'
            Name = 'CCDC v1 Name Resolution'
            LinkIntent = 'Domain root, enforced; no WMI filter. Applies to every domain computer (servers, DCs and clients).'
            WmiFilter = $null
        }
        @{
            Key = 'Mdns'
            Name = 'CCDC v1 Name Resolution mDNS'
            LinkIntent = 'Domain root, enforced, with the WMI filter below. Server 2016 (and Windows 10 1607) are excluded because they have no mDNS resolver.'
            WmiFilter = @{
                Name = 'CCDC NameResolution - Not build 14393 (Server 2016)'
                Description = 'Excludes Windows Server 2016 / Windows 10 1607 (build 14393), which have no mDNS resolver, from the mDNS name-resolution GPO'
                Query = 'SELECT * FROM Win32_OperatingSystem WHERE BuildNumber <> "14393"'
                Namespace = 'root\CIMv2'
            }
        }
    )

    # Server 2016 exclusion, stated once so docs and validators agree.
    Server2016Exclusion = @{
        BuildNumber = '14393'
        ExcludedGpoKeys = @('Mdns')
        Reason = 'Server 2016 is based on Windows 10 1607, which predates the mDNS resolver; EnableMDNS has no documented effect there.'
    }

    # Each entry mirrors one RegistryPolicy entry of the local NameResolution section (same key, value, type, data).
    Entries = @(
        @{ Id = 'NameResolution.LlmnrOff'; Gpo = 'Core'
           Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMulticast'; Type = 'REG_DWORD'; Data = 0 }
        @{ Id = 'NameResolution.WpadAutoDetectOff'; Gpo = 'Core'
           Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; ValueName = 'DisableWpad'; Type = 'REG_DWORD'; Data = 1 }
        @{ Id = 'NameResolution.MdnsOffPolicy'; Gpo = 'Mdns'
           Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMDNS'; Type = 'REG_DWORD'; Data = 0 }
        @{ Id = 'NameResolution.MdnsOffDnscache'; Gpo = 'Mdns'
           Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; ValueName = 'EnableMDNS'; Type = 'REG_DWORD'; Data = 0 }
    )
}
