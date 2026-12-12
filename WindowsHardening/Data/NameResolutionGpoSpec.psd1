# Domain name-resolution GPO specification (data only; ASCII only; PowerShell 5.1 compatible; literal-only).
# Source of truth for the domain counterpart of the local NameResolution section
# (Data\LocalCatalog\NameResolution.psd1; candidates X6-X8). Consumed by the authoring and validation scripts in
# Tools\NameResolutionGpo\ and by GPO-CATALOG.md.
# STATUS: folded into the existing every-computer GPO 'CCDC v1 Domain Common Baseline' (user decision 2026-12-12,
# option (i)). There is NO separate name-resolution GPO, NO WMI filter and NO Server 2016 exclusion. The four values
# below are written into the Common Baseline with Set-GPRegistryValue on a temporary unlinked copy and exported with
# Windows Backup-GPO; the resulting backup replaces the Common Baseline backup in the gpo-v1 draft package
# (expanded-draft-package\Backups, canonical gpo-v1\CCDC-GPO-v1-core.zip, mirrored as repo-root GPO-Core.zip).
# Invoke-DomainHardening already imports and links that GPO; no new wiring is needed.
@{
    SchemaVersion = 1
    # Written into the comment of every temporary authoring GPO. Cleanup only touches GPOs carrying it.
    AuthoringMarker = 'CCDC-NAMERES-GPO-AUTHORED'
    # Local catalog section these values mirror; every entry below must match one local entry exactly.
    LocalCatalogSection = 'NameResolution'

    # The single GPO that carries all four values (it already exists in the draft package; this task adds the values).
    TargetGpo = @{
        Name = 'CCDC v1 Domain Common Baseline'
        LinkIntent = 'Domain root; no WMI filter. Applies to every domain computer (servers, DCs and clients).'
    }

    # Plain note (no filter semantics): EnableMDNS is applied to every computer.
    MdnsNote = 'EnableMDNS=0 is inert on Server 2016 (build 14393, no mDNS resolver) and honored on 2019+.'

    # Each entry mirrors one RegistryPolicy entry of the local NameResolution section (same key, value, type, data).
    Entries = @(
        @{ Id = 'NameResolution.LlmnrOff'
           Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMulticast'; Type = 'REG_DWORD'; Data = 0 }
        @{ Id = 'NameResolution.WpadAutoDetectOff'
           Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; ValueName = 'DisableWpad'; Type = 'REG_DWORD'; Data = 1 }
        @{ Id = 'NameResolution.MdnsOffPolicy'
           Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; ValueName = 'EnableMDNS'; Type = 'REG_DWORD'; Data = 0 }
        @{ Id = 'NameResolution.MdnsOffDnscache'
           Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; ValueName = 'EnableMDNS'; Type = 'REG_DWORD'; Data = 0 }
    )
}
