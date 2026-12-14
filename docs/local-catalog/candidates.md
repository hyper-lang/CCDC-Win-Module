# Candidate entry review (new coverage beyond the frozen package)

Status: DRAFT for the user's review at final approval. Accepted rows marked
as cataloged have authored data in `WindowsHardening/Data/LocalCatalog/`;
this catalog loop does not implement the importer or runtime application path.
The catalog still ships only after the user approves it.

Sources read: `docs/local-catalog/domain-gpo-reference.json` (Domain Common
Baseline, Defender Baseline, SMB Access, RDP/WinRM Access; DC-only items skipped),
module `Enable-Defender.ps1`, `Disable-UnusedNetworkProtocols.ps1`,
`Set-RestrictedExecutionPolicy.ps1`, `Mitigate-EternalBlue.ps1`,
`Mitigate-ZeroLogon.ps1`, `Protect-Mimikatz.ps1` (extras listed in the
`CommonBaseline.psd1` comment: no RunAsPPL, Negotiate or credential caching
limits), and SCHEMA.md sections 6, 7, 10. Precedence column = output of
`Find-DomainGpoOverlap` (tests/tools/DomainGpoReference.ps1); "none" = no CCDC v1 domain
GPO sets that key. On domain members, a linked domain GPO setting the same policy value takes precedence over local policy.

Conventions: `Key` paths are under `HKLM\`; channel RP = RegistryPolicy, ST =
SecurityTemplate. Decisions: Accept-Default (Default `Enabled`, only in a Gate None
section), Accept-OptIn, Exclude. Exclusion criterion codes follow SCHEMA.md
section 7: LOCKOUT (operator access), SCORED (scored-service breakage), REBOOT, or `-` (none
hit; excluded for low value or because the OS default already equals the value
and no guard is needed). Server 2016 column: S = support established, P = partial or unverified, U = known unsupported. An unverified setting is not applied pending evidence even when marked P. All 42 authored entries currently have `Untested` evidence: the frozen package has no completed result artifact demonstrating these exact catalog settings. Definitions and expected-results procedures do not qualify as lab evidence. Cataloged means data exists only; the machinery loop has not implemented bulk application.

## 1. Current section organization

| Section | Change | DisplayName / Gate | FrozenSteps | Channels |
|---|---|---|---|---|
| CommonBaseline | six entries, C1-C5 plus frozen WDigest | Gate None, DefaultEnabled true | 8 (frozen step) | RP |
| CommonBaselineStrict | six OptIn entries, C6-C9/C11/C12 | `OptIn:StrictAuth`, default off | New | RP |
| LsaProtection | C10, RunAsPPL=2 | `OptIn:LsaProtection`, default off | New | RP |
| DefenderBaseline | D1-D13 | `None`, default on (2026-12-14) | New | RP |
| SmbAccess | S1-S5 plus frozen step 6 values | Gate None; RP and ST | 6 (frozen step) | RP, ST |
| RdpAccess, WinRmAccess | existing channel-gated entries | RDP / WinRM, default off | 9 (frozen step) | RP |
| NameResolution | four entries, X6-X8 (LLMNR, mDNS x2, WPAD), user decision 2026-12-12 | Gate None, DefaultEnabled true | New | RP |
| FirewallBaseline | empty tag-only section | Gate None | 4 (frozen step) | Firewall |

Sections are the only opt-in unit. There is no per-entry
opt-in; the validator requires Gate None sections to hold only Default Enabled
entries. Accept-OptIn rows C6-C12 are now in `CommonBaselineStrict` and `LsaProtection`; D1-D13 are in `DefenderBaseline`. They do not belong in the Gate None `CommonBaseline` or `SmbAccess` sections.

## 2. Candidate dispositions (grouped by source baseline; final catalog sections are listed above)

### CommonBaseline (counterpart: CCDC v1 Domain Common Baseline)

| # | Key / value = data (type) | Ch | Decision | Criterion | OS (2016) | Precedence overlap | Notes |
|---|---|---|---|---|---|---|---|
| C1 | `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` Negotiate = 0 (DWORD) | RP | Accept-Default | - | S | Domain Common Baseline | Completes the Protect-Mimikatz extras; stops WDigest negotiating. OS default already off. Catalog entry: `CommonBaseline.WDigestNegotiateOff`. |
| C2 | `SYSTEM\CurrentControlSet\Control\Lsa` NoLMHash = 1 (DWORD) | RP | Accept-Default | - | S | Domain Common Baseline | Default since Vista; takes effect at next password change only. Catalog entry: `CommonBaseline.LsaNoLMHash`. |
| C3 | `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` EnablePlainTextPassword = 0 (DWORD) | RP | Accept-Default | - | S | Domain Common Baseline | OS default; blocks cleartext password to old non-Microsoft SMB servers (low). Catalog entry: `CommonBaseline.WorkstationPlainTextPasswordOff`. |
| C4 | `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` EnableSecuritySignature = 1 (DWORD) | RP | Accept-Default | - | S | Domain Common Baseline | Legacy SMB1 client value retained for frozen step parity; Microsoft documents `EnableSecuritySignature` is ignored for SMB2 and later. It does not require signing or refuse peers. Catalog entry: `CommonBaseline.WorkstationSigningEnable`. |
| C5 | `Software\Policies\Microsoft\Windows\WindowsUpdate\AU` NoAutoRebootWithLoggedOnUsers = 1 (DWORD) | RP | Accept-Default | - | S | Domain Common Baseline | Reduces mid-competition reboot risk. Only affects auto-reboot after updates; no other effect. Catalog entry: `CommonBaseline.NoAutoRebootWithLoggedOnUsers`. |
| C6 | `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` RequireSecuritySignature = 1 (DWORD) | RP | Accept-OptIn | SCORED | S | Domain Common Baseline | Client cannot connect to SMB servers that do not sign (Samba, NAS, appliances). Pairs with C4. Catalog entry: `CommonBaselineStrict.SmbClientSigningRequired`. |
| C7 | `SYSTEM\CurrentControlSet\Control\Lsa` LmCompatibilityLevel = 5 (DWORD) | RP | Accept-OptIn | SCORED | S | none | NTLMv2 only; breaks LM/NTLMv1 clients (old Samba, scanners, printers). Not in any domain GPO, so no precedence conflict. Catalog entry: `CommonBaselineStrict.LmCompatibilityLevel5`. |
| C8 | `SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` NTLMMinClientSec = 537395200 (DWORD) | RP | Accept-OptIn | SCORED | S | Domain Common Baseline | Requires NTLMv2 + 128-bit session security from client; same breakage class as C7. Catalog entry: `CommonBaselineStrict.NtlmMinClientSec128`. |
| C9 | `SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` NTLMMinServerSec = 537395200 (DWORD) | RP | Accept-OptIn | SCORED | S | Domain Common Baseline | Server side of C8; rejects weak NTLM clients of scored services. Catalog entry: `CommonBaselineStrict.NtlmMinServerSec128`. |
| C10 | `SYSTEM\CurrentControlSet\Control\Lsa` RunAsPPL = 2 (DWORD) | RP | Accept-OptIn | REBOOT, SCORED | P | Domain Common Baseline | Requires a reboot before LSASS protection can take effect. Value 2 avoids configuring a UEFI variable. Microsoft documents value 2 enforcement on Windows 11 22H2 and later; its page lists Server 2016-2025 for the feature generally but does not establish value 2 enforcement on those server releases. Apply only on verified Windows 11 22H2+; server entries remain unverified and unapplied. Do not substitute value 1. Catalog entry: `LsaProtection.RunAsPplUnlocked`. Source: [Microsoft Learn](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection). Stored policy/readback is not proof LSASS started protected; restart is required.
| C11 | `SYSTEM\CurrentControlSet\Control\Lsa` RestrictRemoteSAM = `O:BAG:BAD:(A;;RC;;;BA)` (SZ) | RP | Accept-OptIn | SCORED | S (1607+) | Domain Common Baseline | Limits remote SAM enumeration to Administrators; breaks non-admin tools that call SAMR remotely. OS default on 2016+ is already admin-only. Catalog entry: `CommonBaselineStrict.RestrictRemoteSamAdminsOnly`. |
| C12 | `SYSTEM\CurrentControlSet\Services\LDAP` LDAPClientIntegrity = 2 (DWORD) | RP | Accept-OptIn | SCORED | S | Domain Common Baseline | Requires LDAP signing; breaks simple binds to directory servers that do not sign. Catalog entry: `CommonBaselineStrict.LdapClientIntegrityRequireSigning`. |
| C13 | `SYSTEM\CurrentControlSet\Control\Lsa` LimitBlankPasswordUse = 1 (DWORD) | RP | Exclude | LOCKOUT | S | Domain Common Baseline | OS default already 1 (no change from writing it). If it ever flips, blank-password local accounts lose network logon, an operator lockout path. Not worth a guard. |
| C14 | `SYSTEM\CurrentControlSet\Control\Lsa` DisableDomainCreds = 1 (DWORD) | RP | Exclude | SCORED | S | Domain Common Baseline | Stops Credential Manager network credentials; breaks services and scheduled jobs that rely on stored credentials. |
| C15 | `Software\Microsoft\Windows NT\CurrentVersion\Winlogon` CachedLogonsCount = 0 (SZ) | RP | Exclude | LOCKOUT | S | Domain Common Baseline | On a member, nobody can log on while the DC is unreachable. No effect on standalone. |
| C16 | `Software\Microsoft\Windows\CurrentVersion\Policies\System` FilterAdministratorToken = 1 (DWORD) | RP | Exclude | LOCKOUT | S | Domain Common Baseline | Puts the built-in Administrator in Admin Approval Mode; remote admin (SMB admin shares, WinRM) with that account can start failing. |
| C17 | same key ConsentPromptBehaviorAdmin = 1 and ConsentPromptBehaviorUser = 1, PromptOnSecureDesktop = 1 (DWORD) | RP | Exclude | LOCKOUT | S | Domain Common Baseline | Credential prompts on the secure desktop break unattended scripts and remote sessions; operator friction on a timed competition. |
| C18 | same key EnableLUA = 1, DisableCAD = 0, NoConnectedUser = 1 (DWORD) | RP | Exclude | REBOOT | S | Domain Common Baseline | EnableLUA change needs a reboot; value is already 1 by default. DisableCAD and NoConnectedUser are interactive-logon cosmetics with no hardening gain worth a catalog entry. |
| C19 | `Software\Policies\Microsoft\Cryptography` ForceKeyProtection = 2 (DWORD) | RP | Exclude | SCORED | S | Domain Common Baseline | Forces a password prompt on every user key use; breaks services using user certificates. |
| C20 | `Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers` AuthenticodeEnabled = 1 (DWORD) | RP | Exclude | SCORED | S | Domain Common Baseline | Software restriction policy certificate rules; can block unsigned scored binaries. |
| C21 | `System\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths` and `AllowedPaths` Machine = (empty, MULTI_SZ) | RP | Exclude | SCORED | S | Domain Common Baseline | Empties the remote-registry allow lists; breaks remote monitoring and backup tools. Frozen step 9 already stops RemoteRegistry directly. |
| C22 | Netlogon `Parameters` RequireSignOrSeal, SealSecureChannel, SignSecureChannel, RequireStrongKey = 1; DisablePasswordChange = 0; RefusePasswordChange = 0 (DWORD) | RP | Exclude | LOCKOUT | S | Domain Common Baseline | No effect on a standalone box (no secure channel). On a member the domain GPO already sets them and wins; a local value adds nothing and a stale-trust secure channel is already a known lab caveat. |
| C23 | `Services\Netlogon\Parameters` FullSecureChannelProtection = 1 (DWORD) | RP | Exclude | - | S | none | Zerologon enforcement is a Domain Controller setting; DCs are refused. Frozen step 5 stays the direct firewall mitigation. |
| C24 | Lsa `DisableRestrictedAdmin` = 1, `OldPasswordAllowedPeriod` = 0, `SubmitControl` = 0; `FIPSAlgorithmPolicy` Enabled = 0; Session Manager `ProtectionMode` = 1; Eventlog Application `AutoBackupLogFiles` = 1; Print `AddPrinterDrivers` = 1; RecoveryConsole `SecurityLevel`/`SetCommand` = 0; Winlogon `AllocateCDRoms`/`AllocateFloppies` = "1", `AllowGuest` = 0, `ForceUnlockLogon` = 1 | RP | Exclude | - | S | Domain Common Baseline | Low hardening value or OS defaults, or domain/DC-oriented. Copying the whole baseline is the silent-expansion SCHEMA.md section 10 avoids. Revisit only on the user's request. |

### DefenderBaseline (NEW section; counterpart: CCDC v1 Defender Baseline)

Policy keys live under `Software\Policies\Microsoft\Windows Defender`. Module
`Enable-Defender.ps1` configures Defender via `Set-MpPreference` (not registry),
and detects policy-managed settings as overrides, so catalog entries here are the
policy-key equivalent. Section Gate `None`, default on by user direction 2026-12-14 (third-party AV warning kept) although policy keys pin
Defender settings (UI/Set-MpPreference can no longer change them) and Defender
real-time scanning can quarantine scored content or add load; all entries are
therefore triaged Accept-OptIn (now default-on by user direction; the triage label is historical). Evidence for all: Untested. Server 2016 note: the
inbox Defender on 2016 lacks several newer features; "P" below is unverified in
the lab and comes from the module's own `Server2016` branches, not from a test.

| # | Key / value = data (type) | Ch | Decision | Criterion | OS (2016) | Precedence overlap | Notes |
|---|---|---|---|---|---|---|---|
| D1 | `...\Real-Time Protection` DisableRealtimeMonitoring = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | Pins RTP on. AV may quarantine scored web content. With a third-party AV registered the module deliberately leaves RTP alone; the machinery loop should warn. Catalog entry: `DefenderBaseline.RtpDisableRealtimeMonitoring`. |
| D2 | `...\Real-Time Protection` DisableBehaviorMonitoring = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | Same class as D1; CPU load. Catalog entry: `DefenderBaseline.RtpDisableBehaviorMonitoring`. |
| D3 | `...\Real-Time Protection` DisableIOAVProtection = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | Scans downloaded files/attachments. Catalog entry: `DefenderBaseline.RtpDisableIoavProtection`. |
| D4 | `...\Real-Time Protection` DisableOnAccessProtection = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | On-access scanning; same class as D1. Catalog entry: `DefenderBaseline.RtpDisableOnAccessProtection`. |
| D5 | `...\Real-Time Protection` DisableScriptScanning = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | AMSI script scanning; can block operator PowerShell tools flagged as malicious. Catalog entry: `DefenderBaseline.RtpDisableScriptScanning`. |
| D6 | `...\Scan` DisableRemovableDriveScanning = 0 (DWORD) | RP | Accept-OptIn | - | S | Defender Baseline | Low risk; scans USB media. Catalog entry: `DefenderBaseline.ScanDisableRemovableDriveScanning`. |
| D7 | `...\Scan` DisableHeuristics = 0 (DWORD) | RP | Accept-OptIn | SCORED | S | Defender Baseline | Heuristic detection raises false-positive risk. Catalog entry: `DefenderBaseline.ScanDisableHeuristics`. |
| D8 | `...\Scan` DisableArchiveScanning = 0 (DWORD) | RP | Accept-OptIn | - | S | none | Module `Enable-Defender` sets this preference; not in the domain baseline. Catalog entry: `DefenderBaseline.ScanDisableArchiveScanning`. |
| D9 | `...\Spynet` SpynetReporting = 2 (DWORD) | RP | Accept-OptIn | - | S | Defender Baseline | **RESOLVED (user decision 2026-12-12):** Advanced MAPS (2), matching the module `Enable-Defender`; the domain Defender Baseline value is now also 2 (Advanced MAPS) per the same user decision, so domain and local are aligned; the domain GPO still wins on domain members. Needs internet; harmless offline. Catalog entry: `DefenderBaseline.SpynetReportingAdvanced` (renamed from `SpynetReportingBasic`). |
| D10 | `...\Spynet` DisableBlockAtFirstSeen = 0 (DWORD) | RP | Accept-OptIn | SCORED | P | Defender Baseline | Cloud block at first sight; needs MAPS and may not be honored by the 2016 inbox engine (unverified). Catalog entry: `DefenderBaseline.SpynetDisableBlockAtFirstSeen` |
| D11 | `Software\Policies\Microsoft\Windows Defender` PUAProtection = 1 (DWORD) | RP | Accept-OptIn | SCORED | P | none | Blocks "potentially unwanted" admin tools the operators may use. Module uses Enabled (or AuditMode); 2016 behavior unverified. Catalog entry: `DefenderBaseline.PuaProtectionEnabled` |
| D12 | `...\Exclusions` DisableAutoExclusions = 0 (DWORD) | RP | Accept-OptIn | - | S | Defender Baseline | Keeps automatic server-role exclusions, protecting scored service performance. Mirrors domain. Catalog entry: `DefenderBaseline.ExclusionsKeepAutoExclusions` |
| D13 | `...\Signature Updates` UpdateOnStartUp = 1 (DWORD) | RP | Accept-OptIn | - | S | Defender Baseline | Update on startup; no breakage. Catalog entry: `DefenderBaseline.SignatureUpdateOnStartup` |
| D14 | `...\Spynet` SubmitSamplesConsent = 1 / 3 (DWORD) | RP | Exclude | - | P | none | Uploads files off the competition box (module uses SendSafeSamples; Always on 2016). Data-egress question for the user, not a default. |
| D15 | `...\Windows Defender Exploit Guard\Controlled Folder Access` EnableControlledFolderAccess = 1 (DWORD) | RP | Exclude | SCORED | Unsupported | Defender Baseline | Blocks writes to protected folders by unknown apps, which breaks scored services; CFA not on 2016. ASR family: held anyway. |
| D16 | `...\Network Protection` EnableNetworkProtection = 2 (DWORD) and AllowNetworkProtectionOnWinServer = 1 | RP | Held | - | P | Defender Baseline | Exploit Guard/ASR family: held (user decision 2026-12-10); revisit with ASR (Block 13, Audit-first 4). |
| D17 | `...\Real-Time Protection` Disable\* = 1, `Windows Defender` DisableAntiSpyware / DisableAntiVirus = 1 | RP | Exclude | - | S | partial | Weaken or turn off Defender; never added. |
| D18 | `...\Scan` QuickScanInterval = 2, ScanParameters = 1, Signature Updates ForceUpdateFromMU = 1, MeteredConnectionUpdates = 1, RealtimeSignatureDelivery = 1; NIS DisableProtocolRecognition = 0, DisableDatagramProcessing = 1; MpEngine MpCloudBlockLevel = 0; Quarantine/LocalSettingOverride\* = 0 and other remaining Defender Baseline values | RP | Exclude | SCORED | S | Defender Baseline | Scan scheduling adds CPU/IO load to scored hosts; NIS DisableDatagramProcessing = 1 weakens protection; the rest are defaults or low value. Deferred, not rejected on security grounds. |

### RdpAccess (counterpart: CCDC v1 RDP Access)

| # | Key / value = data (type) | Ch | Decision | Criterion | OS (2016) | Precedence overlap | Notes |
|---|---|---|---|---|---|---|---|
| R1 | `Software\Policies\Microsoft\Windows NT\Terminal Services` UserAuthentication = 1 (DWORD) (NLA) | RP | Accept-OptIn (already `RdpAccess.NlaRequired`, no change) | LOCKOUT | S | CCDC v1 RDP Access | See section 3: NLA-as-default question decided as stays OptIn in the gated RdpAccess section. |

### SmbAccess (counterpart: CCDC v1 SMB Access)

| # | Key / value = data (type) | Ch | Decision | Criterion | OS (2016) | Precedence overlap | Notes |
|---|---|---|---|---|---|---|---|
| S1 | `SYSTEM\CurrentControlSet\Control\Lsa` RestrictAnonymous = 1 (DWORD) | RP | Accept-Default | SCORED (review) | S | Domain Common Baseline; SMB Access | Restricts anonymous SAM/share enumeration; authenticated clients are unaffected. A scored workflow that relies on anonymous enumeration can fail. Default-on is a recorded choice that conflicts with the general scored-service exclusion, retained for user review; section skip is available. Catalog entry: `SmbAccess.RestrictAnonymous`. **Risk: High (accepted risk, keep default-on; user decision 2026-12-11).** |
| S2 | `SYSTEM\CurrentControlSet\Control\Lsa` RestrictAnonymousSAM = 1 (DWORD) | RP | Accept-Default | SCORED (review) | S | Domain Common Baseline; SMB Access | OS default; guards re-enable. Anonymous-only SAM enumeration may be a scored workflow dependency. Default-on is a recorded choice that conflicts with the general scored-service exclusion, retained for user review; section skip is available. Catalog entry: `SmbAccess.RestrictAnonymousSam`. **Risk: High (accepted risk, keep default-on; user decision 2026-12-11).** |
| S3 | `SYSTEM\CurrentControlSet\Control\Lsa` EveryoneIncludesAnonymous = 0 (DWORD) | RP | Accept-Default | SCORED (review) | S | Domain Common Baseline; SMB Access | OS default; keeps anonymous out of Everyone ACLs. A scored share/service relying on anonymous access via Everyone can fail. Default-on is a recorded choice that conflicts with the general scored-service exclusion, retained for user review; section skip is available. Catalog entry: `SmbAccess.EveryoneExcludesAnonymous`. **Risk: High (accepted risk, keep default-on; user decision 2026-12-11).** |
| S4 | `SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` RestrictNullSessAccess = 1 (DWORD) | RP | Accept-Default | SCORED (review) | S | Domain Common Baseline; SMB Access | OS default 1; a scored share that depends on null-session access can fail if its prior state allowed it. Default-on is a recorded choice that conflicts with the general scored-service exclusion, retained for user review; section skip is available. Catalog entry: `SmbAccess.RestrictNullSessAccess`. **Risk: High (accepted risk, keep default-on; user decision 2026-12-11).** |
| S5 | Security template `System Access` EnableGuestAccount = 0 | ST | Accept-Default | SCORED (review) | S | SMB Access | Microsoft recommends disabling guest SMB access where it is not already disabled by default, but that guidance concerns SMB guest logons, not the local built-in Guest account control cataloged here. An explicitly Guest-dependent scored workflow can fail; default-on remains for user review and no runtime behavior is claimed. Catalog entry: `SmbAccess.GuestAccountDisabled` with `System Access`/`EnableGuestAccount` overlap lookup and a section-tagged LGPO backup source. **Risk: High (accepted risk, keep default-on; user decision 2026-12-11).** |
| S6 | `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` SMBv1 = 0 | RP | Exclude | - | S | none | Already `SmbAccess.Smb1Off`; listed so no gap is implied. |
| S7 | `SYSTEM\CurrentControlSet\Services\mrxsmb10` Start = 4 (SMB1 client driver) with LanmanWorkstation DependOnService edit | RP | Exclude | REBOOT | S | none | Needs a reboot and an edit of a MULTI_SZ service dependency; not a policy value. Frozen step 6 disables SMB1 on the server side only. |

### Not in any section (direct mechanisms, held, or carried gap)

| # | Source / key | Decision | Criterion | OS (2016) | Precedence overlap | Notes |
|---|---|---|---|---|---|---|
| X1 | `Set-RestrictedExecutionPolicy.ps1` (policy equivalent `Software\Policies\Microsoft\Windows\PowerShell` ExecutionPolicy) | Exclude | LOCKOUT | S | none | The step stays direct (frozen step 13). A policy-key version outranks `-ExecutionPolicy Bypass`, so it would lock operators out of their own scripts. |
| X2 | `Mitigate-EternalBlue.ps1` | Exclude (covered) | - | S | none | SMB1 off, SMB2 on, signing already catalog entries (`SmbAccess.*`); nothing new. |
| X3 | `Mitigate-ZeroLogon.ps1` | Exclude (covered) | - | S | none | Direct firewall RPC scoping (step 5/4); no registry entry. See C23. |
| X4 | `Disable-UnusedNetworkProtocols.ps1`: Tcpip6 DisabledComponents = 255 | Exclude | REBOOT | S | none | Needs a reboot; IPv6 off can break scored services. Step stays direct (adapter binding). |
| X5 | NetBT `NodeType` / per-interface NetbiosOptions | Exclude | - | S | none | NetBIOS disable is the existing direct step; per-interface keys are not policy values. |
| X6 | LLMNR `Software\Policies\Microsoft\Windows NT\DNSClient` EnableMulticast = 0 | **Resolved locally (user decision 2026-12-12): Accept-Default** in the new default-on `NameResolution` section | - | S | CCDC v1 Domain Common Baseline | Medium breakage risk (single-label names with no DNS). **Also closed on the domain side (folded into `CCDC v1 Domain Common Baseline`, 2026-12-12):** the value is in the Common Baseline backup (spec `Data/NameResolutionGpoSpec.psd1`, import-tested on DC2019), so domain members get it from the domain GPO; the local section covers non-domain machines. Catalog entry: `NameResolution.LlmnrOff`. |
| X7 | mDNS `...\Windows NT\DNSClient` EnableMDNS = 0, plus `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters` EnableMDNS = 0 | **Resolved locally (user decision 2026-12-12): Accept-Default** in `NameResolution` | - | P | CCDC v1 Domain Common Baseline | Low breakage risk. Two registry values because the policy-path value is documented only for newer builds while the Dnscache value is the one Windows 10 1703+ and Server 2019+ honor; Server 2016 predates the mDNS resolver (the value is inert there). Untested. **Also closed on the domain side (folded into `CCDC v1 Domain Common Baseline`, 2026-12-12):** both values are in the Common Baseline backup (spec `Data/NameResolutionGpoSpec.psd1`, import-tested on DC2019), with no WMI filter and no Server 2016 exclusion. Catalog entry: `NameResolution.MdnsOffPolicy`. Catalog entry: `NameResolution.MdnsOffDnscache`. |
| X8 | WPAD `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp` DisableWpad = 1 | **Resolved locally (user decision 2026-12-12): Accept-Default** in `NameResolution` | - | S | CCDC v1 Domain Common Baseline | Medium breakage risk (hosts behind a WPAD-discovered proxy). The `WinHttpAutoProxySvc` Start service edit was not used (service-state change, reboot, wider breakage). **Also closed on the domain side (folded into `CCDC v1 Domain Common Baseline`, 2026-12-12):** the value is in the Common Baseline backup (spec `Data/NameResolutionGpoSpec.psd1`, import-tested on DC2019). Catalog entry: `NameResolution.WpadAutoDetectOff`. |
| X9 | Domain Audit policy / audit subcategories (`AuditPolicy` channel) | Held (user decision 2026-12-10) | - | - | CCDC v1 Domain Audit | Every-server subset, no DC-only items, when sequenced in. SCHEMA.md section 6. |
| X10 | ASR rules (19 IDs in `Enable-Defender.ps1`), Webshell Exchange-only | Held (user decision 2026-12-10) | - | - | CCDC v1 Defender Baseline | Block 13 / Audit-first 4 / Audit-only prevalence modes when sequenced in. |

## 3. NLA-as-default question (raised in task 7)

Question: can NLA (`UserAuthentication = 1`) be a default, given gated sections can only hold OptIn entries?

Decision: **stay Accept-OptIn in the channel-gated `RdpAccess` section; do not
add a Gate None placement.**

Rationale:
1. NLA restricts an operator access path. SCHEMA.md invariant 5 requires entries
   restricting RDP/WinRM/SSH to sit in a channel-gated or OptIn section, so a Gate None
   home would violate the safety model unless the invariant changed.
2. NLA lockout is real: RDP clients without CredSSP (older Linux clients, some jump-box or scorer
   tooling) fail to connect, and the operator may have no other path if SSH is
   not up on that host.
3. NLA is no hardening loss when operators keep RDP: the domain `CCDC v1 RDP Access`
   GPO (overlap on this exact key) is the right place for it on domain members when linked; it takes precedence for this setting.
4. Revisit only if the user wants a separate always-on "RDP security" section and
   accepts changing invariant 5; the cost would be one new section row and an
   invariant exception.

## 4. Measured catalog size

Current authored catalog size (after reconciliation): nine section files, 42 total entries (41 RegistryPolicy plus one SecurityTemplate). Count the accessor/validator in the production figure: 1,221 section-data lines + 371 accessor/validator lines = 1,592 production lines. The measurement includes both section data and accessor/validator production code.

| Production component | Files / entries | Lines |
|---|---:|---:|
| Section data | 9 files; 42 total entries (41 RegistryPolicy, one SecurityTemplate) | 1,221 |
| Accessor and validator | `Get-LocalCatalog.ps1` | 371 |
| **Catalog production total** | **data + accessor/validator** | **1,592** |

This measured catalog-specific production total (1,592) now exceeds the original
800-1,500 line estimate after the NameResolution section was added. Held ASR and auditing are excluded from the count and scope. Any
future size estimate must include the accessor/validator, not just `.psd1`
data.

**D9 resolved (user decision 2026-12-12):** `DefenderBaseline.SpynetReportingAdvanced` sets SpynetReporting=2 (Advanced MAPS), matching the module `Enable-Defender`. The domain Defender Baseline GPO is now also 2 (Advanced MAPS) per the same user decision, so domain and local are aligned; on domain members the domain GPO wins.


## Technical source review and recorded decisions

- SMB signing: [Microsoft Learn SMB signing overview](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview) says SMB2+ `EnableSecuritySignature` is ignored and requiring signing can reject peers that do not negotiate signing; [Microsoft KB 4458042](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/reduced-performance-after-smb-encryption-signing) documents performance impact in some Server 2016/2019 RDMA cases. [Microsoft registry-change guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/cannot-open-file-shares-group-policy-snap-ins) says to restart the Server and Workstation services after changing SMB signing registry values; this catalog does not force those restarts. The recorded default-on RequireSecuritySignature choice remains unchanged, but it conflicts with the epic rule excluding defaults that can break scored services. The same unresolved exclusion tension applies to S1-S4 anonymous restrictions and S5 Guest disabling: each can affect an explicitly dependent scored workflow. Preserve the recorded default choices for user review; do not treat the section skip as proof those workflows are safe. No reboot is forced. Inspect scored SMB clients/shares and Guest-dependent workflows before applying. No lab behavior has been demonstrated.
- Anonymous restrictions: [Microsoft policy CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions) describes distinct semantics: RestrictAnonymousSAM blocks SAM enumeration; RestrictAnonymous blocks SAM and share enumeration; EveryoneIncludesAnonymous controls whether anonymous tokens receive Everyone permissions; RestrictNullSessAccess limits null-session access to named pipes and shares. Its restart note concerns a separate credential-storage setting, not these four catalog entries. These default-on entries can break scored workflows that rely on anonymous enumeration/access, so their recorded choice conflicts with the general scored-service exclusion and remains explicit for user review. Stored policy is not proof of live activation or service behavior; all four are Untested.
- Guest: [Microsoft SMB guest-access guidance](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense?tabs=group-policy) recommends disabling guest access where it is not already disabled by default. The catalog entry only disables the built-in Guest account, does not alter Administrator/operator accounts, has `RequiresReboot=false` (no reboot is forced by this catalog), and is Untested. That field does not claim immediate account-state activation or demonstrated Guest-authentication behavior.
- **Decision 2026-12-11 (default-on accepted):** the user accepted default-on for CommonBaseline and SmbAccess as worth the risk. Six SmbAccess entries are labeled **High** breakage risk in catalog data (accepted risk, keep default-on): `SmbAccess.SigningRequire`, `SmbAccess.RestrictAnonymous`, `SmbAccess.RestrictAnonymousSam`, `SmbAccess.EveryoneExcludesAnonymous`, `SmbAccess.RestrictNullSessAccess`, `SmbAccess.GuestAccountDisabled`. Values, gates and defaults are unchanged. Validator exception: `BreakageRisk.AcceptedDefaultOn = $true` with the text `Accepted risk, keep default-on`.
- **X6-X8 (LLMNR/mDNS/WPAD) resolved for the local path (user decision 2026-12-12):** disabled by the default-on `NameResolution` section. **Also closed on the domain side (folded into `CCDC v1 Domain Common Baseline`, user decision 2026-12-12, option (i)):** the four values are in the Common Baseline backup (`Data/NameResolutionGpoSpec.psd1`, documented in GPO-CATALOG.md; import-tested on DC2019), so domain members get them from the domain GPO and the local section covers non-domain machines.
- D9 resolved (2026-12-12): `SpynetReporting=2` (Advanced MAPS), matching the module; the domain GPO value is now also 2 (aligned).

## 5. Summary of decisions

60 rows: Accept-Default 10 (C1-C5, S1-S5), Accept-OptIn 20 new (C6-C12, D1-D13) plus R1
(already cataloged as `RdpAccess.NlaRequired`), Exclude 23 (incl. S6, X2, X3 marked
"covered"), Held 3 (D16, X9, X10), Accept-Default via the local `NameResolution` section 3 (X6-X8; also folded into the domain Common Baseline). Every row carries a decision and rationale. Accepted rows have catalog data, but the machinery loop has not implemented bulk application. Candidate dispositions remain subject to the user's final approval.
