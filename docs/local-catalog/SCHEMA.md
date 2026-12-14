# Local catalog schema and merge-back interface

Status: contract for the catalog loop (3009) and the machinery loop
(3010). The catalog is structured data in code and is the single source
of truth for local policy. Bundles are rendered from it and never
hand-edited. The user approves every merge.

## Non-goals (read first)

- There is no journal, no ownership tracking, no external-edit
  detection, no replay and no full `Restore-*` command in this design.
  Safety comes from carefully chosen entries, not recovery machinery.
- Full restore is not in scope. The one-shot pre-run backup is a manual
  escape hatch, and reverting the whole machine is by hand, re-image, or
  snapshot.
- Section restore IS in scope for the machinery loop (3010): an explicit
  operator action that restores one section's captured value-scoped state
  (and its tagged export, for non-registry channels) from the one-shot backup. This
  catalog defines only the data it needs (section 11). It adds no
  journal, no ownership tracking and no external-edit detection.
- Sections follow the domain GPOs (`GPO-CATALOG.md`): naming, grouping
  and documentation shape mirror the `CCDC v1 <Name>` policies (sections
  10 and 12), per the user's 2026-12-10 direction.

## 1. File layout

```
WindowsHardening/
  Data/LocalCatalog/<SectionId>.psd1      one data file per section
  Public/LocalCatalog/Get-LocalCatalog*.ps1   internal accessor (task 3)
```

- Each `.psd1` is a single hashtable loaded with
  `Import-PowerShellDataFile`. That is restricted language (literals,
  arrays, hashtables only; no variables, no code), and it works on
  PS 5.1 and 7. Use only ASCII characters.
- File name (without extension) equals the section `Id`.
- The accessor lives under `Public/` only because the module
  dot-sources `Public/**/*.ps1`. Its functions are NOT added to the
  manifest `FunctionsToExport`; they are internal and reached by other
  module functions at module scope (and by tests via `& (Get-Module
  WindowsHardening) { ... }`).
- Registry paths use the `HKLM\...` form (no `HKLM:` drive prefix), so
  the same string feeds LGPO text and readback.

## 2. Section object

A section is the unit that mirrors one domain GPO. It is an object with
a name, a description, defined registry keys (`BackupKeys` plus the keys
its `Entries` set), channels, and an opt-in flag. The mapping to the
requirements' "Section object" is explicit: name = `Id`/`DisplayName`,
description = `Description`/`Purpose`, defined registry keys =
`BackupKeys` + `Entries`, channels = `Channels`, opt-in flag = `Gate` +
`DefaultEnabled` (decision: no separate `OptIn` field; a section is
opt-in exactly when `DefaultEnabled` is `$false`, and `Gate` names the
switch or channel that turns it on).

| Field | Type | Allowed values / rule |
|---|---|---|
| `Id` | string | `^[A-Za-z][A-Za-z0-9]*$`, unique, stable, equals file name; ids are listed in section 10 |
| `DisplayName` | string | `CCDC v1 Local <Name>`, mirroring the domain naming (`CCDC v1 SMB Access` -> `CCDC v1 Local SMB Access`). Unique |
| `Title` | string | short human name (the `<Name>` part) |
| `Description` | string | what the section does and why it exists (one or two sentences) |
| `Purpose` | string | `Intended use` text, like the GPO-CATALOG.md "Intended use" column |
| `DomainCounterpart` | string[] | CCDC v1 domain GPO name(s) this section mirrors (names as in `GPO-CATALOG.md`), or `@('None')` |
| `FrozenSteps` | int[] or `'New'` | step numbers 1-13 from the frozen package this section covers, or `'New'` if it has no frozen-step origin |
| `Channels` | string[] | non-empty subset of `RegistryPolicy`, `SecurityTemplate`, `AuditPolicy` (held, section 6), `Firewall`. `RegistryPolicy`/`SecurityTemplate`/`AuditPolicy` must each have matching entries (`AuditPolicy`: none allowed in first pass). `Firewall` is a backup and restore tag only: firewall stays a direct mechanism and has no catalog entries |
| `Gate` | string | `None`, an operator channel (`RDP`, `WinRM`, `SSH`), or `OptIn:<SwitchName>`; assigned switch names: `OptIn:StrictAuth` (CommonBaselineStrict), `OptIn:LsaProtection` (LsaProtection), `OptIn:Defender` (retired 2026-12-14: DefenderBaseline is now `Gate = None`) |
| `DefaultEnabled` | bool | `$true` only when `Gate = None`. Must be `$false` for `OptIn:*` and for channel gates |
| `ApplySemantics` | string | the local equivalent of the domain link scope: Default (applied whenever local hardening runs), opt-in switch (names the switch), or channel gate (names the operator channel). Always ends with the precedence rule: on domain members the domain GPO wins over local policy |
| `Verification` | string | how the section is read back (`LGPO /parse`, registry read, `secedit` export, or `NoEvidence` where a check cannot run). Read-only; never mutates, never downloads |
| `BackupKeys` | string[] | exact `HKLM\...` registry keys (keys, not values) whose section-owned live values and stored local policy records are captured for this section; restore acts only on the section's captured value/record names (section 11) |
| `Entries` | hashtable[] | entry objects (section 3); may be empty only for a documented placeholder section (`Channels = @('Firewall')` or a held channel) |

Gate semantics: `None` = applied whenever local hardening runs.
Channel gate (`RDP`, `WinRM`, `SSH`) = the section touches an operator
access path, so it is applied only when the operator explicitly selects
that channel for the run (the frozen package's "Remove Remote
Management" channel choice), and never by default. `OptIn:<Name>` =
applied only when the operator passes that switch. Channel-gated and
opt-in sections are both "opt-in" for the purposes of invariant 3.

## 3. Entry object

| Field | Type | Allowed values / rule |
|---|---|---|
| `Id` | string | `<SectionId>.<Name>`, unique across catalog, stable (never reused or renamed once shipped) |
| `Channel` | string | `RegistryPolicy` (renders to `LGPO /t`), `SecurityTemplate` (renders to `LGPO /s`), `AuditPolicy` (reserved; see section 6) |
| `Key` | string | `HKLM\...` path; required for `RegistryPolicy` |
| `ValueName` | string | registry value name; required for `RegistryPolicy` |
| `Type` | string | `REG_DWORD`, `REG_SZ`, `REG_MULTI_SZ`, `REG_EXPAND_SZ` |
| `Data` | int / string / string[] | must match `Type` (DWORD = int, MULTI_SZ = string[], others string) |
| `TemplateSection` | string | `SecurityTemplate` only: INF section such as `System Access`, `Registry Values`, `Privilege Rights` |
| `TemplateKey` | string | `SecurityTemplate` only: INF key |
| `TemplateValue` | string | `SecurityTemplate` only: INF value text |
| `RestoreSource` | string | required for `SecurityTemplate` entries; documents the corresponding section-tagged setting in the one-shot `LGPO /b` backup; its text ends with `<TemplateSection>\<TemplateKey>`. This is a non-registry, human-readable locator, not a registry path. Restore does not parse it: it locates the prior value by `TemplateSection` + `TemplateKey` (section 11). `Registry Values` entries also have typed registry value capture |
| `Effect` | string | what the setting changes, one or two sentences |
| `SafetyRationale` | string | why it is safe on a scored CCDC box |
| `BreakageRisk` | hashtable | `Level` = `Low` / `Medium` / `High`; `Text` = what could break; optional `AcceptedDefaultOn` (bool) with `Text` containing `Accepted risk, keep default-on` records a user-accepted High risk on a default-on entry (see invariant 3) |
| `RequiresReboot` | hashtable | `Value` (bool) and `Note` (string) |
| `OsSupport` | hashtable | keys `Win10`, `Win11`, `Server2016`, `Server2019`, `Server2022`, `Server2025`; each value is `@{ Status = 'Supported'/'Unsupported'/'Partial'; Note = '...' }`. Server 2016 gaps must be stated explicitly in `Note` |
| `DomainPrecedence` | hashtable | `Overlaps` = string[] of CCDC v1 domain GPO names (see `GPO-CATALOG.md`; use the `CCDC v1 <Name>` form even where the backup's internal GPO name lacks `v1`) or `@('None')`; `Interaction` = text. Rule stated in every Interaction: on domain members the domain GPO wins over local policy |
| `Evidence` | hashtable | `Status` = `Untested` / `FrozenPackageLab` / `LabReadOnly` / `LabImport`; `Reference` = repo-relative or frozen-package result artifact path, or `''` for `Untested` |
| `Readback` | hashtable | `Method` (`RegistryRead`, `LgpoParse`, `SecEditExport`) and `Expected` (value the effective policy must show). Used for verification only; verification never mutates and never downloads |
| `Default` | string | `Enabled` or `OptIn`. Must be `OptIn` when the section is not `DefaultEnabled`; `Enabled` entries live only in `Gate = None` sections, and `Gate = None` sections hold only `Enabled` entries (sections are the only opt-in unit; there is no per-entry opt-in, `OptIn` entries go in `OptIn:*` sections) |

Channel-specific required fields:
- `RegistryPolicy`: `Key`, `ValueName`, `Type`, `Data`.
- `SecurityTemplate`: `TemplateSection`, `TemplateKey`, `TemplateValue`, `RestoreSource`
  (registry fields only if the template line is a `Registry Values`
  entry, in which case `Key`/`ValueName`/`Type`/`Data` are also given
  so `BackupKeys` coverage can be checked).
  Catalog validation accepts only reviewed template content: `Registry Values`,
  `System Access`, and `Privilege Rights` sections. System Access is currently
  limited to `EnableGuestAccount=0`; password and lockout settings, disabling
  Administrator, and other System Access values fail validation. Privilege
  Rights deny assignments are rejected because they can deny operator access.
- All other fields above are required for every entry.

Evidence status meaning: `Untested` = authored catalog data only. `FrozenPackageLab`,
`LabReadOnly`, and `LabImport` require a reference to a completed result
artifact (run log, transcript, or result record) that exists and identifies
the exact setting plus an observed value. A registry entry's evidence must
identify its key/value name and observed data; a security-template entry must
identify its template key and observed value. Data tests check the referenced
artifact and setting instead of asserting a fixed evidence status. Catalog definitions, test procedures, and
expected-results tables are not evidence. `FrozenPackageLab` means the frozen
package run demonstrated that setting; `LabReadOnly` means its value was read
back on a lab VM without a bulk import; `LabImport` means it was imported and
read back through this bulk path. Distinguish a stored policy record from the
live registry value, any delayed activation (including service restart or OS
restart), and demonstrated service behavior. An import or registry readback
alone does not prove runtime behavior.

## 4. Invariants (enforced by catalog data-validity tests)

1. Section `Id` values are unique and equal their file names; entry
   `Id` values are unique across the whole catalog and prefixed with
   their section `Id` plus a dot.
2. Every entry with a registry `Key` has that key covered by its
   section's `BackupKeys` (exact match or a listed parent key).
3. `BreakageRisk.Level = 'High'` => `Default = 'OptIn'` and the section
   has `DefaultEnabled = $false` (`Gate` is `OptIn:*` or an operator
   channel). Sole exception: `AcceptedDefaultOn = $true` with `Text`
   containing `Accepted risk, keep default-on` (recorded user decision
   2026-12-11; used by six `SmbAccess` entries).
4. `RequiresReboot.Value = $true` => `Default = 'OptIn'`.
5. No entry may disable SSH, SSH port 22, or any operator access path
   (RDP/WinRM/SSH) unconditionally. Entries that restrict such a path
   must sit in a channel-gated or OptIn section and say so in
   `SafetyRationale`.
6. `Type` and `Data` agree; `Channel` is one of the allowed values;
   `OsSupport` contains all six keys with allowed statuses;
   `Evidence.Status` is in the enum.
7. No `AuditPolicy` entries exist in the first pass (section 6).
8. Section `DisplayName` is unique and matches `^CCDC v1 Local .+`;
   `DomainCounterpart`, `Channels`, `ApplySemantics`, `Verification` are
   present; every entry `Channel` appears in its section's `Channels`;
   `Firewall` sections have no entries; `ApplySemantics` mentions domain
   precedence; `DefaultEnabled = $true` only with `Gate = None`.
9. Every frozen-step policy entry (section 10) is assigned to exactly one
   section: no entry `Id` appears in two sections, no section `Id` is
   missing from the section 10 table.
10. `Gate = None` sections hold only `Default = 'Enabled'` entries: a
    section is the only opt-in unit, so an `OptIn` entry must live in an
    `OptIn:*` (or channel-gated) section (validator rule, failing fixture
    `optin-entry-in-gate-none-section`).
11. Every field in sections 2 and 3 is present and non-empty where
   required; no code or variable expressions appear in data.

## 5. Accessor contract (internal, task 3)

All functions are internal (not exported), read-only, and never touch
the registry, LGPO, or the network. Failures throw with the offending
file or entry `Id` in the message.

| Function | Parameters | Returns |
|---|---|---|
| `Get-LocalCatalogSection` | `[-Id <string[]>]` `[-CatalogPath <string>]` | section objects (PSCustomObject, fields as section 2, `Entries` as entry objects). No `-Id` = all sections, sorted by `Id`. `-CatalogPath` overrides the data folder (tests and stub sections) |
| `Get-LocalCatalogEntry` | `[-Id <string[]>]` `[-SectionId <string[]>]` `[-Channel <string>]` `[-CatalogPath <string>]` | entry objects with an added `SectionId` property |
| `Get-LocalCatalogBackupKey` | `[-SectionId <string[]>]` `[-CatalogPath <string>]` | objects `{ SectionId; Key; ValueNames }` listing each section's `BackupKeys`, for the one-shot backup to tag per section. `ValueNames` (string[]) lists the section's own `RegistryPolicy` entry value names, plus `SecurityTemplate` entries in the `Registry Values` INF section that carry `Key`/`ValueName`, under that key (the value-scoped restore unit, section 11); an entry under a listed parent key appears as `Subkey\ValueName`. Existing `SectionId`/`Key` consumers and the parameters are unchanged |
| `Test-LocalCatalog` | `[-CatalogPath <string>]` | `{ Valid (bool); Errors (string[]) }`; checks every invariant in section 4 |

The section objects returned carry all section 2 fields, so the task 12
docs generator and the machinery loop read `DisplayName`, `Channels`,
`ApplySemantics`, `Verification` and `BackupKeys` from the accessor.

The machinery loop renders `RegistryPolicy` entries to an LGPO `/t`
text file and `SecurityTemplate` entries to an INF for `LGPO /s`, per
selected section (applying Gate / `DefaultEnabled` / operator switches),
and verifies using each entry's `Readback`. Until the real catalog
merges, the machinery loop uses stub sections with this same shape.

## 6. Held channel: audit and ASR

`AuditPolicy` is a reserved `Channel` value only. Local auditing and
ASR are held until the bulk version is stable (user decision
2026-12-10), so `Test-LocalCatalog` rejects any `AuditPolicy` entry and
no ASR entries exist. When sequenced in later they follow the approved
domain modes (ASR Block 13, Audit-first 4, Audit-only prevalence,
Webshell Exchange-only; auditing is the every-server subset with no
DC-only items).

## 7. Exclusion criteria

Excluded by default (OptIn at most, with the risk stated):
- anything that can lock out operator access (SSH/SSH22, RDP, WinRM
  paths the team relies on);
- anything that can break scored services (web, DNS, mail, SMB shares,
  databases and similar);
- anything that forces or requires a reboot mid-competition (flagged
  via `RequiresReboot`; reboot-requiring entries are OptIn).

Local policy runs on non-DC machines only; Domain Controllers are
refused by the dispatcher, so no DC-only entries exist.

## 8. Name-resolution gap (local path resolved, domain side closed 2026-12-12)

LLMNR, WPAD, and mDNS were never covered by frozen step 10 (which only
handled IPv6 and NetBIOS over TCP/IP; both are still dropped from the
local path). By user decision 2026-12-12 the local path now disables all
three through the default-on `NameResolution` section (section 10): LLMNR
(`EnableMulticast=0`), mDNS (`EnableMDNS=0` under the DNSClient policy key
and under the Dnscache service parameters), and WPAD auto-discovery
(`DisableWpad=1` under WinHTTP). The section is separate from
`CommonBaseline` so it can be skipped on its own with
`-SkipSection NameResolution`.

**Closed on the domain side (folded into `CCDC v1 Domain Common Baseline`,
2026-12-12):** the four values are in the Common Baseline backup (spec
`Data/NameResolutionGpoSpec.psd1`, import-tested on DC2019), so domain members
get them from the domain GPO and the local section covers non-domain machines.
It is recorded in `candidates.md` (X6-X8) and `step-disposition.md`.

## 9. Example section file (shape only)

```powershell
@{
    Id               = 'SmbAccess'
    DisplayName      = 'CCDC v1 Local SMB Access'
    Title            = 'SMB Access'
    Description      = 'Disable SMB1 and require SMB signing on the SMB server.'
    Purpose          = 'SMB service hardening on a member or standalone machine.'
    DomainCounterpart = @('CCDC v1 SMB Access')
    FrozenSteps      = @(6)
    Channels         = @('RegistryPolicy', 'SecurityTemplate')
    Gate             = 'None'
    DefaultEnabled   = $true
    ApplySemantics   = 'Default: applied on every local hardening run. On domain members the domain GPO wins over local policy.'
    Verification     = 'LGPO /parse of the machine policy plus registry read of LanmanServer\Parameters.'
    BackupKeys       = @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters')
    Entries          = @(
        @{
            Id        = 'SmbAccess.Smb1Off'
            Channel   = 'RegistryPolicy'
            Key       = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName = 'SMB1'
            Type      = 'REG_DWORD'
            Data      = 0
            Effect    = 'Disables the SMB1 server protocol.'
            SafetyRationale = 'Scored services use SMB2 or later.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Legacy SMB1-only clients stop connecting.' }
            RequiresReboot  = @{ Value = $false; Note = '' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'Value honored on 2016.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 SMB Access'); Interaction = 'Domain GPO wins on members.' }
            Evidence = @{ Status = 'Untested'; Reference = '' }
            Readback = @{ Method = 'RegistryRead'; Expected = '0' }
            Default  = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.GuestAccountDisabled'
            Channel         = 'SecurityTemplate'
            TemplateSection = 'System Access'
            TemplateKey     = 'EnableGuestAccount'
            TemplateValue   = '0'
            RestoreSource   = 'LGPO /b security-template backup: System Access\EnableGuestAccount'
            Effect          = 'Disables the built-in Guest account.'
            SafetyRationale = 'Changes only Guest and preserves Administrator and operator access.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Guest-dependent workflows stop working.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced.' }
            OsSupport       = @{} # abbreviated in this shape-only example
            DomainPrecedence = @{ Overlaps = @('CCDC v1 SMB Access'); Interaction = 'Domain GPO wins over local policy on domain members.' }
            Evidence        = @{ Status = 'Untested'; Reference = '' }
            Readback        = @{ Method = 'SecEditExport'; Expected = '0' }
            Default         = 'Enabled'
        }
    )
}
```
(The example is illustrative; abbreviated fields are completed in real catalog entries.)

## 10. Section mapping (domain GPO to local section)

Inspected read-only: `GPO-CATALOG.md`, `GpoHelpers.ps1`
(`$script:CcdcServiceRoles` / `CcdcServiceRoleDraftNames`: SMB, RDP,
WinRM, SSH are separate role GPOs, each with its own link scope), and the
`GPO-Core.zip` reports and `registry.pol` files. Findings that drive the
choices below:

- `CCDC v1 Domain Common Baseline` carries `WDigest\UseLogonCredential`
  and `Negotiate`, and `LanManServer\Parameters` `EnableSecuritySignature`
  / `RequireSecuritySignature`, within a much larger baseline (UAC, LSA,
  Netlogon, FIPS and so on). Only the frozen-step subset is mirrored; the
  rest is not copied into local sections (no silent additions).
- `CCDC v1 SMB Access` (backup `CCDC SMB Access`) sets guest-account,
  `RestrictAnonymous`, `RestrictAnonymousSAM`, `EveryoneIncludesAnonymous`,
  `LanmanServer Start` and `RestrictNullSessAccess`, plus TCP 445. It has
  no `SMB1`/`SMB2` values; those are frozen-package additions.
- `CCDC v1 RDP Access` sets `Terminal Services` `fDenyTSConnections` and
  `UserAuthentication`; `CCDC v1 WinRM Access` (backup `CCDC Preserve
  WinRM`) sets `WinRM\Service` `AllowAutoConfig`, `IPv4Filter`,
  `IPv6Filter` and `WinRM Start`. Their link scopes differ (separate role
  GPOs), so they are separate sections with separate gates.
- Direction note: domain RDP/WinRM Access GPOs keep the path open. The
  frozen local entries close it (`fDenyTSConnections = 1`,
  `AllowAutoConfig = 0`; `UserAuthentication = 1` only requires NLA). So
  the local sections are channel-gated and never default (section 2).
  The `Id` is distinct from the domain name for that reason: the local
  section is the optional "close this channel" counterpart.

| Section `Id` | `DisplayName` | `DomainCounterpart` | Channels | Gate / default | Frozen step | Entries (frozen-step and reviewed candidate entries, each in exactly one section) |
|---|---|---|---|---|---|---|
| `SmbAccess` | CCDC v1 Local SMB Access | CCDC v1 SMB Access and CCDC v1 Domain Common Baseline (the Guest entry overlaps CCDC v1 SMB Access only; the two SMB signing entries overlap CCDC v1 Domain Common Baseline only; the four anonymous-access entries overlap both GPOs; SMB1/SMB2 overlap no domain GPO) | RegistryPolicy, SecurityTemplate | `None`, default on | 6 | `SmbAccess.Smb1Off` (SMB1=0), `SmbAccess.Smb2On` (SMB2=1), `SmbAccess.SigningEnable` (EnableSecuritySignature=1), `SmbAccess.SigningRequire` (RequireSecuritySignature=1), `SmbAccess.RestrictAnonymous` (Lsa RestrictAnonymous=1), `SmbAccess.RestrictAnonymousSam` (RestrictAnonymousSAM=1), `SmbAccess.EveryoneExcludesAnonymous` (EveryoneIncludesAnonymous=0), `SmbAccess.RestrictNullSessAccess` (RestrictNullSessAccess=1), `SmbAccess.GuestAccountDisabled` (Security Template System Access EnableGuestAccount=0; overlaps CCDC v1 SMB Access). These recorded default-on choices (the user accepted default-on despite High risk on `SigningRequire`, `RestrictAnonymous`, `RestrictAnonymousSam`, `EveryoneExcludesAnonymous`, `RestrictNullSessAccess`, `GuestAccountDisabled`; accepted risk, keep default-on) can break scored services that depend on non-signing SMB peers, anonymous enumeration/null sessions, or Guest; that conflicts with the general exclusion rule and remains explicit for user review. Preserve current decisions pending that review. An operator can skip the whole section, but the skip does not make the default safe. No reboot is forced. Stored Registry.pol/security-template data, live values, service activation after possible Server service restart, and demonstrated behavior are distinct; no runtime behavior is claimed without lab evidence. |
| `CommonBaseline` | CCDC v1 Local Common Baseline | CCDC v1 Domain Common Baseline | RegistryPolicy | `None`, default on | 8 | `CommonBaseline.WDigestUseLogonCredentialOff` (WDigest UseLogonCredential=0), `CommonBaseline.WDigestNegotiateOff` (Negotiate=0), `CommonBaseline.LsaNoLMHash` (NoLMHash=1), `CommonBaseline.WorkstationPlainTextPasswordOff` (EnablePlainTextPassword=0), `CommonBaseline.WorkstationSigningEnable` (client EnableSecuritySignature=1), `CommonBaseline.NoAutoRebootWithLoggedOnUsers` (NoAutoRebootWithLoggedOnUsers=1). Six entries; OptIn rows go to separate `OptIn:*` sections. Mirrors the baseline's reviewed Accept-Default subset only; OptIn rows go to `OptIn:*` sections (tasks 18/19) |
| `NameResolution` | CCDC v1 Local Name Resolution | CCDC v1 Domain Common Baseline (the four values are folded into the Common Baseline backup; the local section covers non-domain machines) | RegistryPolicy | `None`, default on | New | `NameResolution.LlmnrOff` (DNSClient policy EnableMulticast=0), `NameResolution.MdnsOffPolicy` (DNSClient policy EnableMDNS=0), `NameResolution.MdnsOffDnscache` (Dnscache Parameters EnableMDNS=0), `NameResolution.WpadAutoDetectOff` (WinHttp DisableWpad=1). Candidates X6-X8, user decision 2026-12-12. Four entries, all default-on; LLMNR and WPAD carry Medium breakage risk (no High, so no accepted-risk exception is needed); no key is shared with another section; evidence Untested |
| `CommonBaselineStrict` | CCDC v1 Local Common Baseline (Strict) | CCDC v1 Domain Common Baseline | RegistryPolicy | `OptIn:StrictAuth`, default off | New | `CommonBaselineStrict.SmbClientSigningRequired` (RequireSecuritySignature=1), `CommonBaselineStrict.LmCompatibilityLevel5` (LmCompatibilityLevel=5), `CommonBaselineStrict.NtlmMinClientSec128` and `CommonBaselineStrict.NtlmMinServerSec128` (537395200), `CommonBaselineStrict.RestrictRemoteSamAdminsOnly` (RestrictRemoteSAM SDDL), `CommonBaselineStrict.LdapClientIntegrityRequireSigning` (LDAPClientIntegrity=2). Candidates C6-C9, C11, C12 |
| `LsaProtection` | CCDC v1 Local LSA Protection | CCDC v1 Domain Common Baseline | RegistryPolicy | `OptIn:LsaProtection`, default off | New | `LsaProtection.RunAsPplUnlocked` (RunAsPPL=2, unlocked; RequiresReboot true; Microsoft documents value 2 enforcement on Windows 11 22H2+. Its page lists Server 2016-2025 for the general feature but does not establish value 2 enforcement on those releases; those OS entries remain unapplied pending evidence; value 1 is not substituted because of UEFI-variable risk). Candidate C10 |
| `DefenderBaseline` | CCDC v1 Local Defender Baseline | CCDC v1 Defender Baseline | RegistryPolicy | `None`, default on (user direction 2026-12-14) | New | `DefenderBaseline.*` (13 entries, candidates D1-D13) under `Software\Policies\Microsoft\Windows Defender` (Real-Time Protection, Scan, Spynet, Exclusions, Signature Updates subkeys): RTP, behavior, IOAV, on-access and script scanning on; removable-drive, heuristics and archive scanning on; SpynetReporting=2 (Advanced MAPS, matching the module; user decision 2026-12-12, the domain value is now also 2, aligned); block at first sight; PUAProtection=1; DisableAutoExclusions=0; UpdateOnStartUp=1. D10/D11 Partial (unverified) on Server 2016. Policy keys pin these settings, so module Enable-Defender calls cannot change them while applied; with a third-party AV registered the Enable-Defender gate stands down but the policy pins still force Defender on alongside it (warning kept). Three High-breakage entries carry the AcceptedDefaultOn marker. No key is shared with another section |
| `RdpAccess` | CCDC v1 Local RDP Access | CCDC v1 RDP Access | RegistryPolicy | channel `RDP`, default off | 9 (RDP part) | `RdpAccess.DenyTsConnections` (fDenyTSConnections=1), `RdpAccess.NlaRequired` (UserAuthentication=1) |
| `WinRmAccess` | CCDC v1 Local WinRM Access | CCDC v1 WinRM Access | RegistryPolicy | channel `WinRM`, default off | 9 (WinRM part) | `WinRmAccess.AllowAutoConfigOff` (AllowAutoConfig=0) |
| `FirewallBaseline` | CCDC v1 Local Firewall Baseline | CCDC v1 Domain Firewall Baseline | Firewall (tag only) | `None`, no entries | 4 | none: firewall stays a direct mechanism with the SSH22 allow rule preserved; the section exists so the one-shot firewall export is tagged and restorable per section |

Entry names are the `<Name>` suffix the section data tasks (5-7) use;
`Id` = `<SectionId>.<Name>`. Task 5: `SmbAccess`, task 6:
`CommonBaseline` and `FirewallBaseline`, task 7: `RdpAccess` and
`WinRmAccess` (task owners may adjust `<Name>` suffixes but not section
`Id` values or the one-section-per-entry rule).

Frozen steps with no catalog entries (disposition table, task 11, states
each): 1 Administrator password, 2 Remove admin users, 3 Zulu, VSS (no
number), 5 ZeroLogon, 7 Remove RDP users, 10 Unused network protocols
(NetBIOS/IPv6 stay dropped; LLMNR/WPAD/mDNS are the separate `NameResolution` bulk section, section 8), 11 Splunk,
12 CCDC users, 13 Execution policy are direct or shared-subfunction
mechanisms, not bulk policy. Step 4 is `FirewallBaseline` (tag only).
`Domain Audit`, SSH Access and the other
role GPOs have no frozen-step policy entries and are not mirrored in the
first pass (`CCDC v1 Defender Baseline` is mirrored by the default-on
`DefenderBaseline` section); Audit and ASR are held (section 6). New sections need a new
table row, a unique `Id`, and a `FrozenSteps` of `'New'`.

## 11. Section backup and restore contract (catalog side only)

- `BackupKeys` are key scopes, not instructions to replace whole keys.
  The one-shot backup separately captures (a) each section's own live
  registry values, including exact type and data or an explicit absent
  state, and (b) that section's stored local Machine `Registry.pol`
  records, including exact policy type/data or an explicit absent state.
  The LGPO `/b` backup is the source for stored policy records; live
  registry values are captured independently. The accessor's
  `Get-LocalCatalogBackupKey` result remains `{ SectionId; Key;
  ValueNames }`: `ValueNames` lists only that section's registry policy
  value names (including `Registry Values` security-template entries, which
  have typed live registry capture) under each key (a value under a listed
  parent key appears as `Subkey\ValueName`). Existing parameters and `SectionId`/`Key`
  consumers remain compatible.
- Restore acts on each section-owned `(Key, ValueName)` and its matching
  stored policy record independently:
  1. If the live value was present at capture, restore its captured type
     and data; if absent, remove that live value.
  2. If the stored `Registry.pol` record was present at capture, restore
     that captured policy record and its type/data; if absent, remove
     only that record.
  3. Preserve unrelated live values and stored policy records, including
     values or records belonging to another section that shares the same
     registry key. Do not delete a record merely because the section is
     being restored.
- Examples: (1) if both prior live value and policy record existed,
  restore both prior states, even when the value differed from the policy
  record; (2) if neither existed at capture, remove the current
  section-owned value and record; (3) if the live value was `1` but the
  captured policy record specified `0`, restore live `1` and policy `0`
  independently. These rules preserve exact pre-run state.
- **Non-conforming:** restoring a section by `reg import` of a whole
  captured key (or deleting/recreating the key). Keys are shared across
  sections, so it reverts other sections' values and unrelated OS values
  (for example `Lsa` also holds Security/Notification Packages).
- No journal and no ownership tracking: every restored value and policy
  record comes from the one-shot capture, never from a record of what a
  run wrote.
- `SecurityTemplate` restore is per `TemplateKey`, from the `LGPO /b`
  backup (and `secedit` export). It is keyed by `TemplateSection` +
  `TemplateKey`; `RestoreSource` is a required documentation/locator
  field that restore carries but never interprets. `Firewall` -> the firewall export,
  `AuditPolicy` (held) -> the `auditpol` backup. `Channels` tells the
  machinery which exports to tag for the section.
- A `Firewall`-only section has `BackupKeys = @()`: its restore source is
  the tagged firewall export, not registry keys (firewall policy keys are
  never copied back live while the firewall service runs).
- Restore is an explicit operator action (machinery loop 3010):
  previewable (-WhatIf style), verified by readback, and fails loudly.
  There is no external-edit detection; restore does not try to know what
  changed in between.
- Catalog duty: every entry `Key` is covered by its section's
  `BackupKeys` (invariant 2), so a restore always has a capture for what
  the section wrote. If section restore grows journal or ownership
  machinery, stop and flag the user (size guardrail).

### Shared keys

Registry keys listed in more than one section's `BackupKeys` (or holding
entries of more than one section). A new sharing must be added here, a
conscious decision; the data test enforces it. Value-scoped capture and
restore make sharing safe: only the section's captured values and
matching policy records are changed, while other section and OS values
and records under the shared key are preserved.

<!-- shared-keys-begin -->
- `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (CommonBaseline, CommonBaselineStrict, LsaProtection, SmbAccess; CommonBaseline NoLMHash, CommonBaselineStrict LmCompatibilityLevel and RestrictRemoteSAM, LsaProtection RunAsPPL, SmbAccess RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous)
- `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` (SmbAccess; planned sharing)
- `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` (CommonBaseline EnablePlainTextPassword and EnableSecuritySignature, CommonBaselineStrict RequireSecuritySignature)
<!-- shared-keys-end -->

## 12. Documentation shape

Local sections are documented the way `GPO-CATALOG.md` documents the
domain GPOs. The task 12 generator renders, from section data only (never
hand-edited), a table row per section with these columns, then a short
block per section with the detail:

| GPO-CATALOG.md column | Local rendering (source field) |
|---|---|
| Draft policy | `DisplayName` |
| Intended use | `Purpose` |
| Runtime edits / scope | `ApplySemantics` (default, opt-in switch or channel gate, plus the domain-GPO-wins precedence rule), `DomainCounterpart` |

Per-section block: purpose (`Purpose`/`Description`), settings (each entry:
key, value, `Effect`), rationale (`SafetyRationale`, `BreakageRisk`,
`RequiresReboot`, `OsSupport` incl. Server 2016 gaps), apply semantics
and opt-in (`Gate`, `DefaultEnabled`, `ApplySemantics`), precedence
(`DomainPrecedence`), verification (`Verification`, entry `Readback`),
and test evidence (`Evidence`). The doc states plainly that there is no
Restore, and names the section-restore operator action only as the
machinery loop's explicit, manual escape hatch.

## 13. Validating domain precedence claims

`DomainPrecedence.Overlaps` and `DomainCounterpart` are checked against
the generated reference `docs/local-catalog/domain-gpo-reference.json`
(rebuilt from `GPO-Core.zip` / `GPO-Additional.zip` by
`tests/tools/Export-DomainGpoPolicyReference.ps1`; never hand-edited; a
drift test fails when it no longer matches the zips). Every name in
`Overlaps`/`DomainCounterpart` other than `None` must be a `Gpo` value in
that JSON, and for each registry entry `Find-DomainGpoOverlap -Key <Key>
-ValueName <ValueName>` (`tests/tools/DomainGpoReference.ps1`) must return
exactly the GPOs listed in that entry's `Overlaps` (empty result means
`@('None')`). Registry keys in the JSON are stored without the `HKLM\`
prefix and matched case-insensitively. Security-template rows
(`Channel = SecurityTemplate`, `TemplateSection`/`Name`) are reference
only for the `Security` channel.
