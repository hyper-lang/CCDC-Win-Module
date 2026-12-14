# Catalog to machinery merge-back

Written 2026-12-11 (UTC ~13:10) by catalog task 14. Machinery was read only
(the sibling machinery work tree, HEAD `b5e65cd`, working tree not committed);
nothing there was edited. Machinery state was re-read from its
`ralph/task-status.json` at 13:07Z, not copied from the task prompt.

**Merge outcome (2026-12-12).** The catalog and machinery were merged into the canonical repo.
The accessor now lives only at `WindowsHardening/Private/LocalCatalog/Get-LocalCatalog.ps1`
(not exported), the four `Machinery*Stub` files are gone, and the nine sections here are the
real data. Sections 1, 5, 6 to 9 below are the pre-merge observations, kept as history with
inline notes where the merge changed the answer: the step-disposition divergences were
resolved by recording the machinery's behavior (section 7.4), `RestoreSource` is a documentation
locator that restore does not interpret (section 8), and the single accessor copy is the catalog's
text at the Private path (section 9).

Tables marked with an HTML comment (`example:`, `signatures`, `disposition-table`,
`hashes`) are checked by `tests/MergeBack.Tests.ps1` against live accessor output,
`StepDisposition.psd1` and the files on disk. If a catalog change makes the test
fail, update this document in the same change.

## 1. Machinery state observed (2026-12-11 13:07Z)

| Status | Machinery tasks |
|---|---|
| done | 5 dispatcher, 4 local entry, 34 LGPO acquisition, 32 selection, 36 loud import, 11 readback, 12 SSH22 firewall, 13 skips and legacy-step disposition, 47 one-shot backup, 29 catalog snapshot, 43 renderer native bytes |
| inProgress | 14 bundle publishing (`/home/Public/build-tools/Build-LocalPolicyBundle.ps1`, `docs/local-policy-bundle.md` exist) |
| blocked | 20 section restore (code and pwsh 7 tests exist; native evidence moved to 48) |
| backlog | 15 docs, 39 lab procedure, 48 native restore evidence, 17 real native imports/reruns/restore (needs the user's go), 16 and 18 closure |

`ralph/run-status.json` in machinery read `loopStatus running, tag dev` at 12:50Z.
Re-check before any lab use. Closure re-read (19:24Z): still `running`, tag `dev`,
task 50 (native PS 5.1) in progress; 48, 49 and 52 blocked; 51, 17 and 18 backlog.

## 2. Catalog deliverables inventory

| Path | What it is |
|---|---|
| `WindowsHardening/Data/LocalCatalog/*.psd1` | 9 section files: CommonBaseline, CommonBaselineStrict, DefenderBaseline, FirewallBaseline, LsaProtection, NameResolution, RdpAccess, SmbAccess, WinRmAccess (42 entries: 41 RegistryPolicy, 1 SecurityTemplate) |
| `WindowsHardening/Public/LocalCatalog/Get-LocalCatalog.ps1` | internal accessor and validator (four functions, not exported) |
| `StepDisposition.psd1` (repo root, by design) | machine-readable disposition of the 15 frozen operations |
| `docs/local-catalog/` | `SCHEMA.md` (contract), `CATALOG.md` (generated), `step-disposition.md`, `candidates.md`, `domain-gpo-reference.json`, this file |
| `tests/*.Tests.ps1` | `CatalogDoc`, `CatalogObservation`, `DomainGpoReference`, `Harness`, `LocalCatalog.Data`, `LocalCatalog.RestoreContract`, `LocalCatalog.Validator`, `StepDisposition`, `MergeBack`; run by `tests/Run-CatalogSuites.ps1` (it globs `*.Tests.ps1`, so a new suite file is registered by its name) |
| `tests/CatalogHarness.ps1`, `tests/Run-CatalogSuites.ps1` | catalog test harness and runner |
| `tests/tools/*` | `Export-LocalCatalogDoc.ps1` (writes CATALOG.md), `Get-LocalCatalogObservation.ps1`, `Export-DomainGpoPolicyReference.ps1`, `DomainGpoReference.ps1`, `Test-MachineryCompatibility.ps1` (task 24 probe, not a default suite) |

## 3. Accessor signatures (checked)

All four are internal. Reach them with `& (Get-Module WindowsHardening) { ... }`.

<!-- signatures -->
```text
Get-LocalCatalogSection [-Id <string[]>] [-CatalogPath <string>]
Get-LocalCatalogEntry [-Id <string[]>] [-SectionId <string[]>] [-Channel <string>] [-CatalogPath <string>]
Get-LocalCatalogBackupKey [-SectionId <string[]>] [-CatalogPath <string>]
Test-LocalCatalog [-CatalogPath <string>]
```

## 4. Object examples (checked against live accessor output)

Each table is `Property | Value`. Arrays are joined with `, `; `Entries.Count` is the
number of entry objects; dotted names are nested hashtable keys. A section has no
`OptIn` property: opt-in is the `Gate` value together with `DefaultEnabled`.

Section, default-on (`Get-LocalCatalogSection -Id SmbAccess`):

<!-- example:section SmbAccess -->
| Property | Value |
|---|---|
| Id | SmbAccess |
| DisplayName | CCDC v1 Local SMB Access |
| Gate | None |
| DefaultEnabled | True |
| Channels | RegistryPolicy, SecurityTemplate |
| BackupKeys | HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters, HKLM\SYSTEM\CurrentControlSet\Control\Lsa |
| Entries.Count | 9 |

Section, opt-in switch (`-OptIn StrictAuth`):

<!-- example:section CommonBaselineStrict -->
| Property | Value |
|---|---|
| Id | CommonBaselineStrict |
| Gate | OptIn:StrictAuth |
| DefaultEnabled | False |
| Channels | RegistryPolicy |
| Entries.Count | 6 |

Section, access gate (`-AccessRestriction RDP`):

<!-- example:section RdpAccess -->
| Property | Value |
|---|---|
| Id | RdpAccess |
| Gate | RDP |
| DefaultEnabled | False |
| Channels | RegistryPolicy |
| BackupKeys | HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services |
| Entries.Count | 2 |

Section, Firewall tag only (no entries, no backup keys):

<!-- example:section FirewallBaseline -->
| Property | Value |
|---|---|
| Id | FirewallBaseline |
| Gate | None |
| DefaultEnabled | True |
| Channels | Firewall |
| Entries.Count | 0 |

RegistryPolicy entry (`Get-LocalCatalogEntry -Id CommonBaseline.WDigestUseLogonCredentialOff`):

<!-- example:entry CommonBaseline.WDigestUseLogonCredentialOff -->
| Property | Value |
|---|---|
| Id | CommonBaseline.WDigestUseLogonCredentialOff |
| SectionId | CommonBaseline |
| Channel | RegistryPolicy |
| Key | HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest |
| ValueName | UseLogonCredential |
| Type | REG_DWORD |
| Data | 0 |
| Default | Enabled |
| Readback.Method | RegistryRead |
| Readback.Expected | 0 |
| Evidence.Status | LabReadOnly |
| RequiresReboot.Value | False |

SecurityTemplate entry (`SmbAccess.GuestAccountDisabled`; no registry `Key`):

<!-- example:entry SmbAccess.GuestAccountDisabled -->
| Property | Value |
|---|---|
| Id | SmbAccess.GuestAccountDisabled |
| SectionId | SmbAccess |
| Channel | SecurityTemplate |
| TemplateSection | System Access |
| TemplateKey | EnableGuestAccount |
| TemplateValue | 0 |
| RestoreSource | LGPO /b security-template backup: System Access\EnableGuestAccount |
| Readback.Method | SecEditExport |
| Readback.Expected | 0 |
| Evidence.Status | LabReadOnly |

BackupKey objects (`Get-LocalCatalogBackupKey`), one per section and key. The Lsa key is
shared by four sections, so each section lists only its own value names:

<!-- example:backupkey SmbAccess HKLM\SYSTEM\CurrentControlSet\Control\Lsa -->
| Property | Value |
|---|---|
| SectionId | SmbAccess |
| Key | HKLM\SYSTEM\CurrentControlSet\Control\Lsa |
| ValueNames | RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous |

<!-- example:backupkey LsaProtection HKLM\SYSTEM\CurrentControlSet\Control\Lsa -->
| Property | Value |
|---|---|
| SectionId | LsaProtection |
| Key | HKLM\SYSTEM\CurrentControlSet\Control\Lsa |
| ValueNames | RunAsPPL |

<!-- example:backupkey CommonBaselineStrict HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 -->
| Property | Value |
|---|---|
| SectionId | CommonBaselineStrict |
| Key | HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 |
| ValueNames | NTLMMinClientSec, NTLMMinServerSec |

The Guest setting is a non-registry template item, so it never appears in a BackupKey
`ValueNames`; its prior state is found through `TemplateSection` + `TemplateKey` (`RestoreSource` documents the same locator and is not interpreted by restore; section 8).

## 5. Contract drift (machinery must re-snapshot)

Machinery's `docs/machinery-merge-back.md` (SHA-256
`feaecaf49dafc9123dbfbad80b6bc05403b68a610ebf7d88a77ed60f2197462b`, re-read
2026-12-11 19:4x local during closure; it still records the snapshot captured
2026-12-11T02:49:41Z and an upstream drift check at 13:10Z that classified the drift as
benign; an earlier revision of this section cited `e15ae4f2...`, which is stale)
records the contract it consumed. The current files differ:

<!-- hashes -->
| Source | Previous machinery snapshot | Current (merged) |
|---|---|---|
| `docs/local-catalog/SCHEMA.md` | `48c318e57eb459ee68b12c582fe9cc7a83f01908956d89e39b23d62f6590a6a7` | `3481ced6d94d54605aa4428b908e950ce7a88c59d72f524a71cb5ec1ced3bb72` |
| `WindowsHardening/Private/LocalCatalog/Get-LocalCatalog.ps1` | `e4aa0ae547c635b1451938c09d33bec936aeed10118d5334339db061ae1fa626` | `7f8d07eb9368afd28e473bfcf16adb5e24c7bd608c633f1690b3ec3c3aabc0ec` |

Update 2026-12-12: SCHEMA.md changed again (NameResolution domain counterpart folded into `CCDC v1 Domain Common Baseline`; section 8 and the section 10 table updated); its current hash above is refreshed, the accessor is unchanged.

Update 2026-12-12 (SpynetReporting): SCHEMA.md changed again (DefenderBaseline row: the domain Defender Baseline SpynetReporting value is now also 2, aligned with the local catalog per user decision 2026-12-12); its current hash above is refreshed, the accessor is unchanged. The domain backup re-export carrying value 2 was completed on a lab DC (DC2022) and GPO-Core.zip now ships value 2.

Update 2026-12-13 (SmbAccess overlap): SCHEMA.md changed again (SmbAccess row: the section-level domain counterpart is now declared as CCDC v1 SMB Access plus CCDC v1 Domain Common Baseline, matching the entry-level overlaps; no values changed); its current hash above is refreshed, the accessor is unchanged.

Merge note (2026-12-12): machinery's snapshot was re-taken at merge time and
`docs/machinery-merge-back.md` now records the current hashes above. SCHEMA.md changed since the
pre-merge hash `86187736...` only by the `RestoreSource` clarification in sections 2 and 11. The accessor
is byte-identical to the catalog's former `Public/LocalCatalog` copy, now at the Private path. The text
below describes the pre-merge drift.

Both hashes moved before the merge, so machinery had to re-snapshot both files (done). What changed:

- SCHEMA.md: task 20 rewrote section 11 (value-scoped restore; live registry value and
  stored `Registry.pol` record are independent captured states, never whole-key
  `reg import`), task 10 added `RestoreSource` for SecurityTemplate entries, task 21
  tightened evidence rules. Machinery's code already follows value-scoped capture
  (`Backup-LocalHardening.ps1`, `Restore-LocalSectionCapture.ps1`), so the observed
  difference is documentation, but the snapshot is still stale.
- Accessor (task 23): `Get-LocalCatalogBackupKey` now also enumerates `SecurityTemplate`
  entries in the `Registry Values` INF section that carry `Key`/`ValueName`. This is the
  extension machinery had been carrying privately. Observed 2026-12-11: `diff` of
  machinery `Private/LocalCatalog/Get-LocalCatalog.ps1` against the catalog accessor
  differs only in a two-line comment (machinery lines 73-74 vs catalog line 73). The
  catalog has no `Registry Values` entries yet (0 matches in
  `Data/LocalCatalog/*.psd1`), so this path has no catalog data exercising it.
- Closure refresh (2026-12-11): SCHEMA.md and the accessor hashes above are unchanged
  since task 22, and the machinery `Private/LocalCatalog/Get-LocalCatalog.ps1` still
  differs from the catalog accessor only in that comment (`diff` shows machinery lines
  73-74 versus catalog line 73). The machinery's drift check calls the difference benign;
  this document keeps "re-snapshot" because its recorded hashes are still not ours.
  Catalog data files changed after the 13:01Z probe (evidence promotion in task 22), so
  the probe was rerun: 153 PASS / 0 FAIL, retained in
  `ralph/evidence/closure/machinery-compat-rerun-result.md`.

## 6. Compatibility, by evidence quality

Source: `ralph/evidence/task24/compatibility-result.md` (probe started
2026-12-11T13:01:42Z, pwsh 7.7.0 on Linux, sibling HEAD `b5e65cd`, **153 PASS / 0 FAIL**).
The probe copies the sibling module to a temp dir, swaps the 8 real section files in for
the 4 stubs, and **shadows the native boundaries** (`Install-LGPO`, `Invoke-LgpoProcess`,
`secedit`, registry reads). It is not a default suite and exits 0 with SKIP if the
sibling is absent.

### 6.1 Implemented and validated

Validated means a retained result with the real catalog, within the limits stated.

- Catalog accepted by machinery's `Assert-LocalCatalogReady`: 8 sections, 38 entries,
  valid (probe step `catalog-readiness`; probe-time figures, the catalog has since grown to 9 sections, 42 entries with `NameResolution`, which the suites validate but the probe has not re-run).
- `Select-LocalSection` over real data for Win10, Win11, Server2016/2019/2022/2025 with
  defaults, each opt-in, each access gate, and everything (probe `select ...` steps);
  e.g. Server2016 defaults select CommonBaseline, FirewallBaseline, SmbAccess with 14
  entries (probe-time figure; `NameResolution` is default-on and adds 4 entries to default selections).
- `Render-LocalPolicy` and `Get-LocalCatalogBackupKey` produce output for each of those
  selections (probe `render ...` and `backup-keys ...` steps).
- Native PS 5.1 (srv2016, 14393.693) passes for machinery's own stub catalog:
  `ralph/evidence/section-selection-ps51.log`, `LocalCatalog-ps51.log`,
  `policy-render-ps51.log` (renderer payload hashes). These used machinery stubs, not our
  data.

### 6.2 pwsh 7 only

- The whole 153-check probe: pwsh 7.7.0 on Linux, offline, boundaries shadowed. It proves
  data and call shapes line up. It does not prove LGPO accepts the rendered bytes, that
  registry writes land, or that anything runs on Windows PowerShell 5.1 with the real
  catalog.
- Machinery's own `Restore-LocalHardeningSection` tests (fake registry boundary) are
  pwsh 7 only.

### 6.3 Code present but unvalidated (or failing)

- **Section restore on native 5.1: failure resolved for its own fixtures.** The earlier
  `FAIL SectionRestore.Tests.ps1` (`stored record restored to captured 0`, 09:56 local)
  is superseded: machinery `ralph/evidence/section-restore-ps51.log` (19:14 local,
  srv2016 14393.693) and `section-restore-ps51.md` report `PASS`, exit 0, for
  `Restore-LocalSectionCapture.ps1` sha256 `de6d7f72...`. That suite uses machinery's
  fake registry boundary, not the real catalog, a real `Registry.pol`, or LGPO, so
  restore against real catalog data is still unvalidated (task 17).
- Real `LGPO /t` and `/s` import, idempotent rerun, readback after import: no retained
  result. `ralph/evidence/local-import-ps51.log` is a native 5.1 PASS of
  `LocalImport.Tests.ps1`, but that suite uses an `LGPO fixture.exe` stand-in (read
  2026-12-11), so it proves the call path, not a real import. Task 17 needs the user's go.
- Real `LGPO /b`, `netsh advfirewall export` and `auditpol /backup` capture on a lab VM:
  `ralph/evidence/local-backup-native-ps51.log` is a native 5.1 PASS of
  `LocalBackup.Tests.ps1` (boundary-faked), with no completed real-catalog backup.
- Bundle build/verify against the real catalog: task 14 is inProgress and
  `ralph/evidence/local-bundle-native-deferred.md` (2026-12-11T13:06Z) records a
  `lab-ssh.sh srv2016` transport timeout (exit 124); native run owed by task 48. pwsh 7
  passes LocalBundle there.
- No `ralph/evidence` file for task 48 or task 17 exists as of 13:07Z (dated absence).

### 6.4 Planned work (not started or not finished)

Tasks 14 (bundle), 15 (operator docs), 39 (lab procedure), 48 (native restore and
outage-deferred suites), 17 (real native imports, reruns, restore; needs the user's go),
16 and 18 (closure and approval package).

## 7. Behaviour the merge must keep

### 7.1 Section-only opt-in

The catalog has no per-entry switch. Entries carry `Default` (`Enabled`) but selection
acts on whole sections via `Gate` and `DefaultEnabled`: `None` follows `DefaultEnabled`,
`OptIn:<Name>` needs `-OptIn <Name>`, `RDP`/`WinRM`/`SSH` need
`-AccessRestriction <channel>`. Machinery implements this in `Select-LocalSection`
(precedence: skip beats selection beats default; `-NoPrompt` never enables an access
gate). A risky entry is therefore isolated in its own opt-in section, not flagged inside a
default one. Note `SmbAccess.GuestAccountDisabled` (High risk, accepted: keep default-on) sits in a default-on
section; it is skipped only with `-SkipSection SmbAccess`.

### 7.2 Explicit RDP and WinRM selection

`RdpAccess` and `WinRmAccess` close management paths, so they are `DefaultEnabled=False`
with gates `RDP` and `WinRM`. Only an explicit `-AccessRestriction RDP|WinRM` selects
them.

### 7.3 Mandatory SSH preservation

`StepDisposition.psd1` step 9 (`RemoteManagement`) requires `-SkipSSH` on every
`Remove-RemoteManagement` call. Observed facts: the function in machinery
(`Public/Network/Remove-RemoteManagement.ps1:246-248`) already forces `-SkipSSH` on a
non-DC, and `Invoke-LocalHardening.ps1:16-17` states the local path never calls it.
`RemoteRegistry` disable and Telnet client removal inside that function have no skip
switch, so a hand call changes them even with `-SkipRDP -SkipWinRM`. The SSH22 allow rule
is carried by the firewall step (`Set-FirewallConfiguration -PreserveSsh`, machinery task
12).

### 7.4 Suppressing direct writes that bulk entries replace

The catalog says the legacy helpers must not double-write what bulk entries own.
Machinery's answer is stronger: it does not call them at all. Cross-check against
machinery `docs/local-step-disposition.md` (read 2026-12-11) and `StepDisposition.psd1`:

<!-- disposition-table -->
| Operation ID | Catalog disposition | Machinery disposition | Agreement |
|---|---|---|---|
| EternalBlue | bulk | Bulk (`Mitigate-EternalBlue` not called) | agrees; suppression satisfied by not calling |
| Mimikatz | bulk | Bulk (`Protect-Mimikatz` not called) | resolved: `StepDisposition.psd1` records that the read-only SeDebugPrivilege audit is lost (coverage shrink) |
| RemoteManagement | direct+bulk | Bulk, opt-in (`Remove-RemoteManagement` never called) | **partial**: catalog's mandatory `-SkipSSH` rule is moot unless the function is called by hand; direct RDP write suppression is satisfied by not calling |
| ZeroLogon | dropped | Direct, not wired (not called) | resolved: recorded as dropped (not wired), no `FirewallBaseline` mapping |
| RemoveRdpUsers | dropped | Dropped (local path) | resolved: recorded as dropped (lockout risk) |
| UnusedNetworkProtocols | dropped+bulk | Dropped + Bulk (local path; IPv6/NetBIOS dropped, LLMNR/WPAD/mDNS via `NameResolution`) | resolved 2026-12-12: IPv6/NetBIOS recorded as dropped; LLMNR/WPAD/mDNS covered locally by the `NameResolution` bulk section; domain-side gap still open |
| ExecutionPolicy | dropped | Dropped (local path) | resolved: recorded as dropped |
| Firewall | direct | Direct with `-PreserveSsh` | agrees |
| FirewallPorts | direct | Direct (port prompt, defaults kept on failure) | agrees |
| AdminPassword | shared | Shared (`-SkipPasswordChange`) | agrees; machinery supplies the skip the catalog marked "proposed" |

**Resolved at merge (2026-12-12): the implemented machinery behavior is the source of truth.** No step was wired. `StepDisposition.psd1` and `step-disposition.md` now record ZeroLogon, RemoveRdpUsers, UnusedNetworkProtocols and ExecutionPolicy as `dropped` and the Mimikatz audit as lost; machinery `local-step-disposition.md` agrees. The text below is the pre-merge requirement.

Required action for the merge: pick one source of truth. Either update
`StepDisposition.psd1` / `step-disposition.md` to record machinery's drops (ZeroLogon,
RemoveRdpUsers, UnusedNetworkProtocols, ExecutionPolicy become `dropped` with the stated
rationale, and the Mimikatz audit is recorded as lost), or have machinery wire them. The
catalog loop does not change this table in task 14; it flags the disagreement.
Re-confirmed at closure (2026-12-11): all five differences are still open.
Machinery `docs/local-step-disposition.md` lines 23, 26, 28, 31 and rows 5, 7, 10, 13
still record ZeroLogon as not wired and RemoveRdpUsers, UnusedNetworkProtocols and
ExecutionPolicy as dropped, and `machinery-merge-back.md` keeps a "ZeroLogon divergence"
section; `StepDisposition.psd1` is unchanged by the catalog loop. The
LLMNR/WPAD/mDNS gap was carried identically on both sides at closure; since 2026-12-12 the local path covers it through `NameResolution` and the domain-side gap is still open. Update 2026-12-12: the domain-side gap is now closed; the four values were folded into `CCDC v1 Domain Common Baseline` (option (i)); see GPO-CATALOG.md.

### 7.5 Domain precedence

Every entry's `DomainPrecedence.Interaction` says the domain GPO wins on domain members
and the local value only matters on standalone machines or when the GPO is unlinked; the
validator requires section `ApplySemantics` to mention domain and wins/precedence.
Machinery's readback records domain membership and applied-GPO history as evidence only
(`docs/local-verification.md`): it never changes a status. So an entry can read `Applied`
locally while a domain GPO overrides it. Reports should say so.

### 7.6 Channel mapping

| Channel | Catalog entries | Render and import | Backup and restore source |
|---|---|---|---|
| RegistryPolicy | 37 | `LGPO /t` text (`Render-LocalPolicy`) | live value plus stored `Registry.pol` record per `(Key, ValueName)` |
| SecurityTemplate | 1 (Guest) | `LGPO /s` UTF-16 INF | `security.inf` from the one-shot backup; `Registry Values` items also get live capture |
| Firewall | 0 (tag only) | direct mechanism, not LGPO | `firewall.wfw` |
| AuditPolicy | 0 (held; any entry fails validation) | rejected at selection unless skipped | `audit.csv` is captured but restore refuses the channel |

### 7.7 Readback limitations

From `docs/local-verification.md` and the catalog data: 37 entries use `RegistryRead` and 1
uses `SecEditExport`. Reads use the 64-bit HKLM view only; stored policy is the Machine
`Registry.pol` only (no user policy); `Applied` needs live and stored agreement; an absent
value is a `Mismatch`; unreadable sources are `Unavailable`, never `Applied`; held audit and
non-registry cases are `NoEvidence`. Readback proves stored/effective registry state, not
runtime behaviour (SMB signing needs service restarts, RunAsPPL needs a reboot). No catalog
entry has completed import or runtime evidence: 17 entries are `LabReadOnly` (an exact value was read on a lab host without any import, see `ralph/evidence/task22/catalog-observation-result.txt`, which is not proof of import correctness, activation, OS support or runtime behavior) and 21 remain `Untested`.

## 8. Machinery-side review of backup and restore

Observed in `Private/LocalHardening/Backup-LocalHardening.ps1` and
`Restore-LocalSectionCapture.ps1`:

- **Live value and stored record are independent.** Each captured target stores `Live`
  and `RegistryPolPresent`/`RegistryPolRecord` separately; restore plans carry both and
  verifies each separately. Matches SCHEMA section 11. Order matters: policy state first,
  refresh, then live values; a later policy refresh can reapply stored policy over the
  restored live value (`docs/local-section-restore.md`). The native test that failed
  earlier (6.3) is on this exact path and now passes with fixtures.
- **Shared keys (Lsa, LanmanServer/LanmanWorkstation Parameters).** Targets are keyed by
  `Key|ValueName` and only the named section's values are touched, so unrelated Lsa values
  and other sections' values survive. If two sections capture the same target
  differently, restore throws. In the current catalog Lsa is held by four sections,
  LanmanWorkstation Parameters by two, and LanmanServer Parameters by one (SmbAccess only,
  "planned sharing" per SCHEMA). Defender's root key capture also lists descendants as
  `Subkey\Name`, duplicating the per-subkey rows; the target keys are identical so this is
  harmless.
- **Prior presence or absence.** Live `Exists` and stored `Present` are both captured;
  restore removes a value or record that was absent. A persistent `**del.*` directive is
  not written as a removal (`docs/local-registry-pol.md`).
- **`Registry Values` SecurityTemplate enumeration.** The machinery accessor and ours now
  both enumerate it (section 5). The restore code treats such locators as registry targets.
  No catalog entry uses it, so it is untested against real data.
- **Guest `RestoreSource`.** The catalog requires `RestoreSource` on SecurityTemplate
  entries, and backup copies it into the section locator, but restore code contains no
  reference to `RestoreSource` (0 matches). It locates the prior value by
  `TemplateSection`+`TemplateKey` in the captured `security.inf` and throws if the key was
  absent ("absence cannot be restored with a template"), except for `Privilege Rights`.
  Merge should either use `RestoreSource` or drop the requirement from SCHEMA.
  **Resolved at merge (2026-12-12):** SCHEMA now states `RestoreSource` is a required documentation/locator
  field whose text ends with `<TemplateSection>\<TemplateKey>`; restore keys off `TemplateSection` + `TemplateKey` and
  never interprets it. A catalog test pins both facts.
  Re-confirmed at closure (2026-12-11): still open. `Restore-LocalSectionCapture.ps1`
  has no `RestoreSource` reference; only `Backup-LocalHardening.ps1` line 137 copies it
  into the locator, and the machinery doc says restore retains it as a locator.
- **Firewall export breadth.** `netsh advfirewall export` captures the whole policy, and
  restoring any Firewall-channel section imports it back, replacing every profile and rule,
  including ones outside the section. Restore refuses unless SSH TCP 22 can be preserved,
  and the preview warns of the breadth. `FirewallBaseline` has no registry keys, so this is
  its only restore source.

## 9. Merge mechanics

- **Public versus Private.** The catalog accessor lives under `Public/LocalCatalog`
  (module dot-sources `Public/**`); machinery uses `Private/LocalCatalog/Get-LocalCatalog.ps1`.
  They differ only in comments (checked 2026-12-11). Keep exactly one copy after merge,
  or both would define the same functions. **Done at merge:** one copy, at the Private path, with the catalog's text.
- **Internal accessors.** Neither copy is in `FunctionsToExport`. The machinery manifest
  exports `Invoke-LocalHardening`, `Test-LocalHardening`, `Restore-LocalHardeningSection`
  (and the existing public set) but none of the four accessors; keep it that way and use
  `& (Get-Module WindowsHardening) { ... }` in tests.
- **Harness names.** Catalog: `tests/CatalogHarness.ps1` and `tests/Run-CatalogSuites.ps1`.
  Machinery: `tests/StandaloneHarness.psm1` and `tests/Run-StandaloneSuites.ps1`. Both have
  `Harness.Tests.ps1` and `tests/fixtures`, so rename or merge the suite files by hand.
  Catalog suites can be run unchanged on machinery's runner only after porting off
  `CatalogHarness.ps1`.
- **Stub replacement (done at merge).** Delete the four `Data/LocalCatalog/Machinery*Stub.psd1` and copy
  the eight catalog files. The probe does exactly this in a temp copy (96 files copied,
  4 stubs removed, 8 real files added). Machinery selection excludes `Machinery*Stub`
  sections unless `-AllowFixtureSections`, so tests that depended on stubs must be
  repointed at fixtures.
- **Generated docs and bundle layout (machinery task 14).** `CATALOG.md` is generated by
  `tests/tools/Export-LocalCatalogDoc.ps1`; machinery's bundle puts per-section
  `SECTION.md`, `registry.txt` and `security.inf` plus `manifest.json` in a zip, like the
  domain GPO zips (`GPO-Core.zip`, `GPO-Additional.zip`). The two generators share only the
  catalog accessor, so wording and ordering must be reconciled when task 14 lands; neither
  is hand-edited.
- **Evidence packaging.** Catalog evidence is under `ralph/evidence/task24/`
  (`compatibility-result.md`, `compatibility-raw.txt`, both 2026-12-11) and
  `ralph/evidence/task22/` (native PS 5.1 runner transcripts and read-only observation results
  for six lab hosts). Carry them into the final approval package. The task 24 probe is not
  native proof; the task 22 files are native 5.1 suite and observation evidence only, not import
  or runtime proof.
- **Zip contents.** The manifest has no `FileList` (checked in both trees, 0 matches), so
  nothing in the manifest forces `Data/LocalCatalog` into a build. It ships only if the
  zip build copies the whole `Data/` folder. The committed `WindowsHardening.zip` in
  machinery today lists only `Data/Default-AppLocker-Policy.xml`, `patchURLs.json`,
  `ports.json` and `wordlist.txt` (read 2026-12-11), so the zip must be rebuilt after
  approval, and the loader's missing-Data download path must not be relied on for the
  catalog.

## 10. Machinery-owned validation obligations

None of these is satisfied by the catalog loop or by the offline probe:

1. Real `LGPO /t` and `/s` import of the rendered bundle on a lab VM, failing loudly with
   LGPO output.
2. Idempotent rerun: a second import changes nothing.
3. Dispatcher DC refusal (ProductType 2 or DomainRole 4/5) demonstrated.
4. One-shot backup (`LGPO /b`, firewall export, auditpol, section registry state) with a
   real catalog.
5. Section restore against real catalog data, including the stored-record case (it
   passes with fixtures on 5.1 as of 19:14 local, 6.3), verified by readback and `-WhatIf` preview.

Each needs the user's explicit go and a snapshot-protected lab run with SSH 22 preserved.
