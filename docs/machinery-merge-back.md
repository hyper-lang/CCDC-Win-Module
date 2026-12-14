# Machinery catalog contract snapshot

Re-snapshotted at merge: 2026-12-12 (the original snapshot was captured 2026-12-11T02:49:41Z).

| Source | Path in this repo | SHA-256 (merged) | Original snapshot SHA-256 |
|---|---|---|---|
| Schema contract | `docs/local-catalog/SCHEMA.md` | `461b13732a8a44d812d11715cd031005b529788fbea660983649f60a5597400d` | `48c318e57eb459ee68b12c582fe9cc7a83f01908956d89e39b23d62f6590a6a7` |
| Catalog accessor | `WindowsHardening/Private/LocalCatalog/Get-LocalCatalog.ps1` | `d7a727171cd86273f9d0245cf41d2548086408e0daba4f2b82b8cbd829844ed5` | `e4aa0ae547c635b1451938c09d33bec936aeed10118d5334339db061ae1fa626` |

The catalog and machinery were merged into one repository. The accessor now has exactly one copy, at the Private path above, with the catalog's current text (it was the catalog's former `Public/LocalCatalog` file; the only difference from the old machinery copy was a comment). It is not exported. SCHEMA.md gained one clarification at merge: `RestoreSource` is a documentation/locator field and restore keys off `TemplateSection` + `TemplateKey`. The registry-valued SecurityTemplate backup enumeration is now part of the catalog accessor itself, so there are no machinery-only additions left in it; strict preflight stays in `Assert-LocalCatalogReady`. The upstream drift check below is historical.

## Upstream drift check (2026-12-11 13:10Z, historical)

| Source | Snapshot SHA-256 | Current SHA-256 | Classification |
|---|---|---|---|
| `docs/local-catalog/SCHEMA.md` | `48c318e5...` | `86187736db5428e9b76f6cdf50fbaf5a8b2566c20a553311062adeb4cfa6fe53` | Benign for the machinery (see below) |
| `WindowsHardening/Public/LocalCatalog/Get-LocalCatalog.ps1` | `e4aa0ae5...` | `d7a727171cd86273f9d0245cf41d2548086408e0daba4f2b82b8cbd829844ed5` | Benign: one comment line differs from `Private/LocalCatalog/Get-LocalCatalog.ps1` (upstream adopted the SecurityTemplate `Registry Values` backup-enumeration extension) |

The upstream tree has no history, so the old schema text could not be diffed. Instead, sections 2-6 and 11 of the current
schema were re-read against what `Private/LocalCatalog` consumes, and nothing contract-affecting was found:

- Section and entry fields, channels (`Firewall` is a backup tag with no entries; `AuditPolicy` held), gates and `DefaultEnabled`
  rules, `Default`/invariant 10, High-risk and reboot rules, and the operator-access closure rule are all enforced by the accessor.
- Typed values (`REG_DWORD` int, `REG_MULTI_SZ` string[], others string) and the reviewed SecurityTemplate content limits
  (`Registry Values`, `System Access` limited to `EnableGuestAccount=0`, no `SeDeny*` privilege rights) are enforced.
- `Get-LocalCatalogBackupKey` returns `{ SectionId; Key; ValueNames }` including `Subkey\ValueName` and security-template
  `Registry Values`, matching sections 5 and 11 (value-scoped restore, no whole-key import).
- The lab-evidence reference regex (file name containing result/transcript/run-log with a `.txt/.log/.json/.csv/.md` extension) is the
  same one already in the accessor. Stubs use only `Untested`.
- The shared-keys list (Lsa, LanmanServer, LanmanWorkstation) is a catalog data test; the machinery stubs do not reproduce it.

No LocalCatalog fixture or accessor change was needed, so none was added. Re-run this comparison whenever either hash changes.

## Fixture-replacement checklist (completed at merge, 2026-12-12)

1. Copy the catalog data files into `WindowsHardening/Data/LocalCatalog` and remove the four `Machinery*Stub` files; do not edit catalog content here.
2. Re-snapshot `Get-LocalCatalog.ps1` into `Private/LocalCatalog` and keep only the machinery additions (strict preflight, SecurityTemplate backup enumeration); update the hashes above.
3. Run `Assert-LocalCatalogReady` against the real data, then the LocalCatalog, PolicyRender, LocalBundle, LocalVerify, SectionRestore, LocalEntry and ModuleSurface suites on pwsh 7 and native PowerShell 5.1.
4. Rebuild the generated bundle with `/home/Public/build-tools/Build-LocalPolicyBundle.ps1` (manual, reviewed; no push without the user's approval).
5. Not done at merge: real import and readback on lab VMs (task 17) is still required; fixture or mocked results are not approved fixture coverage and do not prove policy evidence.

## Step-disposition divergences (resolved at merge)

Before the merge the catalog's `step-disposition.md` disagreed with the machinery on five operations. The implemented machinery behavior was
made the source of truth and no step was wired: ZeroLogon (step 5, `Mitigate-ZeroLogon` never called), RemoveRdpUsers, UnusedNetworkProtocols and
ExecutionPolicy are recorded as `dropped` in `StepDisposition.psd1` and `docs/local-catalog/step-disposition.md`, and the Mimikatz read-only
SeDebugPrivilege audit is recorded as lost (`Protect-Mimikatz` is not called). `docs/local-step-disposition.md` agrees. These are coverage
gaps, not applied hardening.

## Operator surface covered by these docs

`Invoke-WindowsHardening` (role dispatcher), `Invoke-LocalHardening`, `Test-LocalHardening`, `Restore-LocalHardeningSection` and
`/home/Public/build-tools/Build-LocalPolicyBundle.ps1`; `-BundlePath` consumes a bundle on the first three entry points. There is no full-run Restore.

Delta note (re-snapshot): the accessor was re-copied from upstream, adopting the stricter evidence-artifact regex (reference must be a file name containing result/transcript/run-log with a .txt/.log/.json/.csv/.md extension). The only local difference is the SecurityTemplate Registry Values backup enumeration extension. Stub data needed no changes; LocalCatalog and ModuleSurface pass on pwsh 7 and native PS 5.1 (evidence: `ralph/evidence/*-ps51.log`).

## Consumed interface

- Data files are restricted PowerShell data hashtables, one file per section, named for `Id`.
- Sections and entries use the fields, channels, gate semantics, typed registry values, backup key coverage, and validation invariants in schema sections 2-6.
- Accessor functions remain internal: `Get-LocalCatalogSection`, `Get-LocalCatalogEntry`, `Get-LocalCatalogBackupKey`, and `Test-LocalCatalog`.
- `Assert-LocalCatalogReady` is a machinery preflight. Unlike the catalog accessor's useful read-only behavior on an empty directory, it rejects a missing directory, an empty directory, and every invalid catalog. Call it before any apply side effect.
- `Get-LocalCatalogBackupKey` includes `RegistryPolicy` values and `SecurityTemplate` entries in `Registry Values`; names below a declared parent key stay relative (`Subkey\ValueName`). Non-registry security-template settings retain their `RestoreSource` locator for section restore.
- `AuditPolicy` remains a reserved section channel, but any audit entry fails catalog validation.

## Machinery stubs (historical; replaced at merge)

The four `Machinery*Stub.psd1` files were deleted at merge and the nine real catalog sections are installed. Tests that needed stub-like data use fixtures under `tests/fixtures` (not tracked) or `-AllowFixtureSections` with fixture folders. The text below describes the old stubs.

The source accessor returns RegistryPolicy backup names per schema section 5. The snapshot extends that behavior for SecurityTemplate `Registry Values` because schema section 11 requires typed live registry capture for those entries. The captured schema also requires non-`Untested` evidence references to identify completed result artifacts; machinery stubs use only `Untested` and do not claim approved policy evidence.

The four files under `WindowsHardening/Data/LocalCatalog` are marked in-file as machinery fixtures. They cover ordinary typed registry values (including values sharing a backup key and a nested subkey), a security-template system-access setting and a registry-valued security-template example, an explicitly gated WinRM access change, and a firewall-only tag. Tests own malformed and edge-case examples so they do not become production catalog content. Replacing these stubs with the catalog loop's data files does not require a schema change.

The catalog authoring loop owns final section boundaries, documentation, and the curated settings. These stubs do not claim to be approved policy coverage.

## Section selection precedence (`Select-LocalSection`)

`WindowsHardening/Private/LocalHardening/Select-LocalSection.ps1` is pure: it reads only through `Get-LocalCatalogSection` and performs no registry, file-write, process or network call. Its result (`Selected`, `Excluded`, `All`, `SelectedIds`, `OsKey`) is the input for rendering, backup, verification and summary. Each excluded section carries `ExclusionReason`/`ExclusionDetail`; each selected section carries filtered `Entries`, `ExcludedEntries` (with reasons), effective `Channels` and a `SelectionBasis`.

Precedence, strongest first: **skip beats opt-in/access selection beats default**.

1. Fixture check: machinery stub sections (Id matching `Machinery*Stub` or the in-file `MACHINERY STUB ONLY` header) are excluded (`Fixture`) unless `-AllowFixtureSections`.
2. Skip: `-SkipSection` (`SkippedSection`), then `-SkipChannel` (`SkippedChannel` when every channel of the section is skipped; otherwise entries of a skipped channel are dropped).
3. Gate: `None` follows `DefaultEnabled` (`NotDefaultEnabled` when false); `OptIn:<Name>` needs `-OptIn <Name>`; `RDP`/`WinRM`/`SSH` need `-AccessRestriction <channel>`. Otherwise `GateNotSelected`. Access gates are never on by default and `-NoPrompt` does not enable them.
4. OS filter per entry, using `Win10`/`Win11` (from `Client10`/`Client11`) and `Server2016..2025`. `Supported` applies; `Unsupported` -> `OsUnsupported`; missing key/table -> `OsSupportMissing`; `Partial` is unavailable (`OsPartialUnresolved`) unless the cell carries structured integer `MinBuild`/`MaxBuild` and the known build is within range. A section with entries but none applicable is excluded.

Host preflight is a read-only gate after selection and before rendering or mutation. Structured `MinBuild`/`MaxBuild` limits apply to `Supported` rows too; no build fact means a bounded entry is unavailable. Optional adapter fields `Held = $true`, `HeldASR = $true`, or `ApplicationStatus = 'Held'/'HeldASR'` reject held sections without interpreting free-form prose. The current catalog contract has no service-restart metadata field, so the preflight accepts optional `RequiresServiceRestart` as an adapter input and records a machinery/catalog metadata gap until that contract is adopted. Reboot requirements and any explicit service restart are returned as caveats only. `ThirdPartyAntivirus` host fact values are `Present`, `Absent`, or `Unknown`; selected Defender sections warn for Present and Unknown.

Throws before returning anything: unknown section/channel/opt-in/access names, an access channel passed to `-OptIn`, missing/unmappable OS family (fail closed), OS facts that contradict (Client10 with build >= 22000, Client11 below 22000, Server with ProductType 1, client with ProductType 2/3), an unrecognized gate or gated section with `DefaultEnabled` true, and any selected section whose effective channels include the held `AuditPolicy` channel (skip it explicitly to proceed).
