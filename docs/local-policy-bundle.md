# Generated local policy bundle

`/home/Public/build-tools/Build-LocalPolicyBundle.ps1` builds one zip from the local catalog. It is generated, never hand-edited, and
rebuilt/committed manually like `GPO-Core.zip` / `GPO-Additional.zip`. The tool sits outside `WindowsHardening/Public`,
`Private` and `Dev`, so the module never auto-loads it. It does not commit, push or touch an existing archive unless
`-OutputPath` names it. `-Check <zip>` verifies a bundle and writes nothing.

## Layout

| File | Content |
|---|---|
| `manifest.json` | section IDs, gates, default/opt-in basis, entry IDs and per-OS applicability, provenance (catalog SHA-256, line-ending normalized), SHA-256 and length of every file, `excludes` (LGPO binaries), `held` (AuditPolicy, ASR) |
| `README.md` | section index, apply semantics, "no automatic Restore" |
| `sections/<Id>/SECTION.md` | purpose, apply semantics (gate/opt-in), precedence, per-entry settings with rationale, risk, reboot, OS support, evidence, readback, verification, backup/revert |
| `sections/<Id>/registry.txt` | LGPO `/t` text for that section (the import source; rendered at build time by the module serializers) |
| `sections/<Id>/security.inf` | LGPO `/s` template for that section (the import source; UTF-16LE with BOM) |

Sections follow the catalog (and so the domain GPO conventions). Fixture sections (`Machinery*Stub`) are labelled
`fixture: true` and carry a banner; they are applied only with `-AllowFixtureSections`. Output is deterministic: canonical
JSON, ordinal ordering, no timestamps, fixed 1980 zip times, stored entries.

## Build-time render vs runtime import

The catalog is rendered at **build time**: `/home/Public/build-tools/Build-LocalPolicyBundle.ps1` runs the module serializers
(`ConvertTo-LgpoRegistryText`, `ConvertTo-LgpoSecurityTemplateText`) once and writes `LocalPolicy.zip`, which is committed like
`GPO-Core.zip`. At **run time** `Invoke-LocalHardening` imports the zip; it does not re-render the catalog on every box.
The serializers stay in the module for two reasons: the builder runs them, and `-RenderFromCatalog` (the dev/fallback
switch, e.g. with an alternate `-CatalogPath` or when no bundle is obtainable) uses them on the host exactly as before.

## Consumption

Default: `Invoke-LocalHardening` with no bundle option behaves as `-DownloadBundle`: `LocalPolicy.zip` is resolved through
`Resolve-CcdcArtifact` (repository URL first, then a local repo copy such as the one `loader.ps1` places beside the installed module;
source, SHA-256 and age are logged and a copy older than 14 days is flagged stale). `-BundlePath <zip>` names a bundle explicitly,
`-BundleUri` an alternate URL, `-RenderFromCatalog` opts out. All of them are accepted by `Invoke-WindowsHardening` and
`Invoke-HardeningMenu` (`-PolicyPath` is the Registry.pol override and is unrelated). The options are mutually exclusive where they conflict.

Before startup, LGPO acquisition, backup or any change the bundle is compared with catalog-derived output by
`Assert-LocalBundleCurrent`. It is rejected as **altered** (a file differs from its manifest hash, an extra or missing file,
a binary) or **stale** (catalog changed since the build), or if it merely differs from the render. That gate deliberately
re-renders the whole catalog rather than comparing only the manifest `catalogSha256`: a hash-only check would accept a bundle
built by older serializer code against an unchanged catalog, so the byte comparison is kept (it is a check, never the import
source). After selection every selected section must be in the bundle.

The verified bundle is the import source. `Import-LocalPolicy -Bundle` (which does not re-verify or re-render) builds one payload per channel:

- **RegistryPolicy:** the selected sections' `registry.txt` blocks, concatenated in selection order. LGPO `/t` entries are independent
  blocks; the catalog validator rejects duplicate registry targets globally, and a target-conflict check runs on the selected entries
  (both channels) before import because security-template targets are not validated across sections.
- **SecurityTemplate:** the selected sections' `security.inf` files merged into one UTF-16LE (BOM) template: one `[Unicode]`/`[Version]`
  header, then rows grouped under each template-section header in first-seen order.
- Section files hold every entry of a section, but selection can drop entries (OS support, `-SkipChannel`). Blocks/rows are kept only
  when they match a selected entry, so a dropped entry is never imported. Order across sections can differ from the
  `-RenderFromCatalog` output; the set of entries per header is identical.

An `-Bundle` that was not verified (no object or SHA-256) is rejected. The import keeps one LGPO call per channel and one
`gpupdate /target:computer`.

## Rebuild

`pwsh /home/Public/build-tools/Build-LocalPolicyBundle.ps1 -OutputPath <path>.zip`, then review and commit manually after approval.

## Operator quick reference

```powershell
pwsh /home/Public/build-tools/Build-LocalPolicyBundle.ps1 -OutputPath .\LocalPolicy.zip
pwsh /home/Public/build-tools/Build-LocalPolicyBundle.ps1 -Check .\LocalPolicy.zip
Invoke-LocalHardening                              # default: pull/resolve LocalPolicy.zip and import it
Invoke-LocalHardening -BundlePath .\LocalPolicy.zip # explicit bundle
Invoke-LocalHardening -RenderFromCatalog           # dev fallback: render on this host
```

`-BundlePath` is for consuming a bundle (`Invoke-LocalHardening`, `Invoke-WindowsHardening`, `Invoke-HardeningMenu`); the builder uses
`-OutputPath` and `-Check`. A stale or altered bundle stops the run before any change. A bundle is the pre-rendered form of what the catalog
renders; it does not add settings, and it carries no Restore. Revert with `Restore-LocalHardeningSection` from the run's backup
folder, or by hand (see `local-section-restore.md`). Section docs inside the bundle follow the domain GPO documentation shape.
