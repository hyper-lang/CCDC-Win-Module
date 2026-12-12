# Generated local policy bundle

`tools/Build-LocalPolicyBundle.ps1` builds one zip from the local catalog. It is generated, never hand-edited, and
rebuilt/committed manually like `GPO-Core.zip` / `GPO-Additional.zip`. The tool sits outside `WindowsHardening/Public`,
`Private` and `Dev`, so the module never auto-loads it. It does not commit, push or touch an existing archive unless
`-OutputPath` names it. `-Check <zip>` verifies a bundle and writes nothing.

## Layout

| File | Content |
|---|---|
| `manifest.json` | section IDs, gates, default/opt-in basis, entry IDs and per-OS applicability, provenance (catalog SHA-256, line-ending normalized), SHA-256 and length of every file, `excludes` (LGPO binaries), `held` (AuditPolicy, ASR) |
| `README.md` | section index, apply semantics, "no automatic Restore" |
| `sections/<Id>/SECTION.md` | purpose, apply semantics (gate/opt-in), precedence, per-entry settings with rationale, risk, reboot, OS support, evidence, readback, verification, backup/revert |
| `sections/<Id>/registry.txt` | LGPO `/t` text for that section (same serializer as the runtime) |
| `sections/<Id>/security.inf` | LGPO `/s` template for that section |

Sections follow the catalog (and so the domain GPO conventions). Fixture sections (`Machinery*Stub`) are labelled
`fixture: true` and carry a banner; they are applied only with `-AllowFixtureSections`. Output is deterministic: canonical
JSON, ordinal ordering, no timestamps, fixed 1980 zip times, stored entries.

## Consumption

`Invoke-LocalHardening -BundlePath <zip>` (also `Invoke-WindowsHardening` and `Invoke-HardeningMenu`; `-PolicyPath` is
the Registry.pol override and is unrelated). Before startup, LGPO acquisition, backup or any change the bundle is
compared with catalog-derived output. It is rejected as **altered** (a file differs from its manifest hash, an extra or
missing file, a binary) or **stale** (catalog changed since the build), or if it merely differs from the render. After
selection every selected section must be in the bundle. The runtime still renders the selected sections together and
performs one bulk import per channel; per-section payloads are for review, and a verified bundle is byte-identical to
what the catalog renders.

## Rebuild

`pwsh tools/Build-LocalPolicyBundle.ps1 -OutputPath <path>.zip`, then review and commit manually after approval.

## Operator quick reference

```powershell
pwsh tools/Build-LocalPolicyBundle.ps1 -OutputPath .\LocalPolicy.zip
pwsh tools/Build-LocalPolicyBundle.ps1 -Check .\LocalPolicy.zip
Invoke-LocalHardening -BundlePath .\LocalPolicy.zip
```

`-BundlePath` is for consuming a bundle (`Invoke-LocalHardening`, `Invoke-WindowsHardening`, `Invoke-HardeningMenu`); the builder uses
`-OutputPath` and `-Check`. A stale or altered bundle stops the run before any change. A bundle is a reviewed copy of what the catalog
renders; it does not add settings, and it carries no Restore. Revert with `Restore-LocalHardeningSection` from the run's backup
folder, or by hand (see `local-section-restore.md`). Section docs inside the bundle follow the domain GPO documentation shape.
