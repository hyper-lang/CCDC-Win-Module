# Local verification (Test-LocalHardening)

`Test-LocalHardening` is the exported, read-only readback for the bulk local
path. It never imports, runs `gpupdate`, repairs, downloads or mutates.

## What it reads

| Evidence | Source | Notes |
|---|---|---|
| Live | HKLM registry, 64-bit view, typed | `REG_EXPAND_SZ` read with `DoNotExpandEnvironmentNames` |
| Stored | Machine `Registry.pol` via `RegistryPol.ps1` | RegistryPolicy entries only; deletion directives are reported |
| Security | `secedit /export` to a temp folder (always removed) | only when a `SecEditExport` entry is selected |
| LGPO parse | `LGPO /parse /m <Registry.pol>` | only for `LgpoParse` entries; LGPO resolved with `Install-LGPO -NoDownload` |
| Domain precedence | domain membership + applied-GPO history | evidence only; it never changes a status |

It uses an explicit `-State` and never calls `Initialize-System` /
`Initialize-Context` (they download data files). OS facts come from
`-OsFacts`, `$State.Context.OS`, or the import-time cache.

## Statuses (per entry)

* `Applied` - every required source was read and matches the catalog `Readback`.
* `Mismatch` - a source was read and differs (an absent value counts).
* `NoEvidence` - the entry cannot be checked (no usable `Readback`, no registry
  target, held audit channel, unsupported type or root).
* `Unavailable` - a required source could not be read (access denied, native
  error, malformed `Registry.pol`, no offline LGPO). Never reported as Applied.
* `Excluded` - selection removed the section or entry (reason is carried).

A RegistryPolicy entry is Applied only when live **and** stored policy match.
`Activation` explains the combination: `Active`, `StoredNotActive`,
`LiveWithoutStoredPolicy`, `NotActive`, `Unknown`.

## Reuse

`New-LocalReadbackContext` + `Get-LocalEntryReadback` (Private) give the
per-entry readback; `Restore-LocalHardeningSection` should call them instead of
re-implementing comparisons. Tests: `tests/LocalVerify.Tests.ps1`.

## Operator use

```powershell
Test-LocalHardening -OptIn StrictAuth -SkipSection SmbAccess
Test-LocalHardening -AccessRestriction RDP -LgpoPath C:\Tools\LGPO.exe
```

Use the same `-OptIn`, `-SkipSection`, `-SkipChannel` and `-AccessRestriction` values as the run, otherwise the selection differs
and entries show as `Excluded`. `-LgpoPath` is only needed for `LgpoParse` entries on a host without a local LGPO; verification never
downloads. Applicability follows OS support in the catalog; a host that cannot be read shows `Unavailable`, never `Applied`.

`Applied` shows only that readback matches. It is not proof of runtime behaviour: a stored policy record, the live value, delayed
activation (service restart or reboot) and service behaviour are separate facts, which `Activation` and the per-source fields keep apart.
On a domain member the domain GPO wins over local policy, so a local `Applied` can still be overridden at the next refresh.
