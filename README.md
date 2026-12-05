# local-gpo-hardening

External package for a Local-GPO replacement of `Invoke-WindowsHardening`
from CCDC-Win-Module. The original module is read-only input and remains
available as the fallback.

## Load the replacement

In the same PowerShell session where hardening commands will be run:

```powershell
& '/path/to/local-gpo-hardening/Import-LocalGpoHardening.ps1' `
    -UpstreamModulePath '/path/to/CCDC-Win-Module/WindowsHardening' `
    -RecoveryDirectory 'D:\Hardening-Recovery'
```

`-UpstreamModulePath` accepts the upstream module folder or its
`WindowsHardening.psd1`/`.psm1` file. If omitted, the loader checks the
`LOCAL_GPO_HARDENING_UPSTREAM` environment variable, an already loaded
`WindowsHardening` module, then the sibling `transfer/CCDC-Win-Module`
folder. It loads the upstream `Public` and `Dev` scripts into the
replacement module's private scope, then replaces `Invoke-WindowsHardening`
in that same scope. This makes the package's `Invoke-HardeningMenu` call the
replacement runner and keeps the runner, menu, logging, and context state in
one module scope. The menu's full-run action uses a captured reference to the
replacement runner, so an already loaded `WindowsHardening` command cannot
intercept that dispatch. Call the exported commands without a
`WindowsHardening\` module qualifier so PowerShell resolves the replacement
package. The loader checks for the supported single full-run dispatch shape
and rejects a changed menu dependency before importing the package.

The loader reads the upstream manifest's `RootModule` as source text and
imports only `New-HardeningContext`, `New-HardeningRunState`, and
`Resolve-HardeningState` into the replacement module scope. It never executes
`WindowsHardening.psm1`, so the upstream import-time operating-system probe
does not run. The supported dependency contract requires those three
top-level definitions, with the current parameter list and helper calls, and
allows only the expected `script:ImportOsInfo` and `script:DataPath` state
references. A changed or missing dependency is rejected during loading with
the affected factory named in the error. `ImportOsInfo` starts as `$null` and
each run state's `DataPath` points to this package's `Data` folder.

The loader can be run again with the same upstream path; it returns the
already loaded module and preserves its context. Use `-Force` to reload the
package and reset its in-memory context. Loading the package does not import or
modify the upstream module files. Its data cache is kept under this package's
`Data` folder.

The external loader is required. Importing `LocalGpoHardening.psd1` directly
does not supply the upstream path and fails with an explanation.

## Acquire LGPO.exe

Install-LGPO is exported by the package and returns the absolute path to a
validated executable:

~~~powershell
$lgpo = Install-LGPO
# Or provide an operator-managed copy:
$lgpo = Install-LGPO -LGPOPath 'C:\Tools With Spaces\LGPO.exe'
# InstallerPath is an accepted alias for LGPOPath.
$lgpo = Install-LGPO -InstallerPath 'C:\Tools\LGPO.exe'
~~~

The helper first checks an explicit executable path, then an operator-supplied
LGPO.exe beside this package, then the cache. The default cache is
%LOCALAPPDATA%\LocalGpoHardening\LGPO; set loader-level -LGPOCachePath to use
another directory. The loader's -LGPOPath (also -InstallerPath) configures
the executable path for later Install-LGPO calls without adding parameters to
Invoke-WindowsHardening.

When no usable local executable exists, Install-LGPO downloads LGPO.zip from
Microsoft's Security Compliance Toolkit distribution:

[LGPO.zip](https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip)

The current Microsoft Download Center listing is
[Security Compliance Toolkit 1.0](https://www.microsoft.com/en-us/download/details.aspx?id=55319).
The executable is extracted into the operator cache and validated for a valid
Microsoft Authenticode signature, Microsoft/LGPO file identity, LGPO 3.0 file
version, and successful /? help/version output. Temporary archives,
extraction directories, and staged executables are removed even when a step
fails. A previously validated cache entry is reused without network access.
Failures throw a terminating error with the failing acquisition or validation
step; callers must treat it as an unavailable prerequisite and must not report
dependent policy as applied.

LGPO.exe is not bundled or redistributed by this repository because the
Security Compliance Toolkit terms restrict redistribution. The operator may
place a separately obtained copy beside the package or supply its path.

## Pre-hardening backups

After host, elevation, architecture, command, and module validation passes,
`Invoke-WindowsHardening` prepares a unique run folder. By default it is under
`<LogPath>\LocalGpoBackups\<timestamp>-<id>` (default parent:
`C:\Windows\Logs\Hardening`). Loader-level `-RecoveryDirectory` selects a
different parent for run folders, without changing the runner's parameters.
`LOCAL_GPO_HARDENING_RECOVERY_DIR` can also configure the parent before the
loader runs. Earlier runs are never overwritten or removed.

**Backup-root length constraint.** Before creating any directory, running
LGPO `/b`, or mutating anything, `Prepare-LocalGpoBackup` computes the longest
artifact path a run can create (run folder + the deepest known layout entry:
LGPO `/b` GUID tree, `Inventories/<stage>/<32-char operationId>.json`, manifest
`.previous` and journal `.tmp` files) and refuses the run, naming the root and
the computed length, if it exceeds the host limit: 259 characters on Windows
PowerShell 5.1 (Win32 MAX_PATH), 32000 on PowerShell 7 or when the
`LongPathsEnabled` registry value is 1. Keep the recovery directory short
(roughly 120 characters or less on 5.1); LGPO, secedit, auditpol, and netsh
may have their own limits even when long paths are enabled.

Each run contains `run-manifest.json` (schema version 1.5.0), the existing
LGPO `/b`, `secedit /export`, `auditpol /backup`, local `gpt.ini` and
Machine/User `Registry.pol` copies, and `netsh advfirewall export`. The
manifest records machine identity, selection, status, timestamps, artifact
paths, sizes, SHA-256 hashes, and explicit absent/skip records. `Inventories`
stores effective execution policy, live registry values including the RDP and
WinRM policy paths; service configuration, runtime, and read-only security
descriptors for installed RemoteRegistry, WinRM, and sshd services;
Administrators/RDP/Remote Management group memberships; WinRM listeners; and
Telnet Client feature state. Unless `-SkipFirewall` is selected, it captures
firewall profiles and rules separately from `localhost`, `PersistentStore`,
and `ActiveStore`, including rule source identities and port, address,
application, service, interface type, interface alias, and security filters.
The local stores identify prior writable state; ActiveStore remains evidence
of effective state. Empty profile or rule collections have explicit absence
records. `-SkipFirewall` still keeps the existing mandatory exports but omits
all firewall profile, rule, and filter inventory.

Administrators and Remote Desktop Users membership is captured again when
each cleanup step begins. The original preparation inventory is retained, and
the stage snapshot is written as a separate required artifact with its own
SHA-256 reference. Each member removal also records the immediately observed
membership and references both inventories in the ownership journal.

The manifest records RDP and WinRM channel selections as `Unresolved`,
`Preserved`, or `TeardownSelected`. Full-run backup preparation does not move
the existing channel decisions earlier. Listener, local-group, and Telnet
discovery records distinguish captured state, confirmed absence, unavailable
discovery, and preserved channels. An unavailable optional query can be
recorded while the mandatory exports remain ready, but the operation gate
refuses any dependent mutation until the corresponding prior state is
captured. Access and provider-query errors fail preparation. Inventory files
are persisted one at a time so a later optional-discovery error does not erase
earlier diagnostic captures. Preparation does not start services or enable
Windows features.

The run folder ACL disables inherited access and grants Full Control only to
SYSTEM and the local Administrators group. Artifacts are flushed and checked;
the manifest is atomically replaced and flushed as preparation progresses.
It becomes `Ready` only after every required artifact and inventory passes
content, length, and hash validation. Any failure marks the run `Failed` when
the protected manifest remains writable, retains partial files for diagnosis,
and stops before hardening changes. A `Preparing` or `Failed` run cannot
authorize mutation.

Before an epic operation mutates state, the package reloads and checks the
durable manifest, required artifact catalog and SHA-256 hashes, current
machine identity, selected operations, and ownership journal. It writes a
flushed intent record with prior-state artifact references and a versioned
typed catalog before the operation boundary. A registered package
implementation must select a catalog entry, validate its prior-state artifact
and exact selector, and durably write entry identity, type, store, intended
state, and selected channels before each mutation. It then records the
observed result, a partial result, or uncertainty. Unregistered inherited
mutation implementations are refused by the ownership gate. Credential
fields are rejected by the journal boundary. Administrator and Zulu password
changes use a narrow nonreversible-action record with the account SID, a
secret-free action intent, and account-state observations. The record states
that the previous password was not captured and cannot be restored; password
restoration is never claimed. Runtime passwords and salt phrases are passed
only to the component implementation and are excluded from journal options.
Splunk installation records a separate `NotRestorable` action intent with its
normalized indexer host and optional Windows version, plus the downloaded
script and child exit outcome. The child script still prompts for its own
admin password; that credential is never passed to or stored by the package.
Splunk installation can change files, services, registry, firewall, and other
system state, so the package records the recovery limitation and does not
claim to roll the installation back. Keep the recovery folder and handle any
uninstall or cleanup manually.

The WDigest entry targets machine `Registry.pol`; remote-access firewall
entries identify `localhost` and `PersistentStore` separately; adapter
bindings remain blocked until an adequate adapter inventory exists.

The full-run entry point reuses one prepared session and closes it in
`finally`; nested component calls reuse that session. Direct component calls,
section orchestrators, and the menu's folder browser pass through the same
gate. Each run's `ownership-journal.jsonl` is retained with its recovery
artifacts. Journal updates use a flushed same-directory replacement that
preserves the complete prior history; unresolved mutation intents are closed
as uncertain and block further operations in that session.

## Restore owned registry policy

`Restore-LocalGpoOwnedRegistryPolicy` restores only machine `Registry.pol`
entries that have a concrete ownership record. It validates manifest and
ownership-journal schemas, current machine identity, artifact containment and
SHA-256 hashes, and every recorded prior definition before changing policy.
It restores captured definitions and types, clears definitions introduced by
the run, refreshes computer policy, and restores the captured live registry
value or absence when the prior definition was not a policy entry. One-entry
LGPO imports preserve unrelated policy settings.

```powershell
$result = Restore-LocalGpoOwnedRegistryPolicy `
    -ManifestPath 'D:\Hardening-Recovery\<run>\run-manifest.json' `
    -LGPOPath 'C:\Tools\LGPO.exe'
$result.Status
$result.Entries | Format-Table EntryId, Status, Reason
```

The result status is `Complete`, `Partial`, `Failed`, `Uncertain`, or
`Unsupported`; each entry reports its own outcome. The command writes
`registry-policy-recovery.jsonl` beside the ownership journal so an interrupted
restore can be retried and a completed restore can be checked for later
conflicts. Prior machine policy types other than DWORD and string are reported
as unsupported before any entry is restored. Captured live registry values
support the standard Windows registry kinds; unknown kinds are unsupported.
This command does not restore firewall, security-template, audit, service,
membership, password, or other non-registry changes. Account-password journal
entries explicitly report that restoration is unavailable because the prior
password is never stored. Keep the full run directory for recovery. Recovery
output and generated `zulu.log` / `users_zulu.csv` files are excluded from Git.
Zulu output defaults to the configured hardening log directory; on Linux,
generate-only output defaults to the current directory unless that directory
is under the upstream source tree, in which case it uses the system temporary
directory. An explicit `-OutputDirectory` under the upstream source tree is
rejected. Keep the configured recovery parent outside a source checkout when
possible.

## Restore aggregate hardening state

`Restore-LocalGpoHardening` inventories every recorded mutation, operation
boundary, and snapshot outcome from the validated ownership history. It
dispatches registered recovery handlers through planning, stored-definition
restoration, policy refresh, live-state restoration, and verification phases.
Registry policy definitions are restored and refreshed before captured live
registry values are restored, so a later service-policy refresh cannot
overwrite a divergent value that was present before hardening.

```powershell
$result = Restore-LocalGpoHardening `
    -ManifestPath 'D:\Hardening-Recovery\<run>\run-manifest.json' `
    -LGPOPath 'C:\Tools\LGPO.exe'
$result.Status
$result.Effects | Format-Table Kind, EntryId, Type, Status, Reason
```

The command validates the same manifest, machine identity, artifact
containment and hashes, and ownership history used by policy-only recovery. It
persists the complete effect inventory and per-effect progress in
`owned-state-recovery.json`; the payload is SHA-256 checked and atomically
replaced so interrupted recovery can be retried. Each retry revalidates the
inventory and current state. Tampered progress or an active hardening session
is rejected. `-WhatIf` validates and plans without writing progress or applying
recovery changes.

Effects with safe, captured recovery definitions are restored and verified.
Direct state without an implemented reversible handler, account creation,
software installation, created snapshots, endpoint/listener changes, and
optional-feature changes remain `ManualRequired`; password changes are
`NotRestorable` because the prior password is not retained. Open or uncertain
outcomes remain unresolved. Accounts and snapshots are never deleted, and
endpoints, listeners, or optional features are never recreated automatically.
The overall status is `Complete` only when every recorded effect is restored,
already restored, or confirmed to have had no effect. Manual, nonrestorable,
failed, or unresolved effects result in a qualified status. The policy-only
command remains available for registry-only recovery and its completed
entries are recognized by aggregate recovery.

## Read-only verification

`Test-LocalGpoHardening` compares what the local policy stores with what the
host actually does. It makes no configuration, recovery, or backup-root writes
and never acquires LGPO.exe (an existing copy is only inspected and used for
`/parse`).

```powershell
Test-LocalGpoHardening                                   # baseline: SMB, WDigest, execution policy
Test-LocalGpoHardening -ManifestPath <backup>\run-manifest.json -LGPOPath C:\Tools\LGPO.exe
```

With `-ManifestPath` it reuses the package's manifest, artifact,
ownership-history, journal, and recovery helpers, then compares stored
Registry.pol and System Services definitions, import/refresh outcomes, live
SMB (SMB1/SMB2/signing), WDigest, RDP/WinRM values, service startup/runtime,
execution-policy scopes (LocalMachine `Restricted` and any MachinePolicy or
UserPolicy override), and restart requirements. Each check reports `Expected`,
`Local`, `Effective`, and `Outcome` separately. A successful import is never
treated as effective equivalence: a check is `Verified` only when both the
stored definition and the live observation match. Other statuses distinguish
`LocalOnly`, `DomainOverride`, `PolicyOverride`, `Unavailable`, `Interrupted`,
`Recovered`, `RestartRequired`, and `Mismatch`. Results contain no credentials.

## Run the standalone regression set

From the repository root, run the eleven standalone suites (including `Firewall.Rerun.Tests.ps1`) and the harness
regressions with one command. The upstream CCDC module is an external test
dependency; point to its module folder (or its manifest) explicitly:

```powershell
pwsh -NoLogo -NoProfile -NonInteractive -File ./tests/Run-StandaloneSuites.ps1 -UpstreamModulePath ../transfer/CCDC-Win-Module/WindowsHardening
```

If the checkout is elsewhere, replace that path with the location of
`WindowsHardening.psd1`, its containing folder, or the parent
`CCDC-Win-Module` folder. The same value can be set in
`LOCAL_GPO_HARDENING_UPSTREAM`; each standalone suite also accepts
`-UpstreamModulePath` when run directly. The runner returns exit code 1 if a
source file is missing or fails parsing, a known PowerShell 7-only syntax form
or Windows PowerShell 5.1 API hazard is found, a dependency or suite is missing, a child fails or prompts, or a
suite times out. Failure and timeout output includes bounded tails from both
stdout and stderr. Child processes use `-NoLogo -NoProfile -NonInteractive`;
the default timeout is 1200 seconds per suite (about 2.5x the slowest
measured suite, `BackupPreparation.Tests.ps1`, at roughly 400-500 seconds on a
contended 2-core host) so a real hang fails fast. Override it with
`-TimeoutSeconds` (valid range 60-86400).

Each `PASS:`/`FAIL:` line ends with the suite's elapsed time, and a `TIMINGS:`
table (per suite, plus the harness stage and a total) prints just before
`SUMMARY:`. The `SUMMARY:` and `RESULT:` lines keep their format.

### Run a subset

`-Suite` takes one or more suite file names and runs only those, in canonical
order. The source screen and harness regression stage still run. An unknown
name fails loudly (exit 1, valid names listed) before anything runs.

```powershell
pwsh -NoLogo -NoProfile -NonInteractive -File ./tests/Run-StandaloneSuites.ps1 -UpstreamModulePath ../transfer/CCDC-Win-Module/WindowsHardening -Suite Firewall.Rerun.Tests.ps1,FirewallRecovery.Tests.ps1
```

Guidance: while iterating, run only the affected suite(s) with `-Suite` (or the
suite directly). Run the full runner once, at the end. A subset pass does not
replace the full run.

The three focused files `RemoteManagement.Tests.ps1`,
`RpcFirewall.Tests.ps1`, and `SplunkIntegration.Tests.ps1` remain fragments
hosted by `BackupPreparation.Tests.ps1`. `AggregateRecoveryDependencies.Fixture.ps1`
remains a fixture. The runner does not launch these files as separate suites.

The source screen reports the PowerShell version that parsed the files and
checks the known PowerShell 7-only AST forms (ternary, `??`, `?.`, pipeline
chains). It also runs an AST-based Windows PowerShell 5.1 API screen over
`Private/`, the root scripts and `tests/`. Findings print as
`API 5.1 FAIL: <file>:<line>: <rule>: <text>` and fail the screen. Rules:
`[IO.Path]::GetRelativePath`/`Join`/`TrimEndingDirectorySeparator`,
`[System.HashCode]`, `ConvertFrom-Json -AsHashtable`/`-Depth`,
`Get-Content`/`Set-Content -AsByteStream`, `-Encoding utf8NoBOM`/`utf8BOM`,
`Join-Path -AdditionalChildPath` or more than two positional arguments,
`Test-Json`, `ForEach-Object -Parallel`, `Get-Error`, `$PSStyle`, and
`Start-Process -PassThru` followed by `.ExitCode` with no `.Handle` touch in
the same function. A hit may be suppressed only by a justification comment on
the same or previous line: `# 5.1-api-ok: <reason>` (an empty reason is
ignored). Regressions in `tests/Run-StandaloneSuites.Tests.ps1` cover each
rule with a positive fixture and a clean negative fixture. A passing pwsh screen and a suite
run under pwsh are not native Windows PowerShell 5.1 execution. On Windows,
run the same command with `-PowerShellPath` to execute suite children under
Windows PowerShell 5.1 while the parent reports its parser/syntax screen
separately:

```powershell
pwsh -NoLogo -NoProfile -NonInteractive -File ./tests/Run-StandaloneSuites.ps1 -UpstreamModulePath ../transfer/CCDC-Win-Module/WindowsHardening -PowerShellPath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
```

## Unload and use the fallback

```powershell
Remove-Module LocalGpoHardening -Force
```

Re-import the original module after unloading, even if it was already loaded
before the replacement. PowerShell can keep the replacement's global command
bindings after the module is removed, so an explicit import makes the fallback
commands unambiguous:

```powershell
Import-Module '/path/to/CCDC-Win-Module/WindowsHardening/WindowsHardening.psd1' -Force -Global
```

## Implementation status

The replacement package and command-loading contract are in place. Before
initialization, the replacement runner validates an elevated native 64-bit
process and supports Windows 10/11 Pro, Enterprise, and Education plus
Windows Server 2016, 2019, 2022, and 2025. It rejects Client Home editions,
domain controllers, and non-Windows invocation; importing the package on
Linux remains supported. It requires LGPO.exe plus `secedit.exe`,
`auditpol.exe`, and `netsh.exe` for backup readiness, then checks commands and
modules required by the selected hardening steps. Optional Windows capability
removal is reported separately from mandatory and switch-dependent checks.

After successful preflight and mandatory pre-hardening backups, the
replacement runner executes the staged 13-step flow with the original step
labels, status logging, operation counters, skip reporting, and summary. It
reuses one durable ownership session, captures the VSS snapshot after step 3,
resolves the WinRM choice before firewall changes, resolves the RDP choice
after SMB hardening, and applies Restricted execution policy last. Ordinary
component failures are logged and the runner continues; a faulted ownership
session stops further steps. The runner passes preservation and firewall
choices into the components, including `-SkipFirewall` behavior for firewall
steps and management-port exceptions. Its `finally` block closes the session
and clears per-run state. Components without a registered Local-GPO
implementation remain refused by the ownership gate rather than falling
through to inherited mutation script blocks. `mapping.md` in
`/home/Public/tasks/003-local-gpo-hardening/` remains the source of truth for
which steps can use local policy.

LGPO.exe is **not** bundled here because the Security Compliance Toolkit
license prohibits redistribution. Acquisition is implemented through the
exported Install-LGPO helper described above.
