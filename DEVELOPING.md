# Developing WindowsHardening

This guide is for people changing the module. It covers how the code is laid out, how
the module loads and initializes, how hardening steps and orchestrators fit together,
and the helper functions you should use instead of writing your own. For how to *run*
the module, see [README.md](README.md).

## Contents

- [Folder structure](#folder-structure)
- [How the module loads](#how-the-module-loads)
- [Shared state and the hardening context](#shared-state-and-the-hardening-context)
- [Initialization](#initialization)
- [Invoke-HardeningOperation: the step runner](#invoke-hardeningoperation-the-step-runner)
- [Orchestrators](#orchestrators)
- [The menu](#the-menu)
- [Output helpers](#output-helpers)
- [Prompt helpers](#prompt-helpers)
- [Other helpers](#other-helpers)
- [PowerShell pitfalls that have bitten this code](#powershell-pitfalls-that-have-bitten-this-code)
- [Testing](#testing)
- [Checklist: adding a new hardening step](#checklist-adding-a-new-hardening-step)

---

## Folder structure

```
CCDC-Win-Module/
├── loader.ps1                 One-liner bootstrap: install the module from this repo's zip, import it
├── README.md                  User documentation
├── DEVELOPING.md              This file
└── WindowsHardening/
    ├── WindowsHardening.psd1  Manifest: version, and the explicit FunctionsToExport list
    ├── WindowsHardening.psm1  Root module: shared state, dot-sources every .ps1, detects the OS
    ├── Data/                  ports.json, patchURLs.json, wordlist.txt (bundled; read at runtime)
    ├── Dev/                   Development-only functions and installers
    └── Public/
        ├── Invoke-WindowsHardening.ps1   Top-level entry point: the full run
        ├── Invoke-HardeningMenu.ps1      Top-level entry point: pick steps from a menu
        ├── Users/       User & credential steps + Invoke-UserHardening (section orchestrator)
        ├── Network/     Firewall & remote access steps + Invoke-NetworkHardening
        ├── Services/    SMB, protocols, execution policy + Invoke-ServiceHardening
        ├── TH-IR/       Install-Splunk, Enable-AdvancedAuditing
        ├── Patching/    Install-EternalBluePatch
        ├── Messages/    Output and prompts: Write-Status, Write-Banner, Read-Choice, Log.ps1, ...
        ├── Helpers/     Shared plumbing, one function per file, file named after the function
        └── Inject/      Reserved for competition inject tasks (empty)
```

Where to put new code:

| You are adding... | Put it in |
|---|---|
| A hardening step (changes the system) | The matching section folder (`Users/`, `Network/`, ...) |
| A new section | A new folder under `Public/` plus an `Invoke-<Section>Hardening` orchestrator |
| Something that prints or prompts | `Messages/` |
| Reusable plumbing with no hardening effect of its own | `Helpers/`, one function per file |
| Something not ready for competition use | `Dev/` |
| A one-off inject task | `Inject/` |

A file may hold more than one function when they belong together. For example,
`Network/Add-FirewallPort.ps1` also holds `Get-FirewallPortDescription` and
`Set-FirewallAllowRule`, which `Set-FirewallConfiguration` uses too, and
`Users/UserManagement.ps1` holds the account-creation functions.

---

## How the module loads

### From the web: `loader.ps1`

Run in an elevated Windows PowerShell 5.1 session (it installs for all users):

```powershell
irm https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/loader.ps1 | iex
```

The loader does the following:

1. Requires an elevated session, and stops with an error if it isn't one.
2. Enables TLS 1.2, since Windows PowerShell 5.1 defaults to protocols GitHub rejects,
   and turns off the progress bar, which slows 5.1 downloads badly.
3. Sets the execution policy to `Bypass` for the Process scope only. The module is unsigned.
4. Downloads the prebuilt module ZIP,
   `https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/WindowsHardening.zip`.
   `-ModuleZipUri` overrides this direct ZIP URL.
5. Checks that the ZIP is not empty, extracts it to a temporary work folder, requires
   `WindowsHardening/WindowsHardening.psd1` at the archive root, and validates the
   manifest with `Test-ModuleManifest`.
6. Installs only the `WindowsHardening` module under `-Destination` (default
   `%ProgramFiles%\WindowsPowerShell\Modules`). The previously installed module is kept
   during replacement and restored if moving or importing the new module fails.
7. On Windows, runs `Unblock-File` on the installed module files, then imports
   `WindowsHardening.psd1` with `-Force -Global`.

No GitHub API is involved, so there is no rate limit.

`WindowsHardening.zip` is committed at the repository root and is rebuilt and
recommitted by hand whenever the module changes. This repository and
`BYU-CCDC/public-ccdc-resources` are maintained separately, and each repository's
`loader.ps1` loads the module ZIP from its own repository.

### `Import-Module`: `WindowsHardening.psm1`

The root module runs top to bottom, once per import:

1. **Paths.** It sets `$script:DataPath` (the `Data/` folder next to the module) and
   `$script:DefaultLogPath` (`C:\Windows\Logs\Hardening`).
2. **Run state.** It defines the per-run state constructors
   (`New-HardeningContext`, `New-HardeningRunState`, `Resolve-HardeningState`)
   and the import-time OS cache `$script:ImportOsInfo`. No run state is created
   at import; callers create one per run. See the next section.
3. **Dot-sourcing.** It dot-sources every `Public/**/*.ps1`, sorted by full path, then
   every `Dev/*.ps1`. Functions defined this way live in module scope, so they can call
   each other in any order. **Top-level code in a file also runs at this point.** A few
   files use that to define module constants: `Log.ps1` defines
   `$script:TrackedOperations`, and `Initialize-Context.ps1` defines
   `$script:CcdcRepoUrl`, `$script:RequiredFiles` and `$script:FallbackPorts`. Keep
   top-level code to constants. Don't call functions there, because the file defining
   them may not have been sourced yet.
4. **OS detection.** It calls `Get-OperatingSystemInfo` once, which caches the result in
   `$script:ImportOsInfo`. Each new run state copies that record into its own
   `Context.OS`, so the CIM/WMI queries run once per import, not once per step. If
   detection throws, the module still imports, with a warning.

Logging and the data files are **not** set up at import. That happens on first use (see
[Initialization](#initialization)), so importing the module has no side effects on the
machine.

### Exports

The manifest's `FunctionsToExport` is an explicit list. Everything is dot-sourced, but
only listed functions are visible outside the module. That means:

- **A new public function must be added to `FunctionsToExport`**, or users can't call
  it. The module still imports without it, so nothing warns you.
- Internal helpers are simply left off the list: `Write-Log`,
  `Get-FirewallPortDescription`, `Set-FirewallAllowRule`. Module functions can still
  call them.
- Removing a function file without removing its manifest entry causes no error on
  import either. Check with the script in [Testing](#testing).
- A dispatcher can keep its helpers private: only `Install-AppControl` is in
  `FunctionsToExport`; `Install-WdacAppControl` and `Install-AppLockerAppControl`
  live in `Dev/Install-AppControl.ps1` and are not exported. `Install-AppControl`
  only detects which path applies and dispatches to one of them - never both in
  one run.

---

## Shared state and the hardening context
Each run gets its own state object, `$State`, created by `New-HardeningRunState`
and resolved by `Resolve-HardeningState` (which returns a state passed in, or a
fresh one if none was given). Functions take the run state as a `-State`
parameter and pass it down to the functions they call. Nothing uses globals
except the `$global:Error` bookkeeping described in the pitfalls section. The
only module-scoped values are import-time or constant: `$script:DataPath`,
`$script:DefaultLogPath`, `$script:ImportOsInfo` (the OS record detected at
import), and `$script:TrackedOperations` (defined by `Log.ps1`).

`$State` carries the per-run context and the run's results:

| Field | Set by | Holds |
|---|---|---|
| `$State.Context.OS` | `Get-OperatingSystemInfo` at import (copied in) | OS object (below); `$null` if detection failed |
| `$State.Context.LogPath` | `Start-HardeningLog` | Log directory; also where the `fwback_<timestamp>.wfw` firewall backups and Zulu output go |
| `$State.Context.CurrentUser` | `Initialize-System` | `DOMAIN\user` running the module |
| `$State.Context.Ports` | `Initialize-Context` | Parsed `ports.json`, or `$script:FallbackPorts` |
| `$State.Context.Initialized` | `Initialize-System` | Whether setup has run for this `$State` |
| `$State.DataPath` | `.psm1` | Path to `Data/` |
| `$State.LogFile` | `Start-HardeningLog` | Current log file; `$null` means logging is off (Write-Log does nothing) |
| `$State.Log` | `Set-OperationStatus` | Map of operation name to status text, shown by `Show-OperationSummary` |
| `$State.OperationResults` | `Invoke-HardeningOperation` | `Total` / `Successful` / `Failed` / `Skipped` counters and `Warnings` |
| `$State.Results` / `$State.LogEvents` | Steps / logging | Thread-safe queues holding operation results and log events for this run |
| `$State.SyncRoot` | `New-HardeningRunState` | Lock object that serializes summary updates and log-file writes for this run |
| `$State.RunId` / `$State.StartedAt` | `New-HardeningRunState` | Unique id and start time for this run |

The OS object's properties are `Caption`, `Version`, `BuildNumber`, `OSVersion` (for
example `Windows Server 2022`), `OSFamily` (for example `Server2022` or `Client10`,
which is what `-OSCompatibility` matches against), `Edition`, `IsServer`, `IsServerCore`,
`ProductType`, `IsDomainController`, `IsDomainJoined`, `Domain` and `Workgroup`.

**Always read DC status from `$State.Context.OS.IsDomainController`** (or
`(Get-OperatingSystemInfo -State $State).IsDomainController`, which returns the
cached object). Don't call `Test-IsDomainController` directly; it's the raw probe
that detection uses.

Inspect a specific run directly through `$State.Context`; step labels are stored
on `$State.NextStepLabel` and consumed by the next operation in that run.

### Run state and concurrency prep

The `-State` threading is prep for concurrency, and nothing runs in parallel
yet — no `Start-Job`, no `ForEach-Object -Parallel`, no runspaces. The idea is
that if steps ever run in parallel, they will share one per-run `$State`
instead of module-scoped variables. Until then the threading is prep only.

It already pays off sequentially, because `$State` is also a cache.
`Initialize-System` runs once per `$State` (guarded by
`$State.Context.Initialized`), the ports database is read and parsed once into
`$State.Context.Ports`, the current user is resolved once into
`$State.Context.CurrentUser`, and the log path is resolved once into
`$State.Context.LogPath`. Functions read those from `$State` instead of
re-deriving them on every call, so a run does less redundant work (fewer
repeated CIM/WMI queries and file reads) and feels faster. The steps still run
one after another.

## Initialization

`Initialize-System` is the module's single setup path. It is idempotent: after the first
run it returns immediately unless `-Force` is given.

```
Initialize-System [-Force] [-LogPath <dir>]
  1. `$State.Context.Initialized = $true`          (set first: see "recursion" below)
  2. OS = Get-OperatingSystemInfo (returns the cached object from import)
  3. CurrentUser                  set here so the log header can include it
  4. Start-HardeningLog           new Hardening_<timestamp>.log; resets counters and $State.Log
  5. Reset-OperationStatus        pre-fills every $script:TrackedOperations name as "Not executed"
  6. Initialize-Context           an operation of its own, "Initialize Context":
                                    - downloads any missing Data/ file from $script:CcdcRepoUrl
                                    - loads ports.json (or the fallback table)
```

Who calls it:

- **`Invoke-HardeningOperation` calls it at the start of every step.** That is why any
  step works when called on its own in a fresh session.
- **`Invoke-WindowsHardening` calls `Initialize-System -Force -LogPath $LogPath`**, so
  every full run gets its own log file and fresh counters.
- **Menu option `A`** calls `Initialize-System -Force`.
- **The folder browser and `Show-Users`** call it directly, because they need `ports.json`
  (or the log) before any step runs.

Things to know:

- **Recursion.** `Initialize-Context` runs inside `Invoke-HardeningOperation`, which
  calls `Initialize-System`. The `Initialized` flag is set *before* that happens, so the
  inner call returns immediately. Don't move that line.
- **`-Force` does not re-detect the OS.** `Get-OperatingSystemInfo` returns the cached
  result. Re-import the module (`Import-Module ... -Force`) to re-detect.
- **"Initialize Context" counts as an operation**, so a clean full run reports one more
  operation than the number of hardening steps.
- **Output before initialization doesn't reach the new log.** `Write-Status` calls made
  before `Initialize-System` go to the screen only, or to the *previous* log file if one
  was open. This includes the parameter echo at the top of `Invoke-WindowsHardening`.

---

## Invoke-HardeningOperation: the step runner

Every function that changes the system wraps its body in `Invoke-HardeningOperation`:

```powershell
# Simplified from Users/Protect-Mimikatz.ps1
function Protect-Mimikatz {
    [CmdletBinding()]
    param()

    $compatible = @("Client10", "Client11", "Server2016", "Server2019", "Server2022", "Server2025")

    Invoke-HardeningOperation -OperationName "Disable WDigest" -OSCompatibility $compatible `
        -ProgressMessage "Disabling WDigest credential storage" -ScriptBlock {
        Set-RegistryValue -Path "HKLM:\...\WDigest" -Name "UseLogonCredential" -Value 0 `
            -PropertyType DWord -CreatePathIfMissing
    }
}
```

What it does, in order:

1. Takes `$State.NextStepLabel` (if an orchestrator set one) and clears it.
2. Calls `Initialize-System`, which does nothing after the first time.
3. Increments `OperationResults.Total`.
4. If `-OSCompatibility` is given and `OS.OSFamily` isn't in the list, it logs a skip,
   increments `Skipped`, records "Skipped - OS incompatible" and returns without running
   the script block.
5. Prints the header (`[Users 1/6] Change Administrator Password` or `[EXECUTING] ...`) and runs the
   script block.
6. If the block finishes, it prints `<name> completed successfully`, increments
   `Successful`, and sets the status to "Executed successfully".
7. If the block throws a `System.OperationCanceledException`, it counts a **skip**, not
   a failure, and records "Skipped - <message>". Throw this when the user backs out,
   for example by pressing Q at a prompt:
   `throw [System.OperationCanceledException]::new("Cancelled by user")`.
8. If the block throws anything else, it prints the error, exception type and inner
   exception, increments `Failed`, and records "Failed with error: ...". **It does not
   rethrow.** That is what lets one failed step leave the rest of the run going.

Rules for the script block:

- **Throw to fail; throw `OperationCanceledException` to skip.** A step that hits a
  problem it can't work around should `throw`. A
  problem that is only worth mentioning should be a `Write-Status -Level Warning`; the
  step still counts as successful.
- **Non-terminating errors don't fail a step.** Most cmdlets report problems as
  non-terminating errors, which never reach the runner's `catch`. Add
  `-ErrorAction Stop` to any call whose failure should fail the step.
- **Scope.** The block runs in a child scope of the function that defined it, so it can
  *read* that function's parameters (`$Ports`, `$Protocol`, ...). An *assignment* such
  as `$Protocol = 'TCP'` creates a new local variable inside the block. That's fine for
  defaults, but the outer variable doesn't change.
- **`return` exits the block early** and still counts as a success.
- **The operation name is the status key.** For a step to show as "Not executed" in the
  summary when it doesn't run, add its `-OperationName` to `$script:TrackedOperations`
  in `Messages/Log.ps1`. Names must match exactly.
- A function can record extra status lines itself with
  `Set-OperationStatus "<key>" "<text>"`. `Set-ZuluPassword` does this for
  "Add Competition Users" and "Change Passwords".

Don't wrap orchestrators or the menu in `Invoke-HardeningOperation`. They aren't
operations; they call operations.

---

## Orchestrators

There are two levels. The tree below is the current shape; the legacy 13-step sequence no longer
exists in `Invoke-WindowsHardening` (ZeroLogon, RDP-user removal, protocol hardening and the execution
policy are not called by the local path; see `StepDisposition.psd1`):

```
Invoke-WindowsHardening                 role dispatcher only (Resolve-HardeningRole); one shared $State
├── Invoke-DomainHardening              domain controller: GPO import and linking
└── Invoke-LocalHardening               everything else; refuses domain controllers
    ├── Start-HardeningRun              shared root: state, log, banner, prerequisites (once)
    ├── Select-LocalSection → Test-LocalHostPreflight → Install-LGPO   read-only resolution
    ├── New-LocalHardeningBackup        one-shot capture, outside Invoke-HardeningOperation
    ├── Set-AdministratorPassword / Remove-AdminUsers / Set-ZuluPassword / VSS   shared steps
    ├── Set-FirewallConfiguration -PreserveSsh -BackupPath   SSH 22 + management-port allows
    ├── Import-LocalPolicy              one bulk LGPO import per channel
    ├── Test-LocalHardening             read-only readback (Get-LocalEntryReadback)
    ├── Install-Splunk, Create-CCDCUsers
    └── Complete-HardeningRun           the single summary
```

### Local path development notes

- Catalog data (`Data/LocalCatalog`) is the policy source of truth; `Private/LocalCatalog` renders it and `Private/LocalHardening` selects,
  backs up, imports, reads back and restores it. `/home/Public/build-tools/Build-LocalPolicyBundle.ps1` (`-OutputPath`, `-Check`) builds the generated bundle that
  `Invoke-LocalHardening` imports by default (`-RenderFromCatalog` renders on the host instead). The catalog loop owns content; the machinery never curates it.
- There is no full-run Restore and no journal. `Restore-LocalHardeningSection` is the only revert command; do not add ownership tracking.
- Tests are standalone suites run with `tests/Run-StandaloneSuites.ps1 -Suite <Name>`; `ModuleSurface` checks exports, help and parameter
  consistency. Mocked LGPO is not proof of a real import; native PS 5.1 evidence goes through `tests/Invoke-LabSuites.sh`.

### Local section restore

`Restore-LocalHardeningSection -BackupPath <LocalHardening_timestamp folder> -Section <Id>[,<Id>] [-LgpoPath <path>] [-WhatIf]` copies
explicitly named sections back from a `New-LocalHardeningBackup` folder. It reads the captured section locators and prior state, not
the current catalog. `-WhatIf` lists every value, stored policy record, template target, policy refresh and firewall import and changes
nothing. The capture is validated before any change; a bad or incomplete capture fails loudly. LGPO is never downloaded here.

`Invoke-LocalHardening` writes one `LocalHardening_<timestamp>` folder per run under `-BackupPath` (default `LocalBackup` in the
hardening log folder), before anything mutates and outside the error-swallowing step wrapper, so a capture failure stops the run:

| File | Content |
|---|---|
| `LGPO/` | `LGPO /b` backup (source of stored `Registry.pol` records) |
| `Registry.pol.snapshot` | copy of the machine `Registry.pol` |
| `RegistryState.json` | per-section live values (type, data or explicit absent) and stored records |
| `SectionArtifacts.json` | section index: which files belong to which section |
| `security.inf`, `audit.csv`, `firewall.wfw` | secedit export, auditpol backup, firewall export, only when a captured section uses them |

Limits:

- **Scoped.** Only the named section's own captured values and records change; a key shared with another section keeps that
  section's values. Security settings are restored with a minimal generated template through LGPO `/s`.
- **Live and stored state are independent.** Policy state is applied first, then computer policy is refreshed, then live values are
  restored. Restored live values are not pinned: a later `gpupdate` or background refresh re-applies whatever stored policy exists then.
  Both sources are verified separately; a mismatch or unavailable readback is reported as a failure.
- **Whole-firewall breadth.** A firewall section imports `firewall.wfw`, replacing the entire firewall policy, and is refused unless
  SSH TCP 22 can be preserved and verified (management ports 3389, 5985 and 5986 are not the guarantee; SSH is).
- **Not a journal.** There is no full-run Restore, ownership tracking or detection of later edits. Shared-step effects (account
  passwords and accounts, admin-group cleanup, VSS snapshots, Splunk, an LGPO acquired during the run) are not undone. Some settings
  need a service restart or reboot to take effect in either direction. Without a section restore, revert by hand (registry value,
  matching LGPO `/t` record with `DELETE`, `netsh advfirewall import` of `firewall.wfw`), or use a VM snapshot or re-image.

### Local policy bundle

`/home/Public/build-tools/Build-LocalPolicyBundle.ps1` renders the catalog at build time into `LocalPolicy.zip` with the module
serializers (`ConvertTo-LgpoRegistryText`, `ConvertTo-LgpoSecurityTemplateText`). The zip is generated, never hand-edited, and
rebuilt and committed manually like `GPO-Core.zip`; `-Check <zip>` verifies a bundle and writes nothing. Output is deterministic
(canonical JSON, ordinal ordering, no timestamps, fixed 1980 zip times).

| File | Content |
|---|---|
| `manifest.json` | section IDs, gates, entry IDs and per-OS applicability, catalog SHA-256, SHA-256 and length of every file, `excludes` (LGPO binaries), `held` (AuditPolicy, ASR) |
| `README.md` | section index, apply semantics, "no automatic Restore" |
| `sections/<Id>/SECTION.md` | per-section documentation in the domain GPO documentation shape |
| `sections/<Id>/registry.txt` | LGPO `/t` text for that section (import source) |
| `sections/<Id>/security.inf` | LGPO `/s` template for that section (import source; UTF-16LE with BOM) |

Before startup, LGPO acquisition, backup or any change, `Assert-LocalBundleCurrent` compares the bundle with catalog-derived output and
rejects it as **altered** (a file differs from its manifest hash, an extra or missing file, a binary) or **stale** (catalog changed
since the build). It deliberately re-renders the whole catalog rather than trusting the manifest `catalogSha256`, so a bundle built by
older serializer code is also rejected. The verified bundle is then the import source: `Import-LocalPolicy -Bundle` concatenates the
selected sections' `registry.txt` blocks and merges their `security.inf` files into one template, keeping only rows that match a
selected entry (OS support and `-SkipChannel` can drop entries), with one LGPO call per channel and one `gpupdate /target:computer`.
Fixture sections (`Machinery*Stub`) are applied only with `-AllowFixtureSections`. The serializers stay in the module for the builder
and for `-RenderFromCatalog`.

### Artifact resolver and offline fallback (`Private/ArtifactResolver.ps1`)

`Resolve-CcdcArtifact -Name <file> -DestinationPath <path> [-Uri <url>] [-RelativePath ...] [-LocalRoot ...] [-OfflineOnly] [-StaleAfterDays 14] [-State]` is the only
place that downloads GPO/bundle/loader artifacts. Callers: `Get-CcdcGpoArchive` (GPO-Core/GPO-Additional/draft zips; `Invoke-DomainHardening` sets
`$script:CcdcGpoRunState` so warnings reach the run log), `Invoke-LocalHardening` (default / `-DownloadBundle` / `-BundleUri`: `LocalPolicy.zip`, verified afterwards by `Assert-LocalBundleCurrent` and then imported by `Import-LocalPolicy -Bundle`),
and `loader.ps1` (`WindowsHardening.zip` and `LocalPolicy.zip`; dot-sources the file from the repo copy it runs from; piped-from-web runs have no fallback and say so). Do not add download logic elsewhere.

- Flow: URL via `Invoke-WebRequest` (empty file = failure) -> on failure `Write-Status -Level Warning` (console and log) naming artifact, URL and error -> search local roots
  (`Get-CcdcLocalRepoRoot`: caller roots, `CCDC_REPO_ROOT`, repo beside the module, cwd, user Desktop/Downloads/Documents/profile, `%SystemDrive%` repo folders, `%TEMP%`; each root plus up to two nested repo-named folders) for each `-RelativePath` (default: `<Name>` at the repo root) -> copy the first non-empty match to `-DestinationPath`.
- Result object: `Source` (`Url`|`Local`), `Origin`, `Sha256`, `LastWriteTimeUtc`, `AgeDays`, `Stale`. Local use is always a warning with path, hash and age; older than `-StaleAfterDays` adds a `STALE LOCAL COPY` warning.
  Currency of the content is still the caller's job (the bundle check and the draft-backup name checks run on the resolved file).
- No candidate throws one message (artifact, URL failure, "no local repository copy was found", remedy). Keep the file free of module-only dependencies; message output falls back to `Write-Host` when `Write-Status` is absent.
- Never hand-edit the generated zips to make a fallback work; rebuild them with the existing tools. Suite: `tests/ArtifactFallback.Tests.ps1` (mocked `Invoke-WebRequest`, URL OK / fail + local / fail + absent / stale / loose-path layouts).

### Section orchestrators (`Invoke-<Section>Hardening`)

They all follow one pattern:

```powershell
Write-Banner "Service Hardening"                      # Box banner: screen + log section marker

if (-not $SkipEternalBlueMitigation) {
    $State.NextStepLabel = 'Services 1/2'            # consumed by the next Invoke-HardeningOperation
    Mitigate-EternalBlue
} else {
    Write-Host ""
    Write-Status -Level Skip -Tag 'Services 1/2' "SKIPPED - EternalBlue mitigation (-SkipEternalBlueMitigation)" `
        -LogMessage "Invoke-ServiceHardening: EternalBlue mitigation skipped"
}
# ... next step ...

Write-Host ""
Write-Status -Tag Services "Done." -LogMessage "Invoke-ServiceHardening completed"
```

- Each step gets a `-Skip<Step>` switch, so callers can leave one out.
- **`$State.NextStepLabel` is one-shot.** It is read and cleared by the next
  `Invoke-HardeningOperation`, so set it right before the call. If the called function
  can return *before* reaching `Invoke-HardeningOperation` (for example by validating
  parameters first and throwing), the label stays set and ends up on whatever operation
  runs next.
- **Order matters, and each file's help text says why.** The full orchestrator calls
  leaf functions directly so it can interleave user, network, and service work. It changes
  the Administrator password first, rotates existing-user passwords, then configures the
  firewall and SMB hardening before the RDP choice. The section orchestrators remain public entry points for
  running an entire category independently.

### `Invoke-WindowsHardening`

1. Parses `-FirewallPorts` / `-AdditionalPorts` with `ConvertTo-PortList`, so bad input
   fails before anything changes.
2. Runs `Initialize-System -Force -LogPath $LogPath`, which starts a new log and resets
   the counters.
3. Shows the OS and AD status, then runs `Test-Prerequisites`, which throws if the
   session isn't elevated.
4. Runs the ordered leaf-function sequence shown above. The WinRM question comes before
   firewall configuration so the TCP 5985/5986 allow rules match the service choice.
   SMB hardening is step 6, and the RDP question follows it. Yes keeps each service enabled;
   No disables it. `-NoPrompt` makes firewall configuration use supplied/default ports and
   disables WinRM and RDP unless `-SkipWinRM`/`-PreserveManagementPort` or `-SkipRDP` is given;
   required password and Splunk prompts still occur unless their values or skip switches are supplied.
5. Shows the summary with `Show-OperationSummary`, appends this run's new
   `$global:Error` entries to `Desktop\hard.txt`, and prints the overall result.

`Set-RestrictedExecutionPolicy` sets the **LocalMachine** policy. The current session
keeps its Process-scope `Bypass`, so it runs last, and later sessions get `Restricted`.

**Prompts in a full run.** The Administrator password is prompted first unless a
`-SaltPhrase` is supplied. Zulu then prompts for its seed if needed; Splunk prompts for its
IP unless `-SplunkIP` or `-SkipSplunk` is supplied. Firewall setup asks for extra ports
unless `-NoPrompt`; the WinRM choice precedes firewall configuration unless `-DisableWinRM`,
`-SkipWinRM`, or `-PreserveManagementPort` was passed. The RDP choice follows SMB hardening
unless `-DisableRDP` or `-SkipRDP` was passed. In a session that cannot prompt, both services
are disabled and firewall uses its defaults.
Anything new that prompts needs a parameter that bypasses it.

---

## The menu

`Invoke-HardeningMenu` presents four options in `$menuOptions`: `1` (harden everything),
`A` (re-run setup), `B` (browse folders and run a function), and `0` (print the execution
summary). `Invoke-MenuAction` switches on those four keys plus `Default`. Before the switch,
it prints a header from the selected `$menuOptions` label and writes it to the log; don't add
headers inside the cases. The loop uses `Read-Choice -Multiple` for interactive selection.
`-Force -Selection <key>` runs one of the four actions and returns, for scripting.
- Menu parameters (`-FirewallPorts`, `-SaltPhrase`, ...) are passed down to the options
  that take them.

Menu errors are reported as `Menu option <key> failed: <message>`, on screen and in
the log.

To add an option, add an entry to `$menuOptions` and a case to `Invoke-MenuAction`, then
update the help text and the README's `Invoke-HardeningMenu` section.

## Installer guidance

Prefer winget when it is available and reliable. Edge can use `Microsoft.Edge` on Windows
10 version 1809 or later, Windows 11, and Windows Server 2025 Desktop Experience. Always
provide a manual-download fallback with a direct MSI or ZIP URL; use `-InstallerPath` or
`-InstallerUrl` overrides where the installer function supports them. This fallback covers
machines where winget is absent, offline, or fails. Keep manual downloads for HardeningKitty,
Fibratus, and NXLog. Do not require winget on Windows Server 2016, 2019, or 2022, or on
Server Core, where it is unavailable, unsupported, or cannot run.

---


## Output helpers

**Rule: report what happened with `Write-Status`, and mark sections with `Write-Banner`.**
Don't pair `Write-Host` with a separate log call. Plain `Write-Host` is fine for text that
belongs only on screen, such as prompt help, menus and summary tables.

**Never send secrets through `Write-Status` or `Write-Banner`:** both write to the log
file. Zulu's `-GenerateOnly` prints generated passwords with `Write-Host` on purpose.

`Enable-AdvancedAuditing` still uses `Write-Host` for status; convert it when you touch it.

### `Write-Status` (`Messages/Write-Status.ps1`)

```powershell
Write-Status [-Message] <string> [-Level Info|Success|Warning|Error|Skip] [-Tag <string>]
             [-LogOnly] [-NoLog] [-LogMessage <string>]
```

- **Screen output** is `  [LEVEL] message`, colored by level: Info is white, Success
  green, Warning yellow, Error red, Skip dark gray. **Log output** is
  `[time] [LEVEL] message`.
- **`-Tag`** replaces the level on screen with a subsystem name (`[WinRM]`, `[RDP]`,
  `[Users 1/6]`). The log line gets `[Tag]` in front of the message.
- **`-LogOnly`** writes details not worth showing on screen. **`-NoLog`** writes to the
  screen only.
- **`-LogMessage`** logs different text from what the screen shows, usually more detail
  or a stable phrase that's easy to grep for.

```powershell
Write-Status -Level Success -Tag RDP "TermService stopped"
Write-Status -Level Warning "Could not remove $name" -LogMessage "Could not remove $name from ${group}: $msg"
Write-Status -LogOnly "Loaded ports configuration from ports.json"
```

### `Write-Banner` (`Messages/Write-Banner.ps1`)

```powershell
Write-Banner [-Title] <string> [-Body <string[]>] [-Style Box|Inline] [-Color <ConsoleColor>]
             [-Width <int>] [-Log]
```

- **`Box`** (the default) is for sections. It draws a 40-character `=` border with the
  title in green and any `-Body` lines in white, and always writes
  `===== Title =====` to the log as a section marker.
- **`Inline`** prints `=== Title ===` in cyan, for sub-sections, lists and menus. It only
  writes to the log with `-Log`, since most inline banners are just display grouping.

### `Write-Log` (`Messages/Log.ps1`, internal)

`Write-Log` appends one timestamped line to `$script:LogFile`, and does nothing if there
is no log file. It isn't exported. Call `Write-Status -LogOnly` instead. Only
`Write-Status`, `Write-Banner` and `Log.ps1` itself call it.

### Summary and status

- **`Set-OperationStatus <key> <text>`** records a line for the summary.
  `Invoke-HardeningOperation` does this automatically.
- **`Reset-OperationStatus`** marks every tracked operation "Not executed".
- **`Show-OperationSummary`** prints the OS, each operation's status, the counters,
  skipped operations with reasons, and warnings. Menu option `0` calls it. Status
  colors come from the text: a status starting with "Failed" is red, one starting with
  "Skipped" is yellow, and "successfully" is green. Start failure and skip statuses
  with those words.

---

## Prompt helpers

**Every prompt needs a parameter that bypasses it.** There is no `Read-Host` over WinRM,
and the full run must be able to go without any prompts. For example, `-SaltPhrase`
bypasses Zulu's prompt, `-SplunkIP` / `-SkipSplunk` the Splunk IP, and `-FirewallPorts`
/ `-NonInteractive` the port picker.

### `Read-Choice` (`Messages/Read-Choice.ps1`)

This is the general-purpose picker used by the menu, the port prompts, the protocol
prompt and the Splunk version prompt.

```powershell
Read-Choice -Prompt <string> [-Options <object[]>] [-Title <string>] [-Multiple]
            [-AllowCustom] [-ValidateCustom <scriptblock>] [-Default <string[]>]
            [-AllowEmpty] [-AllowQuit] [-QuitLabel <string>]
```

- **Options** are plain strings (keyed `1`, `2`, ...) or hashtables with `Key`, `Label`,
  and optionally `Value` (what gets returned; defaults to `Key`), `Section` (a header,
  printed whenever it changes) and `Hidden` (`$true`: not listed, but its key can still
  be typed). Keys are case-insensitive.
- **`-Multiple`** accepts several keys separated by commas or spaces, and numeric ranges
  like `5-8`. A range selects the options (hidden ones included) whose keys fall inside
  it; it doesn't pass the range through as a value.
- **`-Hint`** replaces the generated input hint shown under the list.
- **`-AllowCustom`** accepts values that aren't listed. Each goes through
  `-ValidateCustom`, which returns a normalized value or throws to reject the input.
- **`-Default`** lists the keys selected when the user presses Enter; they're marked `*`
  in the list.
- **`-AllowEmpty`** (with `-Multiple`) makes Enter return an empty array.
- **`-AllowQuit`** adds `Q`, which returns `$null`.
- Invalid input is explained and the prompt repeats. Nothing is returned until the input
  is valid.
- **Return value.** One value normally. With `-Multiple`, an array wrapped with the
  comma operator (`return ,$unique`), in the order typed, with duplicates removed.
  **Assign the result directly:** `$ports = Read-Choice ...`. Don't write
  `@(Read-Choice ...)`, which nests the array inside another one.

```powershell
$ports = Read-Choice -Title "Ports to open" -Prompt "Ports" -Options @(Get-FirewallPortOptions) `
    -Multiple -AllowCustom -AllowQuit `
    -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
if ($null -eq $ports) { return }   # Q
```

### `Read-YesNo`, `Read-HostAddress` and `Read-SecretInput` (`Messages/Prompts.ps1`)

- **`Read-YesNo -Message "Continue? (y/n) "`** loops until the answer is `y` or `n` and
  returns it. `-Force` returns `'y'` without asking.
- **`Read-HostAddress -Prompt "Splunk server IP"`** asks until the answer is an IPv4
  address, an IPv6 address or a host name (checked with `Test-HostAddress`). It is built
  on `Read-Choice -AllowCustom`.
- **`Read-SecretInput "Enter seed phrase: "`** reads masked input and returns plain text.
  It's used for the Zulu seed and account passwords.

---

## Other helpers

| Helper | File | Use it for |
|---|---|---|
| `ConvertTo-PortList -Ports <string[]>` | `Helpers/` | Parsing port input (`"80, 443"`, `@("80","443")`, `80,443`) into validated ints; throws on bad input. Returns `,$result`, so assign it directly |
| `Set-RegistryValue -Path -Name -Value -PropertyType [-CreatePathIfMissing]` | `Helpers/` | Registry writes: creates or updates the value and reports it with `Write-Status`. Without `-CreatePathIfMissing`, a missing key is a skip; a write failure throws |
| `Get-FileFromUrl -Url -OutputPath` | `Helpers/` | Downloads over TLS 1.2 with the progress bar hidden; returns `$true` / `$false` |
| `New-Password` / `ConvertTo-WordIndex` | `Helpers/` | Zulu's deterministic passwords: MD5 of seed + username, mapped onto `wordlist.txt`. **Don't change the algorithm or the wordlist.** Teammates regenerate the same passwords on other machines |
| `Test-IsAdministrator` | `Helpers/` | Whether the session is elevated |
| `Test-HostAddress -Address` | `Helpers/` | Whether a string is a full IPv4 address, an IPv6 address or a host name. Stricter than `[ipaddress]::TryParse`, which accepts `"10"` |
| `Test-Prerequisites` | `Helpers/` | Pre-flight: admin (throws if not), OS and PowerShell version (warnings) |
| `Get-FirewallPortOptions [-IsDC]` | `Network/` | The suggested scored and AD ports as `Read-Choice` options; `-IsDC` marks the AD ports as defaults |
| `Get-FirewallPortDescription -Port` | `Network/Add-FirewallPort.ps1` | Port name from `ports.json`, with a fallback (internal) |
| `Set-FirewallAllowRule -Port -Protocol` | `Network/Add-FirewallPort.ps1` | Creates or re-enables `Allow <proto> <port>` without duplicating it, and warns about Block rules that would override it (internal). Use it rather than calling `New-NetFirewallRule` directly |
| `Show-Users` | `Helpers/` | Lists enabled and disabled users with their groups (slow on a DC: one query per group per user) |

---

## PowerShell pitfalls that have bitten this code

These have all caused real bugs here.

1. **Array unrolling.** A function that returns an array sends it down the pipeline one
   item at a time; a one-element array arrives as a scalar, an empty one as `$null`.
   `ConvertTo-PortList` and `Read-Choice -Multiple` return `,$array` to prevent that.
   Assign the result directly (`$x = ConvertTo-PortList ...`). To pipe it, add
   parentheses first (`(ConvertTo-PortList ...) | Sort-Object`). Wrapping it in `@()`
   nests it inside another array.
2. **`$null` in arrays.** `@($null).Count` is 1, and `[int]"$null"` is `0`. Filter
   optional parameters before combining them:
   `@($a) + @($b) | Where-Object { $null -ne $_ }`.
3. **Non-terminating errors skip `catch`.** `Get-LocalUser -Name nobody | Set-LocalUser ...`
   writes an error, passes nothing down the pipeline, and throws nothing. The step
   "succeeds" without changing anything. Use `-ErrorAction Stop` on the first command in
   the pipeline, not only the last.
4. **Native commands never throw.** `netsh`, `auditpol`, `reg` and `wusa` report failure
   only through `$LASTEXITCODE` (or, for `Start-Process -PassThru`, `.ExitCode`).
   Wrapping them in `try` does nothing.
5. **`$Error` inside a module is not `$global:Error`.** Errors land in `$global:Error`.
   Code that removes an expected error, or counts a run's errors, uses `$global:Error`
   (see `Set-RestrictedExecutionPolicy` and `Invoke-WindowsHardening`).
6. **`switch` doesn't stop at the first match.** Without `break`, every matching case
   runs. `switch -Wildcard` can therefore return two values, an array.
7. **PowerShell 5.1 only.** No `??`, `?:`, `&&`, `||` or `-Parallel`, and nothing from
   PowerShell 7. See the README's *PS 5.1 Compatibility* section.
8. **Encoding.** PowerShell 5.1 reads a `.ps1` without a byte-order mark as ANSI. Keep
   source files ASCII-only (no curly quotes, em dashes or box-drawing characters), or
   save them as UTF-8 *with* a BOM.
9. **The ActiveDirectory module.** `Get-ADUser -Identity x` throws for a missing user
   even with `-ErrorAction SilentlyContinue`. To test whether a user exists, use
   `Get-ADUser -Filter "SamAccountName -eq 'x'"`.

---

## Testing

There is no general-purpose unit test suite. The audit GPO tooling has a dedicated automated regression runner, described below. What works:

### Local catalog

The source of truth is the section data under `WindowsHardening/Data/LocalCatalog/`. Read the
[generated local catalog](docs/local-catalog/CATALOG.md) and the frozen step disposition data (`StepDisposition.psd1`)
before changing entries.
The accessor `Private/LocalCatalog/Get-LocalCatalog.ps1` is the single copy, is loaded by the module and is not exported.
`CATALOG.md` is generated, never hand-edited. The generated bundle `LocalPolicy.zip` is rebuilt with
`/home/Public/build-tools/Build-LocalPolicyBundle.ps1 -OutputPath ./LocalPolicy.zip` (verify with `-Check`) after any catalog change.

Catalog-data suites run with `tests/Run-CatalogSuites.ps1` (for example `-Suite CatalogDoc`); machinery suites run with
`tests/Run-StandaloneSuites.ps1`. The `tests/` folder is not tracked in this repository. These suites test catalog data, rendering and
restore planning; they do not establish that an LGPO or security-template import works, that settings activate, or that scored
services keep working. Native Windows PowerShell 5.1 lab validation with snapshots remains required.

**Parse check and export check.** This runs on Linux with `pwsh`, too:

```powershell
Get-ChildItem ./WindowsHardening -Recurse -Include *.ps1, *.psm1, *.psd1 | ForEach-Object {
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$errors) | Out-Null
    if ($errors) { "$($_.Name): $($errors[0])" }
}
Import-Module ./WindowsHardening -Force
$m = Get-Module WindowsHardening
(Import-PowerShellDataFile ./WindowsHardening/WindowsHardening.psd1).FunctionsToExport |
    Where-Object { -not (& $m { param($n) Get-Command $n -CommandType Function -ErrorAction Ignore } $_) }
# ^ prints any manifest entry with no matching function
```

**Audit GPO regression runner.** For the domain auditing GPOs, `Tools/AuditGpo/Invoke-AuditRegression.ps1` runs the parse and
export check above plus every `Test-Audit*.ps1` suite, a coverage cross-check of the audit source tuples against the coverage inventory (both kept outside this repository)
and a fault-injection harness (temporary copies only), with per-suite timeouts, timing and pass/fail counts; it exits nonzero on
any failure. Run it before and after any change to the audit payload. `-AllowStaleBackups` tolerates the documented export drift
only and is not closure-grade: strict mode (no switch) is required at closure. The checks are Linux logic checks, not Windows
effective-policy evidence. Windows lab validation documented default-path application and repeat/startup idempotency on both hosts, and refresh-failure gating and full domain/endpoint rollback; those runs recorded some historical harness assertion failures, each with an independent explanation. The owned A-G acceptance run of the maintained harness passed on a lab domain controller and member server running Windows Server 2019 build 17763: A 4/4, B 9/9, C 11/11, D rerun 10/10 and E 16/0, F 4/0, G 13/0 with the real Windows adapter two-transaction cleanup Committed and `FINAL-ARCHIVE-STATUS` `VERDICT=COMMITTED`. Harness defects found on the way (progress-file lock, phase G owner-record gate, aside-path manifest) are fixed with regressions and mutation proofs; phase G is not rerunnable after a successful restore (use `-ResumeRestoreEvidence`, see `Tools/AuditGpo/README.md`). Limitations: Server 2019 rather than 2016, conditional features only where present, Tamper Protection and platform gates. The 57-row disposition table and independent 22-effect `Enable-AdvancedAuditing` crosswalk are kept with the coverage inventory outside this repository.

**Logic tests with stand-ins.** Run code inside the module's scope and replace the
system cmdlets with fake versions, so the logic can run on any machine:

```powershell
& (Get-Module WindowsHardening) {
    $State = New-HardeningRunState
    $State.Context.OS = [pscustomobject]@{ IsDomainController = $true }
    $State.Context.LogPath = $env:TEMP
    function Invoke-HardeningOperation { param($OperationName, $ScriptBlock, $State) & $ScriptBlock }
    function Set-NetFirewallProfile {}; function Get-NetFirewallRule {}; function Disable-NetFirewallRule {}
    function netsh {}                                                  # native commands can be faked too
    function Set-FirewallAllowRule { param($Port, $Protocol) Write-Host "would allow $Protocol $Port" }
    function Read-Host { param($p) '1433 8080' }                       # scripted input
    Set-FirewallConfiguration -NonInteractive -Prompt -State $State
}
```

Functions defined inside `& (Get-Module ...) { }` override the real cmdlets for code
running in the module, because PowerShell prefers functions over cmdlets. Re-import the
module afterwards to get rid of the fakes.

**ASR regression runner.** One command runs every ASR check, each in its own child
process, and exits non-zero if any fail:

```powershell
pwsh -NoProfile -File Tools/AsrGpo/Invoke-AsrRegression.ps1
pwsh -NoProfile -File Tools/AsrGpo/Invoke-AsrRegression.ps1 -CompareTree /home/Public/domain-audit-gpo
```

It runs the parse check, the manifest export check (including the four ASR commands),
`Test-AsrGpoSpec`, `Test-AsrGpoBackups` (`-BackupPath` and `-SelfTest`), every other
`Tools/AsrGpo/Test-*.ps1` (found by glob, so new tests are included), and a cross-check
that the bundled backup, the spec and the requirements GUID list (kept outside this repository) agree.
A last read-only scan reports (never fails on) other GPO backups or spec files, in this
repo or in `-CompareTree`, that set ASR rule values different from the spec. The compare
tree is only read. `-TimeoutSeconds` (default 900) is per check. The children use the
same executable as the caller (`$PSHOME`: `pwsh` on Linux, otherwise `pwsh.exe`, else
`powershell.exe`), so a run launched from Windows PowerShell 5.1 runs its checks under
5.1 too. **Static compatibility check:** `Test-AsrPs51Compat.ps1` scans the ASR files
for PS7-only syntax and parameters, .NET methods, BOM-less non-ASCII bytes, and
includes built-in positive and negative examples. This offline check is separate from
runtime validation. **Runtime result:** on 2026-12-09, the full runner passed all 13
checks under Windows PowerShell 5.1.14393.693 (Desktop) on a Windows Server 2016 lab DC
(build 14393).

The four exported ASR commands and supported public parameters are:

| Command | Parameters |
|---|---|
| `Link-DomainAsrGpo` | `-AsrBackupPath`, `-State`, `-StepLabel`, `-ExclusionPath` |
| `Undo-DomainAsrGpo` | `-BackupPath`, `-State`, common `-WhatIf`/`-Confirm` |
| `Set-DomainAsrRuleMode` | `-Rule`, `-Mode`, `-AuditReviewed`, `-State`, common `-WhatIf`/`-Confirm` |
| `Get-DomainAsrAuditEvent` | `-ComputerName`, `-Since`, `-Summary`, `-State` |

`Invoke-DomainHardening` applies ASR by default after the Defender Baseline at `Domain 8/15`. Use `-SkipAsr`, `-AsrBackupPath`, and `-AsrExclusionPath` as documented in README and GPO-CATALOG. Failed site-link capture is a visible warning and skips ASR so a later rollback will not lack site evidence. The bundled exports are Windows `Backup-GPO` backups authored by `Tools/AsrGpo/New-AsrGpoBackups.ps1` from `AsrGpoSpec.psd1`; their backup-instance IDs are `{195103AF-D709-4DE3-94B2-313F891BC10F}` (`CCDC v1 ASR Rules`) and `{2B73D603-150C-4350-93E3-F00870FFB0AC}` (`CCDC v1 ASR Exchange Webshell`). Their source `GPOGuid` values are `{D9667BD1-5D2F-45C6-A078-07F21AEC414B}` and `{536D4F57-02F4-4380-AD42-D7EC85639F4E}`, respectively. Imported live GPO identities require separate inspection. Maintenance is: on a lab DC run `New-AsrGpoBackups.ps1 -OutputPath <folder>`, then `Test-AsrGpoBackups.ps1 -BackupPath <folder> -ImportTest`; review the generated backup and replace the bundled folder only after validation. No archive/ZIP rebuild is part of this workflow.

The recorded Windows PowerShell 5.1.14393.693 run above is a historical lab result. The current working-tree validation is performed separately on Linux with `/home/muse/bin/pwsh -NoProfile -File Tools/AsrGpo/Invoke-AsrRegression.ps1`; this does not retroactively validate current edits under Windows PowerShell 5.1. The four command signatures above match their function declarations; `Get-Help <command> -Full` can be used on Windows after importing the module to inspect comment-based help.

**The real test** is a snapshot of a Windows VM: one DC and one member or standalone
machine. Take the snapshot first. The loader has no branch option; to test a build, pass
`-ModuleZipUri` a directly downloadable module ZIP with `WindowsHardening/` at its root,
or copy the `WindowsHardening` folder onto the VM and import it from there.

---

## Checklist: adding a new hardening step

1. Create `Public/<Section>/<Verb-Noun>.ps1` with `[CmdletBinding()]` and parameters for
   anything it would otherwise prompt for.
2. Wrap the body in `Invoke-HardeningOperation -OperationName "<Name>"`. Add
   `-OSCompatibility` if the step only applies to some versions. Throw on failure. Use
   `-ErrorAction Stop` where a failure matters.
3. Report with `Write-Status` / `Write-Banner`, not paired `Write-Host` and log calls.
4. Add `"<Name>"` to `$script:TrackedOperations` in `Messages/Log.ps1`.
5. Add the function to `FunctionsToExport` in `WindowsHardening.psd1`.
6. If it belongs in the full run, call it from the section orchestrator: set
   `$State.NextStepLabel`, add a `-Skip<Step>` switch, and renumber the step labels
   (`1/3`, `2/3`, ...).
7. If it belongs in the menu, add a `$menuOptions` entry and an `Invoke-MenuAction` case.
8. Update the README: the function section, the parameter table, and the menu range if
   it changed.
9. Run the parse and export check, then test it on a VM, both as a DC and as a
   non-DC machine.
