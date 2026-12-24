# Developing WindowsHardening

> This is the public export of the build repository's DEVELOPING.md, generated at publish time.

This guide is for people changing the module: how it is laid out and loaded, how the two
hardening paths work, which helpers to use, and what to do before adding code. For how to
*run* the module, see [README.md](README.md).

## Contents

- [Design rule: policy first, scripts last](#design-rule-policy-first-scripts-last)
- [Folder structure](#folder-structure)
- [How the module loads](#how-the-module-loads)
- [Shared state and the hardening context](#shared-state-and-the-hardening-context)
- [Initialization](#initialization)
- [Invoke-HardeningOperation: the step runner](#invoke-hardeningoperation-the-step-runner)
- [Orchestrators](#orchestrators)
- [The local path: catalog, LGPO, restore](#the-local-path-catalog-lgpo-restore)
- [The domain path: GPO backups and one linker](#the-domain-path-gpo-backups-and-one-linker)
- [Downloads and offline fallback](#downloads-and-offline-fallback)
- [The menu](#the-menu)
- [Output and prompt helpers](#output-and-prompt-helpers)
- [Other helpers](#other-helpers)
- [PowerShell pitfalls that have bitten this code](#powershell-pitfalls-that-have-bitten-this-code)
- [Keeping code lean](#keeping-code-lean)
- [Testing](#testing)
- [Checklist: adding a new hardening step](#checklist-adding-a-new-hardening-step)
- [Download base URL](#download-base-url)

---

## Design rule: policy first, scripts last

Both hardening paths are GPO-first. On a domain controller the product imports GPO backups
and links them. On any other machine it renders a catalog of policy settings and imports
them into the local policy with Microsoft's LGPO tool. Windows applies, refreshes and
reports policy itself; our code only chooses *what* to apply and *where*.

**Decision rule, in order:**

1. **A policy setting.** Registry policy, security template, user right, firewall rule or
   audit setting. On the domain side it is a value in a GPO backup. On the local side it is
   a catalog entry. This is the default for anything Windows can enforce by policy.
2. **A domain GPO authored at run time**, only when the setting depends on the run (a
   computer list, an address) and a backup cannot carry it. Keep the authoring code short
   and put it behind the shared linker.
3. **A script**, only when policy cannot do the job: orchestration and prompts, installs
   (Splunk, Sysinternals, Edge), account and password work, the pre-change safety snapshot,
   and one-off OS actions with no policy equivalent (for example removing the Telnet client).
   Say in the step's help text why policy could not do it.

A script that pushes or exports a setting, then parses the result and reads it back to
prove it worked, is almost always the wrong shape. Windows already applies policy, so
re-implementing "apply, read back, verify, restore" in PowerShell adds code that can be
wrong where the OS is right.

**What we tried and dropped** (do not bring these back without a new decision):

- Script pushes that wrote registry values or services directly for settings a catalog
  entry or a GPO value covers. The catalog and the GPO backups replaced them.
- Startup scripts and exported scripts that redid what a policy value already covers (audit,
  FTP/SSH and NetBIOS scripts). Remote execution against domain members (PowerShell
  remoting for audit GPO deploy and rollback) was removed for the same reason.
- Our own readback and verification layers around policy and firewall changes: per-entry
  readback, preflight probes, lockout proofs, polling loops that wait for policy to settle.
  The import, `gpupdate` or `New-GPO` call fails loudly on its own; a failed step throws and
  the runner records it.
- Backup, journal and ownership machinery. There is one whole-state capture before a
  local run and a per-section restore from it; nothing tracks what changed afterwards.
- One function per GPO to link. Each differed only by name, backup, filter and scope.
  They are now rows in a data table run by one linker (see the domain section). Add a
  special-case function only when a GPO has real logic of its own.
- Cleanup of older module versions, migration code and compatibility wrappers. The
  loader installs a fresh module every run, so there is nothing old to migrate.
- Fallback chains for unsupported OS versions, and hand-written `-Help` text (use
  comment-based help and `Get-Help`).
- Switches and modes with no caller, and sections with nothing to select.

When a task makes you reach for a helper that checks, verifies, restores or falls back,
first ask whether the OS or an existing helper already does that. If not, keep it small
and say why in a comment.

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
    ├── Data/                  FirewallProfiles.psd1, Distribution.psd1, wordlist.txt, LocalCatalog/ (policy sections)
    ├── Private/               Every function that is not exported, mirroring Public/'s section folders (GPO/, Helpers/, Messages/, Network/, Services/, Users/, plus catalog rendering, firewall profiles, downloads)
    ├── Dev/                   Development-only functions and installers
    └── Public/                Only files that define an exported function
        ├── Invoke-WindowsHardening.ps1   Entry point: detects the role, runs the domain or local path
        ├── Invoke-DomainHardening.ps1    Domain controller: GPO import and linking
        ├── Invoke-LocalHardening.ps1     Everything else: local policy catalog, firewall, shared steps
        ├── Invoke-HardeningMenu.ps1      Entry point: pick steps from a menu
        ├── GPO/Domain/  Domain GPO helpers, the shared linker, and the GPO link functions
        ├── GPO/Local/   Local policy: selection, backup, LGPO, import, restore
        ├── Users/       Account and password steps
        ├── Network/     Firewall configuration
        ├── Services/    Defender, AppControl, legacy remote tools
        ├── Backups/     The VSS snapshot step
        ├── TH-IR/       Install-Splunk, Install-SysInternals, Install-Fibratus, Install-NXLog
        ├── Messages/    Output and prompts: Write-Status, Write-Banner, Read-Choice, Log.ps1, ...
        ├── Helpers/     Shared plumbing, one function per file, file named after the function
        └── Inject/      Install-Edge
```

Where to put new code:

| You are adding... | Put it in |
|---|---|
| A policy setting | Data: a local catalog entry, or a value in the domain GPO backup. Not a script |
| A step that changes the system and policy cannot do it | The matching section folder under `Public/` (`Users/`, `Services/`, ...), added to `FunctionsToExport` |
| An internal helper (not exported) | The same section folder under `Private/`: its own file, or a sibling named for the group (`Messages/LogSupport.ps1`) |
| A domain GPO | A row in the GPO link table (see below) |
| Something that prints or prompts | `Messages/` |
| Reusable plumbing with no hardening effect of its own | `Helpers/`, one function per file |
| Something not ready for competition use | `Dev/` |

**Public/ holds only files with an exported function; everything else is in Private/.** A file
may hold more than one function when they belong together, for example `Users/UserManagement.ps1`.
When a Public file needs internal helpers, they go in a sibling file under the same section in
`Private/` (`Users/CompetitionWordlist.ps1`, `Network/FirewallPolicy.ps1`).

---

## How the module loads

### From the web: `loader.ps1`

Run in an elevated Windows PowerShell 5.1 session (it installs for all users):

```powershell
irm https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/loader.ps1 | iex
```

The loader:

1. Requires an elevated session, and stops with an error if it isn't one.
2. Enables TLS 1.2 and turns off the progress bar, which slows 5.1 downloads badly.
3. Sets the execution policy to `Bypass` for the Process scope only. The module is unsigned.
4. Downloads the prebuilt module ZIP, `<base URL>/WindowsHardening.zip` (the loader's
   `$CcdcBaseUrl`, see "Download base URL"). `-ModuleZipUri` overrides it.
5. Extracts it with .NET `ZipFile.ExtractToDirectory` into a fresh temporary folder,
   requires `WindowsHardening/WindowsHardening.psd1` at the archive root, and validates
   the manifest with `Test-ModuleManifest`.
6. Installs only the `WindowsHardening` module under `-Destination` (default
   `%ProgramFiles%\WindowsPowerShell\Modules`). The previous copy is kept during the
   replacement and restored if the move or import fails.
7. Runs `Unblock-File` on the installed files and imports the manifest with `-Force -Global`.

The module therefore always runs from a freshly installed copy: no code upgrades,
migrates or cleans up older installs.

`WindowsHardening.zip` is committed at the repository root and rebuilt by hand whenever
the module changes. This repository and `BYU-CCDC/public-ccdc-resources` are maintained
separately; each repository's `loader.ps1` loads the module ZIP from its own repository.

### `Import-Module`: `WindowsHardening.psm1`

The root module runs top to bottom, once per import:

1. **Paths.** It sets `$script:DataPath` (the `Data/` folder) and `$script:DefaultLogPath`
   (`C:\Windows\Logs\Hardening`).
2. **Run state.** It defines the per-run state constructors (`New-HardeningContext`,
   `New-HardeningRunState`, `Resolve-HardeningState`) and the import-time OS cache
   `$script:ImportOsInfo`. No run state is created at import; callers create one per run.
3. **Dot-sourcing.** It dot-sources every `Private/**/*.ps1`, then every `Public/**/*.ps1` (each
   sorted by full path), then every `Dev/*.ps1`. Functions defined this way live in module scope.
   **Top-level code in a file also runs at this point**, so keep it to constants. Don't call
   functions there: the file defining them may not have been sourced yet.
4. **OS detection.** It calls `Get-OperatingSystemInfo` once and caches the result. Each new
   run state copies it into `Context.OS`. If detection throws, the module still imports,
   with a warning.

Logging and data files are **not** set up at import. That happens on first use (see
[Initialization](#initialization)), so importing has no side effects on the machine.

### Exports

The manifest's `FunctionsToExport` is an explicit list. Everything is dot-sourced, but only
listed functions are visible outside the module:

- **A new public function must be added to `FunctionsToExport`**, or users can't call it.
  The module still imports without it, so nothing warns you.
- Internal helpers are left off the list; module functions can still call them.
- Removing a function file without removing its manifest entry also causes no error on
  import. Check with the script in [Testing](#testing).
- A dispatcher can keep its helpers private: only `Install-AppControl` is exported;
  the WDAC and AppLocker functions behind it (`Private/Services/AppControlPolicies.ps1`) are not. It detects which path applies and
  runs one of them, never both.

---

## Shared state and the hardening context

Each run gets its own state object, `$State`, created by `New-HardeningRunState` and
resolved by `Resolve-HardeningState` (returns the state passed in, or a fresh one).
Functions take it as `-State` and pass it down. Nothing uses globals except the
`$global:Error` bookkeeping described in the pitfalls section. The only module-scoped values
are import-time constants: `$script:DataPath`, `$script:DefaultLogPath`,
`$script:ImportOsInfo`, and `$script:TrackedOperations` (defined by `Public/Messages/Log.ps1`).

| Field | Set by | Holds |
|---|---|---|
| `$State.Context.OS` | `Get-OperatingSystemInfo` at import (copied in) | OS object (below); `$null` if detection failed |
| `$State.Context.LogPath` | `Start-HardeningLog` | Log directory; also where the local firewall backup and Zulu output go |
| `$State.Context.CurrentUser` | `Initialize-System` | `DOMAIN\user` running the module |
| `$State.Context.Initialized` | `Initialize-System` | Whether setup has run for this `$State` |
| `$State.DataPath` | `.psm1` | Path to `Data/` |
| `$State.LogFile` | `Start-HardeningLog` | Current log file; `$null` means logging is off |
| `$State.Log` | `Set-OperationStatus` | Operation name to status text, shown by `Show-OperationSummary` |
| `$State.OperationResults` | `Invoke-HardeningOperation` | `Total` / `Successful` / `Failed` / `Skipped` counters and `Warnings` |
| `$State.RunId` / `$State.StartedAt` | `New-HardeningRunState` | Unique id and start time |
| `$State.NextStepLabel` | Orchestrators | One-shot step label consumed by the next operation |

The OS object's properties are `Caption`, `Version`, `BuildNumber`, `OSVersion` (for
example `Windows Server 2022`), `OSFamily` (for example `Server2022` or `Client10`, which is
what `-OSCompatibility` matches against), `Edition`, `IsServer`, `IsServerCore`,
`ProductType`, `IsDomainController`, `IsDomainJoined`, `Domain` and `Workgroup`.

**Always read DC status from `$State.Context.OS.IsDomainController`.** Don't call
`Test-IsDomainController` directly; it is the raw probe that detection uses.

### Run state and concurrency prep

Nothing runs in parallel (no `Start-Job`, `-Parallel` or runspaces). The `-State` threading is
prep: if steps ever do run in parallel, they share one per-run `$State` rather than
module-scoped variables.

It already pays off sequentially because `$State` is a cache. `Initialize-System` runs once
per `$State` (guarded by `$State.Context.Initialized`), and the current user and log path are
resolved once, so a run makes fewer repeated CIM/WMI queries and file reads.

## Initialization

`Initialize-System` is the single setup path. It is idempotent: after the first run it
returns immediately unless `-Force` is given.

```
Initialize-System [-Force] [-LogPath <dir>]
  1. $State.Context.Initialized = $true     (set first: see "Recursion" below)
  2. OS = Get-OperatingSystemInfo           (the cached object from import)
  3. CurrentUser                            set here so the log header can include it
  4. Start-HardeningLog                     new Hardening_<timestamp>.log; resets counters and $State.Log
  5. Initialize-Context                     an operation of its own: downloads any missing Data/ file
```

Who calls it: `Invoke-HardeningOperation` at the start of every step (so any step works
alone in a fresh session); `Start-HardeningRun` with `-Force` (every run gets its own log and
fresh counters); and menu option `A`.

- **Recursion.** `Initialize-Context` runs inside `Invoke-HardeningOperation`, which calls
  `Initialize-System`. The `Initialized` flag is set *before* that happens so the inner call
  returns immediately. Don't move that line.
- **`-Force` does not re-detect the OS.** Re-import the module to re-detect.
- **"Initialize Context" counts as an operation**, so a clean run reports one more operation
  than there are steps.
- **Output before initialization doesn't reach the new log.** `Write-Status` calls made
  before `Initialize-System` go to the screen, or to the *previous* log file.

---

## Invoke-HardeningOperation: the step runner

Every function that changes the system wraps its body in `Invoke-HardeningOperation`:

```powershell
function Disable-WDigestExample {
    [CmdletBinding()]
    param()

    Invoke-HardeningOperation -OperationName "Disable WDigest" `
        -OSCompatibility @("Client10", "Client11", "Server2016", "Server2019", "Server2022", "Server2025") `
        -ProgressMessage "Disabling WDigest credential storage" -ScriptBlock {
        Set-RegistryValue -Path "HKLM:\...\WDigest" -Name "UseLogonCredential" -Value 0 `
            -PropertyType DWord -CreatePathIfMissing
    }
}
```

(That example is a registry write only to show the shape. A real registry setting belongs
in the catalog; see the design rule.)

What it does, in order:

1. Takes `$State.NextStepLabel` (if an orchestrator set one) and clears it.
2. Calls `Initialize-System` (a no-op after the first time).
3. Increments `OperationResults.Total`.
4. If `-OSCompatibility` is given and `OS.OSFamily` isn't in the list, it logs a skip, counts
   `Skipped`, records "Skipped - OS incompatible" and returns without running the block.
5. Prints the header (`[Local 1/9] Change Administrator Password` or `[EXECUTING] ...`) and
   runs the block.
6. If the block finishes, it prints `<name> completed successfully`, counts `Successful`.
7. If the block throws `System.OperationCanceledException`, it counts a **skip** and records
   "Skipped - <message>". Throw this when the user backs out, for example Q at a prompt.
8. If the block throws anything else, it prints the error, counts `Failed` and records
   "Failed with error: ...". **It does not rethrow.** That is what lets one failed step leave
   the rest of the run going.

Rules for the script block:

- **Throw to fail; throw `OperationCanceledException` to skip.** A problem that is only worth
  mentioning is a `Write-Status -Level Warning`; the step still counts as successful.
- **Non-terminating errors don't fail a step.** Add `-ErrorAction Stop` to any call whose
  failure should fail it. That `try`/`throw` is the whole error handling a step needs.
- **Scope.** The block runs in a child scope: it can *read* the function's parameters, but an
  assignment such as `$Protocol = 'TCP'` creates a new local variable.
- **`return` exits the block early** and still counts as a success.
- **The operation name is the status key.** Only operations that ran appear in the summary.
  A function can record extra status lines with `Set-OperationStatus "<key>" "<text>"`.

Don't wrap the entry points or the menu in `Invoke-HardeningOperation`. They aren't
operations; they call operations.

---

## Orchestrators

`Invoke-WindowsHardening` only detects the role and dispatches. The two real entry points
share a root (`Start-HardeningRun` / `Complete-HardeningRun`: state, log, banner,
prerequisites, one summary):

```
Invoke-WindowsHardening                 role dispatcher (Resolve-HardeningRole); one shared $State
├── Invoke-DomainHardening              domain controller: GPO backups imported and linked
└── Invoke-LocalHardening               everything else; refuses domain controllers
    ├── Select-LocalSection → Install-LGPO   read-only: which catalog sections apply to this OS
    ├── New-LocalHardeningBackup        one-shot capture before anything changes (not a wrapped step)
    ├── Set-AdministratorPassword / Remove-AdminUsers / Set-ZuluPassword / VSS snapshot   shared steps
    ├── Set-FirewallConfiguration       local firewall rules through the local policy store
    ├── Import-LocalPolicy              catalog rendered in memory, one LGPO import per channel
    ├── Disable-LegacyRemoteTools, Install-Splunk, Create-CCDCUsers
    └── Complete-HardeningRun           the single summary
```

### Step sequencing in the entry points

Entry points call the step functions directly so they can interleave user, firewall,
policy and service work; there are no per-section orchestrators. Each step gets a
`-Skip<Step>` switch only if a caller needs one:

```powershell
if (-not $SkipPasswordChange) {
    Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 3/9'
} else {
    Write-Status -Level Skip -Tag 'Local 3/9' "SKIPPED - password rotation (-SkipPasswordChange)" `
        -LogMessage "Invoke-LocalHardening: password rotation skipped" -State $State
}
```

- Step labels (`Local n/N`, `Domain n/N`) are consecutive. When you add, remove or reorder a
  step, renumber them and fix the text that quotes them (README, help).
- **`$State.NextStepLabel` is one-shot.** It is read and cleared by the next
  `Invoke-HardeningOperation`, so set it right before the call. If the called function can
  return *before* reaching `Invoke-HardeningOperation` (for example by throwing on bad
  parameters), the label stays set and lands on the next operation.
- **Order matters, and each entry point says why in its comments.** For example the
  administrator cleanup runs before the competition users are created.

### `Invoke-WindowsHardening`

1. Parses `-FirewallPorts` / `-AdditionalPorts` with `ConvertTo-PortList`, so bad input fails
   before anything changes.
2. Detects the role and runs `Initialize-System -Force -LogPath $LogPath` (new log, counters
   reset), shows the OS and AD status, then `Test-Prerequisites` (throws when not elevated).
3. Runs the role's entry point. RDP, WinRM and sshd are never disabled; the firewall step only
   chooses which remote-access allows stay (profile prompt or `-ManagementPorts`).
   `-NoPrompt` makes firewall configuration use supplied or default ports; required password
   and Splunk prompts still occur unless their values or skip switches are supplied.
4. Shows the summary with `Show-OperationSummary`, appends this run's new `$global:Error`
   entries to `Desktop\errors.txt`, and prints the overall result.

**Prompts in a full run.** The Administrator password is prompted first unless `-SaltPhrase`
is supplied. Zulu prompts for its seed if needed; Splunk prompts for its IP unless `-SplunkIP`
or `-SkipSplunk` is supplied; firewall setup asks for extra ports unless `-NoPrompt`. In a
session that cannot prompt, no remote-access port stays open and firewall uses its defaults.
Anything new that prompts needs a parameter that bypasses it.

---

## The local path: catalog, LGPO, restore

**The catalog is the policy source of truth.** `Data/LocalCatalog/*.psd1` holds the sections
(literal data only). `Private/LocalCatalog` renders it and `Private/GPO/Local` selects, backs
up and imports it; `Restore-LocalHardeningSection` (`Public/GPO/Local`) restores it. `Invoke-LocalHardening` renders the catalog in memory
(registry policy text and a security template) and imports each channel once with LGPO, then
runs one `gpupdate /target:computer`. To change a setting, change a catalog entry.

- Read the data under `Data/LocalCatalog/` before changing entries. Any generated reference
  is built from that data and never hand-edited.
- Selection: `Select-LocalSection` filters sections and entries by OS support.
- **LGPO** is Microsoft's tool and is never bundled. `Install-LGPO` uses an explicit path,
  the cache, or downloads it from Microsoft, and accepts a copy only if its Authenticode
  signature is valid and signed by Microsoft. That signature check is the only integrity check
  on the download; do not add hash or signature pinning around it.
- Catalog entries have no readback and no per-entry verification. A rejected import fails
  the step; that is the verification.

### Local section restore

`Invoke-LocalHardening` writes ONE `LocalHardening_<timestamp>` folder per run under
`-BackupPath` (default `LocalBackup` in the hardening log folder), before anything changes
and outside the error-swallowing step wrapper, so a capture failure stops the run.
`Restore-LocalHardeningSection -BackupPath <folder> [-Section <Id>[,<Id>]]
[-LgpoPath <path>] [-WhatIf] [-Force]` reads every section from that copy and never reads
the current catalog. Name at least one `-Section`. `-WhatIf` lists what
would change and changes nothing. LGPO is never downloaded by a restore.

| File | Content |
|---|---|
| `Registry.pol` | copy of the machine `Registry.pol` (an empty header when the machine had none) |
| `security.inf` | secedit export, only when a selected entry lives in the security template |
| `firewall.wfw` | `netsh advfirewall export`, kept for a by-hand import |
| `LocalState.json` | the section ids and, per target, the live value (type, data or explicit absent) |

Limits:

- **Scoped.** Only the named section's own targets change; a key shared with another
  section keeps that section's values. A service definition value under
  `CurrentControlSet\Services\<name>` is never deleted.
- **Live and stored state are independent.** Stored policy records go back first, then
  policy is refreshed, then live values are restored. A later `gpupdate` re-applies whatever
  stored policy exists then. There is no readback.
- **Firewall.** There is no firewall restore. `firewall.wfw` is kept for a by-hand import.
- **Not a journal.** No full-run restore, no ownership tracking, no detection of later edits.
  Shared-step effects (accounts and passwords, admin-group cleanup, VSS snapshots, Splunk,
  an LGPO downloaded during the run) are not undone. Otherwise revert by hand or from a VM
  snapshot. Do not add ownership tracking.

### Local policy bundle

`LocalPolicy.zip` is a **build and review artifact only**. Production never reads, downloads
or verifies it. It is the catalog rendered with the same serializers, so a catalog or
serializer change is visible in review and the zip-sync check can prove it is current. It is
generated, never hand-edited, and deterministic (canonical JSON, ordinal ordering, no
timestamps, fixed zip times). Rebuild it after any catalog change with the build script's
`-OutputPath`; `-Check <zip>` verifies a bundle and writes nothing.

### Local catalog

Section data lives under `WindowsHardening/Data/LocalCatalog/`; the module loads
`Private/LocalCatalog/Get-LocalCatalog.ps1` as its single accessor (not exported). The
catalog and restore planning are checked by the data suites, which do not prove that an LGPO
or security-template import activates a setting. Only a run on a real Windows VM does.

### Local firewall catalog (`Data/FirewallProfiles.psd1`, `Private/FirewallProfiles.ps1`)

One literal-only data file: `Baseline` (always allowed; each entry has a `Scope` of `All`,
`DomainJoined`, `DC` or `Splunk`), `Profiles` (Web, Mail, DNS, FTP, SMB, MSSQL, MySQL,
PostgreSQL, SNMP, Ping and the remote-management profiles SSH 22, RDP 3389, WinRM
5985/5986) and `Labels` (a name for every port shown). The remote-management profiles carry
`Remote = $true` and are never pre-selected; no other profile may contain a
remote-management port. The domain side does not read this file (domain rules live in the GPO
backups). Adding a profile is a data change only.

Read it only through the Private helpers: `Get-FirewallProfileCatalog`,
`Get-FirewallProfileNames`, `Get-FirewallProfileInfo` (Name/Label/Order),
`Get-FirewallProfilePorts`, `Get-FirewallBaselinePorts` and `Get-FirewallManagementPorts`.
A missing or malformed file throws; there is no fallback. `Set-FirewallConfiguration`
writes rules into the local policy store (`-PolicyStore localhost`), outbound Block plus
allows; the firewall flow is baseline (not asked), one list of
profiles, then additional ports. `-ManagementPorts` is another way of choosing the
SSH/RDP/WinRM profiles.

---

## The domain path: GPO backups and one linker

`Invoke-DomainHardening` imports GPO backups from the GPO packages (`GPO-Core.zip`, and
`GPO-Additional.zip` only when an additional GPO is chosen) and links them. The settings
live in the backups; the code decides which to import, where to link, and which computers
to filter to.

- **One shared linker.** `Invoke-CcdcGpoLinkOperation` (in `GpoHelpers.ps1`) imports a
  backup under its name (or `-TargetName`) and links it to the domain root, the DC OU, or
  explicit DNs, with `-Enforced` and a computer or group security filter. Baseline links are
  enforced, so link order does not change precedence.
- **A link table plus special cases.** Straightforward GPOs are data rows (name, backup,
  filter, scope, enforced) run through the linker; a GPO gets its own function only when it
  has real logic, such as the advanced audit GPOs and the role GPOs for chosen servers.
  Adding an ordinary GPO is a row, not a new `Link-*` file. The exact table and function
  names are in `Private/GPO/Domain/GpoLinkTable.ps1`; read them there rather than copying them here.
- **The GPO link table is the list of shipped GPOs.** Every GPO the module ships has a row
  in the GPO link table (name, backup, scope, filter, enforcement). When a GPO is added,
  removed or renamed, or its link, filter or enforcement changes, the table row and the
  shipped backup change in the same commit. An automated check fails the build when the
  two disagree, so run the suites before handing work over. If the check does not yet cover
  a case, extend it rather than relying on review.
- **Role GPOs** are filtered to the exact computer accounts the operator picked. Additional
  GPOs are chosen first and linked immediately; AD CS is held back until after the firewall
  baseline because that baseline import overwrites its enrollment rule.
- **Every shipped GPO is an imported backup**, including User Rights (a `UserRights` row).
  Nothing authors a GPO at run time; maintainers regenerate backups with build tooling that
  is not shipped.
- **DC firewall scope.** `Import-CcdcGpo` scopes the DC inbound RPC rules to the
  local subnet and DC addresses. On Server 2016 and 2019 the firewall rule edit needs a
  registry fallback inside the GPO; that is real OS support, not a readback.
- **No remoting, no site-link capture.** Do not reintroduce PowerShell remoting to members
  or capture and restore of existing GPO links. A VSS snapshot and the pre-run GPO backup are
  the recovery points.
- **Specs are build-only.** The GPO spec files used to author backups live outside the
  module and are not shipped. The run reads the copy embedded in the backup.

`CCDC v1 ASR Rules` is linked by default after the Common Baseline (which carries the
Defender policy values); `-SkipAsr` and `-AsrBackupPath` are documented in the README. Read
the generated GPO reference for what each GPO contains.

---

## Downloads and offline fallback

Download logic lives in two places only: `Get-FileFromUrl` (plain download over TLS 1.2,
returns `$true` / `$false`) and `Resolve-CcdcArtifact` in `Private/ArtifactResolver.ps1`
(GPO packages and the loader's module zip). Do not add a third.

- `Resolve-CcdcArtifact` downloads with `Invoke-WebRequest`, treats an empty file as a
  failure, warns through `Write-Status`, then falls back to a copy in a local repository
  folder and uses the first non-empty match. Local use is always a warning that says where
  the copy came from and how old it is. If nothing is found it throws one message naming the
  artifact and the URL failure.
- There is no ETag or checksum cache: every run downloads and extracts fresh. Do not add one.
- Keep the file free of module-only dependencies; message output falls back to `Write-Host`
  when `Write-Status` is absent.
- Do not add signature, hash or manifest verification around downloads. The shipped zips are
  checked at build time, and LGPO has its Microsoft signature check.
- Never hand-edit a generated zip to make a fallback work; rebuild it.

---

## The menu

`Invoke-HardeningMenu` presents four options in `$menuOptions`: `1` (harden everything),
`A` (re-run setup), `B` (browse folders and run a function) and `0` (print the execution
summary). `Invoke-MenuAction` switches on those keys plus `Default`. Before the switch it
prints a header from the option's label and logs it; don't add headers inside the cases. The
loop uses `Read-Choice -Multiple`. `-Force -Selection <key>` runs one action and returns, for
scripting. Menu parameters are passed down to the options that take them. Errors are reported
as `Menu option <key> failed: <message>`.

To add an option, add an entry to `$menuOptions` and a case to `Invoke-MenuAction`, then
update the help text and the README.

## Installer guidance

Prefer winget when it is available and reliable (Edge can use `Microsoft.Edge` on Windows 10
1809 or later, Windows 11 and Windows Server 2025 Desktop Experience). Always give a
manual-download fallback with a direct MSI or ZIP URL, and `-InstallerPath` /
`-InstallerUrl` overrides where the installer supports them. Do not require winget on
Server 2016, 2019 or 2022 or on Server Core. Keep manual downloads for HardeningKitty,
Fibratus and NXLog.

---

## Output and prompt helpers

**Report what happened with `Write-Status`, and mark sections with `Write-Banner`.** Don't
pair `Write-Host` with a separate log call. Plain `Write-Host` is fine for text that belongs
only on screen (prompt help, menus, summary tables). **Never send secrets through
`Write-Status` or `Write-Banner`:** both write to the log file. Zulu's `-GenerateOnly`
prints generated passwords with `Write-Host` on purpose.

### `Write-Status` (`Messages/Write-Status.ps1`)

```powershell
Write-Status [-Message] <string> [-Level Info|Success|Warning|Error|Skip] [-Tag <string>]
             [-LogOnly] [-NoLog] [-LogMessage <string>]
```

- Screen output is `  [LEVEL] message`, colored by level (Info white, Success green, Warning
  yellow, Error red, Skip dark gray). The log line is `[time] [LEVEL] message`.
- `-Tag` replaces the level on screen with a subsystem or step label (`[Local 3/9]`); the
  log line gets `[Tag]` before the message.
- `-LogOnly` is for details not worth showing; `-NoLog` is screen only; `-LogMessage` logs
  different (usually more detailed or greppable) text than the screen shows.

### `Write-Banner` (`Messages/Write-Banner.ps1`)

```powershell
Write-Banner [-Title] <string> [-Body <string[]>] [-Style Box|Inline] [-Color <ConsoleColor>]
             [-Width <int>] [-Log]
```

`Box` (default) is for sections and always writes a `===== Title =====` marker to the log.
`Inline` is for sub-sections, lists and menus and logs only with `-Log`.

### `Write-Log` (`Private/Messages/LogSupport.ps1`, internal)

Appends one timestamped line to the log file and does nothing when logging is off. It is not
exported; call `Write-Status -LogOnly`. Only `Write-Status`, `Write-Banner` and the log code call it.

### Summary and status

- `Set-OperationStatus <key> <text>` records a summary line; `Invoke-HardeningOperation` does
  this automatically.
- `Show-OperationSummary` prints each operation's status (skips show their reason), the
  counters and warnings. Menu option `0` calls it. Colors come from the text: "Failed" is
  red, "Skipped" yellow, "successfully" green. Start failure and skip statuses with those words.

### Prompt helpers

**Every prompt needs a parameter that bypasses it.** There is no `Read-Host` over WinRM, and
a full run must be able to go without prompts. For example `-SaltPhrase` bypasses Zulu's
prompt, `-SplunkIP` / `-SkipSplunk` the Splunk IP, and `-FirewallPorts`
the port question.

#### `Read-Choice` (`Messages/Read-Choice.ps1`)

The general picker, used by the menu and the port, protocol and version prompts.

```powershell
Read-Choice -Prompt <string> [-Options <object[]>] [-Title <string>] [-Multiple]
            [-AllowCustom] [-ValidateCustom <scriptblock>] [-AllowEmpty] [-AllowQuit]
            [-QuitLabel <string>] [-Hint <string>]
```

- **Options** are plain strings (keyed `1`, `2`, ...) or hashtables with `Key`, `Label`, and
  optionally `Value` (what is returned; defaults to `Key`), `Section` (a header, printed when
  it changes) and `Hidden` (not listed, but its key can be typed). Keys are case-insensitive.
- `-Multiple` accepts several keys separated by commas or spaces, and numeric ranges like
  `5-8` (hidden options included). `-AllowEmpty` lets Enter return an empty array.
- `-AllowCustom` accepts unlisted values, each passed through `-ValidateCustom` (return a
  normalized value or throw to reject). `-AllowQuit` adds `Q`, which returns `$null`.
  `-Hint` replaces the generated input hint.
- Invalid input is explained and the prompt repeats.
- **Return value.** One value normally; with `-Multiple`, an array wrapped with the comma
  operator (`return ,$unique`), in typed order, duplicates removed. **Assign it directly**
  (`$ports = Read-Choice ...`); don't wrap it in `@()`.

#### `Read-YesNo`, `Read-HostAddress` and `Read-SecretInput` (`Messages/Prompts.ps1`)

- `Read-YesNo -Message "Continue? (y/n) "` loops until `y` or `n`; `-Force` returns `'y'`.
- `Read-HostAddress -Prompt "Splunk server IP"` asks until the answer is an IPv4, IPv6 or host
  name (`Test-HostAddress`); built on `Read-Choice -AllowCustom`.
- `Read-SecretInput "Enter seed phrase: "` reads masked input and returns plain text (Zulu
  seed, account passwords).

---

## Other helpers

| Helper | Use it for |
|---|---|
| `ConvertTo-PortList -Ports <string[]>` | Parsing port input (`"80, 443"`, `@("80","443")`) into validated ints; throws on bad input. Returns `,$result`, so assign it directly |
| `Set-RegistryValue -Path -Name -Value -PropertyType [-CreatePathIfMissing]` | The rare registry write that policy cannot express. Without `-CreatePathIfMissing`, a missing key is a skip; a write failure throws |
| `Get-FileFromUrl -Url -OutputPath` | Downloads over TLS 1.2; returns `$true` / `$false` |
| `New-Password` / `ConvertTo-WordIndex` | Zulu's deterministic passwords: MD5 of seed + username, mapped onto `wordlist.txt`. **Don't change the algorithm or the wordlist.** Teammates regenerate the same passwords on other machines |
| `Test-IsAdministrator`, `Test-Prerequisites` | Elevation check; the run's one prerequisite check (throws when not elevated) |
| `Test-HostAddress -Address` | Whether a string is a full IPv4 address, an IPv6 address or a host name. Stricter than `[ipaddress]::TryParse`, which accepts `"10"` |
| `Expand-Zip` (Private) | The one ZIP extraction helper |

---

## PowerShell pitfalls that have bitten this code

1. **Array unrolling.** A function that returns an array sends it down the pipeline one item
   at a time; a one-element array arrives as a scalar, an empty one as `$null`.
   `ConvertTo-PortList` and `Read-Choice -Multiple` return `,$array` to prevent that. Assign
   the result directly; to pipe it, add parentheses first. Wrapping it in `@()` nests it.
2. **`$null` in arrays.** `@($null).Count` is 1, and `[int]"$null"` is `0`. Filter optional
   parameters before combining them: `@($a) + @($b) | Where-Object { $null -ne $_ }`.
3. **Non-terminating errors skip `catch`.** `Get-LocalUser -Name nobody | Set-LocalUser ...`
   writes an error, passes nothing down and throws nothing. Use `-ErrorAction Stop` on the
   first command in the pipeline, not only the last.
4. **Native commands never throw.** `netsh`, `auditpol`, `reg` and `wusa` report failure only
   through `$LASTEXITCODE` (or `.ExitCode` with `Start-Process -PassThru`).
5. **`$Error` inside a module is not `$global:Error`.** Errors land in `$global:Error`. Code
   that removes an expected error or counts a run's errors uses `$global:Error`.
6. **`switch` doesn't stop at the first match.** Without `break`, every matching case runs.
7. **PowerShell 5.1 only.** No `??`, `?:`, `&&`, `||` or `-Parallel`, and nothing from
   PowerShell 7. See the README's *PS 5.1 Compatibility* section.
8. **Encoding.** PowerShell 5.1 reads a `.ps1` without a byte-order mark as ANSI. Keep source
   files ASCII-only, or save them as UTF-8 *with* a BOM. Keep an existing file's BOM and line
   endings when you edit it.
9. **The ActiveDirectory module.** `Get-ADUser -Identity x` throws for a missing user even
   with `-ErrorAction SilentlyContinue`. To test whether a user exists, use
   `Get-ADUser -Filter "SamAccountName -eq 'x'"`.

---

## Keeping code lean

Every line is something an operator must trust during a scored event, so every line must
earn its place. Delete rather than add. These rules apply to new code (human or AI) and to
edits of old code. Re-read your diff before you finish and remove anything below that you
added anyway.

**Policy over code**
- Prefer a GPO or policy setting over a script push, an exported-and-run script, or custom
  readback code. Use a script only for what policy cannot do (orchestration, installs,
  accounts, passwords, agents) and say why in a comment.
- Apply a setting directly. The module runs on a clean target, so do not build assess,
  back up, run-if-safe, restore cycles. Add a backup, restore or pre-check only when a
  change is destructive or cannot be re-applied, and say why in a comment.
- Before writing code, look for a native Windows tool, built-in cmdlet, policy or GPO
  setting, or established open-source module that does the job. Reuse it when it closely
  matches; write custom code only when nothing close exists, and note what you checked in the
  commit message or a short comment. Prefer native tools: a download needs our artifact
  handling.
- Do not re-check what the OS or tool already reports: trust the exit code and the error,
  and read a policy value or cmdlet instead of parsing tool output.
- No remote execution against other machines when a linked GPO does the job.

**One way to do each job**
- One shared helper per job. Two similar functions become one function plus a parameter.
  Do not wrap a shared function just to pass fixed arguments; add a data row.
- Per-item behavior (GPOs, sections, services) lives in a table; code only for items with
  real logic.
- A helper with one caller is inlined. Do not copy a helper into another file.
- One source of truth for each fact (names, paths, URLs, versions).

**No code for things that cannot happen**
- No defensive checks for states the product cannot reach, no fallback chains over folders,
  CIM/WMI variants or OS versions it does not support, and no preflight that repeats what
  the real operation checks.
- No retries or poll loops unless a named failure needs one; name it in a comment.
- No cleanup or migration for older module versions (the module always runs fresh), no
  compatibility shims or aliases for removed names. Delete instead of deprecating; git
  keeps the history.

**No unrequested features**
- No parameter, switch or mode without a caller and a reason; remove dead ones you find. No
  dry-run, report-only, resume or rollback modes unless the task asks.
- No timestamped backup copies: one recovery point, and say which.
- No hash-pinning or re-verifying our own artifacts. Check a vendor signature only where the
  vendor publishes one.
- No extra logging, banners or progress plumbing beyond the shared output helpers. Write
  help once, in comment-based help.

**Steps and settings**
- Every step needs a stated reason to exist: the setting it enforces or the service it
  installs. Do not add a setting another GPO, section or step already sets.
- Never break a scored service to harden something; say in the step if a service depends
  on it.
- Never put credentials, lab names, hostnames or addresses in code, docs, notes or briefs.

**Tests and docs**
- Test code stays smaller than the code under test. Test behavior and data; do not mock the
  whole OS to prove a mock works.
- Docs change in the same commit as the code they describe, and text about removed code is
  removed. When the shipped GPO list changes, update the GPO link table, the GPO catalog
  doc and the backup together.
- Keep file encodings and line endings as they were. Run the checks the repo provides and
  report the real results.

---

## Testing

Run what the build repository provides before you hand work over: the catalog suites, the
standalone suites, and the zip-sync check. They check data, rendering, planning and logic
with stand-ins. They do **not** prove that an LGPO or security-template import activates a
setting, that a GPO applies, or that scored services keep working. Only a snapshot of a
Windows VM does: one DC and one member or standalone machine. Take the snapshot first.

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

**Logic tests with stand-ins.** Run code inside the module's scope and replace the system
cmdlets with fake versions, so the logic runs on any machine:

```powershell
& (Get-Module WindowsHardening) {
    $State = New-HardeningRunState
    $State.Context.OS = [pscustomobject]@{ IsDomainController = $true }
    $State.Context.LogPath = $env:TEMP
    function Invoke-HardeningOperation { param($OperationName, $ScriptBlock, $State) & $ScriptBlock }
    function Set-NetFirewallProfile {}; function Get-NetFirewallRule {}
    function netsh {}                                                  # native commands can be faked too
    function Read-Host { param($p) '1433 8080' }                       # scripted input
    Set-FirewallConfiguration -State $State
}
```

Functions defined inside `& (Get-Module ...) { }` override the real cmdlets for code running
in the module, because PowerShell prefers functions over cmdlets. Re-import the module to
get rid of the fakes.

**Keep tests proportionate.** A test should be smaller than the code under test and check
behavior a user would notice. Do not build a harness around a feature to prove it works; if a
helper needs one, the helper is probably doing the OS's job.

**Test builds.** The loader has no branch option. To test a build, pass `-ModuleZipUri` a
directly downloadable module ZIP with `WindowsHardening/` at its root, or copy the
`WindowsHardening` folder onto the VM and import it from there.

**Docs and zips.** Docs stay consistent with code in the same change (README, help text,
step labels). Rebuild `WindowsHardening.zip` and `LocalPolicy.zip` when anything they hold
changes, and confirm they match the source with the zip-sync check.

**Pre-QA gate.** Before every handoff, after you commit, freeze the snapshot and write the
handoff file, run `Test-PreQaGate.ps1` from the build repository with `-Snapshot` (the frozen
snapshot folder) and `-Handoff` (the handoff file). It exits nonzero if any item fails. It
checks a clean tree, no Ralph files in the diff, the suites, zip sync, the frozen snapshot,
the handoff block, a sweep of the zips and docs for lab names, and that README and this file
name no catalog documents. Fix every FAIL before you hand over.

---

## Checklist: adding a new hardening step

1. **Can policy do it?** If yes, add a catalog entry or a GPO backup value and stop. If the
   answer is no, note why in the function's help text.
2. Create `Public/<Section>/<Verb-Noun>.ps1` (internal helpers go in `Private/<Section>/`) with `[CmdletBinding()]` and parameters for
   anything it would otherwise prompt for.
3. Wrap the body in `Invoke-HardeningOperation -OperationName "<Name>"`. Add
   `-OSCompatibility` if the step only applies to some versions. Throw on failure; use
   `-ErrorAction Stop` where a failure matters. No readback, no retries, no fallbacks for
   versions the module does not support.
4. Report with `Write-Status` / `Write-Banner`, not paired `Write-Host` and log calls.
5. Add `"<Name>"` to `$script:TrackedOperations` in `Public/Messages/Log.ps1`.
6. Add the function to `FunctionsToExport` in `WindowsHardening.psd1` (only if it is public).
7. If it belongs in the full run, call it from the entry point: set the step label, add a
   `-Skip<Step>` switch only if a caller needs one, and renumber the step labels.
8. If it belongs in the menu, add a `$menuOptions` entry and an `Invoke-MenuAction` case.
9. Update the README (function section, parameter table, menu range) and any help text that
   quotes step numbers.
10. Run the parse and export check and the suites, then test it on a VM, both as a DC and as
    a non-DC machine.

## Download base URL

The product download base URL (the `hyper-lang/CCDC-Win-Module` raw `main` path) is written
in exactly two places:

1. `loader.ps1`, `$CcdcBaseUrl`. The loader runs before the module exists and builds the
   `WindowsHardening.zip` default from it. `-ModuleZipUri` still overrides it.
2. `WindowsHardening/Data/Distribution.psd1`, `CcdcBaseUrl`. The module reads it without
   network through `Get-CcdcBaseUrl` in `Private/ArtifactResolver.ps1` and derives
   `LocalPolicy.zip`, `GPO-Core.zip`, `GPO-Additional.zip` and the `Data/` file pull URL from
   it. There are no per-zip overrides: the GPO packages are always downloaded and extracted fresh.

The publish step reads the value from the exported data file and checks it equals the
loader's. A test fails if the two differ or if any other `.ps1` contains the literal. To move
the product, change both values together and nothing else in code. The README one-liners are
copy-paste text and must be updated by hand to match.
