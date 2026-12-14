# WindowsHardening

The BYU CCDC Windows hardening module. It provides OS detection, user/password
management, firewall configuration, service hardening, and SMB/WDigest
protection for both Active Directory domain controllers and local
(workstation/member) machines.

- **PowerShell 5.1 compatible** for deployment on stock Windows PowerShell 5.1.
- **Scriptable.** Every interactive prompt has a `-Parameter` and/or `-Force`
  equivalent.

---

## Table of Contents

- [Installation](#installation)
- [Module Layout](#module-layout)
- [Quick Start](#quick-start)
- [Domain Hardening](#domain-hardening)
- [Local Hardening](#local-hardening)
- [Functions](#functions)
- [Parameters and Aliases](#parameters-and-aliases)
- [PS 5.1 Compatibility](#ps-51-compatibility)
- [Troubleshooting](#troubleshooting)
- [Security Notes](#security-notes)

---

## Installation

### One-liner (download from GitHub and import)

Run in an elevated Windows PowerShell 5.1 session:

```powershell
irm https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/loader.ps1 | iex
```

`loader.ps1` downloads `WindowsHardening.zip` from this repository, validates the module manifest, installs only the `WindowsHardening`
module under `%ProgramFiles%\WindowsPowerShell\Modules`, allows unsigned scripts
for the current session only (`-Scope Process`), and imports the module. It does
not use the GitHub API.

To load a different published module archive, pass its direct ZIP URL:

```powershell
$loader = [scriptblock]::Create((irm https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/loader.ps1))
& $loader -ModuleZipUri 'https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/WindowsHardening.zip'
```

| Parameter | Default | Meaning |
|---|---|---|
| `-ModuleZipUri` | This repository `WindowsHardening.zip` | Direct URL to the module package |
| `-Destination` | `%ProgramFiles%\WindowsPowerShell\Modules` | Parent folder where only `WindowsHardening` is replaced |

> **Competitions:** CCDC requires team-written tools to be frozen at the version
> you declare. Keep the published module ZIP and loader aligned with that release.

### From a local copy

```powershell
# From the project root
Import-Module ./WindowsHardening -Force

# Or specify the absolute/module path
Import-Module "C:\path\to\WindowsHardening" -Force

# List everything the module exports
Get-Command -Module WindowsHardening | Sort-Object Name
```

> The manifest declares `PowerShellVersion = '5.1'`. The module runs on
> Windows 10, Windows 11, and Windows Server 2016/2019/2022/2025.

---

## Module Layout

The manifest's `FunctionsToExport` defines the public API. The layout below is representative; some exported functions are grouped here by area rather than listed individually:

```
WindowsHardening/
├── WindowsHardening.psd1 / .psm1
├── Public/
│   ├── Invoke-WindowsHardening.ps1, Invoke-HardeningMenu.ps1
│   ├── GPO/         Domain GPO import/link operations and role firewall policies (including Backup-DomainGpos, Link-DomainFirewallGpo, Add-DomainFirewallPortRule, and related commands)
│   ├── Users/       Invoke-UserHardening, Set-AdministratorPassword, Create-CCDCUsers,
│   │                Set-ZuluPassword, Set-UserPassword, New-ADUserAccount, Remove-AdminUsers,
│   │                Remove-RDPUsers, Add-RDPUsers, Protect-Mimikatz
│   ├── Network/     Invoke-NetworkHardening, Set-FirewallConfiguration, Add-FirewallPort,
│   │                Get-FirewallPortOptions, Remove-RemoteManagement
│   ├── Services/    Invoke-ServiceHardening, Mitigate-EternalBlue, Disable-UnusedNetworkProtocols,
│   │                Enable-Defender, Set-RestrictedExecutionPolicy
│   ├── TH-IR/       Install-Splunk, Enable-AdvancedAuditing
│   ├── Patching/    Install-EternalBluePatch
│   ├── Messages/    Write-Status, Show-OperationSummary, Set/Reset-OperationStatus, Start-HardeningLog, Write-Banner,
│   │                Read-Choice, Read-YesNo, Read-HostAddress, Read-SecretInput
│   ├── Helpers/     Internal and exported helpers, including Initialize-System,
│   │                Initialize-Context, Test-Prerequisites,
│   │                Test-IsAdministrator, Test-IsDomainController, Test-HostAddress,
│   │                Get-OperatingSystemInfo, Invoke-HardeningOperation, ConvertTo-PortList,
│   │                Set-RegistryValue, Get-FileFromUrl, Show-Users, New-Password,
│   │                ConvertTo-WordIndex
│   └── Inject/      Reserved for inject-specific functions (empty for now)
├── Data/            ports.json, patchURLs.json, wordlist.txt
└── Dev/             Development-only functions and installers
```

Small supporting files are read from `Data/`. The split GPO archives are fetched
from the public resources repository when needed; domain GPO processing therefore
requires network access unless an explicit local package is supplied. Output goes
to the log directory (`-LogPath`, default
`C:\Windows\Logs\Hardening`): the run log, a firewall backup per run (`fwback_<timestamp>.wfw`),
and Zulu's `zulu.log` / `users_zulu.csv`. Errors from a `Invoke-WindowsHardening`
run are also appended to `Desktop\hard.txt`.

OS and AD status (version, domain controller or not, domain membership) is
detected once, when the module is imported, and cached for the run: each run
state (`$State`) gets a copy in its `Context.OS`, and every function reads that
cached result through its `-State` parameter. The rest of setup
(`Initialize-System`: log file, data-file check) runs once per run, the first
time a hardening step runs, so functions can be called on their own; run
`Initialize-System -Force` to start over with a new log file.
Pass a shared `$State` to related calls to share per-run context and results.

---

## Quick Start

There are two entry points:

- **`Invoke-WindowsHardening`** is the role dispatcher. Run it on every machine: a domain controller goes to `Invoke-DomainHardening`, anything else to `Invoke-LocalHardening` (see [Local Hardening](#local-hardening)).
- **`Invoke-HardeningMenu`** offers four actions: harden everything, re-run setup, browse folders and run a function, or print the execution summary.

### Domain Hardening

`Invoke-DomainHardening` runs on a domain controller and imports linked GPOs from the `gpo-v1` draft package. By default it downloads `GPO-Core.zip` from the root of this repository (`https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/GPO-Core.zip`) when GPO processing starts; the archive contains 16 baseline and standard role policies. If an additional profile or named firewall-port exception is selected, it then downloads and validates `GPO-Additional.zip` (8 optional policies) from `https://raw.githubusercontent.com/hyper-lang/CCDC-Win-Module/main/GPO-Additional.zip`. These mirrored archives are manually refreshed from the adjacent `gpo-v1` generator/canonical archives and maintained separately, like `WindowsHardening.zip`. The additional archive uses a separate backup root so its manifest cannot replace the core archive's manifest. Pass `-GpoDraftUri` for a full package ZIP or `-GpoDraftPath` for a local ZIP or expanded package folder to override the default split packages. The legacy `gpos.zip` archive is not a source for this orchestrator.

Every policy starts from an imported draft backup. PowerShell may then make run-specific edits such as setting the Splunk destination, assigning computer security filters, or creating a named port exception from a draft template. The draft package must contain backups for every policy the run can link. If fetching or validating it fails, the GPO stages are skipped and reported, while independent steps such as password changes and account creation continue. The script does not substitute legacy policies.

The sequence changes Administrator and Zulu passwords, removes the configured admin users, takes a VSS snapshot, and then links draft-backed common/DC baselines and selected service profiles. The web browsing profile allows outbound TCP 80 and 443 for Domain Computers and Domain Controllers. The Splunk backup contains outbound TCP 9997 and 8000 rules; both are scoped at runtime to the entered Splunk address by updating only their imported firewall registry-policy values. The script then runs `gpupdate /force`, configures Splunk if enabled, and creates CCDC users.

For GPO-only validation, `-SkipPasswordChange` skips password and account operations, while
`-SkipAdminUserRemoval` skips administrator-group membership cleanup. These switches do not
skip GPO linking or policy refresh.

See [the GPO catalog](WindowsHardening/GPO-CATALOG.md) for standard draft policies, link scope, settings, and runtime edits. Standard policies are imported from `gpo-v1`; ASR imports its bundled Windows-exported backups described below.

#### Attack Surface Reduction (ASR)

`Invoke-DomainHardening` applies the domain ASR GPO by default immediately after the Defender Baseline, at `Domain 8/15`. Use `-SkipAsr` to skip the ASR operation; it does not unlink an existing policy. `-AsrBackupPath` selects an alternate folder of Windows-exported backups. If pre-hardening site-link capture fails, ASR is explicitly warned and skipped because site-link rollback evidence would be missing; the other GPO work continues. Defender prerequisites use check-and-warn: the local DC is inspected and gaps are reported, and member servers are not checked remotely. Right after the Defender Baseline GPO link step, the run also calls `Enable-Defender` (default `-Mode Audit`) on the DC as a best-effort step: it stands down when another antivirus is active, fails safe when no antivirus is registered, and a skip or failure never stops the run.

Pass only narrow file or application-folder paths using `-AsrExclusionPath`. This configures the GPO's global ASR-only exclusions, not Microsoft Defender Antivirus file and folder exclusions. The configured paths apply globally across all ASR rules; folder paths cover descendants recursively, and a path without a trailing separator may be a folder on a target. Rule tables describe support for each exclusion type; per-rule honoring of ASR-only exclusions was not separately tested. See [ASR coverage and limitations](WindowsHardening/ASR-COVERAGE.md). Re-importing the ASR GPO resets rule modes and removes old exclusions, so repeat any exclusions on each hardening run.

Prerequisite inspection runs only on the DC executing the command. On each member server, inspect its own Defender state and platform version with `Get-MpComputerStatus`; domain GPO delivery does not establish that the local platform can enforce every rule. `Enable-Defender` runs only on the DC (best-effort, after the Defender Baseline GPO link step); it never configures member servers.

```powershell
Invoke-DomainHardening -SkipSplunk -AsrExclusionPath 'C:\Program Files\Vendor\Agent\agent.exe'
Get-DomainAsrAuditEvent -ComputerName DC01,SRV01 -Since (Get-Date).AddDays(-7) -Summary
$backupPath = Read-Host 'Paste the exact Pre-hardening domain GPO backup path from the run log'
Undo-DomainAsrGpo -BackupPath $backupPath -WhatIf
Undo-DomainAsrGpo -BackupPath $backupPath
```

Before promoting an audit-first rule, verify that Splunk forwards `Microsoft-Windows-Windows Defender/Operational` events 1121 (blocked) and 1122 (would block), then review real workload evidence. Only after that review, preview and apply the promotion:

```powershell
Set-DomainAsrRuleMode -Rule 'd1e49aac-8f56-4280-b9ba-993a6d77406c' -Mode Block -AuditReviewed -WhatIf
Set-DomainAsrRuleMode -Rule 'd1e49aac-8f56-4280-b9ba-993a6d77406c' -Mode Block -AuditReviewed
```

To reverse the promotion, set the rule back to Audit:

```powershell
Set-DomainAsrRuleMode -Rule 'd1e49aac-8f56-4280-b9ba-993a6d77406c' -Mode Audit
```

Paste the exact `Pre-hardening domain GPO backup: <path>` recorded in the run log when prompted for rollback. Remote event reads require Event Log access; hosts that cannot be read warn and are skipped, and Defender may deduplicate repeated events. Rollback restores pre-existing ASR GPOs and their domain, OU, and captured site links; newly created ASR GPOs are unlinked and removed. `AsrSiteLinks.json` records site state. Older backups without it can be used only when no ASR policy is currently linked to a site. For Exchange filtering, unresolved Exchange detection or early lookup failure stops before GPO changes; later Exchange import/filter/link failures can leave the main ASR GPO applied and require operator inspection. Details and rule coverage are in the [catalog](WindowsHardening/GPO-CATALOG.md) and [coverage matrix](WindowsHardening/ASR-COVERAGE.md).

Domain advanced auditing is also applied by `Invoke-DomainHardening` using the Windows-exported backups in `WindowsHardening/Data/GpoBackups/DomainAudit`. The server policy is domain-root linked with a WMI filter for Windows Server product types (member servers and DCs); the separate DC policy is linked to the Domain Controllers OU, and workstations are excluded. Task 77 records Windows default-path and startup/repeat evidence; task 66 records refresh-failure gating and full rollback. The final owned A-G acceptance run passed on the c19 lab pair (dc2019/srv2019, Windows Server 2019 build 17763, RunId `be4731ed51c6411282679b49c6e754f2`; A 4/4, B 9/9, C 11/11, D rerun 10/10, E 16/0, F 4/0, G 13/0, `VERDICT=COMMITTED`; `ralph/evidence/09-e2e/t88/HANDOFF.txt`, `t90/HANDOFF.txt`). It used Server 2019 rather than 2016; conditional and product-dependent features (Sysmon, IIS, Defender cloud) were exercised only where present, and Tamper Protection and other platform gates are not GPO-deliverable. See [the complete 57-row coverage inventory and legacy-function crosswalk](docs/DOMAIN-AUDIT-COVERAGE.md) for exact source paths, settings, conditional gates, validation status, migration, and rollback.

By default, the run prompts for enabled Windows Server, Windows 10, and Windows 11
computers for the common MSSQL, Web server, WinRM, SSH, RDP, FTP, SMB, and Mail roles.
After those selections, it asks whether to link additional GPOs. If yes, choose one or
more optional profiles, then select the computers for each profile. Optional profiles
include SQL Browser, Linux SSH, SNMP, AD CS, Ping, XAMPP, and MySQL/MariaDB.
Linux computer objects appear in the Linux SSH picker when their OS is identified as Linux
or their OS attribute is blank. The Linux SSH GPO sets the Remote Interactive logon right
for Domain Users and Domain Admins. SSSD can map that right to SSH access when the Linux
host uses the AD provider with GPO access control enabled in enforcing mode; the GPO does
not configure sshd or the Linux firewall. The script then asks for the
Splunk address; that value scopes the backup's outbound TCP 9997 and 8000 rules to the
specified indexer for domain computers and domain controllers. Select multiple computer
entries by entering
their numbers separated by commas (for example `1,3`), or pass arrays through
`-RoleServers`, such as `@{ Database = @('DB01','DB02') }`. Use `-SplunkIP` to supply
the indexer address. `-NoPrompt` skips role selection, so combine it with `-SkipSplunk`
or `-SplunkIP`.

For each role GPO operation, progress output identifies the selected target computer
names rather than the domain controller running `Invoke-DomainHardening`.

Service-role GPOs import their settings from the `gpo-v1` draft backups and use direct
computer-account filters. Runtime edits handle domain membership, privilege rights,
AD CS and Splunk addresses, SSH startup paths, and FTP startup cleanup. The Web backup
contains HTTP.sys-scoped TCP 80/443 rules and automatic W3SVC/WAS startup settings.
Where Windows can match a service identity, rules are scoped to that service and allow
any local port/protocol. Profiles that Windows exposes through System or a service with
SID type NONE use specific port rules instead:

| Profile | GPO | Firewall allow | Default remote scope |
|---|---|---|---|
| Database | `CCDC MSSQL Access` | Any port/protocol for `MSSQLSERVER` | Any |
| SQL Browser | `CCDC SQL Browser Access` | Any port/protocol for `SQLBrowser` | Any |
| Web browsing | `CCDC v1 Web Browsing Outbound` | Outbound TCP 80, 443 | Any, all domain computers and DCs |
| Web server | `Web Servers Firewall Policy` | Inbound TCP 80, 443 (System/HTTP.sys) | Any |
| WinRM | `CCDC Preserve WinRM` | Inbound TCP 5985, 5986 (System) | As defined in the draft backup |
| SSH | `CCDC SSH Access` | Any port/protocol for either supported `sshd.exe` path | Any |
| RDP | `CCDC RDP Access` | Any port/protocol for `TermService` | Any |
| FTP | `CCDC FTP Access` | Inbound TCP 21 and 1024–65535, plus outbound TCP local port 20, filtered to IIS `FTPSVC` | Any |
| SMB | `CCDC SMB Access` | Inbound TCP 445 (System) | Any |

Link a role on its own with `Link-ServerServiceGpo -Role Database -ComputerName DB01`. Use
`Link-SqlBrowserGpo -ComputerName DB01` for the optional SQL Browser service. The IIS FTP
backup also configures its passive port range as TCP 50000–50100. The firewall's passive
data rule is service-filtered and allows local TCP 1024–65535. For another FTP server, add
its control and passive data ports with
`Add-DomainFirewallPortRule -Port 21, '50000-50100'`. Windows' stateful FTP setting is not a substitute: it does
not open passive ports, and the GPO version of the setting was not honored in testing.

```powershell
Invoke-DomainHardening -SaltPhrase 'a long passphrase' -SkipSplunk

Invoke-DomainHardening -NoPrompt -SaltPhrase 'a long passphrase' `
    -RoleServers @{ Database = @('DB01','DB02'); Web = @('WEB01'); SSH = @('WEB01'); RDP = @('JUMP01') } `
    -SplunkIP '10.0.0.20'
```

The supplied domain firewall policy disables local firewall policy merging. A local
firewall allow rule may therefore be ignored on computers receiving that GPO. Add
exceptions with the functions below; each rule gets a separate domain GPO filtered to
the specified computers. You can also pass the add/remove requests into
`Invoke-DomainHardening` so the changes are followed by its `gpupdate /force` step.

```powershell
# Add inbound TCP 5432 only for DB01 and DB02
Add-DomainFirewallPortRule -Name 'Postgres' -ComputerName DB01,DB02 -Port 5432

# Ports and ranges can be mixed; each range is stored as one rule entry
Add-DomainFirewallPortRule -Name 'FileZilla' -ComputerName FTP01 -Port 21, '50000-50100'

# Add outbound TCP 9997 only for APP01, restricted to a specific indexer
Add-DomainFirewallPortRule -Name 'SplunkIndexer' -ComputerName APP01 -Port 9997 `
    -Direction Outbound -RemoteAddress 10.0.0.20

# Remove a previously created rule and its dedicated GPO
Remove-DomainFirewallPortRule -Name 'Postgres'

# The same operations can be queued as part of the full domain workflow
Invoke-DomainHardening -SkipPasswordChange -SkipSplunk `
    -FirewallPortRulesToAdd @(@{ Name='Postgres'; ComputerName=@('DB01','DB02'); Port=5432 }) `
    -FirewallPortRulesToRemove 'OldPort'
```

Outbound RPC to the domain controllers is allowed only from the DCs themselves. A member
cannot open RPC sessions to a DC, which blocks DCSync and WMI/DCOM from a compromised
member. Members that need it get a targeted exception. Examples: a certificate authority or
Exchange server, or a server about to be promoted to a DC (promotion fails with "Access
is denied" without it).

```powershell
$dcIPs = Get-ADDomainController -Filter * | ForEach-Object IPv4Address
Add-DomainFirewallPortRule -Name 'RPC-To-DCs' -ComputerName NEWDC01 -Port 135, '49152-65535' `
    -Direction Outbound -RemoteAddress $dcIPs
# gpupdate /force on NEWDC01, promote it, then:
Remove-DomainFirewallPortRule -Name 'RPC-To-DCs'
```

The DC list is a snapshot. After adding a DC or changing a DC's IP address, rerun
`Invoke-DomainHardening` on the PDC emulator to refresh it. AD replication itself does not
depend on this rule. Without the refresh, tools running on a DC (rerunning the hardening,
`repadmin`) cannot reach the new DC over RPC.

```powershell
Import-Module ./WindowsHardening -Force

# Dispatch by role (DC -> domain path, otherwise local path)
Invoke-WindowsHardening -SaltPhrase "a long passphrase" -SkipSplunk

# No prompts at all
Invoke-WindowsHardening -SaltPhrase "a long passphrase" -SkipSplunk -NoPrompt

# Preserve the existing firewall configuration and rules
Invoke-WindowsHardening -SkipFirewall -SkipPasswordChange -SkipSplunk

# Pick individual steps
Invoke-HardeningMenu
```

`Invoke-WindowsHardening` prompts for the Administrator password change, the Zulu salt phrase
(`-SaltPhrase`) and the Splunk server IP (`-SplunkIP`, or `-SkipSplunk`) as needed; `-NoPrompt`
skips the extra-port questions. RDP and WinRM are never disabled by the local path, so the
legacy `-DisableRDP`/`-DisableWinRM` are rejected and `-SkipRDP`/`-SkipWinRM`/`-PreserveManagementPort`
are accepted only as local no-ops. `-SkipFirewall` leaves firewall settings and rules untouched.

---

## Local Hardening

`Invoke-LocalHardening` hardens a machine that is not a domain controller by importing curated
policy in bulk (LGPO `/t` registry, `/s` security template) instead of changing entries one by one.
It refuses domain controllers. Run it directly or through `Invoke-WindowsHardening`.

```powershell
Invoke-LocalHardening -NoPrompt -SplunkIP 10.0.0.5 -OptIn StrictAuth -SkipSection SmbAccess
Invoke-LocalHardening -SkipPasswordChange -SkipSplunk -SkipVss -LgpoPath C:\Tools\LGPO.exe
Test-LocalHardening -OptIn StrictAuth -SkipSection SmbAccess
Restore-LocalHardeningSection -BackupPath $backupFolder -Section CommonBaseline -WhatIf
pwsh /home/Public/build-tools/Build-LocalPolicyBundle.ps1 -OutputPath .\LocalPolicy.zip
Invoke-LocalHardening -BundlePath .\LocalPolicy.zip
Invoke-LocalHardening -RenderFromCatalog          # dev fallback: render on this host instead of importing the bundle
```

- **Selection.** Sections come from the catalog. Defaults apply on every run; `-OptIn StrictAuth|LsaProtection` adds
  opt-in sections (`DefenderBaseline` is default-on; see its third-party AV warning in `docs/local-catalog/CATALOG.md`); `-SkipSection`, `-SkipChannel` (RegistryPolicy, SecurityTemplate, Firewall) and the `-Skip*` step switches remove
  work, and a skip beats an opt-in. Access sections (RDP, WinRM, SSH) are never on by default, and `-NoPrompt` does not enable them; only
  `-AccessRestriction RDP|WinRM|SSH` does.
- **SSH and management ports.** SSH TCP 22 is allowed and verified before the firewall is restricted, and 3389, 5985 and 5986 allows are
  kept. The firewall step is refused before any change if a GPO-delivered rule blocks TCP 22 or a GPO disables local firewall rule merging.
- **Applicability and LGPO.** Entries are filtered by OS support (Windows 10/11, Server 2016-2025). `LGPO.exe` is never bundled: pass
  `-LgpoPath`, or a usable local copy or the validated official download is used; an offline host without a copy fails loudly.
  Domain members: the domain GPO wins over local policy.
- **Backup.** Before any change one `LocalHardening_<timestamp>` folder is written (LGPO `/b`, `Registry.pol` snapshot, firewall export,
  auditpol backup, per-section registry state). It is a manual escape hatch. See `docs/local-section-restore.md`.
- **Verification.** `Test-LocalHardening` is read-only and reports `Applied`, `Mismatch`, `NoEvidence`, `Unavailable` or `Excluded`.
  `Applied` is readback only, not proof of runtime behaviour. Live registry value and stored policy are checked independently.
- **Bundle (default import path).** The catalog is rendered at build time into `LocalPolicy.zip` (`/home/Public/build-tools/Build-LocalPolicyBundle.ps1`); at run time
  the verified bundle is imported. With no bundle option `Invoke-LocalHardening` behaves as `-DownloadBundle`: `LocalPolicy.zip` from the repository,
  falling back to a local repo copy when offline (see Offline fallback; `loader.ps1` places a copy beside the installed module). `-BundlePath` names a zip
  explicitly, `-BundleUri` an alternate URL, and `-RenderFromCatalog` is the dev/fallback switch that renders from the catalog on the host. A stale or
  altered bundle is rejected before any change. See `docs/local-policy-bundle.md`.
- **No full-run Restore.** There is no journal or ownership tracking. `Restore-LocalHardeningSection` copies a named section back from the
  backup (preview with `-WhatIf`; stored policy records and live values are restored independently; a later policy refresh can re-apply
  stored policy; a firewall section replaces the whole firewall policy and is refused unless SSH 22 can be preserved). Passwords, accounts, VSS and Splunk
  changes from the shared steps cannot be undone by it. Otherwise revert by hand, from a VM snapshot, or by re-imaging.
- **Held and not wired.** Local ASR and auditing are held. ZeroLogon, RDP-user removal, protocol hardening and the execution policy are
  not called by the local path (`docs/local-step-disposition.md`).

The curated local-policy catalog is documented in [docs/local-catalog/CATALOG.md](docs/local-catalog/CATALOG.md). Its source data (`WindowsHardening/Data/LocalCatalog/`) and section contract are described in [SCHEMA.md](docs/local-catalog/SCHEMA.md), and frozen-step coverage, including the steps the local path drops or does not wire, is recorded in [step-disposition.md](docs/local-catalog/step-disposition.md) and `StepDisposition.psd1`. Catalog and documentation checks do not prove policy import or runtime behavior; see [DEVELOPING.md](DEVELOPING.md#local-catalog).

---

## Offline fallback for artifact pulls

The domain GPO packages (`GPO-Core.zip`, `GPO-Additional.zip`, or a `-GpoDraftUri` package), the local policy bundle (`LocalPolicy.zip`, pulled with
`Invoke-LocalHardening -DownloadBundle` or `-BundleUri`) and `loader.ps1` (`WindowsHardening.zip`, and `LocalPolicy.zip` placed beside the module; `-SkipLocalPolicy` opts out, a failed bundle fetch only warns) all go through one resolver. It tries the internet first.
If the pull fails it prints and logs a warning naming the artifact and the error, then looks for the same file in a local copy of the BYU-CCDC repo:

1. Roots passed by the caller (the loader passes its own folder), then every folder in the `CCDC_REPO_ROOT` environment variable (`;` on Windows, `:` elsewhere).
2. The repo that contains the loaded module (`<repo>\WindowsHardening` -> `<repo>`), then the current directory.
3. Desktop, Downloads, Documents and the profile folder of the current user, `%SystemDrive%\CCDC-Win-Module`, `\BYU-CCDC`, `\CCDC`, `\Tools`, `\Transfer`, and `%TEMP%`.

In each root it checks the root itself and up to two nested folders named like the repo (for example `D:\BYU-CCDC\CCDC-Win-Module`). Expected layout: the zips sit at the
repo root, with `WindowsHardening/Data/GpoBackups/*` for loose backups. The first non-empty match wins.

- **No silent use of a local copy.** A local copy always logs a **warning** with its path, SHA-256 and last-modified time, and says it is not the current online
  version. A copy older than 14 days also logs `STALE LOCAL COPY`. An internet pull logs `source: URL ...` with its SHA-256.
- **Local bundles are still verified.** A fallback `LocalPolicy.zip` goes through the same catalog-currency check as `-BundlePath`, so an out-of-date bundle is rejected before any change.
- **Nothing found.** The GPO stage reports the failure, skips GPO linking and non-GPO hardening continues; the default local bundle pull (and `-DownloadBundle`) stops before any change; the loader throws for `WindowsHardening.zip` but only warns for `LocalPolicy.zip`.
- **Loader.** When piped from the web (`irm ... | iex`) there is no local copy to search, so an offline host must run `loader.ps1` from the repo copy (or `Import-Module` it directly).
- Offline checklist: copy the whole repo to the host, set `CCDC_REPO_ROOT` if it is not beside the script, and still pass `-LgpoPath` (LGPO is never bundled).

## Functions

The main functions below show **interactive** (prompt-driven) and
**non-interactive** (parameter/`-Force`-driven) usage. Use `Get-Help <name>` for
the rest.

### `Add-RDPUsers`

Adds users to the `Remote Desktop Users` group. Without parameters it prompts
for a count and usernames; non-interactive it takes `-Users`.

```powershell
# Interactive
Add-RDPUsers

# Non-interactive
Add-RDPUsers -Users ccdcuser1,ccdcuser2 -Force
```

### `Disable-UnusedNetworkProtocols`

Disables IPv6 on active adapters and NetBIOS over TCP/IP on IP-enabled
adapters. No prompts.

```powershell
# Same in both modes (no parameters exist)
Disable-UnusedNetworkProtocols
```

### Run state

Standalone calls create a fresh run state by default. To share initialization and
results across calls, construct one state and pass it to each function:

```powershell
$State = & (Get-Module WindowsHardening) { New-HardeningRunState }
Initialize-System -State $State
Get-OperatingSystemInfo -State $State
```

### `Install-EternalBluePatch`

Downloads and installs the EternalBlue (MS17-010) patch. Requires
`Data/patchURLs.json` (bundled with the module). This is a standalone operation and
is not part of `Invoke-WindowsHardening`; installing it may require a restart to finish.
No prompts.

```powershell
Install-EternalBluePatch
```

### `Enable-AdvancedAuditing`

Enables auditing for logon, account-management, object-access, policy-change,
privilege-use, and process events, adds a file-system audit rule on each fixed
drive, and turns on firewall logging (allowed + blocked). Always non-interactive.

```powershell
Enable-AdvancedAuditing

```

### `Install-Splunk`

Downloads and runs the CCDC `splunk.ps1` to install the Splunk Universal
Forwarder, forwarding to `<IP>:9997`. `-IP` is mandatory (just the address;
`splunk.ps1` adds the port). `splunk.ps1` detects the Windows version itself;
`-Version` overrides it. `splunk.ps1` prompts for the Splunk admin password.

```powershell
Install-Splunk -IP 10.0.0.5

# Override the detected version (10, 2019, 2012R2, or "Windows Server 2019")
Install-Splunk -IP 10.0.0.5 -Version 2019

```

### `Install-AppControl`

Configures application control: WDAC where supported, otherwise AppLocker.
`Install-AppControl` only detects which path applies and dispatches to one of
two private helpers - never both in one run. WDAC is preferred when the OS is
supported (Server 2016-2025, or Windows 10/11 non-Home), `CiTool.exe` is
present in `System32`, and the ConfigCI cmdlets are available;
`CiTool.exe` deploys the policy (`CiTool --update-policy`), hot-swapping it
without a reboot on newer builds. If any WDAC prerequisite is missing
(including `CiTool.exe`), AppLocker is used instead - AppLocker does not use
`CiTool.exe`. `-Mode` defaults to `Audit`. Audit mode is VM-verified on both
paths (WDAC on Server 2025, AppLocker on Server 2016). Enforced mode is
untested; on the AppLocker path it only engages on Enterprise/Education
editions, and the bundled template ships `EnforcementMode="NotConfigured"`,
so whether enforcement actually engages there is an open question.

```powershell
Install-AppControl
Install-AppControl -Mode Audit
Install-AppControl -Mode Enforced
```

### `Invoke-HardeningMenu`

The menu has four options: `1` hardens everything, `A` re-runs setup, `B` browses
folders and runs a function, and `0` prints the execution summary. Requires an
elevated session. With `-Force -Selection`, one of these four actions runs and returns.

```powershell
# Interactive
Invoke-HardeningMenu

# Keep WinRM reachable during the full hardening run
Invoke-HardeningMenu -PreserveManagementPort

# Non-interactive: run a specific option and exit
Invoke-HardeningMenu -Force -Selection 1        # Harden everything
Invoke-HardeningMenu -Force -Selection A        # Re-run setup
```

### `Invoke-WindowsHardening`

Role dispatcher. It detects the role (ProductType and DomainRole), fails closed on missing or
contradictory facts, and calls `Invoke-DomainHardening` or `Invoke-LocalHardening` with one shared
run state. `-Role Domain|Local` asserts the role and throws on a mismatch; Local on a domain
controller is always refused. Parameters that belong to the other role are rejected. See
[Local Hardening](#local-hardening) and [Parameters and Aliases](#parameters-and-aliases).

```powershell
Invoke-WindowsHardening -SaltPhrase "a long passphrase" -SkipSplunk
Invoke-WindowsHardening -Role Local -OptIn StrictAuth -SplunkIP 10.0.0.20 -NoPrompt
Invoke-WindowsHardening -SkipFirewall -SkipPasswordChange -SkipSplunk
```

### `Invoke-DomainHardening`

Runs on a domain controller. Downloads or accepts the GPO backup ZIP, imports the
ActiveDirectory and GroupPolicy modules, imports the competition GPOs, then links the
DC policy, domain firewall policy, domain Splunk outbound policy, update interval,
domain baseline (all enforced), and selected role firewall policies. It can also add or remove named
per-computer firewall GPO exceptions using `-FirewallPortRulesToAdd` and
`-FirewallPortRulesToRemove`. It runs `gpupdate /force` before the final Splunk and
CCDC account steps. See [Domain Hardening](#domain-hardening) for scopes and examples.

### `Protect-Mimikatz`

Disables WDigest credential storage (`UseLogonCredential = 0`) to block
Mimikatz plaintext extraction. No prompts. A restart is recommended afterward.

```powershell
Protect-Mimikatz
```

### `Remove-AdminUsers`

Removes users from the administrative groups (`Domain Admins`, `Enterprise
Admins`, `Administrators` on a DC; `Administrators` on a local machine),
preserving `Administrator` plus `ccdcuser3` on a DC or `ccdcuser1` on a local
machine. No prompts.

```powershell
Remove-AdminUsers
```

### `Remove-RDPUsers`

Removes all users from `Remote Desktop Users` except the module's exclusion
list (`ccdcuser1`, `ccdcuser2`). No prompts.

```powershell
Remove-RDPUsers
```

### `Set-FirewallConfiguration`

Consolidated firewall configuration. It always creates a high-priority
`Deny All Inbound` rule, then allows specified ports. Domain-vs-local branching
is automatic based on detection.

```powershell
# Interactive (prompts for ports, confirmation)
Set-FirewallConfiguration

# Non-interactive: allow explicit ports (no prompts)
Set-FirewallConfiguration -FirewallPorts 80,443

# Keep WinRM (5985/5986) open so applying over WinRM does not lock you out
Set-FirewallConfiguration -FirewallPorts 80,443 -PreserveManagementPort

# Keep the defaults (AD ports on a DC) and add a database + web port on top
Set-FirewallConfiguration -NonInteractive -AdditionalPorts 1433,8080

# Keep the defaults, then pick extra ports from a list (or type any port)
Set-FirewallConfiguration -Prompt
```

Re-running does not duplicate rules: an existing `Allow <Protocol> <Port>` rule is
re-enabled instead. Any enabled inbound Block rule covering an allowed port is
reported, since Block rules override Allow rules.

### `Add-FirewallPort`

Opens extra inbound ports on an already-hardened firewall without resetting it
(available through the menu folder browser). Existing rules for the port are reused, not duplicated.

```powershell
Add-FirewallPort -Ports 1433               # TCP (TCP + UDP on a DC)
Add-FirewallPort -Ports "161" -Protocol UDP
```

> `-NonInteractive` (never prompt; AD ports on a DC, Deny All only otherwise)
> is what `Invoke-WindowsHardening` uses.

### `Set-ZuluPassword`

Generates or rotates Zulu passwords for existing eligible users. The Administrator
password and competition accounts are handled separately by
`Set-AdministratorPassword` and `Create-CCDCUsers`.

Competition accounts created by `Create-CCDCUsers`:

| Machine | Admin account | Standard account |
|---|---|---|
| Domain controller | `ccdcuser3` (AD, Domain Admins) | `ccdcuser2` (AD) |
| Local machine | `ccdcuser1` (local Administrators) | `ccdcuser2` (local) |

```powershell
# Interactive (prompts for users, seed, etc.)
Set-ZuluPassword

# Change the built-in Administrator password
Set-AdministratorPassword

# Create competition accounts
Create-CCDCUsers -SaltPhrase "a long passphrase"

# Generate-only from a users file (no password change)
Set-ZuluPassword -GenerateOnly -UsersFile "users.csv"

# Write zulu.log / users_zulu.csv somewhere other than the log directory
Set-ZuluPassword -OutputDirectory "C:\zulu"
```

On Linux, `-GenerateOnly` writes the generated `users_zulu.csv` to the current
working directory by default. It contains `Username,Password` rows; pass
`-OutputDirectory` to choose another location. Both platforms mask the
interactive seed prompt. Generated passwords are intentionally plaintext in
this CSV and on the Windows generate-only console output.

`-GenerateOnly` does not run administrator pre-flight checks or require an
elevated PowerShell session.

Parameter notes: `-SaltPhrase` (aliases `-s`, `-Seed`) sets the salt phrase;
`Invoke-WindowsHardening -SaltPhrase` and `Invoke-HardeningMenu -SaltPhrase`
pass it here. `-U`/`-u` both mean `-UsersFile` (PowerShell aliases
ignore case); spell out `-User` for a single user.

### `Mitigate-EternalBlue`

Enables SMBv2/v3, disables SMBv1, and requires SMB server signing (where
supported by the edition). This mitigates EternalBlue by removing SMBv1. Its
operation name in progress output and the run summary is `Mitigate EternalBlue`.
No prompts.

```powershell
Mitigate-EternalBlue
```

---

## Parameters and Aliases

Commonly used parameters and their short aliases:

| Parameter | Alias | Applies to |
|---|---|---|
| `-SkipPasswordChange` | `-sp` | `Invoke-WindowsHardening`; `Invoke-DomainHardening` |
| `-SkipAdminUserRemoval` | — | `Invoke-DomainHardening` |
| `-SkipRDP` | `-srdp` | `Invoke-WindowsHardening` (legacy local no-op) |
| `-SkipWinRM` | `-swrm` | `Invoke-WindowsHardening` (legacy local no-op) |
| `-DisableWinRM` | `-dwrm` | `Invoke-WindowsHardening` (rejected) |
| `-SkipFirewall` | — | `Invoke-WindowsHardening` |
| `-FirewallPorts` | `-f` | `Invoke-WindowsHardening`, `Set-FirewallConfiguration` |
| `-AdditionalPorts` | `-ap` | `Invoke-WindowsHardening` |
| `-SaltPhrase` | `-s` | `Invoke-WindowsHardening`, `Invoke-HardeningMenu`, `Invoke-UserHardening` |
| `-LogPath` | — | `Invoke-WindowsHardening` (default `C:\Windows\Logs\Hardening`) |
| `-PreserveManagementPort` | — | `Invoke-WindowsHardening`, `Invoke-HardeningMenu`, `Set-FirewallConfiguration` |

### `Invoke-WindowsHardening` parameters

The tables include user-facing parameters; internal plumbing parameters are omitted.

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-SkipPasswordChange` / `-sp` | switch | `$false` | Skip Zulu operations, Administrator password change, and CCDC account creation |
| `-SkipRDP` / `-srdp` | switch | `$false` | Keep RDP enabled and skip the RDP group reset, without asking |
| `-DisableRDP` / `-drdp` | switch | `$false` | Disable RDP and reset the RDP group, without asking. With neither RDP switch, the run asks whether RDP is needed after SMB hardening |
| `-SkipWinRM` / `-swrm` | switch | `$false` | Keep WinRM enabled and allow TCP 5985/5986, without asking |
| `-DisableWinRM` / `-dwrm` | switch | `$false` | Disable WinRM without adding its standard firewall allow rules, without asking. With neither WinRM switch nor `-PreserveManagementPort`, the run asks before configuring the firewall |
| `-SkipFirewall` | switch | `$false` | Leave existing firewall configuration/rules unchanged; skips firewall configuration, ZeroLogon firewall changes, and firewall-rule removals during cleanup. Other hardening and service choices still run; ignores `-FirewallPorts` and `-AdditionalPorts` |
| `-FirewallPorts` / `-f` | string[] | AD ports on a DC, none otherwise | Ports to allow; supports comma-separated (`"80, 443"`) |
| `-AdditionalPorts` / `-ap` | string[] | — | Extra ports allowed on top of `-FirewallPorts` or the defaults |
| `-NoPrompt` | switch | `$false` | Don't ask whether WinRM or RDP is needed (both are disabled unless their keep switch is given) or for extra firewall ports |
| `-SaltPhrase` / `-s` | string | — | Salt phrase for Zulu passwords (else Zulu prompts) |
| `-LogPath` | string | `C:\Windows\Logs\Hardening` | Log output directory |
| `-PreserveManagementPort` | switch | `$false` | Keep WinRM reachable (firewall rules for TCP 5985/5986, service not disabled); same as `-SkipWinRM` |
| `-SplunkIP` | string | — | Splunk server IP (else prompts) |
| `-SkipSplunk` | switch | `$false` | Skip the Splunk step (no prompt) |

### `Add-RDPUsers` parameters

| Parameter | Type | Description |
|---|---|---|
| `-Users` | string[] | Usernames to add |
| `-Force` | switch | Skip prompts (with no `-Users`, becomes a no-op) |

### `Install-Splunk` parameters

| Parameter | Type | Required | Description |
|---|---|---|---|
| `-IP` | string | Yes | Splunk server IP |
| `-Version` | string | No | Override the auto-detected Windows version (`10`, `2019`, `2012R2`, or `Windows Server 2019`) |

### `Install-AppControl` parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Mode` | string | `Audit` | `Audit` or `Enforced`. Audit is VM-verified on both the WDAC and AppLocker paths; Enforced is untested |
| `-PolicyPath` | string | — | Local WDAC policy (`.xml` or `.cip`) or AppLocker policy XML |
| `-PolicyUrl` | string | — | Absolute HTTP/HTTPS URL for a WDAC policy or AppLocker XML (use only one of `-PolicyPath` / `-PolicyUrl`) |

### `Invoke-HardeningMenu` parameters

The tables include user-facing parameters; internal plumbing parameters are omitted.

| Parameter | Type | Description |
|---|---|---|
| `-Force` | switch | Dispatch a single selection and exit (no menu loop) |
| `-Selection` | string | Menu choice when `-Force` (`0`, `A`, `B`, `1`) |
| `-FirewallPorts` | int[] | Ports passed to `Invoke-WindowsHardening` |
| `-AdditionalPorts` | int[] | Extra ports passed to `Invoke-WindowsHardening` |
| `-PreserveManagementPort` | switch | Keep WinRM reachable in `Invoke-WindowsHardening` |
| `-SplunkIP` | string | Splunk server IP (else prompts) |
| `-SaltPhrase` | string | Salt phrase for the Zulu options (else prompts) |

### `Set-FirewallConfiguration` parameters

| Parameter | Type | Description |
|---|---|---|
| `-FirewallPorts` | int[] | Ports to allow |
| `-AdditionalPorts` | int[] | Extra ports allowed on top of whichever set was chosen |
| `-Prompt` | switch | Keep the defaults (or `-FirewallPorts`), then ask for extra ports; works with `-NonInteractive` |
| `-NonInteractive` | switch | Never prompt (used by `Invoke-WindowsHardening`) |
| `-PreserveManagementPort` | switch | Keep Allow rules for WinRM (TCP 5985/5986) |

> There is **no** `-Force` parameter on `Set-FirewallConfiguration`. Prompting is
> suppressed by providing `-FirewallPorts`.

---

## PS 5.1 Compatibility

- The manifest pins `PowerShellVersion = '5.1'`.
- Target machines run stock **Windows PowerShell 5.1**; the module does **not**
  require PowerShell 7 / Core.
- Module source is written to parse as PS 5.1 — no ternary (`? :`), no `??`,
  no `-Parallel`, no pipeline chain operators, no PS7-only cmdlets.
- Keep `.ps1`/`.psm1`/`.psd1` files **ASCII-only**. PS 5.1 reads BOM-less files
  as Windows-1252, where an em dash (`—`) decodes to a closing quote and breaks
  parsing, so the whole module fails to import.
- OS detection (`Get-OperatingSystemInfo`) covers Windows 10, Windows 11, and
  Windows Server 2016/2019/2022/2025, with edition-specific service lists,
  registry paths, and feature names guarded accordingly.

---

## Troubleshooting

**`Import-Module` fails with a parse error.**
Confirm you point at the `WindowsHardening` folder (not a single file) and that
you are not mixing in PS7-only syntax. Run:
```powershell
Import-Module ./WindowsHardening -Force -Verbose
```

**`Get-Command -Module WindowsHardening` is empty after import.**
The manifest exports an explicit function list. Re-import with `-Force` and
verify the path resolves to the folder containing `WindowsHardening.psd1` /
`.psm1`.

**`Disable-UnusedNetworkProtocols` / network steps skip adapters.**
These functions rely on adapter discovery. On Server Core or headless installs
network adapter modules may be reduced; check the log for `WARNING` lines about
adapters that could not be processed.

**`Install-EternalBluePatch` reports "patchURLs.json not found".**
It ships in the module's `Data/` folder; setup re-downloads it if it was
deleted. Without internet, copy `patchURLs.json` back into `Data/` and retry.

**`Install-Splunk` download fails over TLS.**
The function forces TLS 1.2 before downloading. Check the log for the underlying
`WebException` and confirm the machine can reach `raw.githubusercontent.com`
(proxy, firewall, or no outbound internet are the usual causes).

**`Protect-Mimikatz` (WDigest) change does not "stick".**
A system restart is required for `UseLogonCredential = 0` to fully take effect.
Reboot, then re-verify the `HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
value.

**`Set-FirewallConfiguration` locks you out of remote management.**
If you apply hardening over WinRM, always pass `-PreserveManagementPort` so
Allow rules for WinRM (TCP 5985/5986) are kept. If you are already locked out,
use console access and run `Set-FirewallConfiguration -PreserveManagementPort`.

**Changing the Administrator/domain password does not appear to work on a DC.**
DC password resets go through the AD path (`Set-UserPassword`). Check what the
module detected with `(Get-OperatingSystemInfo).IsDomainController`. Detection
checks for the NTDS service, so a domain-joined member server is treated as a
local machine by design.

**A service disable is not reflected after re-run.**
Functions are safe to re-run. If a setting reverts (e.g. a service that
self-recovers), another policy may be re-applying it — check the event log and
the function's log output.

---

## Security Notes

- **WinRM / firewall.** The full run asks whether WinRM is needed and aligns the
  TCP 5985/5986 firewall rules with that choice. `-NoPrompt` disables WinRM unless
  `-SkipWinRM` or `-PreserveManagementPort` is given. RDP is disabled unless
  `-SkipRDP` is given. Plan access accordingly before applying hardening remotely.
