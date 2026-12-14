# Local hardening: disposition of the 13 frozen-package steps plus VSS

The frozen `local-gpo-hardening` package ran 13 numbered steps (step 4 has two operations) plus an
unnumbered pre-hardening VSS snapshot. This table says where each one went in the bulk-import
local path. Nothing is dropped silently. Catalog-owned section assignments come from the catalog
loop's `docs/local-catalog/step-disposition.md` (read-only input); this file records what the
machinery actually does.

There is no Restore. The one-shot pre-run backup is a manual escape hatch, and
`Restore-LocalHardeningSection` reverts one section from it (see `local-section-restore.md`).

Kinds: **Bulk** = rendered from the catalog and imported with LGPO; **Shared** = the module function
the domain path also uses, called once, never copied; **Direct** = direct mechanism (not LGPO policy);
**Dropped** = no longer performed, with the reason.

| Step | Operation | Kind | Where it lives now | Skip | Rationale / residual |
|---|---|---|---|---|---|
| 1 | Administrator password | Shared | `Set-AdministratorPassword` | `-SkipPasswordChange` | Credential change; operator must keep the result. Not a policy entry. |
| 2 | Remove admin users | Shared | `Remove-AdminUsers` | `-SkipAdminUserRemoval` | Account state, not registry policy. |
| 3 | Zulu passwords | Shared | `Set-ZuluPassword` | `-SkipPasswordChange` | Same as step 1. |
| - | VSS snapshot | Shared | `New-HardeningVssSnapshot` | `-SkipVss` | Uses disk space; runs after the backup and before the firewall. |
| 4 | Configure firewall / add ports | Direct | `Set-FirewallConfiguration -PreserveSsh` with the one-shot `firewall.wfw` | `-SkipFirewall`, `-SkipChannel Firewall`, `-SkipSection FirewallBaseline` | SSH 22 allow is established and verified before and after restriction; RDP 3389 and WinRM 5985/5986 allows are kept. A failed port prompt keeps the defaults. |
| 5 | ZeroLogon | Dropped (not wired) | `Mitigate-ZeroLogon` rewrites inbound RPC allow rules | n/a | **Not called by the local path.** The rule rewrite can cut remote RPC administration on a scored box; it stays available only as an explicit operator call. Recorded as dropped in `StepDisposition.psd1` and the catalog `step-disposition.md`; the coverage shrink is explicit. |
| 6 | EternalBlue / SMB signing | Bulk | `SmbAccess` section (SMB1/SMB2/signing registry values) | `-SkipSection SmbAccess` or `-SkipChannel RegistryPolicy` | The legacy direct writes in `Mitigate-EternalBlue` are not called, so nothing double-writes. Effect may need a service restart; no reboot is forced. Server 2016 needs native evidence (task 48). |
| 7 | Remove RDP users | Dropped (local path) | `Remove-RDPUsers` is not called | n/a | Changing who may RDP can lock the operator out. Left to an explicit operator call. |
| 8 | Mimikatz / WDigest | Bulk | `CommonBaseline` section (`UseLogonCredential=0`) | `-SkipSection CommonBaseline` | `Protect-Mimikatz` is not called, so there is no second writer. **Its read-only SeDebugPrivilege holder audit is lost** (recorded as a coverage shrink). RunAsPPL and other LSA settings are separate (`LsaProtection`). |
| 9 | Remote management | Bulk, opt-in | `RdpAccess` / `WinRmAccess` sections, selected only by `-AccessRestriction RDP\|WinRM` | not selected unless asked | `Remove-RemoteManagement` is never called by the local path. If it is called by hand on a non-DC, SSH removal is refused (forced `-SkipSSH`). RemoteRegistry and Telnet side effects of that function are unconditional, so avoid it on scored machines. |
| 10 | Unused network protocols | Dropped + Bulk (local path) | `Disable-UnusedNetworkProtocols` is not called (IPv6 and NetBIOS dropped); LLMNR, mDNS and WPAD are the separate `NameResolution` section | `-SkipSection NameResolution` | IPv6 and NetBIOS changes can break services and need per-box judgment. LLMNR, WPAD and mDNS were never part of this step; the default-on `NameResolution` section disables them for the local path (user decision 2026-12-12). **Closed on the domain side too (folded into `CCDC v1 Domain Common Baseline`, 2026-12-12): the four values are in the Common Baseline backup (spec `Data/NameResolutionGpoSpec.psd1`, import-tested on DC2019), so domain members get them from the domain GPO.** |
| 11 | Splunk | Shared | `Install-Splunk` | `-SkipSplunk` | If the address prompt fails, only Splunk is skipped. |
| 12 | CCDC users | Shared | `Create-CCDCUsers` | `-SkipPasswordChange` | Creates credentials and an admin account. |
| 13 | Execution policy | Dropped (local path) | `Set-RestrictedExecutionPolicy` is not called | n/a | Restricted can stop the operator's own scripts. It is not a catalog entry. |

## Held, not forgotten

- Local ASR and local auditing are held until the bulk version is stable (user decision). The
  `AuditPolicy` channel is rejected at selection unless skipped. No ASR rules, audit policy or
  DC-only auditing are added here.
- NetBIOS-over-TCP/IP and IPv6 disabling (frozen step 10) stay a direct step and are not applied now. LLMNR, WPAD and
  mDNS are disabled on the local path by the default-on `NameResolution` section (user decision 2026-12-12); that
  domain side is closed too (folded into `CCDC v1 Domain Common Baseline`, 2026-12-12; import-tested on DC2019), so
  domain members get the same values from the domain GPO.
- Defender settings are not applied by any direct mechanism; they come only from the `DefenderBaseline`
  catalog section, which follows the same gate and OS-support rules as every other section.

## Skip rules (one set for policy and direct steps)

- Any of `-SkipSection`, `-SkipChannel`, `-OptIn <Name>` (also accepted as `OptIn:<Name>`) and
  `-AccessRestriction RDP|WinRM|SSH` go through the dispatcher and the menu unchanged. Unknown
  section, channel or opt-in names are rejected before anything runs.
- The firewall step is skipped by `-SkipFirewall`, `-SkipChannel Firewall` or `-SkipSection FirewallBaseline`.
- The bulk import runs only when at least one selected entry belongs to a channel that is not skipped. Readback
  runs only when entries were selected.
- The one-shot backup is taken whenever any mutating step remains (passwords/accounts, admin cleanup, VSS,
  firewall, policy import, Splunk). It is skipped only when every one of them is skipped.
- A failed prompt (extra firewall ports, Splunk address) never changes access settings: the firewall keeps its defaults
  with SSH preserved and only the prompted item is skipped.

## Dispatch, overrides and access defaults

- Run `Invoke-WindowsHardening` on every machine. It detects the role from ProductType and DomainRole and calls
  `Invoke-DomainHardening` (domain controller) or `Invoke-LocalHardening` (everything else). Missing or contradictory facts stop the
  run before anything starts. `-Role Domain|Local` asserts the role and throws on a mismatch; Local on a domain controller is always
  refused. Parameters for the other role are rejected, not ignored.
- Opt-ins: `-OptIn StrictAuth|LsaProtection` (default off). `DefenderBaseline` is default-on (skip with `-SkipSection DefenderBaseline`). Skips: `-SkipSection`, `-SkipChannel`, `-SkipFirewall`,
  `-SkipPasswordChange`, `-SkipAdminUserRemoval`, `-SkipVss`, `-SkipSplunk`. A skip beats an opt-in.
- Access defaults: RDP, WinRM and SSH sections are never selected by default and `-NoPrompt` does not select them; only
  `-AccessRestriction RDP|WinRM|SSH` does. The local path never disables SSH, and `-DisableRDP`/`-DisableWinRM` are rejected.
- SSH22 and management ports: before the firewall is restricted, TCP 22 is allowed and verified, and 3389, 5985 and 5986 allows are
  kept. The firewall step is refused before any change if a GPO-delivered rule blocks TCP 22 or a GPO disables local rule merging.
- Applicability: each catalog entry is filtered by OS support (Win10/11, Server 2016-2025); unsupported or unresolved entries are
  excluded with a reason, and hosts with third-party antivirus get a warning for Defender sections. A bad selection or preflight stops
  the run before the backup. An offline host needs `-LgpoPath`; LGPO is never bundled.
- Verification: `Test-LocalHardening` reports `Applied`, `Mismatch`, `NoEvidence`, `Unavailable` or `Excluded`.
- **There is no full-run Restore.** Only `Restore-LocalHardeningSection` from the one-shot backup (preview with `-WhatIf`), manual
  reversion, or a snapshot. Shared-step effects (passwords, accounts, VSS, Splunk) are not undone by section restore.
- ZeroLogon: **not wired**. After the catalog merge the catalog `StepDisposition.psd1` and `docs/local-catalog/step-disposition.md` agree: ZeroLogon, RemoveRdpUsers, UnusedNetworkProtocols and ExecutionPolicy are `dropped`, and the Mimikatz SeDebugPrivilege audit is recorded as lost. This document is the source of truth. See `machinery-merge-back.md`.
