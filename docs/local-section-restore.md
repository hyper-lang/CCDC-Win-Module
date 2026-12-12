# Local section restore

`Restore-LocalHardeningSection` restores explicitly named sections from a
`New-LocalHardeningBackup` folder. It reads the captured section locators and
prior state; it does not consult the current catalog. Use `-WhatIf` to preview
the named registry values, stored policy records, security template targets,
policy refresh, and any firewall import before applying them.

Registry values and their stored `Registry.pol` records are independent
captured states. Restore updates only those named values and records, leaving
other values and policy records untouched. Security settings are restored
with a minimal generated template through LGPO `/s`. A firewall section uses
the captured `firewall.wfw` file. That import replaces the entire Windows
Firewall policy, including profiles and rules outside the selected section;
restore refuses unless SSH TCP 22 can be preserved and verified.

Policy state is applied first, then computer policy is refreshed, and live
registry values are restored afterward. A later policy refresh, including
background Group Policy processing, can apply the then-current stored policy
over those live values. The live value and stored policy record may therefore
remain different, as they were at capture time. Restore verifies both sources
separately and reports a mismatch or unavailable readback as a failure.

This command is an explicit copy-back from the one-shot backup, not a journal
or ownership system. It does not track later edits or discover which section
last changed a setting. Keep the backup for manual recovery. Firewall restore
is broad by nature; inspect its preview and capture before confirming it.

## Command and preview

```powershell
Restore-LocalHardeningSection -BackupPath <LocalHardening_timestamp folder> -Section CommonBaseline -WhatIf
Restore-LocalHardeningSection -BackupPath <folder> -Section SmbAccess,FirewallBaseline -LgpoPath C:\Tools\LGPO.exe
```

`-BackupPath` and `-Section` are required. `-WhatIf` lists every value, stored policy record, template target, policy refresh
and firewall import and changes nothing. The capture is validated before any change; a bad or incomplete capture fails loudly.
LGPO is never downloaded here (an offline host needs `-LgpoPath` or an already-installed copy).

## Backup layout

`Invoke-LocalHardening` writes one folder per run, `LocalHardening_<timestamp>`, under `-BackupPath` (default `LocalBackup` in the
hardening log folder). It is taken before anything mutates, outside the error-swallowing step wrapper, so a capture failure stops the run.

| File | Content |
|---|---|
| `LGPO/` | `LGPO /b` backup (source of stored `Registry.pol` records) |
| `Registry.pol.snapshot` | copy of the machine `Registry.pol` |
| `RegistryState.json` | per-section live values (type, data or explicit absent) and stored records |
| `SectionArtifacts.json` | section index: which files belong to which section |
| `security.inf`, `audit.csv`, `firewall.wfw` | secedit export, auditpol backup, firewall export, only when a captured section uses them |

Live registry state and stored policy state are captured and restored independently, so they may legitimately differ.

## Limits you must know

- **Scoped restoration.** Only the named section's own captured values and records change. A key shared with another section keeps that
  section's values. Nothing is restored by importing a whole key.
- **Whole-firewall breadth.** A firewall section imports `firewall.wfw` and replaces the entire firewall policy, not only the section's
  rules. It is refused unless SSH TCP 22 can be preserved and verified, including when a GPO-delivered rule or a GPO setting that
  disables local rule merging conflicts. Management ports (3389, 5985, 5986) are not the guarantee; SSH is.
- **Delayed activation and later refresh.** Restored live values are not pinned. A later `gpupdate` or background Group Policy
  refresh re-applies whatever stored policy exists then. Some settings need a service restart or reboot to take effect, in either direction.
- **No full-run Restore.** There is no `Restore-LocalHardening`, journal or ownership tracking, and no detection of edits made after the run.
- **Shared-step effects cannot be undone by section restore:** Administrator, Zulu and CCDC account passwords and accounts, admin-group
  cleanup, VSS snapshots, Splunk installation, and an LGPO acquired during the run.
- **Manual reversion.** Without a section restore: set or delete the registry value by hand, remove the matching record with the
  same LGPO `/t` format using `DELETE`, import `firewall.wfw` with `netsh advfirewall import` (mind SSH 22), or use a VM snapshot or re-image.
  Keep the backup folder.
