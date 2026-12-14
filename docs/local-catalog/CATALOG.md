<!-- GENERATED FILE: run tests/tools/Export-LocalCatalogDoc.ps1; do not edit by hand. -->
# Local hardening catalog

This generated catalog documents the curated local policy sections. Domain GPOs take precedence over local policy on domain members. Local policy reversion is manual; this project does not provide a full Restore command or journal.

Section restore is a planned machinery behavior: the operator explicitly restores a section from its one-shot backup, with preview and readback. It restores captured live registry values and stored policy records independently. Previously absent values or records are removed; prior records are restored even when they differ from live values. Shared registry keys preserve values owned by other sections. Non-registry exports cover the breadth of tagged LGPO backups, firewall exports and auditpol backups; these exports are broader than a single section and are not proof that a narrow section-only restore is implemented.

Evidence statuses: `Untested` means authored data only. `LabReadOnly` means the exact key, value name, type and data (or template key and value) was read back on a lab host without a bulk import, as recorded in a retained result artifact. A read-only observation is not proof of import correctness, activation, OS support or runtime behavior; the hosts may hold the value from OS defaults or earlier lab work. `LabImport` is reserved for a value imported and read back through the bulk path.

## Section index

| Draft policy | Intended use | Runtime edits / scope |
|---|---|---|
| CCDC v1 Local Common Baseline | Baseline credential hardening on a member or standalone machine\. Mirrors only the reviewed Accept\-Default values of CCDC v1 Domain Common Baseline \(all already OS defaults except the update\-reboot guard\); the rest of that large baseline is not copied\. | Catalog default: machinery is planned to apply this section unless skipped; the existing module contract has \-SkipMimikatz for its shared step\. The WDigest value overlaps CCDC v1 Domain Common Baseline\. Precedence: on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 Domain Common Baseline |
| CCDC v1 Local Common Baseline \(Strict\) | Stronger authentication hardening for machines whose scored services and clients are known to handle SMB signing, NTLMv2 and LDAP signing\. Mirrors the reviewed Accept\-OptIn rows of CCDC v1 Domain Common Baseline; never applied by default\. | Opt\-in switch StrictAuth, default off: applied only when the operator passes StrictAuth\. Test scored services \(Samba/NAS shares, printers, scanners, old clients\) first\. Precedence: on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 Domain Common Baseline |
| CCDC v1 Local Defender Baseline | Policy\-key equivalent of the module Enable\-Defender preference calls, mirroring the CCDC v1 Defender Baseline GPO subset that is safe to review per entry\. Gives standalone machines the same Defender posture as domain members\. | Default\-on \(Gate None, user direction 2026\-12\-14\): applied on every local run unless skipped with \-SkipSection DefenderBaseline\. KNOWN THIRD\-PARTY AV TENSION: these registry policy pins keep Defender real\-time and behavior monitoring on and cannot be overridden by Set\-MpPreference, so on a box with a third\-party AV they force Defender on alongside it; the Enable\-Defender gate \(2026\-12\-14\) stands down in that case but the policy pins still apply, and the machinery must warn\. The policy keys pin these settings, so the module Enable\-Defender Set\-MpPreference calls can no longer change them while the section is applied \(Enable\-Defender reports them as policy\-managed\)\. With a third\-party AV registered the module leaves real\-time and behavior monitoring alone; the machinery must warn before pinning them on\. Precedence: on domain members the CCDC v1 Defender Baseline GPO wins over local policy\.; domain counterpart: CCDC v1 Defender Baseline |
| CCDC v1 Local Firewall Baseline | Gives the one\-shot firewall export a section tag so the firewall state can be restored per section\. It carries no policy of its own\. | Default: tags the one\-shot firewall export on every local hardening run\. Firewall changes stay a direct mechanism outside the bulk import, with the SSH22 allow rule preserved so hardening cannot cut operator access; the operator skips that step by its own switch\. Precedence: on domain members the domain GPO wins over local firewall rules\.; domain counterpart: CCDC v1 Domain Firewall Baseline |
| CCDC v1 Local LSA Protection | Where RunAsPPL=2 is enforced, it protects LSASS from unsigned plug\-ins and credential\-dumping access\. Microsoft documents value 2 enforcement for Windows 11 22H2 and later, not server releases; other OS support remains unestablished\. | Opt\-in switch LsaProtection, default off: apply only on verified Windows 11 22H2 or later after the operator passes LsaProtection\. Other listed OS families remain unestablished and are not applied\. A reboot is required before protection can take effect; hardening never reboots\. Precedence: on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 Domain Common Baseline |
| CCDC v1 Local Name Resolution | Closes the LLMNR, mDNS and WPAD poisoning paths on a member or standalone machine\. DNS stays the only name\-resolution path; SSH, RDP and WinRM are not changed\. Fills the LLMNR/WPAD/mDNS gap that the frozen package never covered; the same four values are also set by the domain GPO CCDC v1 Domain Common Baseline \(folded in 2026\-12\-12, spec NameResolutionGpoSpec\.psd1\), so domain members get them from the domain and this section covers non\-domain machines\. | Default: applied on every local hardening run unless the operator skips the NameResolution section \(for example on a workgroup host that depends on LLMNR or a host that finds its proxy through WPAD\)\. The domain GPO CCDC v1 Domain Common Baseline sets the same four values, so on domain members the domain GPO wins over local policy \(domain precedence\) with the same values and no conflict; this section is the same hardening for machines the domain GPO does not reach\.; domain counterpart: CCDC v1 Domain Common Baseline |
| CCDC v1 Local RDP Access | Optional counterpart of CCDC v1 RDP Access, which keeps RDP open\. Here the operator can choose to close RDP on a machine where it is not needed\. Never applied by default\. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps RDP open, while local deny/off is the standalone posture when this opt\-in section is selected\. | Channel gate RDP, default off: applied only when the operator explicitly selects the RDP channel of Remove Remote Management \(the module equivalent is running without \-SkipRDP\)\. SSH22 is never touched\. Precedence: CCDC v1 RDP Access keeps the path open and on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 RDP Access |
| CCDC v1 Local SMB Access | SMB server hardening on a member or standalone machine: removes the SMB1 attack surface and requires signing\. This does not change SSH, RDP or WinRM, but may reject SMB clients or scored services that cannot sign or depend on anonymous access\. | Default: applied on every local hardening run unless the operator skips the SmbAccess section \(for example when a non\-signing SMB client must keep working\)\. The domain counterpart CCDC v1 SMB Access does not set SMB1/SMB2\. Overlap is declared against two domain GPOs: CCDC v1 Domain Common Baseline also sets both signing values and the RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous and RestrictNullSessAccess values \(see the domain precedence of each entry\), and CCDC v1 SMB Access sets the anonymous\-access values and the Guest account\. Precedence: on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 SMB Access, CCDC v1 Domain Common Baseline |
| CCDC v1 Local WinRM Access | Optional counterpart of CCDC v1 WinRM Access, which preserves WinRM\. Here the operator can choose to stop WinRM from auto\-configuring listeners on a machine where it is not needed\. Never applied by default\. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps WinRM available, while local deny/off is the standalone posture when this opt\-in section is selected\. | Channel gate WinRM, default off: applied only when the operator explicitly selects the WinRM channel of Remove Remote Management \(the module equivalent is running without \-SkipWinRM\)\. SSH22 is never touched\. Precedence: CCDC v1 WinRM Access keeps WinRM available and on domain members the domain GPO wins over local policy\.; domain counterpart: CCDC v1 WinRM Access |

## CCDC v1 Local Common Baseline

**Purpose:** Baseline credential hardening on a member or standalone machine\. Mirrors only the reviewed Accept\-Default values of CCDC v1 Domain Common Baseline \(all already OS defaults except the update\-reboot guard\); the rest of that large baseline is not copied\. Credential\-protection and safe\-default subset of the common baseline: WDigest caching off \(frozen step 8, Patch Mimikatz\), no LM hash storage, no cleartext SMB client passwords, the legacy SMB1 client signing\-enable value retained for parity, and no automatic update reboot while users are logged on\.
**Domain counterpart:** CCDC v1 Domain Common Baseline
**Apply scope:** channels `RegistryPolicy`; gate `None`; default enabled: `True`. Catalog default: machinery is planned to apply this section unless skipped; the existing module contract has \-SkipMimikatz for its shared step\. The WDigest value overlaps CCDC v1 Domain Common Baseline\. Precedence: on domain members the domain GPO wins over local policy\.
**Precedence:** Catalog default: machinery is planned to apply this section unless skipped; the existing module contract has \-SkipMimikatz for its shared step\. The WDigest value overlaps CCDC v1 Domain Common Baseline\. Precedence: on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse plus registry reads for WDigest UseLogonCredential/Negotiate, Lsa NoLMHash, Workstation EnablePlainTextPassword/EnableSecuritySignature, and Windows Update NoAutoRebootWithLoggedOnUsers\. Reports NoEvidence where a read cannot run; never mutates and never downloads\. Readback proves stored/live values only, not delayed activation or runtime behavior\.

### `CommonBaseline.LsaNoLMHash`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `NoLMHash` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Stops Windows storing the weak LM password hash for new or changed passwords\.
**Rationale:** Default since Vista, so it guards against re\-enable\. Only affects how the next password is stored; no logon path, SSH, RDP or WinRM access changes\.
**Breakage risk (Low):** Pre\-Vista clients that authenticate with LM hashes only could fail after a password change; none are expected on scored hosts\.
**Activation / reboot:** reboot required `False`. No reboot\. Applies at the next password change; existing stored hashes are not rewritten\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already 1\.); Win11: Supported (Default is already 1\.); Server2016: Supported (Honored on 2016; default already 1\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `CommonBaseline.NoAutoRebootWithLoggedOnUsers`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `NoAutoRebootWithLoggedOnUsers` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Stops Windows Update from automatically restarting the machine while a user is logged on\.
**Rationale:** Removes a mid\-competition reboot risk\. It only changes the automatic restart after updates; updates still install and operators can restart manually\.
**Breakage risk (Low):** A pending update restart waits for the operator, so patches may stay incomplete until a manual restart\.
**Activation / reboot:** reboot required `False`. No reboot, and it prevents one\. Hardening never reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (Honored on 2016 \(Windows Update Automatic Updates policy\)\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`; these are independent states.

### `CommonBaseline.WDigestNegotiateOff`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` / `Negotiate` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Stops the WDigest provider from being negotiated for authentication, completing the WDigest credential\-caching protection\.
**Rationale:** Companion to UseLogonCredential=0\. Value 0 is the OS default on supported releases, so the policy only guards against re\-enable\. SSH, RDP, WinRM, NTLM and Kerberos paths are untouched\.
**Breakage risk (Low):** Only legacy WDigest digest\-authentication consumers could be affected; scored services on supported releases do not use WDigest\.
**Activation / reboot:** reboot required `False`. Not forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already off\.); Win11: Supported (Default is already off\.); Server2016: Supported (Honored on 2016; default already off\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`; these are independent states.

### `CommonBaseline.WDigestUseLogonCredentialOff`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` / `UseLogonCredential` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Stops WDigest from keeping reusable plaintext logon credentials in LSASS memory, which removes the cleartext passwords Mimikatz sekurlsa::wdigest would read\.
**Rationale:** The value is already 0 by default on Windows 10, Windows 11 and Server 2016 and later, so on these releases the explicit policy only guards against something re\-enabling it\. It affects only WDigest HTTP digest authentication that needs cached cleartext; NTLM, Kerberos, SSH, RDP and WinRM paths are untouched\.
**Breakage risk (Low):** Only applications that still use WDigest digest authentication with cached credentials \(legacy IIS digest auth, old SSO components\) could prompt again\. Scored services on supported releases do not depend on it\.
**Activation / reboot:** reboot required `False`. Not forced\. The module Protect\-Mimikatz step only recommends a restart; credentials already cached in memory stay until the user logs off or the host reboots\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already 0; explicit policy guards against re\-enable\.); Win11: Supported (Default is already 0; explicit policy guards against re\-enable\.); Server2016: Supported (Default is already 0 \(the KB2871997 behavior is built in on 2016\); no 2016 gap for this value\.); Server2019: Supported (Default is already 0\.); Server2022: Supported (Default is already 0\.); Server2025: Supported (Default is already 0\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`; these are independent states.

### `CommonBaseline.WorkstationPlainTextPasswordOff`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `EnablePlainTextPassword` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Blocks the SMB client from sending cleartext passwords to SMB servers that ask for them\.
**Rationale:** Value 0 is the OS default, so it pins the safe value\. Modern SMB servers never require cleartext passwords; client access to scored services is unchanged\.
**Breakage risk (Low):** Very old non\-Microsoft SMB servers that only accept plaintext passwords would refuse this client; none are expected on a scored box\.
**Activation / reboot:** reboot required `False`. Not forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already 0\.); Win11: Supported (Default is already 0\.); Server2016: Supported (Honored on 2016; default already 0\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`; these are independent states.

### `CommonBaseline.WorkstationSigningEnable`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `EnableSecuritySignature` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Legacy SMB1 client signing\-enable value retained for frozen step parity\. Microsoft documents that EnableSecuritySignature is ignored for SMB2 and later\.
**Rationale:** Retained for frozen step parity\. This value alone does not require signing, and Microsoft documents that SMB2/3 ignores it; RequireSecuritySignature controls whether modern SMB signing is required\. It does not cut off clients by itself\.
**Breakage risk (Low):** No SMB2/3 effect from this value alone; no server is refused by it\. Runtime impact on SMB1 is untested\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Microsoft documents this legacy setting as SMB1\-only; the Workstation service may need restarting for registry changes to take effect\. Hardening never restarts it\.
**OS support:** Win10: Supported (SMB2\+ ignores this value; effect is limited to SMB1\.); Win11: Supported (SMB2\+ ignores this value; effect is limited to SMB1\.); Server2016: Supported (SMB2\+ ignores this value; effect is limited to SMB1\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`; these are independent states.


## CCDC v1 Local Common Baseline \(Strict\)

**Purpose:** Stronger authentication hardening for machines whose scored services and clients are known to handle SMB signing, NTLMv2 and LDAP signing\. Mirrors the reviewed Accept\-OptIn rows of CCDC v1 Domain Common Baseline; never applied by default\. Opt\-in strict authentication subset of the common baseline: SMB client signing required, NTLMv2\-only \(LmCompatibilityLevel 5\), NTLM 128\-bit session security for client and server, remote SAM restricted to Administrators, and LDAP client signing required\.
**Domain counterpart:** CCDC v1 Domain Common Baseline
**Apply scope:** channels `RegistryPolicy`; gate `OptIn:StrictAuth`; default enabled: `False`. Opt\-in switch StrictAuth, default off: applied only when the operator passes StrictAuth\. Test scored services \(Samba/NAS shares, printers, scanners, old clients\) first\. Precedence: on domain members the domain GPO wins over local policy\.
**Precedence:** Opt\-in switch StrictAuth, default off: applied only when the operator passes StrictAuth\. Test scored services \(Samba/NAS shares, printers, scanners, old clients\) first\. Precedence: on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse of the machine policy plus registry reads of each value\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

### `CommonBaselineStrict.LdapClientIntegrityRequireSigning`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LDAP` / `LDAPClientIntegrity` = REG_DWORD `2` (RegistryPolicy)
**Effect:** Requires LDAP signing for LDAP binds made from this host \(2 = require signing\)\.
**Rationale:** OptIn only\. Prevents unsigned LDAP binds from this client being tampered with or relayed\. Only outbound LDAP from this machine is affected; SSH, RDP, WinRM and SMB paths are untouched\.
**Breakage risk (Medium):** Applications on this host that perform simple LDAP binds to directory servers that do not support signing fail to bind\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored\.); Win11: Supported (Honored\.); Server2016: Supported (Honored\.); Server2019: Supported (Honored\.); Server2022: Supported (Honored\.); Server2025: Supported (Honored\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `2`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LDAP`; these are independent states.

### `CommonBaselineStrict.LmCompatibilityLevel5`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `LmCompatibilityLevel` = REG_DWORD `5` (RegistryPolicy)
**Effect:** Sends and accepts NTLMv2 only; domain controllers \(and this host\) refuse LM and NTLMv1 authentication\.
**Rationale:** OptIn only\. Removes the weak LM/NTLMv1 challenge\-response paths that make captured hashes easy to crack\. Kerberos, SSH, RDP and WinRM \(Kerberos/NTLMv2\) are unaffected, but old clients are cut off, so it must be a deliberate switch\.
**Breakage risk (High):** Old Samba \(pre\-3\.0 style\), scanners, printers, legacy appliances and any scored service that authenticates with LM or NTLMv1 stop logging in\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored; level 5 is the strictest client\+server setting\.); Win11: Supported (Honored; level 5 is the strictest client\+server setting\.); Server2016: Supported (Honored; level 5 is the strictest client\+server setting\.); Server2019: Supported (Honored; level 5 is the strictest client\+server setting\.); Server2022: Supported (Honored; level 5 is the strictest client\+server setting\.); Server2025: Supported (Honored; level 5 is the strictest client\+server setting\.)
**Domain precedence:** overlaps None. No domain GPO in this repo sets this value, so there is no precedence conflict\. On domain members a domain GPO or a non\-CCDC policy could still set it and would win over local policy\.
**Readback:** `RegistryRead`; expected `5`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `CommonBaselineStrict.NtlmMinClientSec128`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `NTLMMinClientSec` = REG_DWORD `537395200` (RegistryPolicy)
**Effect:** Requires NTLMv2 session security and 128\-bit encryption for outbound NTLM \(0x20080000 = 537395200\)\.
**Rationale:** OptIn only\. Raises the floor for NTLM sessions this host starts, same breakage class as LmCompatibilityLevel=5\. Kerberos and SSH paths are untouched\.
**Breakage risk (High):** Outbound NTLM connections to servers that cannot negotiate NTLMv2 with 128\-bit security \(old Samba, NAS, appliances\) fail\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored\.); Win11: Supported (Honored\.); Server2016: Supported (Honored\.); Server2019: Supported (Honored\.); Server2022: Supported (Honored\.); Server2025: Supported (Honored\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `537395200`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`; these are independent states.

### `CommonBaselineStrict.NtlmMinServerSec128`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `NTLMMinServerSec` = REG_DWORD `537395200` (RegistryPolicy)
**Effect:** Requires NTLMv2 session security and 128\-bit encryption for inbound NTLM \(0x20080000 = 537395200\)\.
**Rationale:** OptIn only\. Server side of NTLMMinClientSec\. It rejects weak inbound NTLM clients, so it can cut off scored\-service clients and is not a default\. SSH, Kerberos, RDP with NLA over Kerberos and WinRM Kerberos paths are unaffected\.
**Breakage risk (High):** Clients of scored services that only offer NTLMv1 or 56\-bit sessions \(old Samba clients, scanners, legacy apps\) are rejected\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored\.); Win11: Supported (Honored\.); Server2016: Supported (Honored\.); Server2019: Supported (Honored\.); Server2022: Supported (Honored\.); Server2025: Supported (Honored\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `537395200`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`; these are independent states.

### `CommonBaselineStrict.RestrictRemoteSamAdminsOnly`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `RestrictRemoteSAM` = REG_SZ `O:BAG:BAD:(A;;RC;;;BA)` (RegistryPolicy)
**Effect:** Limits remote SAM enumeration \(SAMR calls\) to members of Administrators, which blocks anonymous and low\-privilege account and group enumeration\.
**Rationale:** OptIn only\. The value is the OS default on Windows 10 1607\+/Server 2016\+, so on supported releases this mostly guards against re\-widening\. Administrator access, SSH, RDP and WinRM are untouched; only non\-admin remote SAMR callers are affected\.
**Breakage risk (Medium):** Non\-admin tools or services that enumerate local users and groups remotely through SAMR fail; scored services rarely do this\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored; default is already admin\-only\.); Win11: Supported (Honored; default is already admin\-only\.); Server2016: Supported (Honored on 2016 \(build 1607\+\); the default is already admin\-only, so no 2016 gap\.); Server2019: Supported (Honored; default is already admin\-only\.); Server2022: Supported (Honored; default is already admin\-only\.); Server2025: Supported (Honored; default is already admin\-only\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `O:BAG:BAD:(A;;RC;;;BA)`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `CommonBaselineStrict.SmbClientSigningRequired`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `RequireSecuritySignature` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Makes the SMB client refuse to talk to servers that do not sign SMB traffic, blocking SMB relay and tamper attacks from the client side\.
**Rationale:** OptIn only\. The client can no longer connect to SMB servers that do not support signing, so it is not a silent default\. Local SSH, RDP and WinRM access and inbound SMB are unchanged\. Pairs with the Default\-enabled client signing value \(EnableSecuritySignature=1\) in CommonBaseline\.
**Breakage risk (High):** Scored boxes that read files from Samba, NAS appliances, old printers or scanners with SMB signing off lose that connection \(shares fail with an access or signing error\)\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Microsoft registry\-change guidance calls for restarting the Workstation service; policy/live activation is not immediate evidence\. Hardening never restarts the service\.
**OS support:** Win10: Supported (Honored\.); Win11: Supported (Honored\.); Server2016: Supported (Honored\.); Server2019: Supported (Honored\.); Server2022: Supported (Honored\.); Server2025: Supported (Honored\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`; these are independent states.


## CCDC v1 Local Defender Baseline

**Purpose:** Policy\-key equivalent of the module Enable\-Defender preference calls, mirroring the CCDC v1 Defender Baseline GPO subset that is safe to review per entry\. Gives standalone machines the same Defender posture as domain members\. Default\-on Defender policy keys: real\-time, behavior, IOAV, on\-access and script scanning on; heuristics, archive and removable\-drive scanning on; MAPS Advanced; block at first sight; PUA protection; automatic server\-role exclusions kept; update signatures on startup\.
**Domain counterpart:** CCDC v1 Defender Baseline
**Apply scope:** channels `RegistryPolicy`; gate `None`; default enabled: `True`. Default\-on \(Gate None, user direction 2026\-12\-14\): applied on every local run unless skipped with \-SkipSection DefenderBaseline\. KNOWN THIRD\-PARTY AV TENSION: these registry policy pins keep Defender real\-time and behavior monitoring on and cannot be overridden by Set\-MpPreference, so on a box with a third\-party AV they force Defender on alongside it; the Enable\-Defender gate \(2026\-12\-14\) stands down in that case but the policy pins still apply, and the machinery must warn\. The policy keys pin these settings, so the module Enable\-Defender Set\-MpPreference calls can no longer change them while the section is applied \(Enable\-Defender reports them as policy\-managed\)\. With a third\-party AV registered the module leaves real\-time and behavior monitoring alone; the machinery must warn before pinning them on\. Precedence: on domain members the CCDC v1 Defender Baseline GPO wins over local policy\.
**Precedence:** Default\-on \(Gate None, user direction 2026\-12\-14\): applied on every local run unless skipped with \-SkipSection DefenderBaseline\. KNOWN THIRD\-PARTY AV TENSION: these registry policy pins keep Defender real\-time and behavior monitoring on and cannot be overridden by Set\-MpPreference, so on a box with a third\-party AV they force Defender on alongside it; the Enable\-Defender gate \(2026\-12\-14\) stands down in that case but the policy pins still apply, and the machinery must warn\. The policy keys pin these settings, so the module Enable\-Defender Set\-MpPreference calls can no longer change them while the section is applied \(Enable\-Defender reports them as policy\-managed\)\. With a third\-party AV registered the module leaves real\-time and behavior monitoring alone; the machinery must warn before pinning them on\. Precedence: on domain members the CCDC v1 Defender Baseline GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse of the machine policy plus registry reads of each value under the Defender policy keys\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

### `DefenderBaseline.ExclusionsKeepAutoExclusions`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions` / `DisableAutoExclusions` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Keeps the automatic server\-role exclusions on \(DisableAutoExclusions=0\)\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Keeping the built\-in role exclusions protects scored\-service performance and avoids Defender scanning database and log paths\. Mirrors the domain value\.
**Breakage risk (Low):** None expected; this is the Defender default\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions`; these are independent states.

### `DefenderBaseline.PuaProtectionEnabled`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` / `PUAProtection` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Blocks potentially unwanted applications \(PUA protection Enabled, value 1\)\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. PUA blocking can block admin and security tools the operators use\. The module uses Enabled \(Enforced mode\) or AuditMode \(Audit, the default\); this entry pins the blocking value 1, so it is stricter than the module default\. No domain GPO sets it\. Server 2016 support is Partial and unverified\.
**Breakage risk (High):** Legitimate admin tools, key generators and bundled installers that Defender classes as PUA are blocked or removed\. Accepted risk, keep default\-on: the user directed this section default\-on 2026\-12\-14\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Partial (Gap: the Server 2016 inbox Defender may not honor this policy value; support is unverified \(no lab evidence\)\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps None. No domain GPO in this repo sets this value, so there is no precedence conflict\. On domain members a domain GPO or a non\-CCDC policy could still set it and would win over local policy\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`; these are independent states.

### `DefenderBaseline.RtpDisableBehaviorMonitoring`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection` / `DisableBehaviorMonitoring` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins Defender behavior monitoring on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Same class as real\-time monitoring: it pins a setting the module sets through Set\-MpPreference, and with a third\-party AV registered the module leaves behavior monitoring alone, so the machinery must warn\. Operator access paths are unaffected\.
**Breakage risk (Medium):** Adds CPU load and can flag legitimate admin tooling as suspicious behavior\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`; these are independent states.

### `DefenderBaseline.RtpDisableIoavProtection`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection` / `DisableIOAVProtection` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins scanning of downloaded files and attachments on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Scans files as they are downloaded or opened from attachments; the module also enables this through Set\-MpPreference\. Operator access paths are unaffected\.
**Breakage risk (Medium):** A downloaded file that Defender flags is blocked or quarantined, which can remove a scored\-service payload or an operator tool\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`; these are independent states.

### `DefenderBaseline.RtpDisableOnAccessProtection`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection` / `DisableOnAccessProtection` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins on\-access file scanning on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Same class as real\-time monitoring \(D1\)\. Third\-party AV warning applies: Defender on\-access scanning next to another AV can duplicate scanning and slow file I/O\. Operator access paths are unaffected\.
**Breakage risk (High):** On\-access scanning can quarantine scored content and slow disk\-heavy scored services\. Accepted risk, keep default\-on: the user directed this section default\-on 2026\-12\-14\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`; these are independent states.

### `DefenderBaseline.RtpDisableRealtimeMonitoring`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection` / `DisableRealtimeMonitoring` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins Defender real\-time monitoring on \(DisableRealtimeMonitoring=0\), so it cannot be switched off from the UI or Set\-MpPreference\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Real\-time protection pins Defender RTP on, so Set\-MpPreference cannot override it\. WARNING: with a third\-party AV registered the Enable\-Defender gate stands down, but this policy pin still forces Defender RTP on next to the other AV\. Local SSH, RDP and WinRM are unaffected\.
**Breakage risk (High):** Real\-time scanning can quarantine scored web content, scripts or service binaries it flags, and adds CPU and disk load on small scored boxes\. Accepted risk, keep default\-on: the user directed this section default\-on 2026\-12\-14\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`; these are independent states.

### `DefenderBaseline.RtpDisableScriptScanning`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection` / `DisableScriptScanning` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins AMSI script scanning on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Script scanning can block PowerShell or script tools that Defender flags as malicious, including operator utilities, so it is a deliberate switch\. SSH, RDP and WinRM transport themselves are unaffected\.
**Breakage risk (Medium):** Operator PowerShell tools or scored\-service scripts that match Defender signatures are blocked at run time\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`; these are independent states.

### `DefenderBaseline.ScanDisableArchiveScanning`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan` / `DisableArchiveScanning` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins scanning inside archive files \(zip, cab\) on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. The module Enable\-Defender sets this same preference through Set\-MpPreference; it is not in the domain Defender baseline, so no domain GPO sets it\. Operator access paths are unaffected\.
**Breakage risk (Low):** Scans of large archives take longer and can add disk and CPU load\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps None. No domain GPO in this repo sets this value, so there is no precedence conflict\. On domain members a domain GPO or a non\-CCDC policy could still set it and would win over local policy\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan`; these are independent states.

### `DefenderBaseline.ScanDisableHeuristics`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan` / `DisableHeuristics` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins Defender heuristic detection on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Heuristics raise detection coverage but also the false\-positive rate, which can quarantine scored files or operator tools\. Operator access paths are unaffected\.
**Breakage risk (Medium):** Higher false\-positive rate: a scored service binary or script can be quarantined by a heuristic match\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan`; these are independent states.

### `DefenderBaseline.ScanDisableRemovableDriveScanning`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan` / `DisableRemovableDriveScanning` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins scanning of removable drives \(USB media\) on during full scans\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Low risk: only affects scans that include removable media\. Operator access paths are unaffected\.
**Breakage risk (Low):** Full scans take longer when removable media is attached; otherwise no effect\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan`; these are independent states.

### `DefenderBaseline.SignatureUpdateOnStartup`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates` / `UpdateOnStartUp` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Checks for Defender signature updates at startup\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Only triggers an update check at boot; does not require internet to succeed\.
**Breakage risk (Low):** None expected; a failed update check at startup is harmless\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates`; these are independent states.

### `DefenderBaseline.SpynetDisableBlockAtFirstSeen`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet` / `DisableBlockAtFirstSeen` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Pins block\-at\-first\-sight \(cloud\-delivered blocking of new files\) on\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. Needs MAPS cloud reporting; block\-at\-first\-sight can hold a never\-seen file while the cloud verdict returns, which can delay or block a scored payload\. Server 2016 support is Partial and unverified\.
**Breakage risk (Medium):** New or rare files can be blocked or delayed pending a cloud verdict\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Partial (Gap: the Server 2016 inbox Defender may not honor this policy value; support is unverified \(no lab evidence\)\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`; these are independent states.

### `DefenderBaseline.SpynetReportingAdvanced`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet` / `SpynetReporting` = REG_DWORD `2` (RegistryPolicy)
**Effect:** Sets Microsoft MAPS cloud reporting to Advanced \(2\), the same level the module Enable\-Defender sets\.
**Rationale:** Default\-on with the section \(user direction 2026\-12\-14\)\. User decision 2026\-12\-12: SpynetReporting=2 \(Advanced MAPS\), matching the module Enable\-Defender \(MAPSReporting Advanced\)\. This now matches the domain Defender Baseline value, also 2 \(Advanced MAPS\) per the same user decision; domain and local are aligned\. On domain members the domain GPO still wins over local policy\. Pinning 2 keeps policy from holding MAPS below the Advanced level the module sets\. Needs internet for cloud lookups and is harmless offline; Advanced sends additional file\-level metadata to Microsoft\.
**Breakage risk (Low):** Advanced MAPS sends more cloud telemetry to Microsoft than Basic \(a data\-egress consideration\)\. Offline hosts see no change\.
**Activation / reboot:** reboot required `False`. Not forced\. Defender reads policy on the next policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (Honored by Defender policy\.); Win11: Supported (Honored by Defender policy\.); Server2016: Supported (Honored by the inbox Defender policy\.); Server2019: Supported (Honored by Defender policy\.); Server2022: Supported (Honored by Defender policy\.); Server2025: Supported (Honored by Defender policy\.)
**Domain precedence:** overlaps CCDC v1 Defender Baseline. CCDC v1 Defender Baseline sets this same value, also 2 \(Advanced\), per user decision 2026\-12\-12; domain and local are aligned\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `2`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`; these are independent states.


## CCDC v1 Local Firewall Baseline

**Purpose:** Gives the one\-shot firewall export a section tag so the firewall state can be restored per section\. It carries no policy of its own\. Tag\-only placeholder for frozen step 4 \(firewall and ports\)\. It has no catalog entries: firewall stays a direct mechanism and the SSH22 allow rule is preserved\.
**Domain counterpart:** CCDC v1 Domain Firewall Baseline
**Apply scope:** channels `Firewall`; gate `None`; default enabled: `True`. Default: tags the one\-shot firewall export on every local hardening run\. Firewall changes stay a direct mechanism outside the bulk import, with the SSH22 allow rule preserved so hardening cannot cut operator access; the operator skips that step by its own switch\. Precedence: on domain members the domain GPO wins over local firewall rules\.
**Precedence:** Default: tags the one\-shot firewall export on every local hardening run\. Firewall changes stay a direct mechanism outside the bulk import, with the SSH22 allow rule preserved so hardening cannot cut operator access; the operator skips that step by its own switch\. Precedence: on domain members the domain GPO wins over local firewall rules\.
**Section verification:** Read\-only: firewall\-export readback\. Confirms the tagged firewall export exists and, where available, compares profile state and the SSH22 allow rule against the live firewall\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

No policy entries. This is a firewall-channel placeholder; firewall handling remains direct-mechanism machinery behavior and is pending.

## CCDC v1 Local LSA Protection

**Purpose:** Where RunAsPPL=2 is enforced, it protects LSASS from unsigned plug\-ins and credential\-dumping access\. Microsoft documents value 2 enforcement for Windows 11 22H2 and later, not server releases; other OS support remains unestablished\. Opt\-in LSASS protected\-process mode \(RunAsPPL=2, unlocked\), documented as enforced on Windows 11 22H2 and later\. Requires a reboot to take effect\.
**Domain counterpart:** CCDC v1 Domain Common Baseline
**Apply scope:** channels `RegistryPolicy`; gate `OptIn:LsaProtection`; default enabled: `False`. Opt\-in switch LsaProtection, default off: apply only on verified Windows 11 22H2 or later after the operator passes LsaProtection\. Other listed OS families remain unestablished and are not applied\. A reboot is required before protection can take effect; hardening never reboots\. Precedence: on domain members the domain GPO wins over local policy\.
**Precedence:** Opt\-in switch LsaProtection, default off: apply only on verified Windows 11 22H2 or later after the operator passes LsaProtection\. Other listed OS families remain unestablished and are not applied\. A reboot is required before protection can take effect; hardening never reboots\. Precedence: on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse of the machine policy plus a registry read of Lsa RunAsPPL\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

### `LsaProtection.RunAsPplUnlocked`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `RunAsPPL` = REG_DWORD `2` (RegistryPolicy)
**Effect:** Requests LSASS Protected Process Light without configuring a UEFI variable\. Protection behavior is documented for Windows 11 22H2 and later only; setting the stored value on other OS families is not evidence of protection\.
**Rationale:** OptIn only, and value 2 \(not 1\) by decision: value 1 configures a UEFI variable\. Apply value 2 only on verified Windows 11 22H2 or later; do not apply on server OS families until support is established\. Microsoft states value 2 is enforced on Windows 11 22H2 and later and requires restart\. Source: \[Microsoft Learn Configure added LSA protection\]\(https://learn\.microsoft\.com/windows\-server/security/credentials\-protection\-and\-management/configuring\-additional\-lsa\-protection\)\. Stored policy or registry readback does not prove LSASS started protected\. SSH, RDP and WinRM are unaffected\.
**Breakage risk (High):** Needs a reboot\. After it, LSA plug\-ins that are not Microsoft\-signed \(some AV, smart\-card and SSO modules, custom password filters\) fail to load, and the first boot can show LSA load failures in the event log\.
**Activation / reboot:** reboot required `True`. Reboot required before LSASS runs protected\. Hardening never reboots the machine; the operator must schedule the restart, outside scored uptime windows\.
**OS support:** Win10: Unsupported (Microsoft documents value 2 enforcement only for Windows 11 22H2\+; do not substitute value 1\. Not applied pending OS\-specific evidence\.); Win11: Partial (Value 2 is honored on 22H2 and later only; on 21H2 the value is not honored \(LSA stays unprotected\), so confirm the build first\.); Server2016: Partial (Microsoft documents the LSA protection feature for Server 2016, but does not establish RunAsPPL value 2 enforcement there\. Not applied pending native evidence\.); Server2019: Partial (Microsoft documents the LSA protection feature for Server 2019, but does not establish RunAsPPL value 2 enforcement there\. Not applied pending native evidence\.); Server2022: Partial (Microsoft documents the LSA protection feature for Server 2022, but does not establish RunAsPPL value 2 enforcement there\. Not applied pending native evidence\.); Server2025: Partial (Microsoft documents the LSA protection feature for Server 2025, but does not establish RunAsPPL value 2 enforcement there\. Not applied pending native evidence\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `2`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.


## CCDC v1 Local Name Resolution

**Purpose:** Closes the LLMNR, mDNS and WPAD poisoning paths on a member or standalone machine\. DNS stays the only name\-resolution path; SSH, RDP and WinRM are not changed\. Fills the LLMNR/WPAD/mDNS gap that the frozen package never covered; the same four values are also set by the domain GPO CCDC v1 Domain Common Baseline \(folded in 2026\-12\-12, spec NameResolutionGpoSpec\.psd1\), so domain members get them from the domain and this section covers non\-domain machines\. Turns off the multicast and auto\-discovery name\-resolution protocols that enable spoofing and relay attacks: LLMNR, mDNS and WPAD proxy auto\-discovery\.
**Domain counterpart:** CCDC v1 Domain Common Baseline
**Apply scope:** channels `RegistryPolicy`; gate `None`; default enabled: `True`. Default: applied on every local hardening run unless the operator skips the NameResolution section \(for example on a workgroup host that depends on LLMNR or a host that finds its proxy through WPAD\)\. The domain GPO CCDC v1 Domain Common Baseline sets the same four values, so on domain members the domain GPO wins over local policy \(domain precedence\) with the same values and no conflict; this section is the same hardening for machines the domain GPO does not reach\.
**Precedence:** Default: applied on every local hardening run unless the operator skips the NameResolution section \(for example on a workgroup host that depends on LLMNR or a host that finds its proxy through WPAD\)\. The domain GPO CCDC v1 Domain Common Baseline sets the same four values, so on domain members the domain GPO wins over local policy \(domain precedence\) with the same values and no conflict; this section is the same hardening for machines the domain GPO does not reach\.
**Section verification:** Read\-only: LGPO /parse plus registry reads of DNSClient EnableMulticast and EnableMDNS, Dnscache Parameters EnableMDNS and WinHttp DisableWpad\. Reports NoEvidence where a read cannot run; never mutates and never downloads\. Readback proves stored/live values only, not that the DNS Client or WinHTTP has picked them up\.

### `NameResolution.LlmnrOff`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `EnableMulticast` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Turns off LLMNR \(link\-local multicast name resolution\) via the Turn off multicast name resolution policy, removing the name\-poisoning path used by Responder\-style attacks\.
**Rationale:** LLMNR is only a fallback after DNS fails for single\-label names\. Scored services, SSH, RDP and WinRM resolve names through DNS or IP addresses and are untouched\. Disabling LLMNR is a standard Windows hardening step\.
**Breakage risk (Medium):** Hosts that rely on LLMNR to resolve single\-label names on a network with no working DNS \(small workgroups without a DNS server\) lose that fallback; DNS\-resolved names are unaffected\.
**Activation / reboot:** reboot required `False`. Not forced\. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.); Win11: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.); Server2016: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.); Server2019: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.); Server2022: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.); Server2025: Supported (Honored by the DNS Client policy \(Turn off multicast name resolution\)\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value \(domain\-gpo\-reference\.json\)\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\. Intentional overlap: the same hardening is applied locally on non\-domain machines and via the domain GPO on domain members \(see GPO\-CATALOG\.md and candidates\.md X6\-X8\)\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabImport`: ralph/evidence/name\-resolution\-native\-rerun/RESULT\.md
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`; these are independent states.

### `NameResolution.MdnsOffDnscache`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters` / `EnableMDNS` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Turns off the DNS Client mDNS resolver through its service parameter, the value honored by Windows 10 1703 and later and Server 2019 and later\.
**Rationale:** Same exposure reduction as NameResolution\.MdnsOffPolicy\. Only \.local and zeroconf discovery is affected; DNS\-based scored services and operator access paths are untouched\. Written through the registry policy bundle like the other service\-parameter entries\.
**Breakage risk (Low):** Zeroconf and \.local discovery \(some printers, casting and Apple\-style device discovery\) stops resolving; unicast DNS names are unaffected\.
**Activation / reboot:** reboot required `False`. Not forced\. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported (Honored from Windows 10 1703 \(the first release with the mDNS resolver\)\. Unverified \(no lab evidence\)\.); Win11: Supported (Honored\. Unverified \(no lab evidence\)\.); Server2016: Partial (Gap: Server 2016 is based on Windows 10 1607, which predates the mDNS resolver, so the value has no documented effect there; unverified \(no lab evidence\)\.); Server2019: Supported (Honored \(1809 base\)\. Unverified \(no lab evidence\)\.); Server2022: Supported (Honored\. Unverified \(no lab evidence\)\.); Server2025: Supported (Honored\. Unverified \(no lab evidence\)\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value \(domain\-gpo\-reference\.json\)\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\. Intentional overlap: the same hardening is applied locally on non\-domain machines and via the domain GPO on domain members \(see GPO\-CATALOG\.md and candidates\.md X6\-X8\)\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabImport`: ralph/evidence/name\-resolution\-native\-srv2019/RESULT\.md
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`; these are independent states.

### `NameResolution.MdnsOffPolicy`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `EnableMDNS` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Turns off multicast DNS \(mDNS\) name resolution via the DNS Client policy value, closing the mDNS spoofing path\.
**Rationale:** mDNS is used only for \.local and zeroconf\-style discovery\. DNS\-based scored services and operator access paths are untouched\. This is the policy\-path counterpart of NameResolution\.MdnsOffDnscache; the policy value is documented by newer ADMX templates and older builds rely on the Dnscache value\.
**Breakage risk (Low):** Zeroconf and \.local discovery \(some printers, casting and Apple\-style device discovery\) stops resolving; unicast DNS names are unaffected\.
**Activation / reboot:** reboot required `False`. Not forced\. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Partial (Gap: the policy\-path EnableMDNS value is not documented as honored on Windows 10; NameResolution\.MdnsOffDnscache covers it\. Unverified \(no lab evidence\)\.); Win11: Supported (Documented for newer Windows 11 builds \(24H2 and later\); earlier builds rely on NameResolution\.MdnsOffDnscache\. Unverified \(no lab evidence\)\.); Server2016: Partial (Gap: Server 2016 does not document the policy\-path EnableMDNS value, and its client predates the Windows 10 1703 mDNS resolver; unverified \(no lab evidence\)\.); Server2019: Partial (Gap: the policy\-path EnableMDNS value is not documented as honored on Server 2019; NameResolution\.MdnsOffDnscache covers it\. Unverified \(no lab evidence\)\.); Server2022: Partial (Gap: the policy\-path EnableMDNS value is not documented as honored on Server 2022; NameResolution\.MdnsOffDnscache covers it\. Unverified \(no lab evidence\)\.); Server2025: Supported (Documented for Server 2025 ADMX; unverified \(no lab evidence\)\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value \(domain\-gpo\-reference\.json\)\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\. Intentional overlap: the same hardening is applied locally on non\-domain machines and via the domain GPO on domain members \(see GPO\-CATALOG\.md and candidates\.md X6\-X8\)\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`; these are independent states.

### `NameResolution.WpadAutoDetectOff`

**Setting:** `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp` / `DisableWpad` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Turns off WPAD proxy auto\-discovery in WinHTTP \(DisableWpad=1, the machine\-wide value from Microsoft MS16\-077 guidance\), removing the rogue\-proxy / WPAD\-spoofing path\.
**Rationale:** Machines that use a fixed or no proxy are unaffected\. Scored services, SSH, RDP and WinRM do not depend on proxy auto\-discovery\. Covers WinHTTP callers \(services, Windows Update\); per\-user Internet Explorer Automatically detect settings is a user hive value and is not changed here\.
**Breakage risk (Medium):** Hosts that reach the network only through a proxy discovered by WPAD \(WinHTTP callers such as Windows Update or a forwarder behind a proxy\) lose auto\-discovery and need an explicit proxy; hosts with direct internet or a configured proxy are unaffected\.
**Activation / reboot:** reboot required `False`. Not forced\. WinHTTP reads the value when a session starts, so already running processes may keep the old behavior until restarted\. Hardening never restarts services or reboots the machine\.
**OS support:** Win10: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.); Win11: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.); Server2016: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.); Server2019: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.); Server2022: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.); Server2025: Supported (Honored by WinHTTP \(inbox on Windows 10 and later; backported by MS16\-077\)\.)
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value \(domain\-gpo\-reference\.json\)\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\. Intentional overlap: the same hardening is applied locally on non\-domain machines and via the domain GPO on domain members \(see GPO\-CATALOG\.md and candidates\.md X6\-X8\)\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabImport`: ralph/evidence/name\-resolution\-native\-rerun/RESULT\.md
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`; these are independent states.


## CCDC v1 Local RDP Access

**Purpose:** Optional counterpart of CCDC v1 RDP Access, which keeps RDP open\. Here the operator can choose to close RDP on a machine where it is not needed\. Never applied by default\. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps RDP open, while local deny/off is the standalone posture when this opt\-in section is selected\. Channel\-gated RDP close\-down \(frozen step 9, RDP part\): denies Remote Desktop connections and requires Network Level Authentication through local policy\.
**Domain counterpart:** CCDC v1 RDP Access
**Apply scope:** channels `RegistryPolicy`; gate `RDP`; default enabled: `False`. Channel gate RDP, default off: applied only when the operator explicitly selects the RDP channel of Remove Remote Management \(the module equivalent is running without \-SkipRDP\)\. SSH22 is never touched\. Precedence: CCDC v1 RDP Access keeps the path open and on domain members the domain GPO wins over local policy\.
**Precedence:** Channel gate RDP, default off: applied only when the operator explicitly selects the RDP channel of Remove Remote Management \(the module equivalent is running without \-SkipRDP\)\. SSH22 is never touched\. Precedence: CCDC v1 RDP Access keeps the path open and on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse of the machine policy plus a registry read of Terminal Services fDenyTSConnections and UserAuthentication\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

### `RdpAccess.DenyTsConnections`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDenyTSConnections` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Denies incoming Remote Desktop connections through policy, so the Remote Desktop listener refuses new sessions\.
**Rationale:** Closes an operator access path, so it sits in the RDP channel\-gated section and is OptIn: the operator must select the RDP gate explicitly and it is never applied by default\. SSH22 is untouched, so operator SSH access remains\.
**Breakage risk (High):** If the team or a scored service reaches the box by RDP, new RDP sessions are refused \(existing sessions stay until they end\)\. Scoring that logs in over RDP would fail\.
**Activation / reboot:** reboot required `False`. Not forced\. Policy applies to new connections without a restart; hardening never reboots the machine\.
**OS support:** Win10: Supported (fDenyTSConnections policy is honored\.); Win11: Supported (fDenyTSConnections policy is honored\.); Server2016: Supported (Supported on 2016; the policy value is honored the same way as on later releases\.); Server2019: Supported (fDenyTSConnections policy is honored\.); Server2022: Supported (fDenyTSConnections policy is honored\.); Server2025: Supported (fDenyTSConnections policy is honored\.)
**Domain precedence:** overlaps CCDC v1 RDP Access. CCDC v1 RDP Access sets this same value to keep RDP open\. On domain members the domain GPO wins over local policy, so this entry only takes effect on standalone machines or where that GPO is not linked\. Intentional per\-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps RDP available, while local deny/off is the standalone posture when this opt\-in section is selected\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`; these are independent states.

### `RdpAccess.NlaRequired`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `UserAuthentication` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Requires Network Level Authentication before an RDP session is established\.
**Rationale:** Restricts an operator access path \(RDP clients without NLA support cannot connect\), so it sits in the RDP channel\-gated section and is OptIn: the operator must select the gate and it is never applied by default\. SSH22 is untouched\.
**Breakage risk (High):** Old or non\-NLA RDP clients \(and scoring checks that use them\) can no longer connect over RDP\. NLA as a default would be useful but is not allowed in a gated section; see task 8 candidates\.
**Activation / reboot:** reboot required `False`. Not forced\. Applies to new RDP connections; hardening never reboots the machine\.
**OS support:** Win10: Supported (NLA policy is honored\.); Win11: Supported (NLA policy is honored\.); Server2016: Supported (Supported on 2016; NLA is supported and the policy value is honored\. Very old clients cannot negotiate it\.); Server2019: Supported (NLA policy is honored\.); Server2022: Supported (NLA policy is honored\.); Server2025: Supported (NLA policy is honored\.)
**Domain precedence:** overlaps CCDC v1 RDP Access. CCDC v1 RDP Access sets this same value\. On domain members the domain GPO wins over local policy, so the local value only matters on standalone machines or where that GPO is not linked\. Intentional per\-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps RDP available, while local deny/off is the standalone posture when this opt\-in section is selected\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`; these are independent states.


## CCDC v1 Local SMB Access

**Purpose:** SMB server hardening on a member or standalone machine: removes the SMB1 attack surface and requires signing\. This does not change SSH, RDP or WinRM, but may reject SMB clients or scored services that cannot sign or depend on anonymous access\. Disables the SMB1 server protocol, keeps SMB2/SMB3 on, and requires SMB signing\. The legacy EnableSecuritySignature value is retained for frozen step 6 parity but is ignored by SMB2 and later\.
**Domain counterpart:** CCDC v1 SMB Access, CCDC v1 Domain Common Baseline
**Apply scope:** channels `RegistryPolicy, SecurityTemplate`; gate `None`; default enabled: `True`. Default: applied on every local hardening run unless the operator skips the SmbAccess section \(for example when a non\-signing SMB client must keep working\)\. The domain counterpart CCDC v1 SMB Access does not set SMB1/SMB2\. Overlap is declared against two domain GPOs: CCDC v1 Domain Common Baseline also sets both signing values and the RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous and RestrictNullSessAccess values \(see the domain precedence of each entry\), and CCDC v1 SMB Access sets the anonymous\-access values and the Guest account\. Precedence: on domain members the domain GPO wins over local policy\.
**Precedence:** Default: applied on every local hardening run unless the operator skips the SmbAccess section \(for example when a non\-signing SMB client must keep working\)\. The domain counterpart CCDC v1 SMB Access does not set SMB1/SMB2\. Overlap is declared against two domain GPOs: CCDC v1 Domain Common Baseline also sets both signing values and the RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous and RestrictNullSessAccess values \(see the domain precedence of each entry\), and CCDC v1 SMB Access sets the anonymous\-access values and the Guest account\. Precedence: on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse and registry reads of LanmanServer SMB1, SMB2 and signing values; Lsa RestrictAnonymous, RestrictAnonymousSAM and EveryoneIncludesAnonymous; LanmanServer RestrictNullSessAccess; plus a security\-template export/readback for System Access EnableGuestAccount\. Reports NoEvidence where a read cannot run\. Stored policy, live values, service activation, and demonstrated behavior remain distinct; verification never mutates or downloads\.

### `SmbAccess.EveryoneExcludesAnonymous`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `EveryoneIncludesAnonymous` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Keeps the anonymous user out of the Everyone group, so Everyone ACLs do not grant anonymous access\.
**Rationale:** Recorded default\-on decision retained for user review\. This is the OS default, but a scored share or service relying on anonymous access through Everyone can fail; this conflicts with the general default exclusion for scored\-service breakage\. Check dependencies before applying or skip the section\.
**Breakage risk (High):** A scored share or service that depends on anonymous access via Everyone stops working for unauthenticated clients\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. Not forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already 0\.); Win11: Supported (Default is already 0\.); Server2016: Supported (Honored on 2016; default already 0\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline, CCDC v1 SMB Access. CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `SmbAccess.GuestAccountDisabled`

**Setting:** Security template `System Access` / `EnableGuestAccount` = `0` (backup source: `LGPO /b security-template backup: System Access\EnableGuestAccount`) (SecurityTemplate)
**Effect:** Disables the built\-in Guest account through the local security template\.
**Rationale:** Recorded default\-on decision retained for user review\. Microsoft recommends disabling guest SMB access where it is not already disabled by default, but that guidance concerns SMB guest logons and is not the same setting as this local built\-in Guest account control\. This changes only Guest, not Administrator or operator accounts, but can break a scored workflow that explicitly depends on Guest; verify dependencies before applying or skip the section\.
**Breakage risk (High):** A scored service or workflow explicitly using the built\-in Guest account can fail; default OS state and runtime behavior have not been verified in this catalog\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Security\-template readback can confirm the stored setting, but activation timing and Guest\-dependent runtime behavior are Untested\. Hardening never reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (System Access EnableGuestAccount is supported by the security template\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 SMB Access. CCDC v1 SMB Access sets this same System Access value\. On domain members the domain GPO wins over local policy; the local setting applies on standalone machines or where that GPO is not linked\.
**Readback:** `SecEditExport`; expected `0`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** LGPO /b security\-template backup: System Access\\EnableGuestAccount

### `SmbAccess.RestrictAnonymous`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `RestrictAnonymous` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Blocks anonymous \(null session\) enumeration of SAM accounts and shares\.
**Rationale:** Recorded default\-on decision retained for user review\. This can break a scored workflow that depends on anonymous SAM/share enumeration, so it conflicts with the general default exclusion for scored\-service breakage\. Authenticated access and SSH/RDP/WinRM are not directly changed\. Check dependencies before applying or skip the section\.
**Breakage risk (High):** Legacy inventory, trust, or scored\-service workflows that enumerate shares or accounts anonymously can fail; inspect the competition service requirements before applying\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. Not forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (Honored on 2016\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline, CCDC v1 SMB Access. CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `SmbAccess.RestrictAnonymousSam`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` / `RestrictAnonymousSAM` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Blocks anonymous enumeration of SAM accounts\.
**Rationale:** Recorded default\-on decision retained for user review\. Although this is the OS default, pinning it can break a scored workflow that depends on anonymous SAM enumeration; this conflicts with the general default exclusion for scored\-service breakage\. Check dependencies before applying or skip the section\.
**Breakage risk (High):** Anonymous account enumeration by legacy inventory or scored\-service tooling is refused\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. Not forced\. Hardening never reboots the machine\.
**OS support:** Win10: Supported (Default is already 1\.); Win11: Supported (Default is already 1\.); Server2016: Supported (Honored on 2016; default already 1\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline, CCDC v1 SMB Access. CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`; these are independent states.

### `SmbAccess.RestrictNullSessAccess`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `RestrictNullSessAccess` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Restricts null\-session \(anonymous\) access to named pipes and shares on the SMB server\.
**Rationale:** Recorded default\-on decision retained for user review\. Value 1 is the OS default, but a scored share or service that depends on null\-session access can fail; this conflicts with the general default exclusion for scored\-service breakage\. Check dependencies before applying or skip the section\. Authenticated SMB, SSH, RDP and WinRM are not directly changed\.
**Breakage risk (High):** Anonymous clients lose access to named pipes and shares exposed via null session; a scored share that relies on it can break\. The recorded default remains subject to user review\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Microsoft documentation does not establish the activation timing of this specific restriction after policy import; live values and runtime behavior are Untested\. Hardening never restarts services or reboots the machine\.
**OS support:** Win10: Supported (Default is already 1\.); Win11: Supported (Default is already 1\.); Server2016: Supported (Honored on 2016; default already 1\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline, CCDC v1 SMB Access. CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`; these are independent states.

### `SmbAccess.SigningEnable`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `EnableSecuritySignature` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Legacy SMB server signing enable value retained from frozen step 6\. Microsoft documents that EnableSecuritySignature is ignored for SMB2 and later; RequireSecuritySignature controls required signing on modern SMB\.
**Rationale:** Retained for frozen step 6 parity\. On SMB2/3 this legacy enable value is ignored; it does not itself require signing or cut off clients\. RequireSecuritySignature is the effective modern server control\.
**Breakage risk (Low):** No modern SMB2/3 signing effect from this legacy value alone\. The paired RequireSecuritySignature entry can reject non\-signing peers and can affect performance on some RDMA workloads\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Microsoft registry\-change guidance calls for restarting the Server service before signing changes are active; the module Mitigate\-EternalBlue step only recommends a restart\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (Honored on 2016; SMB2 and later negotiate signing regardless of this legacy value\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`; these are independent states.

### `SmbAccess.SigningRequire`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `RequireSecuritySignature` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Requires SMB message signing on the SMB server, which blocks SMB relay attacks\.
**Rationale:** Recorded decision: stays Default Enabled in this Gate None section, with a whole\-section skip available\. This default has a known compatibility risk and conflicts with the general exclusion of settings that can break scored services; retain the recorded choice for explicit user review, not as proof that scoring clients are unaffected\. Microsoft documents that a peer requiring signing cannot connect to a peer that does not support or require it\. This does not change SSH, RDP or WinRM\. Source: https://learn\.microsoft\.com/en\-us/windows\-server/storage/file\-server/smb\-signing\-overview\.
**Breakage risk (High):** Any client or scored probe that cannot negotiate SMB signing can be refused; test scored SMB services before applying\. The recorded default remains subject to user review\. Accepted risk, keep default\-on: the user accepted default\-on for this entry despite its high breakage risk\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. Microsoft registry\-change guidance calls for restarting the Server service before signing changes are active; the module Mitigate\-EternalBlue step only recommends a restart\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (Honored on 2016\. Servers 2016\+ default to signing required only on DCs; member and standalone servers do not, so this changes behavior there\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps CCDC v1 Domain Common Baseline. CCDC v1 Domain Common Baseline sets this same value\. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `LabReadOnly`: ralph/evidence/task22/catalog\-observation\-result\.txt
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`; these are independent states.

### `SmbAccess.Smb1Off`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `SMB1` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Disables the SMB1 server protocol \(EternalBlue and related exploits target SMB1\)\.
**Rationale:** Scored services and the team use SMB2 or later\. SMB1 is only needed by pre\-Vista clients\. It does not touch SSH, RDP or WinRM paths\.
**Breakage risk (Low):** Legacy SMB1\-only clients \(XP, old embedded or NAS devices\) can no longer connect to shares on this machine\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. SMB1/SMB2 stored\-policy activation and live protocol state are untested here; the module Mitigate\-EternalBlue step only recommends a restart\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Partial (SMB1 is enabled by default on 2016 RTM, so this value matters there\. The LanmanServer SMB1 value is honored on 2016; Set\-SmbServerConfiguration is the live equivalent\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps None. No CCDC v1 domain GPO sets this value \(domain\-gpo\-reference\.json\), so nothing overrides it\. On domain members the domain GPO wins over local policy, but there is no conflict here\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`; these are independent states.

### `SmbAccess.Smb2On`

**Setting:** `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `SMB2` = REG_DWORD `1` (RegistryPolicy)
**Effect:** Keeps the SMB2/SMB3 server protocol enabled so SMB1 can be turned off without losing file sharing\.
**Rationale:** SMB2 is already on by default on every supported release, so this only pins the safe value\. Disabling SMB1 depends on SMB2 staying on\.
**Breakage risk (Low):** None expected; the value matches the OS default\. Setting it to 0 elsewhere would break SMB sharing\.
**Activation / reboot:** reboot required `False`. No reboot is forced\. SMB1/SMB2 stored\-policy activation and live protocol state are untested here; the module Mitigate\-EternalBlue step only recommends a restart\. Hardening never restarts the service or reboots the machine\.
**OS support:** Win10: Supported; Win11: Supported; Server2016: Supported (SMB2 and SMB3 share this value on 2016 and later\.); Server2019: Supported; Server2022: Supported; Server2025: Supported
**Domain precedence:** overlaps None. No CCDC v1 domain GPO sets this value \(domain\-gpo\-reference\.json\), so nothing overrides it\. On domain members the domain GPO wins over local policy, but there is no conflict here\.
**Readback:** `RegistryRead`; expected `1`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`; these are independent states.


## CCDC v1 Local WinRM Access

**Purpose:** Optional counterpart of CCDC v1 WinRM Access, which preserves WinRM\. Here the operator can choose to stop WinRM from auto\-configuring listeners on a machine where it is not needed\. Never applied by default\. This conflicts with the domain GPO by design: the domain script asks the operator about remote management and the domain GPO keeps WinRM available, while local deny/off is the standalone posture when this opt\-in section is selected\. Channel\-gated WinRM close\-down \(frozen step 9, WinRM part\): turns off WinRM service auto\-configuration through local policy\.
**Domain counterpart:** CCDC v1 WinRM Access
**Apply scope:** channels `RegistryPolicy`; gate `WinRM`; default enabled: `False`. Channel gate WinRM, default off: applied only when the operator explicitly selects the WinRM channel of Remove Remote Management \(the module equivalent is running without \-SkipWinRM\)\. SSH22 is never touched\. Precedence: CCDC v1 WinRM Access keeps WinRM available and on domain members the domain GPO wins over local policy\.
**Precedence:** Channel gate WinRM, default off: applied only when the operator explicitly selects the WinRM channel of Remove Remote Management \(the module equivalent is running without \-SkipWinRM\)\. SSH22 is never touched\. Precedence: CCDC v1 WinRM Access keeps WinRM available and on domain members the domain GPO wins over local policy\.
**Section verification:** Read\-only: LGPO /parse of the machine policy plus a registry read of WinRM\\Service AllowAutoConfig\. Reports NoEvidence where the read cannot run; never mutates and never downloads\.

### `WinRmAccess.AllowAutoConfigOff`

**Setting:** `HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` / `AllowAutoConfig` = REG_DWORD `0` (RegistryPolicy)
**Effect:** Stops the WinRM service from auto\-configuring listeners, so WinRM does not listen for remote management unless a listener is configured another way\.
**Rationale:** Closes an operator access path, so it sits in the WinRM channel\-gated section and is OptIn: the operator must select the WinRM gate and it is never applied by default\. SSH22 is untouched, so operator SSH access remains\.
**Breakage risk (High):** Remote PowerShell, WinRM\-based management and any scored service checked over WinRM \(5985/5986\) stop working on new connections; an operator working over a WinRM session can lose access\.
**Activation / reboot:** reboot required `False`. Not forced\. Takes effect on the next WinRM service policy refresh; hardening never reboots the machine\.
**OS support:** Win10: Supported (AllowAutoConfig policy is honored\.); Win11: Supported (AllowAutoConfig policy is honored\.); Server2016: Supported (Supported on 2016 \(WinRM 3\.0 policy\); same behavior as later releases\.); Server2019: Supported (AllowAutoConfig policy is honored\.); Server2022: Supported (AllowAutoConfig policy is honored\.); Server2025: Supported (AllowAutoConfig policy is honored\.)
**Domain precedence:** overlaps CCDC v1 WinRM Access. CCDC v1 WinRM Access sets AllowAutoConfig \(with IPv4Filter, IPv6Filter and WinRM Start\) to keep WinRM open\. On domain members the domain GPO wins over local policy, so this entry only takes effect on standalone machines or where that GPO is not linked\. Intentional per\-role divergence, not a defect: the domain script asks the operator about remote management and the domain GPO keeps WinRM available, while local deny/off is the standalone posture when this opt\-in section is selected\.
**Readback:** `RegistryRead`; expected `0`.
**Evidence:** `Untested` (no completed-run evidence recorded)
**Backup / restore source:** captured live value and stored local policy record under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`; these are independent states.

## Pending machinery behavior

Catalog data describes intended policy; it does not prove import, activation, or service behavior. Bulk import, backup capture, section restore, preview, and readback implementation remain pending machinery validation. Default-service risks recorded in CommonBaseline and SmbAccess remain default-on by user decision (2026-12-11): the user accepted default-on as worth the risk, and six SmbAccess entries (SigningRequire, RestrictAnonymous, RestrictAnonymousSam, EveryoneExcludesAnonymous, RestrictNullSessAccess, GuestAccountDisabled) are labeled High breakage risk (accepted risk, keep default-on). RunAsPPL value 2 is documented as enforced on Windows 11 22H2 and later; Server 2016, 2019, 2022 and 2025 support is unestablished and remains unapplied pending evidence. Defender SpynetReporting is 2 in the catalog (Advanced MAPS, matching the module Enable-Defender; user decision 2026-12-12), which now matches the domain value 2 (Advanced MAPS) after the same decision; domain and local are aligned. LLMNR, mDNS and WPAD are disabled by the default-on NameResolution section (user decision 2026-12-12); the same four values are also set by the domain GPO CCDC v1 Domain Common Baseline (folded in 2026-12-12), so domain members get them from the domain and the local section covers non-domain machines.

