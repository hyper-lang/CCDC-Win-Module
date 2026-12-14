# Local policy payload rendering

`Private/LocalCatalog/Render-LocalPolicy.ps1` accepts the filtered result from `Select-LocalSection`. A section or entry removed by host applicability, an access gate, `-SkipSection`, or `-SkipChannel` cannot reappear in a payload. The renderers are pure serializers; callers own file writes and native process execution.

## LGPO `/t`

The registry renderer emits one native record per setting, with four lines followed by a blank line:

1. `Computer`
2. Registry key relative to the machine root (`HKLM\\` is removed)
3. Value name
4. `TYPE:data`

DWORD values use eight-digit hexadecimal (`DWORD:0x00000001`) and accept the unsigned 32-bit range. `SZ`, `EXPAND_SZ`, and `MULTI_SZ` retain their type names; expandable strings are not expanded and multi-string elements use LGPO's pipe separator. Empty SZ and MULTI_SZ data are represented by an empty suffix after the colon. Unsupported delimiters, control characters, malformed keys, and duplicate targets fail before import. Registry payload bytes are UTF-8 without a BOM with CRLF line endings.

## Security template `/s`

The security template uses UTF-16 little-endian with a BOM and CRLF line endings. It begins with `[Unicode]` / `Unicode=yes`, then `[Version]` / `signature="$CHICAGO$"` / `Revision=1`. Rows are sorted by target, grouped by their first-seen section, and each section header appears once with its sorted assignments. Registry Values are rendered from typed catalog data with canonical codes: `1` SZ, `2` EXPAND_SZ, `3` BINARY, `4` DWORD, and `7` MULTI_SZ. The registry path/value metadata must agree with the `MACHINE\...\ValueName` template key. A conflicting `TemplateValue`, malformed binary value, unrepresentable delimiter, or control character is rejected before import; the catalog's typed fields remain authoritative. Empty strings and multi-strings retain explicit empty payloads.

## Audit fixture

`ConvertTo-AuditPolFixtureCsv` remains a fixture-only serializer for the seven-column CSV structure used by domain GPO advanced auditing, including `Setting Value`. Audit policy remains held from catalog application. The fixture validates GUID and numeric setting forms, has deterministic ordering and CSV quoting, and rejects duplicate targets; it is not a live audit application path.

Golden focused PowerShell tests establish deterministic serializer bytes, not successful import by LGPO. Task 43 owns native PowerShell 5.1 runtime parity for current source and must report the exact source hashes/output. Native runtime parity is not proof of actual LGPO `/t` or `/s` import; real import/readback proof remains in task 17.

## Where the payloads go

By default `Invoke-LocalHardening` imports the pre-rendered `LocalPolicy.zip` (rendered at build time by
`/home/Public/build-tools/Build-LocalPolicyBundle.ps1`; see `local-policy-bundle.md`); with `-RenderFromCatalog` it renders the selected sections on the host. Either way it
performs one LGPO `/t` import (registry) and one `/s` import (security template) per run. A failed import fails the step with the LGPO output; there is no per-entry fallback. Importing the same
payload twice is a no-op. Payloads are the catalog's text, so a bundle must equal what these renderers produce (verified before any change). Skip a channel with
`-SkipChannel RegistryPolicy|SecurityTemplate`. The import does not roll back; there is no full-run Restore.
