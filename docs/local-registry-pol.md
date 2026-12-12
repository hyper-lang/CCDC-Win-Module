# Local Registry.pol record boundary

`Private/LocalHardening/RegistryPol.ps1` is a bounded reader/editor for the
machine `Registry.pol` version 1 record framing used by LocalHardening. It
checks the `PReg` signature and version, null-terminated UTF-16LE key/value
text and semicolon delimiters, binary DWORD type and byte-length fields,
record terminators, and all length bounds. Catalog paths rooted at `HKLM\` are normalized to the
root-relative key stored in the machine policy file.

`Set-LocalRegistryPolRecord` replaces one named record or removes that record
when `-RecordBytes $null` is supplied. It preserves unrelated record bytes and
does not encode a persistent `**del.*` policy directive as removal. Duplicate
matching records fail closed. An absent file reads as no records; a present
empty policy file must have the valid version 1 header.

This boundary does not validate registry-type/data semantic pairings, parse
user policy files, support future header versions, or prove that Windows has
applied a rewritten file. Removing a stored record also does not guarantee the
current live registry value changes until policy processing. Native policy
removal proof remains task 17; fixture success is parser and file-rewrite
evidence only.

## Operator note

This module is internal. Section restore (`Restore-LocalHardeningSection`) uses it to put back or remove only the named stored
records. Stored policy and the live registry value are independent: a restored record takes effect on the next policy refresh, so
live and stored values can differ until then. For manual reversion without the command, restore the `Registry.pol.snapshot`
from the backup folder only if no other policy changed since, otherwise edit by record. There is no full-run Restore.
