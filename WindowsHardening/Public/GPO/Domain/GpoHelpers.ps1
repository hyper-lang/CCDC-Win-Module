# Internal helpers shared by the domain GPO operations.

$script:CcdcGpoModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcGpoModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcGpoModuleRoot = Split-Path -Path $script:DataPath -Parent
}

$script:CcdcGpoDraftUri = ''
$script:CcdcGpoRunState = $null
$script:CcdcCoreGpoArchiveUri = "$script:CcdcBaseUrl/GPO-Core.zip"
$script:CcdcAdditionalGpoArchiveUri = "$script:CcdcBaseUrl/GPO-Additional.zip"

$script:CcdcGpoDraftAliases = @{
    'DC Allow AD' = 'CCDC v1 Domain Controller Baseline'
    'Domain Allow AD + Core + Default Block' = 'CCDC v1 Domain Firewall Baseline'
    'Domain GPO Update Interval' = 'CCDC v1 GPO Update Interval'
    'Domain Good-GPO' = 'CCDC v1 Domain Common Baseline'
    'Domain Splomk' = 'CCDC v1 Splunk Outbound'
    'Web Servers Firewall Policy' = 'CCDC v1 Web Firewall Role'
    'Mail Servers Firewall Policy' = 'CCDC v1 Mail Firewall Role'
}
$script:CcdcCoreDraftGpos = @(
    'CCDC v1 Defender Baseline', 'CCDC v1 Domain Common Baseline'
    'CCDC v1 Domain Controller Baseline', 'CCDC v1 Domain Firewall Baseline'
    'CCDC v1 FTP Access', 'CCDC v1 GPO Update Interval', 'CCDC v1 Mail Firewall Role'
    'CCDC v1 MSSQL Role', 'CCDC v1 RDP Access', 'CCDC v1 SMB Access'
    'CCDC v1 Splunk Outbound', 'CCDC v1 SSH Access', 'CCDC v1 Web Browsing Outbound'
    'CCDC v1 Web Firewall Role', 'CCDC v1 WinRM Access'
)
$script:CcdcAdditionalDraftGpos = @(
    'CCDC v1 ADCS Access', 'CCDC v1 Custom Firewall Port Exception'
    'CCDC v1 Linux SSH Logon', 'CCDC v1 MySQL-MariaDB Ports', 'CCDC v1 Ping Access'
    'CCDC v1 SNMP Access', 'CCDC v1 SQL Browser Access', 'CCDC v1 XAMPP Ports'
)
$script:CcdcRequiredDraftGpos = @($script:CcdcCoreDraftGpos + $script:CcdcAdditionalDraftGpos)
$script:CcdcGpoAdditionalDraftArchivePath = $null
$script:CcdcGpoAdditionalDraftBackupRoot = $null
$script:CcdcGpoArchiveExtractRoot = $null
$script:CcdcGpoUsesSplitDraft = $false
$script:CcdcGpoAdditionalDraftLoaded = $false

function Get-CcdcDraftBackupNames {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupRoot)

    $backupFolders = @(Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction Stop | Where-Object Name -like '{*}')
    if ($backupFolders.Count -eq 0) { throw "Draft package contains no GPO backups under '$BackupRoot'." }
    $foundNames = @{}
    foreach ($folder in $backupFolders) {
        $metadataPath = Join-Path $folder.FullName 'Backup.xml'
        if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { throw "Draft backup '$($folder.Name)' is missing Backup.xml." }
        try { [xml]$metadata = Get-Content -LiteralPath $metadataPath -Raw -ErrorAction Stop }
        catch { throw "Draft backup '$($folder.Name)' has invalid Backup.xml: $($_.Exception.Message)" }
        $metadataId = $metadata.SelectSingleNode("//*[local-name()='ID']")
        $metadataName = $metadata.SelectSingleNode("//*[local-name()='DisplayName']")
        if (-not $metadataId -or -not $metadataName -or -not $metadataId.InnerText -or -not $metadataName.InnerText) {
            throw "Draft backup '$($folder.Name)' is missing its GPO ID or display name."
        }
        $foundNames[[string]$metadataName.InnerText] = $true
    }
    return $foundNames
}

function Assert-CcdcDraftBackups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [Parameter(Mandatory=$true)][string[]]$RequiredNames,
        [Parameter(Mandatory=$true)][string]$PackageLabel
    )

    $foundNames = Get-CcdcDraftBackupNames -BackupRoot $BackupRoot
    $missingNames = @($RequiredNames | Where-Object { -not $foundNames.ContainsKey($_) })
    if ($missingNames.Count -gt 0) {
        throw "$PackageLabel is incomplete; missing required backups: $($missingNames -join ', ')"
    }
}

function Get-CcdcGpoArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$PackageLabel
    )

    # Internet first; falls back to a local BYU-CCDC repo copy (see Resolve-CcdcArtifact).
    $name = [IO.Path]::GetFileName(([uri]$Uri).AbsolutePath)
    if (-not $name) { $name = Split-Path -Path $Path -Leaf }
    $resolveArgs = @{ Name = $name; Uri = $Uri; DestinationPath = $Path; PackageLabel = $PackageLabel; EnableHttpCache = $true }
    if ($script:CcdcGpoRunState) { $resolveArgs.State = $script:CcdcGpoRunState }   # set by Invoke-DomainHardening so warnings reach the run log
    $artifact = Resolve-CcdcArtifact @resolveArgs
    return $artifact.Path
}

function Get-CcdcDraftArchiveBackupRoot {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$ExtractRoot)

    $backupRoot = Join-Path $ExtractRoot 'Backups'
    if (Test-Path -LiteralPath $backupRoot -PathType Container) { return $backupRoot }
    if (@(Get-ChildItem -LiteralPath $ExtractRoot -Directory -ErrorAction Stop | Where-Object Name -like '{*}').Count -gt 0) {
        return $ExtractRoot
    }
    $nested = Get-ChildItem -LiteralPath $ExtractRoot -Directory -ErrorAction Stop | Select-Object -First 1
    if ($nested) {
        $nestedBackups = Join-Path $nested.FullName 'Backups'
        if (Test-Path -LiteralPath $nestedBackups -PathType Container) { return $nestedBackups }
        if (@(Get-ChildItem -LiteralPath $nested.FullName -Directory -ErrorAction Stop | Where-Object Name -like '{*}').Count -gt 0) {
            return $nested.FullName
        }
    }
    throw "Draft package contains no GPO backups under '$ExtractRoot'."
}

# Extract a draft GPO archive only when its bytes changed since the last extraction.
# The SHA-256 of the zip that produced the current extract is recorded in a sidecar
# next to the extract root ("<ExtractRoot>.sha256"); when the zip's hash matches the
# recorded one, the existing extract is reused and the (slow) Expand-Archive is skipped.
# A missing or mismatched sidecar, or a missing extract root, falls back to a fresh
# extraction, so a cache problem can never leave a stale or absent extract in place.
function Expand-CcdcGpoArchiveIfChanged {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$ArchivePath,
        [Parameter(Mandatory=$true)][string]$ExtractRoot,
        [Parameter(Mandatory=$true)][string]$PackageLabel,
        [Parameter(Mandatory=$true)][string]$ErrorLabel
    )

    $hash = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256 -ErrorAction Stop).Hash
    $sidecar = "$ExtractRoot.sha256"
    $recorded = $null
    if (Test-Path -LiteralPath $sidecar -PathType Leaf) {
        $recorded = (Get-Content -LiteralPath $sidecar -Raw -ErrorAction SilentlyContinue)
        if ($recorded) { $recorded = $recorded.Trim() }
    }
    if ($recorded -and ($recorded -eq $hash) -and (Test-Path -LiteralPath $ExtractRoot -PathType Container)) {
        Write-Status -Level Info "GPO archive extract skipped (cached): $PackageLabel SHA-256 $hash matches the recorded extract; reusing '$ExtractRoot'."
        return
    }
    if (Test-Path -LiteralPath $ExtractRoot) {
        Remove-Item -LiteralPath $ExtractRoot -Recurse -Force -ErrorAction Stop
    }
    New-Item -Path $ExtractRoot -ItemType Directory -Force -ErrorAction Stop | Out-Null
    try { Expand-Archive -LiteralPath $ArchivePath -DestinationPath $ExtractRoot -Force -ErrorAction Stop }
    catch { throw "$ErrorLabel is not a readable ZIP: $($_.Exception.Message)" }
    Set-Content -LiteralPath $sidecar -Value $hash -NoNewline -ErrorAction Stop
    Write-Status -Level Info "GPO archive extracted: $PackageLabel SHA-256 $hash to '$ExtractRoot'."
}

function Initialize-CcdcGpoDraftEnvironment {
    [CmdletBinding()]
    param(
        [string]$DraftUri,
        [string]$DraftPath,
        [string]$CachePath
    )

    foreach ($moduleName in @('ActiveDirectory', 'GroupPolicy', 'NetSecurity')) {
        if (-not (Get-Module -Name $moduleName)) { Import-Module $moduleName -ErrorAction Stop }
    }
    if (-not $CachePath) { $CachePath = Join-Path ([System.IO.Path]::GetTempPath()) 'CCDC-GPO-v1' }
    New-Item -Path $CachePath -ItemType Directory -Force -ErrorAction Stop | Out-Null

    $script:CcdcGpoAdditionalDraftArchivePath = $null
    $script:CcdcGpoAdditionalDraftBackupRoot = $null
    $script:CcdcGpoArchiveExtractRoot = $CachePath
    $script:CcdcGpoUsesSplitDraft = $false
    $script:CcdcGpoAdditionalDraftLoaded = $false

    $sourcePath = $DraftPath
    $requiredNames = $script:CcdcRequiredDraftGpos
    if (-not $sourcePath -and -not $DraftUri) {
        $script:CcdcGpoUsesSplitDraft = $true
        $requiredNames = $script:CcdcCoreDraftGpos
    }
    if ($sourcePath -and (Test-Path -LiteralPath $sourcePath -PathType Container)) {
        $backupRoot = Join-Path $sourcePath 'Backups'
        if (-not (Test-Path -LiteralPath $backupRoot -PathType Container)) { $backupRoot = $sourcePath }
    } else {
        if ($sourcePath -and (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            $archivePath = (Resolve-Path -LiteralPath $sourcePath -ErrorAction Stop).Path
        } else {
            if (-not $DraftUri) { $DraftUri = $script:CcdcGpoDraftUri }
            if ($DraftUri) {
                $archivePath = Join-Path $CachePath 'gpo-v1.zip'
                Get-CcdcGpoArchive -Uri $DraftUri -Path $archivePath -PackageLabel 'draft GPO package' | Out-Null
                $script:CcdcGpoUsesSplitDraft = $false
                $requiredNames = $script:CcdcRequiredDraftGpos
            } else {
                $archivePath = Join-Path $CachePath 'GPO-Core.zip'
                Get-CcdcGpoArchive -Uri $script:CcdcCoreGpoArchiveUri -Path $archivePath -PackageLabel 'core GPO package' | Out-Null
                $script:CcdcGpoAdditionalDraftArchivePath = Join-Path $CachePath 'GPO-Additional.zip'
            }
        }
        $extractFolderName = if ($script:CcdcGpoUsesSplitDraft) { 'CoreDraft' } else { 'FullDraft' }
        $extractRoot = Join-Path $CachePath $extractFolderName
        Expand-CcdcGpoArchiveIfChanged -ArchivePath $archivePath -ExtractRoot $extractRoot -PackageLabel $(if ($script:CcdcGpoUsesSplitDraft) { 'Core draft GPO package' } else { 'Draft package' }) -ErrorLabel 'Draft GPO package'
        $backupRoot = Get-CcdcDraftArchiveBackupRoot -ExtractRoot $extractRoot
    }

    Assert-CcdcDraftBackups -BackupRoot $backupRoot -RequiredNames $requiredNames -PackageLabel $(if ($script:CcdcGpoUsesSplitDraft) { 'Core draft GPO package' } else { 'Draft package' })
    return $backupRoot
}

function Get-CcdcPackagedGpoBackupRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('DomainAsr', 'DomainAudit')][string]$Folder,
        [string]$BackupRoot
    )

    if (-not $BackupRoot) { $BackupRoot = Initialize-CcdcGpoDraftEnvironment }
    $path = Join-Path $BackupRoot $Folder
    if (-not (Test-Path -LiteralPath $path -PathType Container)) {
        throw "The GPO package at '$BackupRoot' is missing '$Folder'. Use an updated Core or full draft package."
    }
    return $path
}

function Initialize-CcdcAdditionalGpoDraftEnvironment {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$BackupRoot)

    if (-not $script:CcdcGpoUsesSplitDraft) { return $BackupRoot }
    if ($script:CcdcGpoAdditionalDraftLoaded) { return $script:CcdcGpoAdditionalDraftBackupRoot }
    # Always resolve through the (ETag-checked) archive fetcher: the old Test-Path shortcut
    # reused a previously downloaded zip with no freshness check, so a stale Additional zip
    # could be served forever after a publish.
    $archivePath = Join-Path $script:CcdcGpoArchiveExtractRoot 'GPO-Additional.zip'
    Get-CcdcGpoArchive -Uri $script:CcdcAdditionalGpoArchiveUri -Path $archivePath -PackageLabel 'additional GPO package' | Out-Null
    $script:CcdcGpoAdditionalDraftArchivePath = $archivePath

    $additionalExtractRoot = Join-Path $script:CcdcGpoArchiveExtractRoot 'AdditionalDraft'
    Expand-CcdcGpoArchiveIfChanged -ArchivePath $archivePath -ExtractRoot $additionalExtractRoot -PackageLabel 'Additional draft GPO package' -ErrorLabel 'Additional draft GPO package'

    $additionalBackupRoot = Get-CcdcDraftArchiveBackupRoot -ExtractRoot $additionalExtractRoot
    Assert-CcdcDraftBackups -BackupRoot $additionalBackupRoot -RequiredNames $script:CcdcAdditionalDraftGpos -PackageLabel 'Additional draft GPO package'
    $script:CcdcGpoAdditionalDraftBackupRoot = $additionalBackupRoot
    $script:CcdcGpoAdditionalDraftLoaded = $true
    Write-Status -Level Info 'Additional GPO archive validated for the selected optional GPOs'
    return $additionalBackupRoot
}

function Find-CcdcGpoBackupId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot
    )

    foreach ($folder in Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction Stop | Where-Object Name -like '{*}') {
        $metadataPath = Join-Path $folder.FullName 'Backup.xml'
        if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { continue }
        try { [xml]$metadata = Get-Content -LiteralPath $metadataPath -Raw -ErrorAction Stop } catch { continue }
        $metadataName = $metadata.SelectSingleNode("//*[local-name()='DisplayName']")
        if ($metadataName -and $metadataName.InnerText -eq $Name) { return $folder.Name }
    }
    return $null
}

function Import-CcdcGpo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [string]$TargetName,
        [string]$Server
    )

    $draftName = if ($script:CcdcGpoDraftAliases.ContainsKey($Name)) { $script:CcdcGpoDraftAliases[$Name] } else { $Name }
    $backupId = if (Test-Path -LiteralPath $BackupRoot -PathType Container) {
        Find-CcdcGpoBackupId -Name $draftName -BackupRoot $BackupRoot
    } else { $null }
    $importBackupRoot = $BackupRoot
    if ($script:CcdcGpoUsesSplitDraft -and $draftName -in $script:CcdcAdditionalDraftGpos) {
        $importBackupRoot = Initialize-CcdcAdditionalGpoDraftEnvironment -BackupRoot $BackupRoot
        $backupId = Find-CcdcGpoBackupId -Name $draftName -BackupRoot $importBackupRoot
    }
    if (-not $backupId) { throw "Draft package has no backup for GPO '$draftName' (requested as '$Name')" }
    if (-not $TargetName) { $TargetName = $Name }

    $serverParams = @{}
    if ($Server) { $serverParams.Server = $Server }
    $rpcRule = $null
    $inboundRpcScope = @()
    if ($draftName -in 'CCDC v1 Domain Controller Baseline', 'CCDC v1 Domain Firewall Baseline') {
        $domain = Get-ADDomain @serverParams -ErrorAction Stop
        if (-not $Server) { $serverParams.Server = $domain.PDCEmulator }

        # Resolve every endpoint before importing, including on re-import of a linked GPO.
        $rpcRule = @{
            Direction = 'Outbound'; Protocol = 'TCP'
            RemotePort = @('135', '49152-65535')
        }
        if ($draftName -eq 'CCDC v1 Domain Controller Baseline') {
            $rpcRule.Name = 'CCDC-DC-RPC-Out'
            $rpcRule.DisplayName = 'CCDC RPC to domain controllers (TCP-Out)'
            $rpcRule.RemoteAddress = @(Get-CcdcGpoRpcAddress -Role DC @serverParams)
            # Inbound RPC on DCs: the built-in allow rules already say LocalSubnet; add the DC IPs
            # so DCs on other subnets still reach each other. Never a second, wider rule.
            $inboundRpcScope = @('LocalSubnet') + @($rpcRule.RemoteAddress)
        } else {
            $rpcRule.Name = 'CCDC-ADCS-Enrollment-RPC-Out'
            $rpcRule.DisplayName = 'CCDC AD CS Enrollment RPC (TCP-Out)'
            $rpcRule.RemoteAddress = @(Get-CcdcGpoRpcAddress -Role ADCS @serverParams)
        }
        if (-not (Get-Module -Name NetSecurity)) { Import-Module NetSecurity -ErrorAction Stop }
    }

    Import-GPO -BackupId $backupId -Path $importBackupRoot -TargetName $TargetName `
        -CreateIfNeeded @serverParams -ErrorAction Stop | Out-Null
    if ($rpcRule) {
        $supportsGpoSession = $true
        foreach ($ruleCmdletName in 'Get-NetFirewallRule', 'Set-NetFirewallRule', 'Remove-NetFirewallRule') {
            $ruleCmdlet = Get-Command -Name $ruleCmdletName -ErrorAction SilentlyContinue
            if ($null -eq $ruleCmdlet -or
                -not (@($ruleCmdlet)[0].Parameters.Keys -contains 'GPOSession')) {
                $supportsGpoSession = $false
                break
            }
        }
        $policyStore = "$($domain.DNSRoot)\$TargetName"

        $sessionFailure = $null
        if ($supportsGpoSession) {
            try {
                $gpoSession = Open-NetGPO -PolicyStore $policyStore `
                    -DomainController $serverParams.Server -ErrorAction Stop
                if (-not $gpoSession) { throw "Cannot edit firewall rules: Open-NetGPO returned no session for '$TargetName'." }
                if ($rpcRule.RemoteAddress.Count -gt 0) {
                    Set-CcdcGpoFirewallRule -GpoName $TargetName -Rule $rpcRule -GPOSession $gpoSession
                    if ($inboundRpcScope.Count -gt 0) {
                        Set-CcdcGpoInboundRpcScope -GpoName $TargetName -RemoteAddress $inboundRpcScope -GPOSession $gpoSession
                    }
                } else {
                    # Remove the placeholder rule that Import-GPO restored from the backup.
                    Remove-NetFirewallRule -GPOSession $gpoSession -Name $rpcRule.Name -ErrorAction Stop
                    Write-Warning "Skipping AD CS enrollment RPC in '$TargetName': no AD CS enrollment services were found in Active Directory."
                }
                Save-NetGPO -GPOSession $gpoSession -ErrorAction Stop
            } catch {
                # Windows Server 2016/2019 reject edits to the imported v2.31 rules (error 1306, revision mismatch).
                # Nothing was saved; the unsaved session is dropped and the edit is redone through the GPO's registry policy.
                $sessionFailure = $_.Exception.Message
                $gpoSession = $null
                Write-Warning "Editing firewall rules in '$TargetName' through the NetSecurity session failed ($sessionFailure); writing the rule entries into the GPO registry policy instead."
            }
        }
        if (-not $supportsGpoSession -or $sessionFailure) {
            try {
                if ($rpcRule.RemoteAddress.Count -gt 0) {
                    Set-CcdcGpoFirewallRule -GpoName $TargetName -Rule $rpcRule
                    if ($inboundRpcScope.Count -gt 0) {
                        Set-CcdcGpoInboundRpcScope -GpoName $TargetName -RemoteAddress $inboundRpcScope
                    }
                } else {
                    # Remove the placeholder rule that Import-GPO restored from the backup.
                    try { Remove-NetFirewallRule -PolicyStore $policyStore -Name $rpcRule.Name -ErrorAction Stop }
                    catch { Remove-CcdcGpoFirewallRuleRegistry -GpoName $TargetName -RuleName $rpcRule.Name }
                    Write-Warning "Skipping AD CS enrollment RPC in '$TargetName': no AD CS enrollment services were found in Active Directory."
                }
            } catch {
                # Never fail the whole link step over the address scope; the baseline keeps its safe placeholder/LocalSubnet values.
                Write-Warning "Could not set the RPC remote addresses in '$TargetName' on this Windows build: $($_.Exception.Message). The GPO keeps its imported values (outbound placeholder 192.0.2.254, inbound LocalSubnet); add the domain controller addresses by hand."
            }
        }
    }
    return (Get-GPO -Name $TargetName @serverParams -ErrorAction Stop)
}

$script:CcdcDcInboundRpcRuleNames = @('ADDS-RPC-TCP-In', 'ADDS-RPCEPMAP-TCP-In', 'DNSSrv-RPC-TCP-In')

function Set-CcdcGpoInboundRpcScope {
    # Rewrites RemoteAddress on the DC baseline's existing inbound RPC allow rules
    # (LocalSubnet -> LocalSubnet + DC IPs). Edits in place; creates no rule.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string[]]$RemoteAddress,
        [string]$GPOSession
    )

    if (-not (Get-Module -Name NetSecurity)) { Import-Module NetSecurity -ErrorAction Stop }
    $store = if ($GPOSession) { @{ GPOSession = $GPOSession } } else {
        @{ PolicyStore = "$((Get-ADDomain -ErrorAction Stop).DNSRoot)\$GpoName" }
    }
    foreach ($ruleName in $script:CcdcDcInboundRpcRuleNames) {
        $present = Get-NetFirewallRule @store -Name $ruleName -ErrorAction Ignore
        if (-not $present -and -not $GPOSession -and (Get-CcdcGpoFirewallRuleRegistryValue -GpoName $GpoName -RuleName $ruleName)) { $present = $true }
        if (-not $present) {
            throw "Cannot scope inbound RPC in '$GpoName': rule '$ruleName' is missing from the imported baseline."
        }
        try {
            Set-NetFirewallRule @store -Name $ruleName -RemoteAddress $RemoteAddress -ErrorAction Stop
        } catch {
            if ($GPOSession) { throw }
            Set-CcdcGpoFirewallRuleAddressRegistry -GpoName $GpoName -RuleName $ruleName -RemoteAddress $RemoteAddress
        }
    }
}

# Reads the scope of the DC inbound RPC rules from the places Windows exposes, keeping Group Policy copies and local
# copies apart (task 048b-r4). r3 lab evidence: the GPO registry value was correct on dc2016/2019/2022 but the r3
# reader printed Any. Root cause (the reader, not the policy): a DC carries the role's built-in LOCAL rule with the same
# Name as the GPO rule, and the r3 reader joined on the rule name only. (a) Get-NetFirewallAddressFilter
# -AssociatedNetFirewallRule resolves by name and returned the first (local, Any) copy for both rows, and (b) the COM
# collection HNetCfg.FwPolicy2.Rules holds the local policy rules, not the Group Policy ones, so a name match returned the
# local rule (Any); on dc2016 the GP row matched nothing ({}). The enforced scope is the Group Policy copy while local
# rule merging is off (the baseline sets AllowLocalPolicyMerge=false), so this reader (1) lists ALL ActiveStore address
# filters once and separates them by PolicyStoreSourceType, (2) reports whether local rules can still merge, (3) shows
# the COM local rule labelled as such, and (4) adds the netsh monitor view (enforced rules, with their source).
function ConvertFrom-CcdcFirewallComAddress {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$RemoteAddresses)
    if ([string]::IsNullOrWhiteSpace($RemoteAddresses) -or $RemoteAddresses -eq '*') { return @('Any') }
    $out = foreach ($a in ($RemoteAddresses -split ',')) {
        $a = $a.Trim()
        if (-not $a) { continue }
        # COM prints a single host as 192.0.2.22/255.255.255.255; normalise to the bare address.
        if ($a -match '^(?<ip>\d{1,3}(\.\d{1,3}){3})/255\.255\.255\.255$') { $Matches['ip'] } else { $a }
    }
    return @($out)
}

function Get-CcdcNetshFirewallMonitorRule {
    [CmdletBinding()]
    param()
    $lines = @(& netsh advfirewall monitor show firewall rule name=all dir=in 2>$null)
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $cur = $null
    foreach ($l in $lines) {
        if ($l -match '^Rule Name:\s+(?<v>.+?)\s*$') { if ($cur) { $rules.Add([pscustomobject]$cur) }; $cur = [ordered]@{ Name = $Matches['v']; Source = ''; RemoteIP = ''; LocalPort = '' } }
        elseif ($cur -and $l -match '^Rule Source:\s+(?<v>.+?)\s*$') { $cur.Source = $Matches['v'] }
        elseif ($cur -and $l -match '^RemoteIP:\s+(?<v>.+?)\s*$') { $cur.RemoteIP = $Matches['v'] }
        elseif ($cur -and $l -match '^LocalPort:\s+(?<v>.+?)\s*$') { $cur.LocalPort = $Matches['v'] }
    }
    if ($cur) { $rules.Add([pscustomobject]$cur) }
    return $rules.ToArray()
}

function Get-CcdcEffectiveRpcScope {
    [CmdletBinding()]
    param(
        [string[]]$RuleName = $script:CcdcDcInboundRpcRuleNames,
        [object]$FirewallPolicy
    )
    if (-not (Get-Module -Name NetSecurity)) { Import-Module NetSecurity -ErrorAction Stop }
    if (-not $FirewallPolicy) { $FirewallPolicy = New-Object -ComObject HNetCfg.FwPolicy2 }
    $comRules = @($FirewallPolicy.Rules)
    $allFilters = @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction Ignore)
    $merge = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Ignore | ForEach-Object { '{0}={1}' -f $_.Name, $_.AllowLocalFirewallRules }) -join ';'
    $netsh = @(try { Get-CcdcNetshFirewallMonitorRule } catch { @() })
    foreach ($name in $RuleName) {
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction Ignore)
        $display = @($rules | ForEach-Object { [string]$_.DisplayName } | Where-Object { $_ } | Select-Object -Unique)
        $mine = @($allFilters | Where-Object { [string]$_.InstanceID -eq $name })
        $gp = @($mine | Where-Object { [string]$_.PolicyStoreSourceType -match 'GroupPolicy|^2$' })
        $local = @($mine | Where-Object { [string]$_.PolicyStoreSourceType -notmatch 'GroupPolicy|^2$' })
        $fmt = { param($f) @($f | ForEach-Object { (@($_.RemoteAddress) | ForEach-Object { [string]$_ }) -join ',' }) }
        $com = @($comRules | Where-Object { ($display -contains $_.Name -or $_.Name -eq $name) -and $_.Direction -eq 1 -and $_.Protocol -eq 6 })
        $viaCom = @($com | ForEach-Object { (ConvertFrom-CcdcFirewallComAddress -RemoteAddresses $_.RemoteAddresses) -join ',' })
        $mon = @($netsh | Where-Object { $display -contains $_.Name -or $_.Name -eq $name } | ForEach-Object { '{0} [{1}]' -f $_.RemoteIP, $_.Source })
        [pscustomobject]@{
            RuleName             = $name
            ActiveGroupPolicy    = @(& $fmt $gp)
            ActiveLocal          = @(& $fmt $local)
            LocalMerge           = $merge
            ComLocalRule         = $viaCom
            NetshMonitor         = $mon
        }
    }
}

function Get-CcdcGpoRpcAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('DC', 'ADCS')][string]$Role,
        [Parameter(Mandatory=$true)][string]$Server
    )

    if ($Role -eq 'DC') {
        $endpoints = @(Get-ADDomainController -Filter * -Server $Server -ErrorAction Stop)
    } else {
        $configurationDn = (Get-ADRootDSE -Server $Server -ErrorAction Stop).configurationNamingContext
        $endpoints = @(Get-ADObject -SearchBase $configurationDn -LDAPFilter '(objectClass=pKIEnrollmentService)' `
            -Properties dNSHostName -Server $Server -ErrorAction Stop)
    }
    if ($endpoints.Count -eq 0) {
        if ($Role -eq 'ADCS') { return }
        throw "Cannot import the GPO: no $Role RPC endpoints were found in Active Directory."
    }

    $addresses = foreach ($endpoint in $endpoints) {
        if ($Role -eq 'DC') {
            $address = [string]$endpoint.IPv4Address
        } else {
            $caHostName = $endpoint.DNSHostName
            $address = ''
            if ($caHostName) {
                $computers = @(Get-ADComputer -Filter { DNSHostName -eq $caHostName } -Properties IPv4Address `
                    -Server $Server -ErrorAction Stop)
                if ($computers.Count -eq 1) { $address = [string]$computers[0].IPv4Address }
            }
        }

        $parsedAddress = $null
        if (-not [ipaddress]::TryParse($address, [ref]$parsedAddress) -or
            $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedAddress.ToString() -ne $address -or $address -eq '192.0.2.254' -or
            $parsedAddress.GetAddressBytes()[0] -in 0, 127 -or
            $parsedAddress.GetAddressBytes()[0] -ge 224 -or $address.StartsWith('169.254.')) {
            throw "Cannot import the GPO: $Role RPC endpoint '$($endpoint.Name)' did not resolve to a usable IPv4 address."
        }
        $parsedAddress.ToString()
    }
    $addresses | Sort-Object -Unique
}

function Set-CcdcGpoSecurityFilter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [string[]]$ComputerName = @(),
        [string[]]$GroupName = @()
    )

    $existingPermissions = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)

    # Keep broad principals read-only so selected computer accounts control policy application.
    foreach ($principal in @(
        @{ Name = 'Authenticated Users'; Type = 'Group' }
        @{ Name = 'Domain Computers'; Type = 'Group' }
    )) {
        $existingPrincipal = @($existingPermissions | Where-Object {
            $_.Trustee.Name -eq $principal.Name
        })
        if ($existingPrincipal) {
            Set-GPPermissions -Name $Name -TargetName $principal.Name -TargetType $principal.Type `
                -PermissionLevel GpoRead -Replace -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }

    foreach ($permission in $existingPermissions) {
        $trusteeName = [string]$permission.Trustee.Name
        if ($trusteeName.EndsWith('$', [StringComparison]::Ordinal)) {
            Set-GPPermissions -Name $Name -TargetName $trusteeName -TargetType Computer `
                -PermissionLevel GpoRead -Replace -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }

    foreach ($computerIdentity in @($ComputerName | ForEach-Object { [string]$_ })) {
        if ([string]::IsNullOrWhiteSpace($computerIdentity)) { continue }
        $computer = Get-ADComputer -Identity $computerIdentity -ErrorAction Stop
        Set-GPPermissions -Name $Name -TargetName ([string]$computer.SamAccountName) -TargetType Computer `
            -PermissionLevel GpoApply -Replace -Confirm:$false -ErrorAction Stop | Out-Null
    }

    foreach ($groupIdentity in @($GroupName | ForEach-Object { [string]$_ })) {
        if ([string]::IsNullOrWhiteSpace($groupIdentity)) { continue }
        Set-GPPermissions -Name $Name -TargetName $groupIdentity -TargetType Group `
            -PermissionLevel GpoApply -Replace -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

function Add-CcdcGpoLink {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Target,
        [string[]]$SecurityFilter,
        [string[]]$SecurityFilterGroup,
        [switch]$Enforced
    )

    # Enforced links win over conflicting OU-linked GPOs and ignore Block Inheritance.
    $enforcedValue = if ($Enforced) { 'Yes' } else { 'No' }
    $inheritance = Get-GPInheritance -Target $Target -ErrorAction Stop
    $existingLink = @($inheritance.GpoLinks | Where-Object { $_.DisplayName -eq $Name }) | Select-Object -First 1
    if ($existingLink) {
        Set-GPLink -Name $Name -Target $Target -LinkEnabled Yes -Enforced $enforcedValue -ErrorAction Stop | Out-Null
    } else {
        New-GPLink -Name $Name -Target $Target -LinkEnabled Yes -Enforced $enforcedValue -ErrorAction Stop | Out-Null
    }

    if ($SecurityFilter -and $SecurityFilter.Count -gt 0) {
        Set-CcdcGpoSecurityFilter -Name $Name -ComputerName $SecurityFilter -GroupName $SecurityFilterGroup
    } elseif ($SecurityFilterGroup -and $SecurityFilterGroup.Count -gt 0) {
        Set-CcdcGpoSecurityFilter -Name $Name -GroupName $SecurityFilterGroup
    }
}

function Invoke-CcdcGpoLinkOperation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [Parameter(Mandatory=$true)][string]$Target,
        [string[]]$SecurityFilter,
        [string[]]$SecurityFilterGroup,
        [switch]$Enforced,
        [object]$State = $null
    )

    $gpo = Import-CcdcGpo -Name $Name -BackupRoot $BackupRoot
    Add-CcdcGpoLink -Name $gpo.DisplayName -Target $Target -SecurityFilter $SecurityFilter `
        -SecurityFilterGroup $SecurityFilterGroup -Enforced:$Enforced
    Write-Status -Level Success "Imported '$Name' and linked it to $Target" -LogMessage "Imported GPO '$Name' and linked to '$Target'" -State $State
}

function Get-CcdcDomainRootDn {
    (Get-ADDomain -ErrorAction Stop).DistinguishedName
}

function Get-CcdcDomainControllersOu {
    $domain = Get-ADDomain -ErrorAction Stop
    $targets = @()
    foreach ($domainController in Get-ADDomainController -Filter * -ErrorAction Stop) {
        $computerDn = $domainController.ComputerObjectDN
        if (-not $computerDn) {
            throw "Could not determine the computer object's distinguished name for domain controller '$($domainController.HostName)'"
        }
        $ouDn = $computerDn.Substring($computerDn.IndexOf(',') + 1)
        if (-not $ouDn.EndsWith($domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Domain controller object is outside the current domain: $computerDn"
        }
        $targets += $ouDn
    }
    $uniqueTargets = @($targets | Sort-Object -Unique)
    if ($uniqueTargets.Count -eq 0) { throw 'No domain controller computer objects were found in Active Directory.' }
    return ,$uniqueTargets
}

function Invoke-CcdcGpUpdate {
    [CmdletBinding()]
    param()

    $process = Start-Process -FilePath 'gpupdate.exe' -ArgumentList '/force' -Wait -PassThru -NoNewWindow -ErrorAction Stop
    if ($process.ExitCode -ne 0) {
        throw "gpupdate /force exited with code $($process.ExitCode)"
    }
}

function Set-CcdcGpoFirewallRule {
    # Creates or replaces one allow rule in a domain GPO. $Rule holds the remaining
    # New-NetFirewallRule parameters and must include Name.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][hashtable]$Rule,
        [string]$GPOSession
    )

    if (-not (Get-Module -Name NetSecurity)) { Import-Module NetSecurity -ErrorAction Stop }
    $store = if ($GPOSession) { @{ GPOSession = $GPOSession } } else {
        @{ PolicyStore = "$((Get-ADDomain -ErrorAction Stop).DNSRoot)\$GpoName" }
    }
    try {
        if (Get-NetFirewallRule @store -Name $Rule.Name -ErrorAction Ignore) {
            Remove-NetFirewallRule @store -Name $Rule.Name -ErrorAction Stop
        }
        New-NetFirewallRule @store -Action Allow -Enabled True @Rule -ErrorAction Stop | Out-Null
    } catch {
        # Windows Server 2016/2019 refuse to edit rules stored as v2.31 (error 1306). A session caller handles its own fallback.
        if ($GPOSession) { throw }
        Write-Warning "NetSecurity could not write rule '$($Rule.Name)' in '$GpoName' ($($_.Exception.Message)); writing it into the GPO registry policy instead."
        Set-CcdcGpoFirewallRuleRegistry -GpoName $GpoName -Rule $Rule
    }
}

# ---- registry-policy fallback for firewall rules (works on every Windows Server build) ----------------------------
# A GPO stores each firewall rule as a REG_SZ under HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules,
# value name = rule name, data = 'v2.31|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RPort=135|RA4=192.0.2.1|Name=...|'.
# Set-GPRegistryValue writes it and bumps the GPO version, without the NetSecurity revision check behind error 1306.
$script:CcdcFirewallRulesKey = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'

function Get-CcdcGpoRegistryTarget {
    [CmdletBinding()]
    param()
    $domain = Get-ADDomain -ErrorAction Stop
    return @{ Domain = [string]$domain.DNSRoot; Server = [string]$domain.PDCEmulator }
}

function Get-CcdcGpoFirewallRuleRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName)
    $target = Get-CcdcGpoRegistryTarget
    $v = Get-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -ErrorAction Ignore
    if ($null -eq $v) { return $null }
    return [string]$v.Value
}

# Splits remote addresses into RA4/RA6 tokens: keywords (LocalSubnet, ...) go in both lists, IPv6 in RA6, the rest in RA4.
function ConvertTo-CcdcFirewallAddressTokens {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $keywords = 'LocalSubnet', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice'
    $ra4 = New-Object 'System.Collections.Generic.List[string]'
    $ra6 = New-Object 'System.Collections.Generic.List[string]'
    foreach ($a in @($RemoteAddress | Where-Object { $_ } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)) {
        $kw = @($keywords | Where-Object { $_ -ieq $a })
        if ($kw.Count -gt 0) { $ra4.Add($kw[0]); $ra6.Add($kw[0]) }
        elseif ($a.Contains(':')) { $ra6.Add($a) }
        else { $ra4.Add($a) }
    }
    return @(@($ra4 | ForEach-Object { "RA4=$_" }) + @($ra6 | ForEach-Object { "RA6=$_" }))
}

# Replaces every RA4/RA6 token of a rule string with the given addresses (new tokens go before Name=).
function Set-CcdcFirewallRuleStringAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$RuleString, [Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $tokens = @($RuleString -split '\|' | Where-Object { $_ -ne '' -and $_ -notmatch '^RA[46]=' })
    $new = @(ConvertTo-CcdcFirewallAddressTokens -RemoteAddress $RemoteAddress)
    $nameAt = -1
    for ($i = 0; $i -lt $tokens.Count; $i++) { if ($tokens[$i] -like 'Name=*') { $nameAt = $i; break } }
    $out = if ($nameAt -ge 0) { @($tokens[0..($nameAt - 1)]) + $new + @($tokens[$nameAt..($tokens.Count - 1)]) } else { @($tokens) + $new }
    return (($out | Where-Object { $_ }) -join '|') + '|'
}

# Builds a whole allow-rule string from New-NetFirewallRule-style parameters (Direction, Protocol, ports, addresses).
function ConvertTo-CcdcFirewallRuleString {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Rule)
    $proto = switch -Regex ([string]$Rule.Protocol) { '^TCP$' { '6' } '^UDP$' { '17' } '^\d+$' { [string]$Rule.Protocol } default { throw "Unsupported protocol '$($Rule.Protocol)' for a registry firewall rule." } }
    $dir = if ([string]$Rule.Direction -eq 'Inbound') { 'In' } else { 'Out' }
    $t = New-Object 'System.Collections.Generic.List[string]'
    $t.Add('v2.31'); $t.Add('Action=Allow'); $t.Add('Active=TRUE'); $t.Add("Dir=$dir"); $t.Add("Protocol=$proto")
    foreach ($pair in @(@('LocalPort', 'LPort'), @('RemotePort', 'RPort'))) {
        $ports = @($Rule[$pair[0]] | Where-Object { $_ })
        $single = @($ports | Where-Object { "$_" -notmatch '-' }); $range = @($ports | Where-Object { "$_" -match '-' })
        foreach ($p in $single) { $t.Add("$($pair[1])=$p") }
        if ($range.Count -gt 0) { $t.Add("$($pair[1])2_10=$($range -join ',')") }
    }
    $disp = if ($Rule.DisplayName) { [string]$Rule.DisplayName } else { [string]$Rule.Name }
    $str = ($t -join '|') + '|Name=' + $disp + '|'
    if ($Rule.RemoteAddress) { $str = Set-CcdcFirewallRuleStringAddress -RuleString $str -RemoteAddress @($Rule.RemoteAddress) }
    return $str
}

function Set-CcdcGpoFirewallRuleRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][hashtable]$Rule)
    $target = Get-CcdcGpoRegistryTarget
    $value = ConvertTo-CcdcFirewallRuleString -Rule $Rule
    Set-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName ([string]$Rule.Name) -Type String -Value $value -ErrorAction Stop | Out-Null
}

function Set-CcdcGpoFirewallRuleAddressRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName, [Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $current = Get-CcdcGpoFirewallRuleRegistryValue -GpoName $GpoName -RuleName $RuleName
    if (-not $current) { throw "Cannot scope rule '$RuleName' in '$GpoName': it is not in the GPO registry policy." }
    $target = Get-CcdcGpoRegistryTarget
    $value = Set-CcdcFirewallRuleStringAddress -RuleString $current -RemoteAddress $RemoteAddress
    Set-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -Type String -Value $value -ErrorAction Stop | Out-Null
}

function Remove-CcdcGpoFirewallRuleRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName)
    $target = Get-CcdcGpoRegistryTarget
    Remove-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -ErrorAction Stop | Out-Null
}

function Remove-CcdcBroadWebEgress {
    [CmdletBinding()]
    param()

    $gpoName = 'Domain Allow AD + Core + Default Block'
    if (-not (Get-GPO -Name $gpoName -ErrorAction Ignore)) { return }
    $policyStore = "$((Get-ADDomain -ErrorAction Stop).DNSRoot)\$gpoName"
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore $policyStore -DisplayName 'web outbound' -ErrorAction Ignore)) {
        Remove-NetFirewallRule -PolicyStore $policyStore -Name $rule.Name -ErrorAction Stop
    }
}

function Resolve-CcdcFirewallRemoteAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$HostNameOrAddress)

    $parsedAddress = $null
    if ([System.Net.IPAddress]::TryParse($HostNameOrAddress, [ref]$parsedAddress)) {
        return $parsedAddress.ToString()
    }

    try {
        $resolved = @([System.Net.Dns]::GetHostAddresses($HostNameOrAddress) |
            ForEach-Object { $_.ToString() } | Sort-Object -Unique)
    } catch {
        throw "Could not resolve '$HostNameOrAddress' to firewall remote-address entries: $($_.Exception.Message)"
    }
    if ($resolved.Count -eq 0) { throw "No IP addresses resolved for '$HostNameOrAddress'." }
    return $resolved
}

# Service-role GPOs are imported from the draft package. Only domain-specific edits
# remain here; static service, registry, security-template, and firewall settings live
# in the corresponding backup.
$script:CcdcServiceRoles = @{
    Database = @{ GpoName = 'CCDC MSSQL Access' }
    SQLBrowser = @{ GpoName = 'CCDC SQL Browser Access' }
    WinRM = @{ GpoName = 'CCDC Preserve WinRM' }
    SSH = @{ GpoName = 'CCDC SSH Access' }
    LinuxSSH = @{
        GpoName = 'CCDC Linux SSH Logon'
        PrivilegeRights = @(
            @{ Name = 'SeRemoteInteractiveLogonRight'; IncludeDomainUsers = $true; IncludeDomainAdmins = $true }
        )
    }
    RDP = @{
        GpoName = 'CCDC RDP Access'
        PrivilegeRights = @(
            @{ Name = 'SeRemoteInteractiveLogonRight'; Sids = @('S-1-5-32-544', 'S-1-5-32-555'); IncludeDomainAdmins = $true }
        )
    }
    FTP = @{ GpoName = 'CCDC FTP Access' }
    SMB = @{ GpoName = 'CCDC SMB Access' }
    Ping = @{ GpoName = 'CCDC Ping Access' }
    SNMP = @{ GpoName = 'CCDC SNMP Access' }
    ADCS = @{ GpoName = 'CCDC ADCS Access' }
    XAMPP = @{ GpoName = 'CCDC XAMPP Ports' }
    MySQLMariaDB = @{ GpoName = 'CCDC MySQL-MariaDB Ports' }
}

$script:CcdcServiceRoleDraftNames = @{
    Database = 'CCDC v1 MSSQL Role'; SQLBrowser = 'CCDC v1 SQL Browser Access'
    WinRM = 'CCDC v1 WinRM Access'; SSH = 'CCDC v1 SSH Access'
    LinuxSSH = 'CCDC v1 Linux SSH Logon'; RDP = 'CCDC v1 RDP Access'
    FTP = 'CCDC v1 FTP Access'; SMB = 'CCDC v1 SMB Access'
    Ping = 'CCDC v1 Ping Access'; SNMP = 'CCDC v1 SNMP Access'
    ADCS = 'CCDC v1 ADCS Access'; XAMPP = 'CCDC v1 XAMPP Ports'
    MySQLMariaDB = 'CCDC v1 MySQL-MariaDB Ports'
}

function Get-CcdcGptTmplLine {
    # Returns the lines of a GptTmpl.inf (or a new template header). The [Version] signature must be exactly
    # "$CHICAGO$" or secedit rejects the file as corrupted and SceCli logs 1001 on every refresh. A template
    # left behind with the old truncated signature "$CHICAGO" is repaired here.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$InfPath)
    if (Test-Path -LiteralPath $InfPath) {
        $lines = @(Get-Content -LiteralPath $InfPath)
    } else {
        $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1')
    }
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*signature\s*=\s*"\$CHICAGO\$?"\s*$') { $lines[$i] = 'signature="$CHICAGO$"' }
    }
    return $lines
}

function Set-CcdcGptTmplLineValue {
    # Pure: returns template lines with "Name = Value" set inside [Section]. Idempotent. Section headers are
    # matched case-insensitively and trimmed; if the section appears more than once (a file written twice by an
    # earlier version) the bodies are merged into the first occurrence, so there is exactly one section. Other
    # lines in the section, and all other sections, are kept in order. Duplicate Name lines collapse to one.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,
        [Parameter(Mandatory=$true)][string]$Section,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Value
    )
    $rest = New-Object System.Collections.Generic.List[string]
    $body = New-Object System.Collections.Generic.List[string]
    $insertAt = -1
    $inTarget = $false
    foreach ($line in $Lines) {
        if ($line -match '^\s*\[[^\]]+\]\s*$') {
            $inTarget = ($line.Trim() -ieq "[$Section]")
            if ($inTarget) {
                if ($insertAt -lt 0) { $insertAt = $rest.Count }
                continue
            }
        }
        if ($inTarget) { $body.Add($line) } else { $rest.Add($line) }
    }
    $newLine = "$Name = $Value"
    $merged = New-Object System.Collections.Generic.List[string]
    $placed = $false
    $namePattern = '^\s*' + [regex]::Escape($Name) + '\s*='
    foreach ($line in $body) {
        if ($line -match $namePattern) {
            if (-not $placed) { $merged.Add($newLine); $placed = $true }
        } elseif (-not ($line.Trim() -ne '' -and $merged.Contains($line))) {
            $merged.Add($line)
        }
    }
    if (-not $placed) { $merged.Add($newLine) }
    $out = New-Object System.Collections.Generic.List[string]
    if ($insertAt -lt 0) { $insertAt = $rest.Count }
    for ($i = 0; $i -lt $insertAt; $i++) { $out.Add($rest[$i]) }
    $out.Add("[$Section]")
    foreach ($m in $merged) { $out.Add($m) }
    for ($i = $insertAt; $i -lt $rest.Count; $i++) { $out.Add($rest[$i]) }
    return ,([string[]]$out.ToArray())
}

function Set-CcdcGpoPrivilegeRight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$RightName,
        [Parameter(Mandatory=$true)][string[]]$Sid
    )

    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $gpoPath = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $securityPath = Join-Path $gpoPath 'Machine\Microsoft\Windows NT\SecEdit'
    $null = New-Item -Path $securityPath -ItemType Directory -Force
    $infPath = Join-Path $securityPath 'GptTmpl.inf'
    $lines = @(Get-CcdcGptTmplLine -InfPath $infPath)

    $rightValue = (($Sid | Sort-Object -Unique | ForEach-Object { "*$_" }) -join ',')
    $lines = Set-CcdcGptTmplLineValue -Lines $lines -Section 'Privilege Rights' -Name $RightName -Value $rightValue
    Set-Content -LiteralPath $infPath -Value $lines -Encoding Unicode

    $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $pair = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if (-not $extensions.Contains($pair)) {
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = ($extensions + $pair) } -ErrorAction Stop
    }
    $gptIni = Join-Path $gpoPath 'gpt.ini'
    if (-not (Test-Path -LiteralPath $gptIni)) { throw "GPO GPT.INI is missing: $gptIni" }
    $versionText = Get-Content -LiteralPath $gptIni -Raw
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

function Set-CcdcGpoSecurityTemplateValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$Section,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Value
    )

    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $gpoPath = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $securityPath = Join-Path $gpoPath 'Machine\Microsoft\Windows NT\SecEdit'
    $null = New-Item -Path $securityPath -ItemType Directory -Force
    $infPath = Join-Path $securityPath 'GptTmpl.inf'
    $lines = @(Get-CcdcGptTmplLine -InfPath $infPath)
    $lines = Set-CcdcGptTmplLineValue -Lines $lines -Section $Section -Name $Name -Value $Value
    Set-Content -LiteralPath $infPath -Value $lines -Encoding Unicode

    $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $pair = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if (-not $extensions.Contains($pair)) {
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = ($extensions + $pair) } -ErrorAction Stop
    }
    $gptIni = Join-Path $gpoPath 'gpt.ini'
    $versionText = Get-Content -LiteralPath $gptIni -Raw
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

function Set-CcdcGpoLocalGroupPreference {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$GroupSid,
        [Parameter(Mandatory=$true)][string]$MemberSid
    )

    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $gpoPath = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $prefPath = Join-Path $gpoPath 'Machine\Preferences\Groups'
    $null = New-Item -Path $prefPath -ItemType Directory -Force
    $groupsXml = Join-Path $prefPath 'Groups.xml'
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Remote Desktop Users" image="2" changed="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" uid="{$([guid]::NewGuid())}" userContext="0" removePolicy="0">
    <Properties action="U" groupName="Remote Desktop Users" groupSid="$GroupSid" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0">
      <Members>
      <Member sid="$MemberSid" action="ADD" />
      </Members>
    </Properties>
  </Group>
</Groups>
"@
    Set-Content -LiteralPath $groupsXml -Value $xml -Encoding UTF8

    $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $pair = '[{17D89FEC-5C44-4972-B12D-241CAEF74509}{B087BE9D-ED37-454F-AF9C-04291E351182}]'
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if (-not $extensions.Contains($pair)) {
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = ($extensions + $pair) } -ErrorAction Stop
    }
    $gptIni = Join-Path $gpoPath 'gpt.ini'
    $versionText = Get-Content -LiteralPath $gptIni -Raw
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

function Remove-CcdcGpoStartupScripts {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName)

    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $gpoPath = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $scriptsPath = Join-Path $gpoPath 'Machine\Scripts'
    if (Test-Path -LiteralPath $scriptsPath) {
        Remove-Item -LiteralPath $scriptsPath -Recurse -Force -ErrorAction Stop
    }

    $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $pair = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if ($extensions.Contains($pair)) {
        $extensions = $extensions.Replace($pair, '')
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = $extensions } -ErrorAction Stop
    }
    $gptIni = Join-Path $gpoPath 'gpt.ini'
    $versionText = Get-Content -LiteralPath $gptIni -Raw -ErrorAction Stop
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

function Set-CcdcGpoStartupPowerShellScript {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$ScriptName
    )

    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $gpoPath = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $scriptsPath = Join-Path $gpoPath 'Machine\Scripts'
    $startupPath = Join-Path $scriptsPath 'Startup'
    $scriptPath = Join-Path $startupPath $ScriptName
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Imported GPO startup script is missing: $scriptPath"
    }

    $policyRoot = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}"
    $uncScriptPath = "$policyRoot\Machine\Scripts\Startup\$ScriptName"
    $psIniPath = Join-Path $scriptsPath 'psscripts.ini'
    if (Test-Path -LiteralPath $psIniPath) {
        Remove-Item -LiteralPath $psIniPath -Force -ErrorAction Stop
    }
    $cmdName = [IO.Path]::GetFileNameWithoutExtension($ScriptName) + '.cmd'
    $cmdPath = Join-Path $startupPath $cmdName
    $uncCmdPath = "$policyRoot\Machine\Scripts\Startup\$cmdName"
    $cmdParameters = "/c `"$uncCmdPath`""
    if ($cmdParameters.Length -ge 260) { throw "GPO startup command parameters exceed the Group Policy limit: $uncCmdPath" }
    $cmdLine = '"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $uncScriptPath + '"'
    $wrapper = '@echo off' + "`r`n" + $cmdLine + "`r`n" + 'exit /b %errorlevel%' + "`r`n"
    [System.IO.File]::WriteAllText($cmdPath, $wrapper, [System.Text.Encoding]::ASCII)
    Set-Content -LiteralPath (Join-Path $scriptsPath 'scripts.ini') -Value @(
        '[Startup]'
        '0CmdLine=C:\Windows\System32\cmd.exe'
        "0Parameters=$cmdParameters"
    ) -Encoding Unicode

    $adGpo = Get-ADObject -Identity "CN={$($gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $pair = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if (-not $extensions.Contains($pair)) {
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = ($extensions + $pair) } -ErrorAction Stop
    }
    $gptIni = Join-Path $gpoPath 'gpt.ini'
    if (-not (Test-Path -LiteralPath $gptIni)) { throw "GPO GPT.INI is missing: $gptIni" }
    $versionText = Get-Content -LiteralPath $gptIni -Raw
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

function Add-CcdcServiceRoleGpo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Role,
        [Parameter(Mandatory=$true)][string[]]$ComputerName,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $definition = $script:CcdcServiceRoles[$Role]
    if (-not $definition) { throw "Unknown service role '$Role'" }
    $gpoName = $definition.GpoName
    $draftName = $script:CcdcServiceRoleDraftNames[$Role]
    if (-not $draftName) { throw "No draft GPO is mapped for service role '$Role'." }
    $gpo = Import-CcdcGpo -Name $draftName -BackupRoot $script:CcdcGpoActiveBackupRoot -TargetName $gpoName

    if ($Role -eq 'FTP') {
        # FTP's obsolete startup script must not manage anonymous-auth settings.
        Remove-CcdcGpoStartupScripts -GpoName $gpoName
    }
    if ($Role -eq 'SSH') {
        Set-CcdcGpoStartupPowerShellScript -GpoName $gpoName -ScriptName 'Enable-DomainOpenSshAccess.ps1'
    }
    if ($Role -eq 'WinRM') {
        $domainUsersSid = "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)-513"
        Set-CcdcGpoSecurityTemplateValue -GpoName $gpoName -Section 'Group Membership' `
            -Name "*$domainUsersSid`__Memberof" -Value '*S-1-5-32-580'
    }
    if ($Role -eq 'RDP') {
        Set-CcdcGpoLocalGroupPreference -GpoName $gpoName -GroupSid 'S-1-5-32-555' `
            -MemberSid "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)-513"
    }
    if ($Role -eq 'ADCS') {
        $fwGpoName = 'Domain Allow AD + Core + Default Block'
        if (Get-GPO -Name $fwGpoName -ErrorAction SilentlyContinue) {
            $caAddresses = @($ComputerName | ForEach-Object {
                $comp = Get-ADComputer -Identity $_ -Properties IPv4Address -ErrorAction SilentlyContinue
                if ($comp.IPv4Address) { $comp.IPv4Address }
            } | Where-Object { $_ } | Sort-Object -Unique)
            if ($caAddresses.Count -gt 0) {
                Set-CcdcGpoFirewallRule -GpoName $fwGpoName -Rule @{
                    Name = 'CCDC-ADCS-Enrollment-RPC-Out'
                    DisplayName = 'CCDC AD CS Enrollment RPC (TCP-Out)'
                    Direction = 'Outbound'; Protocol = 'TCP'
                    RemotePort = @('135', '49152-65535')
                    RemoteAddress = $caAddresses
                }
                Write-Status "Outbound RPC to AD CS server(s) allowed in domain firewall GPO for: $($caAddresses -join ', ')" -State $State
            }
        }
    }
    foreach ($right in @($definition.PrivilegeRights)) {
        if (-not $right) { continue }
        $domainSid = (Get-ADDomain -ErrorAction Stop).DomainSID.Value
        $rightSids = @($right.Sids)
        if ($right.IncludeDomainUsers) { $rightSids += "$domainSid-513" }
        if ($right.IncludeDomainAdmins) { $rightSids += "$domainSid-512" }
        Set-CcdcGpoPrivilegeRight -GpoName $gpoName -RightName $right.Name -Sid $rightSids
    }

    Add-CcdcGpoLink -Name $gpo.DisplayName -Target (Get-CcdcDomainRootDn) -SecurityFilter $ComputerName
    Write-Status -Level Success "Created/updated '$gpoName' for $($ComputerName -join ', ')" `
        -LogMessage "Created/updated '$gpoName' for computer account(s): $($ComputerName -join ', ')" -State $State
}
