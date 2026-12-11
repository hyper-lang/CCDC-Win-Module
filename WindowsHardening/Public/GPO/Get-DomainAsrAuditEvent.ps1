function Get-DomainAsrAuditEvent {
    <#
    .SYNOPSIS
        Reads ASR audit/block events (1121, 1122) from the Defender Operational log of one or more hosts.
    .DESCRIPTION
        Reads 'Microsoft-Windows-Windows Defender/Operational' event 1121 (blocked) and 1122
        (audited, would have blocked) with Get-WinEvent -FilterHashtable, remotely via -ComputerName.
        Rule ID, path, process name and user are parsed from the event XML; the rule GUID is mapped
        to the spec Name and Category with Get-CcdcAsrSpec. A host that cannot be read produces a
        warning (not swallowed) and the remaining hosts are still processed.

        Use this to review evidence from a real hardening run before flipping an audit-first rule
        with Set-DomainAsrRuleMode. A rule with zero 1122 events is NOT proof it is safe: it may
        simply not have been exercised, or the host may not be forwarding/enforcing ASR.
    .PARAMETER ComputerName
        Hosts to read. Default: the local computer.
    .PARAMETER Since
        Only events at or after this time.
    .PARAMETER Summary
        Return one grouped summary object per rule (Count, Blocked, Audited, Hosts, TopPaths)
        instead of the individual events. The summary is also printed with Write-Status.
    .PARAMETER State
        Hardening state (optional; resolved automatically).
    .EXAMPLE
        Get-DomainAsrAuditEvent -ComputerName DC1,SRV1 -Since (Get-Date).AddDays(-3) -Summary
    #>
    [CmdletBinding()]
    param(
        [string[]]$ComputerName = @($env:COMPUTERNAME),
        [datetime]$Since,
        [switch]$Summary,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $spec = Get-CcdcAsrSpec
    $byGuid = @{}
    foreach ($r in @($spec.Rules)) { $byGuid[([string]$r.Guid).ToLowerInvariant()] = $r }

    $filter = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1121, 1122) }
    if ($PSBoundParameters.ContainsKey('Since')) { $filter['StartTime'] = $Since }

    $results = New-Object System.Collections.ArrayList
    foreach ($computer in $ComputerName) {
        try {
            $events = @(Get-WinEvent -ComputerName $computer -FilterHashtable $filter -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like 'No events were found*') {
                Write-Status -Level Info -Tag ASR "${computer}: no 1121/1122 events in the requested range." -State $State
                continue
            }
            Write-Warning "ASR audit events: could not read '$computer': $($_.Exception.Message)"
            continue
        }
        foreach ($ev in $events) {
            $data = @{}
            try {
                $xml = [xml]$ev.ToXml()
                foreach ($d in @($xml.Event.EventData.Data)) {
                    if ($d -and $d.Name) { $data[[string]$d.Name] = [string]$d.'#text' }
                }
            } catch {
                Write-Warning "ASR audit events: unparseable event on '$computer': $($_.Exception.Message)"
                continue
            }
            $guid = if ($data.ContainsKey('ID')) { $data['ID'].Trim('{}').ToLowerInvariant() } else { '' }
            $rule = $byGuid[$guid]
            [void]$results.Add([pscustomobject]@{
                ComputerName = $computer
                TimeCreated  = $ev.TimeCreated
                EventId      = [int]$ev.Id
                Action       = if ([int]$ev.Id -eq 1121) { 'Blocked' } else { 'Audited' }
                RuleId       = $guid
                RuleName     = if ($rule) { [string]$rule.Name } else { 'Unknown rule (not in spec)' }
                Category     = if ($rule) { [string]$rule.Category } else { 'Unknown' }
                Path         = $data['Path']
                ProcessName  = $data['Process Name']
                User         = $data['User']
            })
        }
    }

    $summaryRows = @($results | Group-Object RuleId | ForEach-Object {
        $g = @($_.Group)
        [pscustomobject]@{
            RuleId   = $_.Name
            RuleName = $g[0].RuleName
            Category = $g[0].Category
            Count    = $g.Count
            Blocked  = @($g | Where-Object { $_.EventId -eq 1121 }).Count
            Audited  = @($g | Where-Object { $_.EventId -eq 1122 }).Count
            Hosts    = @($g | ForEach-Object { $_.ComputerName } | Sort-Object -Unique)
            TopPaths = @($g | Group-Object Path | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" })
        }
    } | Sort-Object Count -Descending)

    foreach ($s in $summaryRows) {
        Write-Status -Level Info -Tag ASR "$($s.RuleId) [$($s.Category)] $($s.RuleName): $($s.Count) events (blocked $($s.Blocked), audited $($s.Audited)) on $($s.Hosts -join ', ')" -State $State
    }
    if ($summaryRows.Count -eq 0) { Write-Status -Level Info -Tag ASR 'No ASR 1121/1122 events found on the requested hosts.' -State $State }

    if ($Summary) { return $summaryRows }
    return @($results)
}
