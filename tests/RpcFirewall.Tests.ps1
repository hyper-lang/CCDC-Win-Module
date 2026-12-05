# Integrated RPC firewall transformation assertions; invoked by BackupPreparation.Tests.ps1.
        $rpcRichRule = New-FirewallRuleFixture -Name 'Mixed-RPC-Ports' -InstanceID 'rpc-mixed-local-1' -Store 'localhost' -Enabled $false `
            -Profile 'Private' -Description 'rich source rule' -Group 'Rich RPC Group' -EdgeTraversalPolicy 'Allow' `
            -LooseSourceMapping $true -Platform 'Windows10' `
            -PortFilter ([pscustomobject]@{ Protocol = 'Any'; LocalPort = @('RPC', '135', '445'); RemotePort = @('49152-65535'); IcmpType = 'Any'; DynamicTarget = 'Any' }) `
            -AddressFilter ([pscustomobject]@{ LocalAddress = @('192.168.5.20'); RemoteAddress = @('10.20.0.0/16') }) `
            -ApplicationFilter ([pscustomobject]@{ Program = 'C:\Windows\System32\svchost.exe'; Package = 'Any'; PolicyAppId = 'Any' }) `
            -ServiceFilter ([pscustomobject]@{ Service = 'RpcSs' }) `
            -InterfaceTypeFilter ([pscustomobject]@{ InterfaceType = 'Wireless' }) `
            -InterfaceFilter ([pscustomobject]@{ InterfaceAlias = @('Ethernet 2', 'Wi-Fi') }) `
            -SecurityFilter ([pscustomobject]@{ Authentication = 'NotRequired'; Encryption = 'NotRequired'; OverrideBlockRules = $false; `
                LocalUser = 'D:(A;;CC;;;SY)'; RemoteUser = 'D:(A;;CC;;;S-1-5-21-100-200-300-1100)'; RemoteMachine = 'D:(A;;CC;;;S-1-5-21-100-200-300-1200)' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($rpcRichRule)
        $rpcRichRun = Invoke-DirectZeroLogonScenario -Name 'RPC rich mixed-port transformation'
        $rpcRichNewRules = @($rpcRichRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        $rpcRichRpcRule = @($rpcRichNewRules | Where-Object { $_.LocalPort -contains 'RPC' })[0]
        $rpcRichResidualRule = @($rpcRichNewRules | Where-Object { $_.LocalPort -contains '135' })[0]
        $rpcRichIntent = @($rpcRichRun.Journal | Where-Object Event -eq 'MutationIntent' | Where-Object { $_.Entry.Type -eq 'FirewallRpcTransformation' })
        $rpcRichCompletion = @($rpcRichRun.Journal | Where-Object { $_.Event -eq 'MutationCompleted' -and $_.EntryId -like 'Firewall.ZeroLogon.Rule.*' })
        Assert-True ($rpcRichRun.Run.Successful -ge 1 -and $rpcRichRun.Run.Failed -eq 0 -and $rpcRichNewRules.Count -eq 2 -and
            $rpcRichRpcRule.Protocol -eq 'TCP' -and $rpcRichRpcRule.LocalPort.Count -eq 1 -and $rpcRichRpcRule.LocalPort[0] -eq 'RPC' -and
            $rpcRichRpcRule.RemoteAddress.Count -eq 1 -and $rpcRichRpcRule.RemoteAddress[0] -eq 'LocalSubnet' -and -not $rpcRichRpcRule.Enabled -and
            $rpcRichResidualRule.Protocol -eq 'Any' -and (@($rpcRichResidualRule.LocalPort) -join ',') -eq '135,445' -and
            (@($rpcRichResidualRule.RemoteAddress) -join ',') -eq '10.20.0.0/16' -and
            (@($rpcRichRpcRule.InterfaceAlias) -join ',') -eq 'Ethernet 2,Wi-Fi' -and
            $rpcRichRpcRule.LocalUser -is [string] -and $rpcRichRpcRule.LocalUser -eq 'D:(A;;CC;;;SY)' -and
            $rpcRichRpcRule.RemoteUser -is [string] -and $rpcRichRpcRule.RemoteMachine -is [string] -and
            $rpcRichRpcRule.Program -eq 'C:\Windows\System32\svchost.exe' -and $rpcRichRpcRule.Service -eq 'RpcSs' -and
            $rpcRichRpcRule.InterfaceType -contains 'Wireless' -and $rpcRichRpcRule.Profile -eq 'Private' -and
            $rpcRichRpcRule.Description -eq 'rich source rule' -and $rpcRichRpcRule.EdgeTraversalPolicy -eq 'Allow' -and
            $rpcRichIntent.Count -eq 1 -and $rpcRichCompletion.Count -eq 1 -and $rpcRichIntent[0].StepLabel -eq 'Step 5/13' -and
            $rpcRichRun.StatusWritesUseRunState -and
            @($rpcRichRun.StatusWrites | Where-Object { $_.Message -eq 'RPC firewall transformation completed.' -and [object]::ReferenceEquals($_.State, $rpcRichRun.State) }).Count -eq 1 -and
            @($rpcRichRun.LGPOCalls | Where-Object { $_.Arguments -contains '/g' -or $_.Arguments -contains '/m' -or $_.Arguments -contains '/t' }).Count -eq 0 -and
            @($rpcRichRun.MutationCalls | Where-Object { $_.Kind -eq 'RemoveRule' -and $_.Name -eq 'Mixed-RPC-Ports' -and $_.InstanceID -eq 'rpc-mixed-local-1' -and $_.Selector -eq 'InputObject' }).Count -eq 1) `
            'ZeroLogon splits mixed Any-protocol ports, narrows RPC to TCP/LocalSubnet, and preserves disabled state plus rich filters and scalar security SDDL'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($rpcRichRun.StoreData.localhost.Rules)
        $rpcRerun = Invoke-DirectZeroLogonScenario -Name 'RPC deterministic transformation rerun'
        Assert-True ($rpcRerun.Run.Successful -ge 1 -and $rpcRerun.Run.Failed -eq 0 -and $rpcRerun.MutationCalls.Count -eq 0 -and
            @($rpcRerun.StoreData.localhost.Rules | Where-Object Name -like 'LocalGpoHardening-ZeroLogon-RPC-*').Count -eq 1 -and
            @($rpcRerun.StoreData.localhost.Rules | Where-Object Name -like 'LocalGpoHardening-ZeroLogon-Residual-*').Count -eq 1) `
            'a completed RPC transformation is deterministic and a rerun leaves its RPC and residual rules untouched'

        $duplicateRpcOne = New-FirewallRuleFixture -Name 'Duplicate-RPC' -InstanceID 'duplicate-rpc-1' -Store 'localhost' -Enabled $true `
            -PortFilter ([pscustomobject]@{ Protocol = 'TCP'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        $duplicateRpcTwo = New-FirewallRuleFixture -Name 'Duplicate-RPC' -InstanceID 'duplicate-rpc-2' -Store 'localhost' -Enabled $false `
            -PortFilter ([pscustomobject]@{ Protocol = '6'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($duplicateRpcOne, $duplicateRpcTwo)
        $duplicateRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC duplicate rule names'
        $duplicateRpcIntents = @($duplicateRpcRun.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'FirewallRpcTransformation' })
        $duplicateRpcRemovals = @($duplicateRpcRun.MutationCalls | Where-Object { $_.Kind -eq 'RemoveRule' -and $_.Name -eq 'Duplicate-RPC' })
        $duplicateRpcOutputs = @($duplicateRpcRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        $duplicateRpcDiagnostics = [ordered]@{
            Successful = $duplicateRpcRun.Run.Successful
            Failed = $duplicateRpcRun.Run.Failed
            IntentCount = $duplicateRpcIntents.Count
            RemovalIdentities = @($duplicateRpcRemovals | ForEach-Object { "$($_.PolicyStore)/$($_.Name)/$($_.InstanceID)" })
            Outputs = @($duplicateRpcOutputs | ForEach-Object { "$($_.Name):$($_.Protocol):$(@($_.LocalPort) -join ',')" })
        }
        Assert-True ($duplicateRpcRun.Run.Successful -ge 1 -and $duplicateRpcRun.Run.Failed -eq 0 -and $duplicateRpcIntents.Count -eq 2 -and
            $duplicateRpcRemovals.Count -eq 2 -and @($duplicateRpcRemovals | Where-Object { $_.Selector -eq 'InputObject' -and $_.InstanceID -in @('duplicate-rpc-1', 'duplicate-rpc-2') }).Count -eq 2 -and
            $duplicateRpcOutputs.Count -eq 2 -and @($duplicateRpcOutputs | Where-Object { $_.Protocol -eq 'TCP' -and $_.LocalPort -contains 'RPC' }).Count -eq 2 -and
            @($duplicateRpcOutputs | Where-Object { $_.Name -match 'duplicate-rpc-1|duplicate-rpc-2' }).Count -eq 0) `
            ("RPC transformations identify duplicate-name originals independently and normalize numeric TCP protocol: " + (ConvertTo-Json -InputObject $duplicateRpcDiagnostics -Compress -Depth 8))

        $persistentRpc = New-FirewallRuleFixture -Name 'Persistent-RPC' -InstanceID 'persistent-rpc-1' -Store 'PersistentStore' -Enabled $false `
            -PortFilter ([pscustomobject]@{ Protocol = 'Any'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -PersistentRules @($persistentRpc)
        $persistentRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC PersistentStore transformation'
        $persistentRpcIntent = @($persistentRpcRun.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'FirewallRpcTransformation' })
        $persistentRpcOutput = @($persistentRpcRun.MutationCalls | Where-Object Kind -eq 'NewRule')
        Assert-True ($persistentRpcRun.Run.Successful -ge 1 -and $persistentRpcRun.Run.Failed -eq 0 -and $persistentRpcIntent.Count -eq 1 -and
            $persistentRpcIntent[0].Entry.Store -eq 'PersistentStore' -and
            @($persistentRpcRun.MutationCalls | Where-Object { $_.Kind -eq 'RemoveRule' -and $_.PolicyStore -eq 'PersistentStore' -and $_.Name -eq 'Persistent-RPC' -and $_.InstanceID -eq 'persistent-rpc-1' -and $_.Selector -eq 'InputObject' }).Count -eq 1 -and
            $persistentRpcOutput.Count -eq 1 -and $persistentRpcOutput[0].PolicyStore -eq 'localhost' -and
            @($persistentRpcRun.StoreData.PersistentStore.Rules | Where-Object Name -eq 'Persistent-RPC').Count -eq 0) `
            'PersistentStore RPC originals are removed by exact writable-store identity and deterministic replacements are created only in localhost'

        $domainRpcRule = New-FirewallRuleFixture -Name 'Domain-RPC-Rule' -InstanceID 'domain-rpc-1' -Store 'DomainPolicy' -Enabled $true `
            -PortFilter ([pscustomobject]@{ Protocol = 'Any'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -ActiveRules @($domainRpcRule)
        $domainRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC domain policy conflict'
        Assert-True ($domainRpcRun.Run.Failed -eq 1 -and $domainRpcRun.MutationCalls.Count -eq 0 -and
            @($domainRpcRun.StoreData.ActiveStore.Rules | Where-Object { $_.Name -eq 'Domain-RPC-Rule' -and $_.Enabled }).Count -eq 1 -and
            @($domainRpcRun.StatusWrites | Where-Object Message -like '*cannot be changed through the local firewall store*').Count -eq 1 -and
            $domainRpcRun.StatusWritesUseRunState -and
            @($domainRpcRun.StatusWrites | Where-Object { $_.Message -like '*cannot be changed through the local firewall store*' -and [object]::ReferenceEquals($_.State, $domainRpcRun.State) }).Count -eq 1 -and
            $domainRpcRun.State.NextStepLabel -eq 'Step 5/13' -and
            @($domainRpcRun.Journal | Where-Object Event -eq 'Completed').Count -eq 0) `
            'a domain-owned effective RPC rule remains untouched and causes an explicit failed result instead of a false local-success claim'

        $disabledDomainRpcRule = New-FirewallRuleFixture -Name 'Disabled-Domain-RPC' -InstanceID 'disabled-domain-rpc-1' -Store 'DomainPolicy' -Enabled $false `
            -PortFilter ([pscustomobject]@{ Protocol = 'TCP'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -ActiveRules @($disabledDomainRpcRule)
        $disabledDomainRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC disabled domain policy rule'
        Assert-True ($disabledDomainRpcRun.Run.Successful -ge 1 -and $disabledDomainRpcRun.Run.Failed -eq 0 -and
            $disabledDomainRpcRun.MutationCalls.Count -eq 0 -and
            @($disabledDomainRpcRun.StatusWrites | Where-Object Message -like '*cannot be changed through the local firewall store*').Count -eq 0) `
            ("disabled domain-owned RPC rules do not block local RPC policy because they cannot allow inbound traffic: " +
                (ConvertTo-Json -InputObject ([ordered]@{ Run = $disabledDomainRpcRun.Run; Mutations = $disabledDomainRpcRun.MutationCalls; Status = $disabledDomainRpcRun.StatusWrites }) -Compress -Depth 6))

        $interruptedRpcRule = New-FirewallRuleFixture -Name 'Interrupted-RPC' -InstanceID 'interrupted-rpc-1' -Store 'localhost' -Enabled $true `
            -PortFilter ([pscustomobject]@{ Protocol = 'Any'; LocalPort = @('RPC', '135'); RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($interruptedRpcRule)
        $interruptedNames = & $module { Get-LocalGpoFirewallRpcTransformNames -PolicyStore 'localhost' -Name 'Interrupted-RPC' -InstanceID 'interrupted-rpc-1' }
        & $module { param($RuleName) $script:BackupPreparationTestState.FirewallMutationFailure = ('NewRule:' + $RuleName) } $interruptedNames.RpcRuleName
        $interruptedRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC interrupted transformation'
        $interruptedMutation = @($interruptedRpcRun.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -like 'Firewall.ZeroLogon.Rule.*' })
        Assert-True ($interruptedRpcRun.Run.Failed -eq 1 -and $interruptedMutation.Count -eq 1 -and
            $interruptedMutation[0].ObservedState.Observed.Original.Status -eq 'Captured' -and
            $interruptedMutation[0].ObservedState.Observed.ResidualRule.Status -eq 'Captured' -and
            $interruptedMutation[0].ObservedState.Observed.RpcRule.Status -eq 'Absent' -and
            @($interruptedRpcRun.StoreData.localhost.Rules | Where-Object Name -eq 'Interrupted-RPC').Count -eq 1) `
            'an interrupted native firewall transformation records the still-present source and partial residual output without claiming success'

        & $module { $script:BackupPreparationTestState.FirewallMutationFailure = $null }
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($interruptedRpcRun.StoreData.localhost.Rules)
        $resumedRpcRun = Invoke-DirectZeroLogonScenario -Name 'RPC interrupted transformation resumed'
        Assert-True ($resumedRpcRun.Run.Successful -ge 1 -and $resumedRpcRun.Run.Failed -eq 0 -and
            @($resumedRpcRun.StoreData.localhost.Rules | Where-Object Name -eq 'Interrupted-RPC').Count -eq 0 -and
            @($resumedRpcRun.StoreData.localhost.Rules | Where-Object Name -eq $interruptedNames.RpcRuleName).Count -eq 1 -and
            @($resumedRpcRun.StoreData.localhost.Rules | Where-Object Name -eq $interruptedNames.ResidualRuleName).Count -eq 1) `
            'a later run reconciles deterministic partial outputs and completes the interrupted source transformation'

        $removalFailureRule = New-FirewallRuleFixture -Name 'Removal-Failure-RPC' -InstanceID 'removal-failure-rpc-1' -Store 'localhost' -Enabled $false `
            -PortFilter ([pscustomobject]@{ Protocol = 'Any'; LocalPort = @('RPC', '135'); RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })
        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($removalFailureRule)
        $removalFailureNames = & $module { Get-LocalGpoFirewallRpcTransformNames -PolicyStore 'localhost' -Name 'Removal-Failure-RPC' -InstanceID 'removal-failure-rpc-1' }
        & $module { $script:BackupPreparationTestState.FirewallMutationFailure = 'RemoveRule:Removal-Failure-RPC' }
        $rpcRemovalFailureRun = Invoke-DirectZeroLogonScenario -Name 'RPC source removal failure'
        $rpcRemovalPartial = @($rpcRemovalFailureRun.Journal | Where-Object { $_.Event -eq 'MutationPartial' -and $_.EntryId -like 'Firewall.ZeroLogon.Rule.*' })
        $rpcRemovalAttempt = @($rpcRemovalFailureRun.MutationCalls | Where-Object { $_.Kind -eq 'RemoveRule' -and $_.Name -eq 'Removal-Failure-RPC' -and $_.InstanceID -eq 'removal-failure-rpc-1' -and $_.Selector -eq 'InputObject' })
        Assert-True ($rpcRemovalFailureRun.Run.Failed -eq 1 -and $rpcRemovalPartial.Count -eq 1 -and $rpcRemovalAttempt.Count -eq 1 -and
            $rpcRemovalPartial[0].ObservedState.Observed.Original.Status -eq 'Captured' -and
            $rpcRemovalPartial[0].ObservedState.Observed.RpcRule.Status -eq 'Captured' -and
            $rpcRemovalPartial[0].ObservedState.Observed.ResidualRule.Status -eq 'Captured' -and
            @($rpcRemovalFailureRun.StoreData.localhost.Rules | Where-Object Name -eq 'Removal-Failure-RPC').Count -eq 1 -and
            @($rpcRemovalFailureRun.StoreData.localhost.Rules | Where-Object Name -eq $removalFailureNames.RpcRuleName).Count -eq 1 -and
            @($rpcRemovalFailureRun.StoreData.localhost.Rules | Where-Object Name -eq $removalFailureNames.ResidualRuleName).Count -eq 1) `
            'a native source-rule removal failure records the original and both generated outputs as partial state'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @($rpcRemovalFailureRun.StoreData.localhost.Rules)
        $rpcRemovalResumedRun = Invoke-DirectZeroLogonScenario -Name 'RPC source removal failure resumed'
        Assert-True ($rpcRemovalResumedRun.Run.Successful -ge 1 -and $rpcRemovalResumedRun.Run.Failed -eq 0 -and
            @($rpcRemovalResumedRun.StoreData.localhost.Rules | Where-Object Name -eq 'Removal-Failure-RPC').Count -eq 0 -and
            @($rpcRemovalResumedRun.StoreData.localhost.Rules | Where-Object Name -eq $removalFailureNames.RpcRuleName).Count -eq 1 -and
            @($rpcRemovalResumedRun.StoreData.localhost.Rules | Where-Object Name -eq $removalFailureNames.ResidualRuleName).Count -eq 1) `
            'a rerun reconciles generated rules left by source-rule removal failure and completes the transformation'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @((New-FirewallRuleFixture -Name 'Journal-RPC' -InstanceID 'journal-rpc-1' -Store 'localhost' -Enabled $true `
            -PortFilter ([pscustomobject]@{ Protocol = 'TCP'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })))
        & $module { $script:BackupPreparationTestState.FirewallJournalFailEvent = 'MutationIntent' }
        $rpcIntentWriteFailure = Invoke-DirectZeroLogonScenario -Name 'RPC mutation intent journal failure'
        Assert-True ($rpcIntentWriteFailure.Run.Failed -eq 1 -and $rpcIntentWriteFailure.MutationCalls.Count -eq 0 -and
            @($rpcIntentWriteFailure.StoreData.localhost.Rules | Where-Object Name -eq 'Journal-RPC').Count -eq 1 -and
            @($rpcIntentWriteFailure.Journal | Where-Object { $_.Event -eq 'MutationIntent' -and $_.Entry.Type -eq 'FirewallRpcTransformation' }).Count -eq 0 -and
            $rpcIntentWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') `
            'a failed durable RPC mutation-intent write prevents every firewall change and marks ownership uncertain'

        Set-FirewallScenario -LocalProfiles @((New-FirewallProfileFixture)) -LocalRules @((New-FirewallRuleFixture -Name 'Outcome-RPC' -InstanceID 'outcome-rpc-1' -Store 'localhost' -Enabled $true `
            -PortFilter ([pscustomobject]@{ Protocol = 'TCP'; LocalPort = 'RPC'; RemotePort = 'Any'; IcmpType = 'Any'; DynamicTarget = 'Any' })))
        & $module { $script:BackupPreparationTestState.FirewallJournalFailEvent = 'MutationCompleted' }
        $rpcOutcomeWriteFailure = Invoke-DirectZeroLogonScenario -Name 'RPC mutation outcome journal failure'
        Assert-True ($rpcOutcomeWriteFailure.Run.Failed -eq 1 -and
            @($rpcOutcomeWriteFailure.MutationCalls | Where-Object Kind -eq 'RemoveRule').Count -eq 1 -and
            @($rpcOutcomeWriteFailure.Journal | Where-Object { $_.Event -eq 'MutationUncertain' -and $_.EntryId -like 'Firewall.ZeroLogon.Rule.*' }).Count -eq 1 -and
            $rpcOutcomeWriteFailure.Manifest.Ownership.Status -eq 'Uncertain') `
            'a failed RPC mutation-outcome journal write records uncertainty after native changes and never reports completion'

        $beforeRpcSkip = @(& $module { $script:BackupPreparationTestState.FirewallMutationCalls }).Count
        & $module {
            Invoke-LocalGpoMitigateZeroLogon -OperationContext ([pscustomobject]@{
                OperationName = 'Mitigate ZeroLogon'; OperationOptions = @{ SkipFirewall = $true }
            })
        }
        $afterRpcSkip = @(& $module { $script:BackupPreparationTestState.FirewallMutationCalls }).Count
        Assert-True ($beforeRpcSkip -eq $afterRpcSkip) 'SkipFirewall exits the RPC transformation before discovery or mutation'

        & $module {
            $script:BackupPreparationTestState.FirewallJournalFailEvent = $null
            $script:BackupPreparationTestState.FirewallMutationFailure = $null
        }

