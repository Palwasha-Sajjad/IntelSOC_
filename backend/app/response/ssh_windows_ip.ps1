param([string]$ExpireOwner, [switch]$CheckExpiry)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$data = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$parent = Join-Path $data 'IntelSOC-SSH-Acceptance'
$directory = Join-Path $parent 'ip'
$trusted = @('S-1-5-18', 'S-1-5-32-544')

function Assert-IPStorage($path, [bool] $isDirectory) {
    $item = Get-Item -LiteralPath $path -Force
    $acl = Get-Acl -LiteralPath $path
    if ([bool]$item.PSIsContainer -ne $isDirectory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        ($isDirectory -and -not $acl.AreAccessRulesProtected)) { throw 'storage' }
    $rules = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' })
    if (-not $rules.Count -or @($rules | Where-Object { $_.IdentityReference.Value -notin $trusted }).Count) {
        throw 'permissions'
    }
}

function Assert-IPRoot {
    if ((Get-Item -LiteralPath $data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'storage' }
    Assert-IPStorage $parent $true
    Assert-IPStorage $directory $true
}

function New-IPClaim($path) {
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl,
        [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, $security)
}

function Assert-IPScope($owner, $ip, $token) {
    if ($owner -cnotmatch '^[0-9a-f]{32}$' -or $token -cnotmatch '^[0-9a-f]{32}$' -or
        $ip -cnotmatch '^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$') { throw 'target' }
    $address = [Net.IPAddress]::Parse($ip)
    if ($address.ToString() -cne $ip) { throw 'target' }
    $octet = $address.GetAddressBytes()
    if ($octet[0] -ne 10 -and -not ($octet[0] -eq 172 -and $octet[1] -in 16..31) -and
        -not ($octet[0] -eq 192 -and $octet[1] -eq 168)) { throw 'target' }
}

function Read-IPOwnedRules($owner, $targetIP, $token) {
    $owned = @{}
    $names = @("intelsoc_response_${owner}_in", "intelsoc_response_${owner}_out")
    foreach ($rule in @(NetSecurity\Get-NetFirewallRule -PolicyStore PersistentStore -TracePolicyStore |
        Where-Object { $names -contains $_.Name })) {
        if ($owned.ContainsKey($rule.Name)) { throw 'duplicate rule' }
        $address = $rule | NetSecurity\Get-NetFirewallAddressFilter
        $direction = if ($rule.Name -ceq $names[0]) { 'Inbound' } elseif ($rule.Name -ceq $names[1]) { 'Outbound' }
        if (-not $direction -or $rule.Direction -ne $direction -or $rule.Action -ne 'Block' -or
            $rule.Description -cne "IntelSOC SSH:$token" -or $rule.PolicyStoreSourceType -ne 'Local' -or
            @($address.RemoteAddress).Count -ne 1 -or
            @($address.RemoteAddress)[0] -notin @($targetIP, "$targetIP/32", "$targetIP/255.255.255.255")) { throw 'ownership' }
        $owned[$rule.Name] = $rule
    }
    $owned
}

function Read-IPRecord($owner) {
    if ($owner -cnotmatch '^[0-9a-f]{32}$') { throw 'owner' }
    $path = Join-Path $directory "$owner.json"
    Assert-IPStorage $path $false
    if ((Get-Item -LiteralPath $path).Length -gt 512) { throw 'record' }
    $record = ConvertFrom-Json ([IO.File]::ReadAllText($path))
    if ($record.owner -cne $owner -or $record.expires -isnot [long]) { throw 'record' }
    Assert-IPScope $owner $record.ip $record.token
    $record
}

function Enter-IPLock {
    $path = Join-Path $directory 'writer.lock'
    Assert-IPStorage $path $false
    [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
}

function Remove-IPRules($owned, [long]$cutoff = [long]::MaxValue) {
    foreach ($rule in $owned.Values) {
        if ([Diagnostics.Stopwatch]::GetTimestamp() -ge $cutoff) { throw 'clock' }
        NetSecurity\Remove-NetFirewallRule -InputObject $rule | Out-Null
    }
}

function Assert-IPTaskExecutionPolicy {
    # This exception is confined to the scheduled PowerShell process. Honor
    # stricter settings assigned to the machine or the SYSTEM account.
    $policies = @(Get-ExecutionPolicy -List)
    if ((Get-ExecutionPolicy) -ne 'RemoteSigned' -or $policies.Count -ne 5 -or
        @($policies | Where-Object { $_.Scope -ne 'Process' -and
            $_.ExecutionPolicy -notin @('Undefined','RemoteSigned') }).Count) {
        throw 'expiry execution policy'
    }
}

if ($CheckExpiry) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or $ExpireOwner) { throw 'system' }
    Assert-IPTaskExecutionPolicy
    Assert-IPRoot
    Assert-IPStorage $PSCommandPath $false
    $hash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Get-Command -Name 'NetSecurity\Remove-NetFirewallRule' -ErrorAction Stop | Out-Null
    $proof = New-IPClaim (Join-Path $directory "ready-$hash")
    try {
        $proof.WriteByte(1)
        $proof.Flush($true)
    } finally { $proof.Dispose() }
    return
}

if ($ExpireOwner) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') { throw 'system' }
    Assert-IPTaskExecutionPolicy
    Assert-IPRoot
    $lock = Enter-IPLock
    try {
        $record = Read-IPRecord $ExpireOwner
        if ([DateTime]::UtcNow.Ticks -lt $record.expires) { return }
        Remove-IPRules (Read-IPOwnedRules $record.owner $record.ip $record.token)
    } finally { $lock.Dispose() }
    return
}

function Read-IPTiming {
    if (-not [Diagnostics.Stopwatch]::IsHighResolution) { throw 'clock' }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime
    if ($null -eq $os.LastBootUpTime) { throw 'clock' }
    @{boot=$os.LastBootUpTime.ToUniversalTime().Ticks; counter=[Diagnostics.Stopwatch]::GetTimestamp()
      frequency=[Diagnostics.Stopwatch]::Frequency; utc=[DateTime]::UtcNow.Ticks}
}

function Confirm-IPWindow($q, $timing) {
    if ($timing.boot -ne $q.boot -or $timing.frequency -ne $q.frequency -or
        $timing.counter -lt $q.counter -or $timing.counter -ge $q.cutoff -or
        [Math]::Abs(($timing.utc - $q.utc) / 10000000.0 - ($timing.counter - $q.counter) / $timing.frequency) -gt 1) {
        throw 'clock'
    }
}

function Confirm-IPConnectivity($q) {
    $sessions = @(NetTCPIP\Get-NetTCPConnection -State Established)
    if (-not @($sessions | Where-Object { $_.LocalPort -eq $q.port }).Count) { throw 'ssh session' }
    $net = @($sessions.RemoteAddress) + @(NetTCPIP\Get-NetIPAddress | Select-Object -ExpandProperty IPAddress) +
        @(NetTCPIP\Get-NetRoute | Select-Object -ExpandProperty NextHop) +
        @(DnsClient\Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses })
    foreach ($entry in $net) {
        $address = $null
        if ([Net.IPAddress]::TryParse($entry, [ref]$address)) {
            if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
            if ($q.ip -eq $address.ToString()) { throw 'protected address' }
        }
    }
    $profiles = @(NetSecurity\Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False'
    }).Count) { throw 'local firewall policy' }
}

function Confirm-IPExpiryTask($task, $executable, $arguments) {
    $time = @($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskTimeTrigger' })
    $boot = @($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' })
    if ($task.State -ne 'Ready' -or $task.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
        -not $task.Settings.StartWhenAvailable -or $task.Settings.DisallowStartIfOnBatteries -ne $false -or
        $task.Settings.StopIfGoingOnBatteries -ne $false -or $task.Actions.Count -ne 1 -or $task.Triggers.Count -ne 2 -or
        $time.Count -ne 1 -or -not $time[0].Enabled -or -not $time[0].EndBoundary -or
        $boot.Count -ne 1 -or -not $boot[0].Enabled -or
        $task.Actions[0].Execute -cne $executable -or $task.Actions[0].Arguments -cne $arguments) { throw 'expiry task' }
}

function Register-IPExpiry($q, $executable, $arguments, $due) {
    if ((Get-Service -Name Schedule).Status -ne 'Running') { throw 'scheduler' }
    $name = "IntelSOC-SSH-IP-$($q.owner)"
    if (@(ScheduledTasks\Get-ScheduledTask | Where-Object TaskName -ceq $name).Count) { throw 'existing task' }
    $trigger = ScheduledTasks\New-ScheduledTaskTrigger -Once -At $due.ToLocalTime()
    # Use UTC and round the start up to scheduler resolution. This keeps the
    # time trigger from firing before the recorded expiry or in a repeated hour.
    $trigger.StartBoundary = $due.AddSeconds(1).ToString("yyyy-MM-ddTHH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    # Windows requires an end boundary for catch-up of a missed one-time trigger.
    $trigger.EndBoundary = $due.AddYears(1).ToString("yyyy-MM-ddTHH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $boot = ScheduledTasks\New-ScheduledTaskTrigger -AtStartup
    $trigger.Enabled = $true
    $boot.Enabled = $true
    $action = ScheduledTasks\New-ScheduledTaskAction -Execute $executable -Argument $arguments
    $settings = ScheduledTasks\New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval ([TimeSpan]::FromMinutes(1)) `
        -ExecutionTimeLimit ([TimeSpan]::FromMinutes(1))
    $task = ScheduledTasks\Register-ScheduledTask -TaskName $name -Action $action -Trigger @($trigger,$boot) -Settings $settings `
        -User SYSTEM -RunLevel Highest
    Confirm-IPExpiryTask $task $executable $arguments
}

function Invoke-SSHIPAddress {
    $q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request)))
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
        $identity.User.Value -cne $q.sid -or
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'identity' }
    Assert-IPScope $q.owner $q.ip $q.token
    Assert-IPRoot
    $script = Join-Path $directory 'expiry.ps1'
    Assert-IPStorage $script $false
    if ($q.script -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash -ine $q.script) { throw 'expiry script' }
    $ready = Join-Path $directory "ready-$($q.script)"
    Assert-IPStorage $ready $false
    if ((Get-Item -LiteralPath $ready).Length -ne 1 -or [IO.File]::ReadAllBytes($ready)[0] -ne 1) { throw 'expiry readiness' }
    $executable = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $script + '" -ExpireOwner ' + $q.owner
    if ($q.phase -ceq 'prepare') {
        if (-not $q.reverse) { Confirm-IPConnectivity $q }
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject (Read-IPTiming) -Compress))
        return
    }
    if ($q.phase -cnotin @('execute','observe') -or $q.job -cnotmatch '^[0-9a-f]{32}$') { throw 'operation' }
    $lock = Enter-IPLock
    try {
        if ($q.phase -ceq 'observe') {
            $marker = Join-Path $directory "$($q.job).claim"
            Assert-IPStorage $marker $false
            $proof = [IO.FileStream]::new($marker,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
            try {
                if ($proof.Length -ne 1 -or $proof.ReadByte() -ne 1) { throw 'claim' }
            } finally { $proof.Dispose() }
            $record = Read-IPRecord $q.owner
            if ($record.ip -cne $q.ip -or $record.token -cne $q.token) { throw 'ownership' }
            $owned = Read-IPOwnedRules $q.owner $q.ip $q.token
            $status = if ($owned.Count -eq 0) { 'absent' } elseif ($owned.Count -eq 2) { 'owned' } else { 'partial' }
            if ($status -ceq 'owned' -and -not $q.reverse) {
                Confirm-IPConnectivity $q
                $task = ScheduledTasks\Get-ScheduledTask -TaskPath '\' -TaskName "IntelSOC-SSH-IP-$($q.owner)"
                Confirm-IPExpiryTask $task $executable $arguments
            }
            [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{status=$status} -Compress))
            return
        }
        Confirm-IPWindow $q (Read-IPTiming)
        $owned = Read-IPOwnedRules $q.owner $q.ip $q.token
        if ($q.reverse) {
            $record = Read-IPRecord $q.owner
            if ($record.ip -cne $q.ip -or $record.token -cne $q.token -or $owned.Count -ne 2) { throw 'ownership' }
        } elseif ($owned.Count -or $q.duration -lt 120 -or $q.duration -gt 900) { throw 'prior state' }
        $claim = New-IPClaim (Join-Path $directory "$($q.job).claim")
        try {
            $claim.WriteByte(1)
            $claim.Flush($true)
            if ($q.reverse) {
                if ([Diagnostics.Stopwatch]::GetTimestamp() -ge $q.cutoff) { throw 'clock' }
                Remove-IPRules $owned $q.cutoff
            } else {
                $due = [DateTime]::UtcNow.AddSeconds([int]$q.duration)
                $record = New-IPClaim (Join-Path $directory "$($q.owner).json")
                try {
                    $bytes = [Text.Encoding]::ASCII.GetBytes((ConvertTo-Json -Compress -InputObject @{
                        owner=$q.owner; ip=$q.ip; token=$q.token; expires=$due.Ticks
                    }))
                    $record.Write($bytes,0,$bytes.Length)
                    $record.Flush($true)
                } finally { $record.Dispose() }
                Register-IPExpiry $q $executable $arguments $due
                Confirm-IPConnectivity $q
                foreach ($direction in @('Inbound','Outbound')) {
                    Confirm-IPWindow $q (Read-IPTiming)
                    $suffix = if ($direction -eq 'Inbound') { 'in' } else { 'out' }
                    $name = "intelsoc_response_$($q.owner)_$suffix"
                    NetSecurity\New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name `
                        -Description "IntelSOC SSH:$($q.token)" -Enabled True -Profile Any -Action Block `
                        -Direction $direction -RemoteAddress "$($q.ip)/32" | Out-Null
                }
            }
        } finally { $claim.Dispose() }
    } finally { $lock.Dispose() }
    [Console]::Out.WriteLine('{"status":"invoked"}')
}
