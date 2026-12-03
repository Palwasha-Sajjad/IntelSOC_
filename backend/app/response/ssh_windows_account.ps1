param([string]$ExpireAccountJob, [switch]$CheckAccountExpiry, [string]$IPHelperDigest)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = [IO.Path]::Combine($PSHOME,'Modules')
$fixtureDescription = 'IntelSOC SSH acceptance fixture'

function Get-AccountHelper($digest) {
    $base = [Environment]::GetFolderPath('CommonApplicationData')
    $root = Join-Path $base 'IntelSOC-SSH-Acceptance'
    $ip = Join-Path $root 'ip'
    $helper = Join-Path $ip 'expiry.ps1'
    if ((Get-Item -LiteralPath $base -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'helper path' }
    $trustedSids = @('S-1-5-18','S-1-5-32-544')
    foreach ($path in @($root,$ip,$helper)) {
        $item = Get-Item -LiteralPath $path -Force
        $acl = Get-Acl -LiteralPath $path
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($item.PSIsContainer -and -not $acl.AreAccessRulesProtected) -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedSids -or
            @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trustedSids
            }).Count) { throw 'helper permissions' }
    }
    if ($digest -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $helper).Hash -ine $digest) { throw 'helper pin' }
    $helper
}

function Get-AcceptanceUser($sid,$name,$sshSid) {
    $localSid = '^S-1-5-21(?:-[0-9]{1,10}){4}$'
    if ($sid -cnotmatch $localSid -or $sshSid -cnotmatch $localSid -or
        $name -cnotmatch '^intelsoc-t-[a-z0-9]{1,8}$') { throw 'account scope' }
    $id = [Security.Principal.SecurityIdentifier]::new($sid)
    $response = [Security.Principal.SecurityIdentifier]::new($sshSid)
    if ([long]($sid.Split('-')[-1]) -lt 1000 -or $id -eq $response -or
        $id.AccountDomainSid -ne $response.AccountDomainSid) { throw 'protected SID' }
    $user = Microsoft.PowerShell.LocalAccounts\Get-LocalUser -SID $id
    if ($user.Name -cne $name -or $user.SID.Value -cne $sid -or $user.PrincipalSource -ne 'Local') { throw 'account identity' }
    $user
}

function Test-AccountPrincipal($principal,$user) {
    if ($principal -isnot [string] -or -not $principal.Trim()) { return $false }
    $identity = $principal.Trim()
    if ($identity -ieq $user.SID.Value) { return $true }
    ($identity -split '[\\/@]') -contains $user.Name
}

function Assert-AccountUnprivileged($user) {
    foreach ($group in @(Microsoft.PowerShell.LocalAccounts\Get-LocalGroup)) {
        if ($group.SID.Value -ceq 'S-1-5-32-545') { continue }
        if (@(Microsoft.PowerShell.LocalAccounts\Get-LocalGroupMember -SID $group.SID |
              Where-Object { $_.SID.Value -ceq $user.SID.Value }).Count) { throw 'protected group' }
    }
    foreach ($service in @(Get-CimInstance -ClassName Win32_Service -Property StartName)) {
        if (Test-AccountPrincipal $service.StartName $user) { throw 'service identity' }
    }
    foreach ($task in @(ScheduledTasks\Get-ScheduledTask)) {
        if ((Test-AccountPrincipal $task.Principal.UserId $user) -or
            (Test-AccountPrincipal $task.Principal.GroupId $user)) { throw 'scheduled task identity' }
    }
    $account = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "SID='$($user.SID.Value)' AND LocalAccount=True")
    if ($account.Count -ne 1 -or $account[0].Name -cne $user.Name -or
        $account[0].Domain -ine [Environment]::MachineName) { throw 'local SAM identity' }
    if (@(Get-CimAssociatedInstance -InputObject $account[0] -Association Win32_LoggedOnUser -ResultClassName Win32_LogonSession).Count) {
        throw 'active logon'
    }
}

function Get-AccountState($user,$token) {
    if ($token -cnotmatch '^[0-9a-f]{32}$' -or $user.Enabled -isnot [bool]) { throw 'account state' }
    if ($user.Description -ceq $fixtureDescription) {
        if ($user.Enabled) { return 'open' }
        return 'foreign_disabled'
    }
    if ($user.Description -ceq "IntelSOC-SSH:$token") {
        if ($user.Enabled) { return 'tagged' }
        return 'owned'
    }
    'conflict'
}

function Save-AccountRecord($job,$record) {
    $file = New-IPClaim (Join-Path $directory "$job.json")
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $record -Compress))
        $file.Write($bytes,0,$bytes.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
}

function Read-AccountRecord($job) {
    if ($job -cnotmatch '^[0-9a-f]{32}$') { throw 'record ID' }
    $path = Join-Path $directory "$job.json"
    Assert-IPStorage $path $false
    if ((Get-Item -LiteralPath $path -Force).Length -gt 1024) { throw 'record size' }
    $record = ConvertFrom-Json ([IO.File]::ReadAllText($path))
    if ($record.job -cne $job -or $record.owner -cnotmatch '^[0-9a-f]{32}$' -or
        $record.token -cnotmatch '^[0-9a-f]{32}$') { throw 'record binding' }
    $record
}

function Restore-OwnedAccount($record,[long]$cutoff) {
    if ($record.reverse -ne $false -or $record.job -cne $record.token -or
        $record.original_enabled -ne $true -or $record.original_description -cne $fixtureDescription) { throw 'original state' }
    $user = Get-AcceptanceUser $record.sid $record.name $record.sshSid
    $state = Get-AccountState $user $record.token
    if ($state -ceq 'open') { return }
    if ($state -cnotin @('owned','tagged')) { throw 'account ownership' }
    Assert-AccountUnprivileged $user
    $user = Get-AcceptanceUser $record.sid $record.name $record.sshSid
    if ((Get-AccountState $user $record.token) -cne $state -or
        [Diagnostics.Stopwatch]::GetTimestamp() -ge $cutoff) { throw 'account changed or expired' }
    if ($state -ceq 'owned') {
        Microsoft.PowerShell.LocalAccounts\Enable-LocalUser -SID $user.SID
    }
    $user = Get-AcceptanceUser $record.sid $record.name $record.sshSid
    if ((Get-AccountState $user $record.token) -cne 'tagged' -or
        [Diagnostics.Stopwatch]::GetTimestamp() -ge $cutoff) { throw 'restoration incomplete' }
    Microsoft.PowerShell.LocalAccounts\Set-LocalUser -SID $user.SID -Description $record.original_description
}

if ($ExpireAccountJob -or $CheckAccountExpiry) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
        ($CheckAccountExpiry -and $ExpireAccountJob)) { throw 'system' }
    . (Get-AccountHelper $IPHelperDigest)
    Assert-IPTaskExecutionPolicy
    Assert-IPRoot
    $directory = Join-Path $parent 'account'
    Assert-IPStorage $directory $true
    if ($CheckAccountExpiry) {
        Assert-IPStorage $PSCommandPath $false
        foreach ($command in 'Get-LocalUser','Get-LocalGroupMember','Set-LocalUser','Disable-LocalUser','Enable-LocalUser') {
            Get-Command "Microsoft.PowerShell.LocalAccounts\$command" -ErrorAction Stop | Out-Null
        }
        $writer = Enter-IPLock
        try {
            $pin = (Get-FileHash -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
            $proof = New-IPClaim (Join-Path $directory "ready-$pin")
            try { $proof.WriteByte(1); $proof.Flush($true) } finally { $proof.Dispose() }
        } finally { $writer.Dispose() }
    } else {
        $lock = Enter-IPLock
        try {
            $record = Read-AccountRecord $ExpireAccountJob
            if ($record.expires -isnot [long] -or $record.expires -le 0) { throw 'expiry' }
            if ([DateTime]::UtcNow.Ticks -ge $record.expires) { Restore-OwnedAccount $record ([long]::MaxValue) }
        } finally { $lock.Dispose() }
    }
}

function Invoke-SSHAccount {
    $q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request)))
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
        $identity.User.Value -cne $q.sid -or
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'identity' }
    if ($q.job -cnotmatch '^[0-9a-f]{32}$' -or $q.owner -cnotmatch '^[0-9a-f]{32}$' -or
        $q.token -cnotmatch '^[0-9a-f]{32}$' -or $q.reverse -isnot [bool] -or
        (-not $q.reverse -and $q.job -cne $q.token) -or $q.script -cnotmatch '^[0-9a-f]{64}$') { throw 'scope' }
    Get-AccountHelper $q.helper | Out-Null
    Assert-IPRoot
    $directory = Join-Path $parent 'account'
    Assert-IPStorage $directory $true
    $script = Join-Path $directory 'expiry.ps1'
    Assert-IPStorage $script $false
    if ((Get-FileHash -LiteralPath $script).Hash -ine $q.script) { throw 'expiry script' }
    $ready = Join-Path $directory "ready-$($q.script)"
    Assert-IPStorage $ready $false
    if ((Get-Item -LiteralPath $ready -Force).Length -ne 1 -or [IO.File]::ReadAllBytes($ready)[0] -ne 1) { throw 'readiness' }
    if ($q.phase -cnotin @('prepare','execute','observe')) { throw 'operation' }
    $exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $script +
                 '" -ExpireAccountJob ' + $q.token + ' -IPHelperDigest ' + $q.helper
    $lock = Enter-IPLock
    try {
        $user = Get-AcceptanceUser $q.targetSid $q.name $q.sid
        $state = Get-AccountState $user $q.token
        if ($q.phase -ceq 'observe') {
            $record = Read-AccountRecord $q.job
            if ($record.owner -cne $q.owner -or $record.token -cne $q.token -or $record.sid -cne $q.targetSid -or
                $record.name -cne $q.name -or $record.sshSid -cne $q.sid -or $record.reverse -ne $q.reverse) { throw 'claim' }
            if (-not $q.reverse -and $state -ceq 'owned') {
                Confirm-IPExpiryTask (ScheduledTasks\Get-ScheduledTask -TaskPath '\' -TaskName "IntelSOC-SSH-IP-$($q.owner)") $exe $arguments
            }
            [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{status=$state;sid=$user.SID.Value} -Compress))
            return
        }
        Assert-AccountUnprivileged $user
        $required = if ($q.reverse) { 'owned' } else { 'open' }
        if ($state -cne $required) {
            if ($q.phase -ceq 'prepare') { throw 'account prior state' }
            [Console]::Out.WriteLine('{"status":"precondition_failed"}')
            return
        }
        if ($q.phase -ceq 'prepare') {
            [Console]::Out.WriteLine((ConvertTo-Json -InputObject (Read-IPTiming) -Compress))
            return
        }
        Confirm-IPWindow $q (Read-IPTiming)
        $record = @{job=$q.job; owner=$q.owner; token=$q.token; sid=$q.targetSid; name=$q.name; sshSid=$q.sid; reverse=$q.reverse}
        if ($q.reverse) {
            $original = Read-AccountRecord $q.token
            if ($original.owner -cne $q.owner -or $original.sid -cne $q.targetSid -or
                $original.name -cne $q.name -or $original.sshSid -cne $q.sid) { throw 'original ownership' }
            Save-AccountRecord $q.job $record
            Restore-OwnedAccount $original $q.cutoff
        } else {
            if ($q.duration -lt 120 -or $q.duration -gt 900) { throw 'duration' }
            $due = [DateTime]::UtcNow.AddSeconds([int]$q.duration)
            $record.expires = $due.Ticks
            $record.original_enabled = $user.Enabled
            $record.original_description = $user.Description
            Save-AccountRecord $q.job $record
            Register-IPExpiry $q $exe $arguments $due
            Confirm-IPWindow $q (Read-IPTiming)
            $user = Get-AcceptanceUser $q.targetSid $q.name $q.sid
            Assert-AccountUnprivileged $user
            Confirm-IPWindow $q (Read-IPTiming)
            if ((Get-AccountState $user $q.token) -cne 'open') { throw 'account changed' }
            Microsoft.PowerShell.LocalAccounts\Set-LocalUser -SID $user.SID -Description "IntelSOC-SSH:$($q.token)"
            $user = Get-AcceptanceUser $q.targetSid $q.name $q.sid
            if ((Get-AccountState $user $q.token) -cne 'tagged' -or
                [Diagnostics.Stopwatch]::GetTimestamp() -ge $q.cutoff) { throw 'lock incomplete' }
            Microsoft.PowerShell.LocalAccounts\Disable-LocalUser -SID $user.SID
        }
    } finally { $lock.Dispose() }
    [Console]::Out.WriteLine('{"status":"invoked"}')
}
