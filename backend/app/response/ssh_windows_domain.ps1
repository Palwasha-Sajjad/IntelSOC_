param([string]$ExpireDomainOwner, [switch]$CheckDomainExpiry, [string]$IPHelperDigest)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$utf8 = [Text.UTF8Encoding]::new($false,$true)

function Get-DomainDigest([byte[]]$bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function Assert-DomainID($owner, $domain, $token) {
    if ($owner -cnotmatch '^[0-9a-f]{32}$' -or $token -cnotmatch '^[0-9a-f]{32}$' -or
        $domain.Length -gt 253 -or $domain -cnotmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+test$') { throw 'target' }
}

function Read-DomainRows($contents, $domain, $owner, [switch]$ForExpiry) {
    if ($contents.Contains([char]0) -or $contents.Replace("`r`n",'').Contains("`r") -or
        (-not $ForExpiry -and $contents.Length -gt 0 -and -not $contents.EndsWith("`n"))) { throw 'hosts format' }
    $tag = "# IntelSOC SSH:$owner"
    $live = @("127.0.0.1 $domain $tag", "::1 $domain $tag")
    $dead = @(('#' + $live[0].Substring(1)), ('#' + $live[1].Substring(1)))
    $offsets = @(-1,-1)
    $active = @($false,$false)
    $unrelated = [Text.StringBuilder]::new()
    $offset = 0
    foreach ($match in [regex]::Matches($contents, '[^\n]*\n|[^\n]+$')) {
        $line = $match.Value
        $body = $line.TrimEnd([char]13,[char]10)
        $index = -1
        for ($i=0; $i -lt 2; $i++) {
            if ($body -ceq $live[$i] -or $body -ceq $dead[$i]) { $index = $i; break }
        }
        if ($index -ge 0) {
            if ($offsets[$index] -ne -1) { throw 'duplicate owned row' }
            $offsets[$index] = $offset
            $active[$index] = $body -ceq $live[$index]
        } else {
            $parts = $body.TrimStart([char]0xfeff).Split('#',2)
            $tokens = [regex]::Split($parts[0].Trim(" `t`v`f"), '[ \t\v\f]+')
            for ($i=1; $i -lt $tokens.Count; $i++) {
                if (-not $ForExpiry -and $tokens[$i].TrimEnd('.') -ieq $domain) { throw 'competing domain mapping' }
            }
            if (-not $ForExpiry -and $body.TrimEnd().EndsWith($tag,[StringComparison]::OrdinalIgnoreCase)) { throw 'ownership conflict' }
            [void]$unrelated.Append($line)
        }
        $offset += $utf8.GetByteCount($line)
    }
    $count = @($active | Where-Object { $_ }).Count
    $state = @('absent','partial','owned')[$count]
    @{state=$state; offsets=$offsets; active=$active; dead=$dead
      unrelated_sha256=(Get-DomainDigest ($utf8.GetBytes($unrelated.ToString())))}
}

function Read-DomainText($stream) {
    if ($stream.Length -gt 131072) { throw 'hosts size' }
    $bytes = New-Object byte[] ([int]$stream.Length)
    $stream.Position = 0
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $count = $stream.Read($bytes,$offset,$bytes.Length-$offset)
        if ($count -le 0) { throw 'hosts read' }
        $offset += $count
    }
    $utf8.GetString($bytes)
}

function Open-DomainHosts([bool]$write) {
    $path = [Environment]::SystemDirectory
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveFormat -cne 'NTFS') { throw 'hosts filesystem' }
    foreach ($part in @('', 'drivers','etc','hosts')) {
        if ($part) { $path = Join-Path $path $part }
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'hosts path' }
        $acl = Get-Acl -LiteralPath $path
        # The stock Windows system paths may also be owned by TrustedInstaller.
        $owners = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $writeMask = 0xD0156
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $owners -or
            @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $owners -and
                -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ([int]$_.FileSystemRights -band $writeMask)
            }).Count) { throw 'hosts permissions' }
    }
    if (-not ('IntelSOCSSHHosts' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class IntelSOCSSHHosts {
    [StructLayout(LayoutKind.Sequential)]
    struct FileInfo {
        public uint Attribute;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfo info);
    public static bool IsSingleFile(SafeFileHandle file) {
        FileInfo info;
        return GetFileInformationByHandle(file, out info) && info.Links == 1 &&
               (info.Attribute & 0x410u) == 0;
    }
}
'@
    }
    $access = if ($write) { [IO.FileAccess]::ReadWrite } else { [IO.FileAccess]::Read }
    $options = if ($write) { [IO.FileOptions]::WriteThrough } else { [IO.FileOptions]::None }
    $stream = [IO.FileStream]::new($path,[IO.FileMode]::Open,$access,[IO.FileShare]::Read,4096,$options)
    try { if (-not [IntelSOCSSHHosts]::IsSingleFile($stream.SafeFileHandle)) { throw 'hosts identity' } }
    catch { $stream.Dispose(); throw }
    $stream
}

function Start-DomainHelpers($digest) {
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'IntelSOC-SSH-Acceptance'
    foreach ($path in @((Split-Path -Parent $root), $root, (Join-Path $root 'ip'))) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'helper path' }
    }
    $helper = Join-Path $root 'ip\expiry.ps1'
    $trustedHelperSids = @('S-1-5-18','S-1-5-32-544')
    foreach ($path in @($root, (Join-Path $root 'ip'), $helper)) {
        $acl = Get-Acl -LiteralPath $path
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedHelperSids -or
            @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trustedHelperSids
            }).Count) { throw 'helper permissions' }
    }
    if ($digest -cnotmatch '^[0-9a-f]{64}$' -or
        (Get-Item -LiteralPath $helper -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
        (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -ine $digest) { throw 'helper pin' }
    $helper
}

function Write-DomainRecord($path,$record) {
    $stream = New-IPClaim $path
    try {
        $bytes = $utf8.GetBytes((ConvertTo-Json -InputObject $record -Compress))
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function Get-DomainRecord($id) {
    if ($id -cnotmatch '^[0-9a-f]{32}$') { throw 'record ID' }
    $path = Join-Path $directory "$id.json"
    Assert-IPStorage $path $false
    if ((Get-Item -LiteralPath $path).Length -gt 2048) { throw 'record size' }
    ConvertFrom-Json ([IO.File]::ReadAllText($path,$utf8))
}

function Set-DomainBytes($stream,$rows,[bool]$activate,[long]$cutoff) {
    $first = @([byte]49,[byte]58)
    for ($i=0; $i -lt 2; $i++) {
        if ($rows.offsets[$i] -ge 0 -and $rows.active[$i] -ne $activate) {
            if ([Diagnostics.Stopwatch]::GetTimestamp() -ge $cutoff) { throw 'clock' }
            $stream.Position = $rows.offsets[$i]
            $byte = if ($activate) { $first[$i] } else { [byte]35 }
            $stream.WriteByte($byte)
            $stream.Flush($true)
        }
    }
}

function Invoke-DomainExpiry($id) {
    $record = Get-DomainRecord $id
    Assert-DomainID $record.owner $record.domain $record.token
    if ($record.token -cne $id -or $record.reverse -ne $false -or $record.expires -isnot [long]) { throw 'record' }
    if ([DateTime]::UtcNow.Ticks -lt $record.expires) { return }
    $stream = Open-DomainHosts $true
    try {
        $contents = Read-DomainText $stream
        # A partial append is an inert comment. Preserve it and any later edits.
        Set-DomainBytes $stream (Read-DomainRows $contents $record.domain $record.owner -ForExpiry) $false ([long]::MaxValue)
    } finally { $stream.Dispose() }
}

if ($ExpireDomainOwner -or $CheckDomainExpiry) {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
        ($CheckDomainExpiry -and $ExpireDomainOwner)) { throw 'system' }
    . (Start-DomainHelpers $IPHelperDigest)
    Assert-IPTaskExecutionPolicy
    Assert-IPRoot
    $directory = Join-Path $parent 'domain'
    Assert-IPStorage $directory $true
    if ($CheckDomainExpiry) {
        Assert-IPStorage $PSCommandPath $false
        $reader = Open-DomainHosts $true
        $reader.Dispose()
        $pin = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $proof = New-IPClaim (Join-Path $directory "ready-$pin")
        try { $proof.WriteByte(1); $proof.Flush($true) } finally { $proof.Dispose() }
    } else {
        $lock = Enter-IPLock
        try { Invoke-DomainExpiry $ExpireDomainOwner } finally { $lock.Dispose() }
    }
}

function Invoke-SSHDomain {
    $q = ConvertFrom-Json ($utf8.GetString([Convert]::FromBase64String($request)))
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
        $identity.User.Value -cne $q.sid -or
        -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'identity' }
    Assert-DomainID $q.owner $q.domain $q.token
    if ($q.job -cnotmatch '^[0-9a-f]{32}$' -or $q.script -cnotmatch '^[0-9a-f]{64}$') { throw 'scope' }
    Start-DomainHelpers $q.helper | Out-Null
    Assert-IPRoot
    $directory = Join-Path $parent 'domain'
    Assert-IPStorage $directory $true
    $script = Join-Path $directory 'expiry.ps1'
    Assert-IPStorage $script $false
    if ((Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash -ine $q.script) { throw 'expiry script' }
    $ready = Join-Path $directory "ready-$($q.script)"
    Assert-IPStorage $ready $false
    if ((Get-Item -LiteralPath $ready).Length -ne 1 -or [IO.File]::ReadAllBytes($ready)[0] -ne 1) { throw 'readiness' }
    if ($q.phase -ceq 'prepare') {
        $reader = Open-DomainHosts $false
        $reader.Dispose()
        [Console]::Out.WriteLine((ConvertTo-Json -InputObject (Read-IPTiming) -Compress))
        return
    }
    if ($q.phase -cnotin @('execute','observe')) { throw 'operation' }
    $exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "' + $script +
                 '" -ExpireDomainOwner ' + $q.token + ' -IPHelperDigest ' + $q.helper
    try { $lock = Enter-IPLock }
    catch {
        if ($q.phase -cne 'execute') { throw }
        [Console]::Out.WriteLine('{"status":"precondition_failed"}')
        return
    }
    try {
        try { $stream = Open-DomainHosts ($q.phase -ceq 'execute') }
        catch {
            if ($q.phase -cne 'execute') { throw }
            [Console]::Out.WriteLine('{"status":"precondition_failed"}')
            return
        }
        try {
            try {
                $contents = Read-DomainText $stream
                $rows = Read-DomainRows $contents $q.domain $q.owner
            } catch {
                if ($q.phase -cne 'execute') { throw }
                [Console]::Out.WriteLine('{"status":"precondition_failed"}')
                return
            }
            if ($q.phase -ceq 'observe') {
                $claim = Get-DomainRecord $q.job
                if ($claim.owner -cne $q.owner -or $claim.token -cne $q.token -or
                    $claim.domain -cne $q.domain -or $claim.reverse -ne $q.reverse) { throw 'claim' }
                $result = @{state=$rows.state; unrelated_sha256=$rows.unrelated_sha256;
                            baseline=$claim.baseline}
                if (-not $q.reverse -and $rows.state -ceq 'owned') {
                    Confirm-IPExpiryTask (ScheduledTasks\Get-ScheduledTask -TaskPath '\' -TaskName "IntelSOC-SSH-IP-$($q.owner)") $exe $arguments
                }
                [Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Compress))
                return
            }
            Confirm-IPWindow $q (Read-IPTiming)
            if ($q.baseline -cnotmatch '^[a-f0-9]{64}$' -or $rows.unrelated_sha256 -cne $q.baseline) {
                [Console]::Out.WriteLine('{"status":"precondition_failed"}')
                return
            }
            if ($q.reverse) {
                $original = Get-DomainRecord $q.token
                if ($original.owner -cne $q.owner -or $original.token -cne $q.token -or
                    $original.domain -cne $q.domain -or $rows.state -cne 'owned') {
                    [Console]::Out.WriteLine('{"status":"precondition_failed"}')
                    return
                }
            } elseif ($rows.state -cne 'absent' -or $rows.offsets[0] -ge 0 -or $rows.offsets[1] -ge 0 -or
                      $q.duration -lt 120 -or $q.duration -gt 900) {
                [Console]::Out.WriteLine('{"status":"precondition_failed"}')
                return
            }
            $record = @{owner=$q.owner; token=$q.token; domain=$q.domain; baseline=$rows.unrelated_sha256; reverse=$q.reverse}
            if (-not $q.reverse) {
                $due = [DateTime]::UtcNow.AddSeconds([int]$q.duration)
                $newline = if ($contents.Contains("`r`n")) { "`r`n" } else { "`n" }
                $record.expires = $due.Ticks
                $stub = $utf8.GetBytes(($rows.dead -join $newline) + $newline)
                if ($stream.Length + $stub.Length -gt 131072) { throw 'hosts size' }
            }
            Write-DomainRecord (Join-Path $directory "$($q.job).json") $record
            if (-not $q.reverse) {
                # The SYSTEM task is armed before appending even inert rows.
                # It loads the same durable record via the original job token.
                Register-IPExpiry $q $exe $arguments $due
                Confirm-IPWindow $q (Read-IPTiming)
                $stream.Position = $stream.Length
                $stream.Write($stub,0,$stub.Length)
                $stream.Flush($true)
                $rows = Read-DomainRows (Read-DomainText $stream) $q.domain $q.owner
                if ($rows.state -cne 'absent' -or $rows.offsets[0] -lt 0 -or $rows.offsets[1] -lt 0 -or
                    $rows.unrelated_sha256 -cne $q.baseline) { throw 'owned comments did not verify' }
            }
            Confirm-IPWindow $q (Read-IPTiming)
            Set-DomainBytes $stream $rows (-not $q.reverse) $q.cutoff
        } finally { $stream.Dispose() }
    } finally { $lock.Dispose() }
    [Console]::Out.WriteLine('{"status":"invoked"}')
}
