$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$q = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($request)))
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ([Environment]::MachineName -ine $q.machine -or $identity.Name -ine $q.account -or
    $identity.User.Value -cne $q.sid -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'identity'
}

function Assert-ProtectedItem($path, [bool] $directory) {
    $item = Get-Item -LiteralPath $path -Force
    if ([bool]$item.PSIsContainer -ne $directory -or
        $item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'storage' }
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    if ($owner -notin $trusted -or ($directory -and -not $acl.AreAccessRulesProtected)) { throw 'acl' }
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $allowed = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' })
    if ($allowed.Count -eq 0 -or @($allowed | Where-Object {
        $_.IdentityReference.Value -notin $trusted
    }).Count -gt 0) { throw 'acl' }
}

$programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if ((Get-Item -LiteralPath $programData -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'storage' }
$root = Join-Path $programData 'IntelSOC-SSH-Acceptance'
$claims = Join-Path $root 'claims'
Assert-ProtectedItem $root $true
Assert-ProtectedItem $claims $true
$fixture = Join-Path $root 'fixture.exe'
if ($fixture -ine $q.executable -or $q.pid -le 4 -or $q.pid -eq $PID) { throw 'target' }
Assert-ProtectedItem $fixture $false
if ((Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash -ine $q.digest) { throw 'fixture' }

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class IntelSOCProcess
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle handle, out long created, out long stopped,
        out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle handle, int flags, StringBuilder name, ref int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessCritical(SafeProcessHandle handle, out bool critical);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle handle, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

    public static string Access(uint pid, long started, string expectedImage, bool stop, long cutoff)
    {
        using (var handle = OpenProcess(stop ? 0x101001u : 0x101000u, false, pid))
        {
            if (handle.IsInvalid)
            {
                if (!stop && Marshal.GetLastWin32Error() == 87) return "absent";
                throw new Win32Exception();
            }
            long created, stopped, kernel, user;
            if (!GetProcessTimes(handle, out created, out stopped, out kernel, out user))
                throw new Win32Exception();
            uint wait = WaitForSingleObject(handle, 0);
            if (wait != 0 && wait != 258) throw new Win32Exception();
            if (DateTime.FromFileTimeUtc(created).Ticks / 10 != started || wait == 0)
            {
                if (!stop) return "absent";
                throw new InvalidOperationException("target");
            }
            var image = new StringBuilder(32768);
            int length = image.Capacity;
            if (!QueryFullProcessImageName(handle, 0, image, ref length) ||
                !String.Equals(image.ToString(), expectedImage, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("target");
            if (!stop) return "present";
            bool critical;
            if (!IsProcessCritical(handle, out critical) || critical)
                throw new InvalidOperationException("protected");
            if (System.Diagnostics.Stopwatch.GetTimestamp() >= cutoff)
                throw new InvalidOperationException("deadline");
            if (!TerminateProcess(handle, 1)) throw new Win32Exception();
            return "invoked";
        }
    }
}
'@

function Read-Timing {
    if (-not [Diagnostics.Stopwatch]::IsHighResolution) { throw 'clock' }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime
    if ($null -eq $os.LastBootUpTime) { throw 'clock' }
    $boot = $os.LastBootUpTime.ToUniversalTime().Ticks
    $counter = [Diagnostics.Stopwatch]::GetTimestamp()
    @{boot=$boot; counter=$counter; frequency=[Diagnostics.Stopwatch]::Frequency; utc=[DateTime]::UtcNow.Ticks}
}

$marker = Join-Path $claims ($q.job + '.claim')
$targetPid = [uint32]$q.pid
$started = [long]$q.started
switch -Exact ($q.phase) {
    'prepare' {
        if ([IO.File]::Exists($marker)) { throw 'claimed' }
        if ([IntelSOCProcess]::Access($targetPid, $started, $fixture, $false, 0) -cne 'present') { throw 'target' }
        $result = Read-Timing
    }
    'execute' {
        $timing = Read-Timing
        if ($timing.boot -ne $q.boot -or $timing.frequency -ne $q.frequency -or
            $timing.counter -lt $q.counter -or $timing.counter -ge $q.cutoff) { throw 'clock' }
        $elapsed = ($timing.counter - $q.counter) / $timing.frequency
        if ([Math]::Abs(($timing.utc - $q.utc) / 10000000.0 - $elapsed) -gt 1.0) { throw 'clock' }
        $security = [Security.AccessControl.FileSecurity]::new()
        $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
        $claim = [IO.FileStream]::new($marker, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::FullControl,
            [IO.FileShare]::None, 1, [IO.FileOptions]::WriteThrough, $security)
        try {
            $claim.WriteByte(1)
            $claim.Flush($true)
            $status = [IntelSOCProcess]::Access($targetPid, $started, $fixture, $true, [long]$q.cutoff)
        } finally {
            $claim.Dispose()
        }
        $result = @{status=$status}
    }
    'observe' {
        Assert-ProtectedItem $marker $false
        $claim = [IO.FileStream]::new($marker, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            if ($claim.Length -ne 1 -or $claim.ReadByte() -ne 1) { throw 'claim' }
            $status = [IntelSOCProcess]::Access($targetPid, $started, $fixture, $false, 0)
        } finally {
            $claim.Dispose()
        }
        $result = @{status=$status}
    }
    default { throw 'operation' }
}
[Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Compress))
